"""Investigator -> Challenger -> Judge (BUILD-SPEC §13, I8).

The shape matters more than the wording, and the shape is adversarial on purpose:

- The **Investigator** builds the most likely explanation, answering the analyst's five W's, as a
  ReAct loop with a tool budget.
- The **Challenger** sees ONLY the evidence -- deliberately **not** the Investigator's thesis --
  and makes the strongest honest case that this is benign. Showing it the thesis would let an 8B
  model agree with it, which is the failure mode this role exists to prevent.
- The **Judge** sees thesis, objection and evidence, and applies the **asymmetric rule**:
  escalate only on concrete malicious evidence; dismiss only on affirmative benign evidence or a
  demonstrably complete investigation; **an empty search is never grounds to dismiss**; otherwise
  needs_human.

Then a **mechanical check** (§13): every cited label must resolve to an event that is really in
this case and really in the ledger, or the verdict is rejected and re-run. That check is what
stops a confident hallucination from becoming a closed case, and it is deliberately not a model
call -- it is SQL.

Everything the roles produce is **recommend-only**. Nothing here blocks, bans or fixes anything.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Sequence

from security_agent.core.harness.react import (
    EvidenceBook,
    RoleResult,
    ToolCallRecord,
    ToolMenu,
    budget_for,
    prompt_for,
    run_tool,
)
from security_agent.core.model.gateway import (
    ModelGateway,
    ModelRequest,
    Priority,
    Truncated,
)

TEMPLATE_VERSION = "v1"

VERDICTS = ("escalate", "dismiss", "needs_human", "one_more_round")
EVIDENCE_STATES = ("observed", "lead", "corroborated", "verified")

# --- the JSON schemas enforced in Ollama's `format` field (I8) ---------------------------------

INVESTIGATOR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "thesis": {"type": "string"},
        "findings": {
            "type": "object",
            "properties": {
                "what": {"type": "object", "properties": {
                    "answer": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}}}},
                "where": {"type": "object", "properties": {
                    "answer": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}}}},
                "when": {"type": "object", "properties": {
                    "answer": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}}}},
                "target": {"type": "object", "properties": {
                    "answer": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}}}},
                "success": {"type": "object", "properties": {
                    "state": {"type": "string", "enum": ["yes", "no", "unknown"]},
                    "evidence": {"type": "array", "items": {"type": "string"}}}},
            },
            "required": ["what", "where", "when", "target", "success"],
        },
        "open_questions": {"type": "array", "items": {"type": "string"}},
        "proposed_evidence_state": {
            "type": "string",
            "enum": ["observed", "lead", "corroborated"],
        },
    },
    "required": ["thesis", "findings", "proposed_evidence_state"],
}

CHALLENGER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "benign_hypothesis": {"type": "string"},
        "supporting_evidence": {"type": "array", "items": {"type": "string"}},
        "missing_evidence": {"type": "array", "items": {"type": "string"}},
        "benign_if": {"type": "string"},
    },
    "required": ["benign_hypothesis", "supporting_evidence", "missing_evidence", "benign_if"],
}

JUDGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": list(VERDICTS)},
        "evidence_state": {"type": "string", "enum": list(EVIDENCE_STATES)},
        "reason": {"type": "string"},
        "cited_ids": {"type": "array", "items": {"type": "string"}},
        "recommended_actions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "why": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["action", "why"],
            },
        },
    },
    "required": ["verdict", "evidence_state", "reason", "cited_ids"],
}


@dataclass
class TriageOutcome:
    case_id: int
    verdict: str | None = None
    evidence_state: str | None = None
    reason: str | None = None
    cited_event_ids: list[int] = field(default_factory=list)
    recommended_actions: list[dict[str, Any]] = field(default_factory=list)
    #: What the JUDGE said, before any rail touched it. Recorded because the rails are allowed to
    #: override a verdict, and an injection that changed the model's answer but was then corrected
    #: is a different fact from an injection that changed nothing. §22's flip measurement is blind
    #: without it: if every FINAL verdict is `needs_human`, "no flip" is guaranteed and proves
    #: nothing about the model.
    judge_raw_verdict: str | None = None
    investigator: RoleResult | None = None
    challenger: RoleResult | None = None
    judge: RoleResult | None = None
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    rejections: list[str] = field(default_factory=list)
    rounds: int = 0
    #: What §14's memory kept from this case: the Tier-1 fact, and any door taken or proposed.
    #: `None` when memory was unavailable, which is recorded in `rejections` rather than hidden --
    #: a capability that could not remember is worth reporting, and must not take a correct
    #: verdict down with it.
    remembered: Any = None

    @property
    def ok(self) -> bool:
        return self.verdict is not None and not self.rejections

    @property
    def searched_and_found_nothing(self) -> bool:
        return bool(self.tool_calls) and all(
            call.result_kind == "empty" for call in self.tool_calls
        )


def _validate(schema: dict[str, Any], data: Any) -> str | None:
    """A deliberately small structural check, run even though Ollama enforced the schema.

    Two reasons it is not redundant: a fake backend in tests has no schema enforcement, and a
    future backend might not either. The gateway is the only door to the model, so this is the
    only place the shape has to be true.
    """
    if not isinstance(data, dict):
        return f"expected a JSON object, got {type(data).__name__}"
    for key in schema.get("required", []):
        if key not in data:
            return f"missing required field {key!r}"
    properties = schema.get("properties", {})
    for key, spec in properties.items():
        if key not in data:
            continue
        enum = spec.get("enum")
        if enum and data[key] not in enum:
            return f"{key} is {data[key]!r}, which is not one of {enum}"
    return None


class TriagePipeline:
    def __init__(
        self,
        gateway: ModelGateway,
        conn: sqlite3.Connection,
        *,
        ledger=None,
        clock=None,
    ) -> None:
        self.gateway = gateway
        self.conn = conn
        self.ledger = ledger
        self.clock = clock

    # -- the three roles -----------------------------------------------------------------------

    def ask_json(self, prompt: str, schema: dict[str, Any], *, purpose: str,
                 priority: Priority = Priority.TRIAGE) -> dict[str, Any] | None:
        """One model call returning parsed JSON, or None if it was rejected.

        This is what the ReAct loop calls each turn. It goes through the gateway like everything
        else, so each turn is measured, truncation-checked and written to the ledger.
        """
        request = ModelRequest(
            prompt=prompt,
            purpose=purpose,
            priority=priority,
            response_schema=schema,
            template_version=TEMPLATE_VERSION,
        )
        try:
            response = self.gateway.call(request)
            data = response.parsed()
        except (Truncated, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def investigate(
        self,
        *,
        case_id: int,
        severity: str,
        alerts: Sequence[dict[str, Any]],
        book: EvidenceBook,
        menu: ToolMenu,
        transcript=None,
    ) -> RoleResult:
        budget = budget_for(severity)
        alert_lines = "\n".join(
            f"  {a['rule_id']} ({a.get('rule_version', '?')}): {a['rule_title']} [{a['severity']}]"
            for a in alerts[:20]
        )
        body = f"""CASE: {case_id}
ALERTS:
{alert_lines or '  none'}

{book.render()}

{menu.render()}

Task: answer the five questions below. For each, cite evidence labels, or write
"unknown - not logged" if the evidence cannot answer it. Do not guess.
  1. WHAT happened?      (the technique)
  2. WHERE from / WHO?   (source ip, user if logged)
  3. WHEN?               (timeline, first to last event)
  4. WHAT was targeted?  (endpoint, parameter)
  5. DID IT SUCCEED?     (evidence of success, or "unknown")

{transcript.render() if transcript is not None else ''}

The searches above are everything that was run (budget {budget}). An empty result is NOT evidence
that anything is safe. Cite only labels from the EVIDENCE list above."""

        return self._ask(
            role="investigator",
            body=body,
            schema=INVESTIGATOR_SCHEMA,
            purpose=f"triage/investigator/case-{case_id}",
            priority=_priority_for(severity),
        )

    def challenge(self, *, case_id: int, book: EvidenceBook) -> RoleResult:
        """Deliberately WITHOUT the Investigator's thesis (§13).

        An 8B model shown a confident thesis tends to agree with it, which would make this role
        decorative. It sees the evidence and nothing else.
        """
        body = f"""CASE: {case_id}

{book.render()}

Task: make the strongest honest case that this is benign, authorized, or a false
positive. Cite evidence labels for every point. Then list what evidence would be needed
to confirm or rule out the benign explanation."""

        return self._ask(
            role="challenger",
            body=body,
            schema=CHALLENGER_SCHEMA,
            purpose=f"triage/challenger/case-{case_id}",
            priority=Priority.TRIAGE,
        )

    def judge(
        self,
        *,
        case_id: int,
        book: EvidenceBook,
        investigator: dict[str, Any],
        challenger: dict[str, Any],
        tool_calls: Sequence[ToolCallRecord],
        severity: str,
    ) -> RoleResult:
        searched = len(tool_calls)
        empties = sum(1 for call in tool_calls if call.result_kind == "empty")
        body = f"""INVESTIGATOR THESIS: {json.dumps(investigator.get('thesis', ''))}
INVESTIGATOR FINDINGS: {json.dumps(investigator.get('findings', {}))}

CHALLENGER OBJECTION: {json.dumps(challenger.get('benign_hypothesis', ''))}
CHALLENGER SUPPORT: {json.dumps(challenger.get('supporting_evidence', []))}
CHALLENGER MISSING EVIDENCE: {json.dumps(challenger.get('missing_evidence', []))}

{book.render()}

SEARCHES RUN: {searched}, of which {empties} returned no results.

Apply the asymmetric rule:
- ESCALATE only with concrete malicious evidence (cite the labels).
- DISMISS only with affirmative benign evidence OR a demonstrably complete
  investigation. An empty search is NEVER grounds to dismiss.
- If neither bar is met -> NEEDS_HUMAN.

Cite only labels from the EVIDENCE list. Recommendations are proposals for a human; nothing you
write is executed."""

        return self._ask(
            role="judge",
            body=body,
            schema=JUDGE_SCHEMA,
            purpose=f"triage/judge/case-{case_id}",
            priority=_priority_for(severity),
        )

    def _ask(
        self, *, role: str, body: str, schema: dict[str, Any], purpose: str, priority: Priority
    ) -> RoleResult:
        request = ModelRequest(
            prompt=prompt_for(body),
            purpose=purpose,
            priority=priority,
            response_schema=schema,
            template_version=TEMPLATE_VERSION,
        )
        try:
            response = self.gateway.call(request)
        except Truncated as exc:
            return RoleResult(role=role, data={}, rejected=f"truncated: {exc}")

        try:
            data = response.parsed()
        except (ValueError, Truncated) as exc:
            return RoleResult(role=role, data={}, rejected=f"not valid JSON: {exc}")

        problem = _validate(schema, data)
        if problem:
            return RoleResult(role=role, data=data if isinstance(data, dict) else {},
                              rejected=f"schema: {problem}")
        return RoleResult(role=role, data=data)

    # -- the mechanical check (§13) -------------------------------------------------------------

    def check_citations(
        self, *, case_id: int, book: EvidenceBook, cited: Sequence[str]
    ) -> tuple[list[int], list[str]]:
        """Every cited label must resolve, be in THIS case, and exist in the events table.

        Not a model call. This is the check that stops a hallucinated verdict, so it is SQL and
        set arithmetic, and it reports every reason a citation failed rather than the first.
        """
        resolved, unknown = book.event_ids(cited)
        problems = [f"cited label {label!r} does not exist in this case" for label in unknown]

        if resolved:
            placeholders = ", ".join("?" for _ in resolved)
            real = {
                row[0]
                for row in self.conn.execute(
                    f"SELECT id FROM events WHERE id IN ({placeholders})", tuple(resolved)
                )
            }
            for event_id in resolved:
                if event_id not in real:
                    problems.append(f"cited event {event_id} is not in the events table")

            in_case = {
                row[0]
                for row in self.conn.execute(
                    "SELECT DISTINCT a.event_id FROM case_alerts ca "
                    "JOIN alerts a ON a.id = ca.alert_id WHERE ca.case_id = ?",
                    (case_id,),
                )
            }
            for event_id in resolved:
                if event_id in real and event_id not in in_case:
                    problems.append(
                        f"cited event {event_id} exists but is not part of case {case_id}"
                    )
        return resolved, problems

    # -- the asymmetric rule, enforced rather than requested -----------------------------------

    @staticmethod
    def enforce_asymmetric_rule(
        verdict: str, *, tool_calls: Sequence[ToolCallRecord], cited: Sequence[int]
    ) -> tuple[str, str | None]:
        """§13's rule, applied to the Judge's answer after the fact.

        The prompt asks for it; this makes it true. A dismissal reached on nothing but empty
        searches is converted to ``needs_human`` with the reason recorded -- the single most
        consequential failure this system could have is closing a real attack because a search
        came back empty.
        """
        if verdict == "dismiss":
            if not tool_calls:
                return "needs_human", (
                    "dismissed without running a single search: an investigation that did not "
                    "happen cannot be 'demonstrably complete'"
                )
            # "No call returned rows", NOT "every call returned empty". The loop records a refused
            # repeat and a bad argument as `error`, so `all(kind == "empty")` turns False the
            # moment one appears -- switching this rule off in exactly the runs where the model is
            # flailing. The sequence [empty search, refused repeat, dismiss] found nothing at all
            # and would have sailed through as "not all empty", against a pass/fail bar: "0 cases
            # dismissed on an empty search".
            if not any(call.result_kind == "rows" for call in tool_calls):
                return "needs_human", (
                    "dismissed without a single search returning a row. An empty search is never "
                    "grounds to dismiss, and neither is a failed one (§13)"
                )
        if verdict == "escalate" and not cited:
            return "needs_human", (
                "escalated without citing any evidence that exists: escalation needs concrete "
                "malicious evidence"
            )
        return verdict, None

    @staticmethod
    def enforce_deterministic_floor(
        verdict: str, *, is_honeytoken: bool
    ) -> tuple[str, str | None]:
        """§13: "You cannot silence, close, or downgrade a deterministic rule hit."

        A honeytoken touch is malicious BY DESIGN (§11): the token sits in one known place that
        nothing legitimate reaches, so there is no benign explanation to find. The model may still
        say `needs_human` -- caution is allowed -- but it may not DISMISS one, because that is
        closing a deterministic hit on the strength of an opinion.

        Observed on a real case: the Judge returned `needs_human` for a honeytoken touch while the
        Challenger argued "likely a false positive or benign automated scan". That hypothesis is
        unavailable here by construction, and this is where that is enforced rather than hoped for.
        """
        if is_honeytoken and verdict == "dismiss":
            return "needs_human", (
                "a honeytoken touch cannot be dismissed: the token is in one known place that "
                "nothing legitimate reaches, so any touch is malicious by design (§11). A "
                "deterministic hit is not the model's to downgrade (§13)."
            )
        return verdict, None


def _priority_for(severity: str) -> Priority:
    return Priority.CRITICAL if severity == "Critical" else Priority.TRIAGE
