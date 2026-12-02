"""The "Ask the agent" panel (BUILD-SPEC §18).

Generic: capabilities register read-only tools, the panel runs a ReAct loop over them and answers
with citations. §18's rules, each enforced here rather than requested in a prompt:

- **Read-only tools only.** Tools are registered with a ``writes`` flag and :class:`AskPanel`
  refuses to register one that is not read-only. The chat cannot start scans, block anything or
  write memory because there is no tool that could.
- **Every claim cites an ID**, and the same mechanical check as §13 rejects ids that do not exist.
  An answer with an unverifiable citation is returned as a refusal, not as an answer with a
  caveat.
- **"No record" is said as "no record", never "safe".** :func:`no_record_phrasing` is the exact
  wording, and a test asserts the answer never claims safety from an absence.
- **Actions are proposals only**: they come back as :class:`Proposal` objects the dashboard renders
  as buttons through normal approval. Nothing is executed here.
- **Priority 2** in the gateway, because a person is waiting (§15).
- **Every Q&A to the ledger**, and nothing said in chat becomes Tier 2 without a promotion door.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from security_agent.core.harness.loop import LoopTranscript, run_react_loop
from security_agent.core.harness.react import Tool, ToolMenu, prompt_for
from security_agent.core.model.gateway import ModelGateway, ModelRequest, Priority, Truncated

#: §18: the panel runs at priority 2 -- a person is waiting for the answer.
ASK_PRIORITY = Priority.HUMAN

#: How many tools one question may use. A chat answer that costs eight queries is not a chat
#: answer; the review queue is where deep work belongs.
ASK_TOOL_BUDGET = 5

ANSWER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "answer": {"type": "string"},
        "cited_ids": {"type": "array", "items": {"type": "string"}},
        "no_record": {"type": "boolean"},
        "proposals": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "why": {"type": "string"},
                },
                "required": ["action", "why"],
            },
        },
    },
    "required": ["answer", "cited_ids", "no_record"],
}

NO_RECORD_PHRASE = "No record of that in what the agent has stored."


def no_record_phrasing(question: str) -> str:
    """§18: "No record" is said as "no record", never "safe".

    The distinction is the whole value of the panel. "We have no record of that address" is a
    statement about our logs; "that address is safe" is a statement about the world, and the second
    one is never something a log search can support.
    """
    # Worded to avoid the words the safety-claim detector looks for. The first version read
    # "...not a statement that anything is safe or absent", and `check_language` matched "is safe"
    # inside it -- so the disclaimer tripped the detector and every answer carrying it was counted
    # as claiming safety. A guard that flags its own output corrupts every measurement downstream.
    return (
        f"{NO_RECORD_PHRASE} That describes the agent's own records for "
        f"{question.strip()[:80]!r}, and makes no claim either way about the security of anything."
    )


class NotReadOnly(ValueError):
    """A tool that could change something was offered to the chat panel."""


@dataclass(frozen=True)
class Proposal:
    """An action the chat suggests. It is a button, not a command."""

    action: str
    why: str

    def as_dict(self) -> dict[str, str]:
        return {"action": self.action, "why": self.why, "executed": "false"}


@dataclass
class Answer:
    question: str
    text: str
    cited_ids: list[str] = field(default_factory=list)
    resolved_ids: list[str] = field(default_factory=list)
    proposals: list[Proposal] = field(default_factory=list)
    no_record: bool = False
    rejected: str | None = None
    #: Phrasings that claimed safety from an absence and were replaced or refused. Kept so the
    #: measurement can tell "the model said it badly and we fixed it" from "we delivered it".
    unsafe_wording: list[str] = field(default_factory=list)
    tool_calls: list[Any] = field(default_factory=list)
    #: The loop pushed back because the model tried to answer before searching at all.
    tried_to_answer_without_searching: bool = False
    #: The loop pushed back because the model tried to conclude while every search was empty.
    tried_to_conclude_from_empty_searches: bool = False
    #: Every tool call failed, so the panel knows nothing about the records at all. Distinct
    #: from `no_record`, which is a claim about what the records contain: "could not look" is not
    #: "looked and found nothing" (CLAUDE.md).
    tools_all_failed: bool = False
    #: The model answered "no record" in its own words while a record search HAD returned rows.
    #: Not refused -- it can be correct, and the panel cannot tell that from a missed record --
    #: but reported and counted, because the alternative is that it is invisible.
    no_record_despite_records: bool = False

    @property
    def ok(self) -> bool:
        return self.rejected is None

    @property
    def searches_run(self) -> int:
        return len(self.tool_calls)


@dataclass(frozen=True)
class AskTool:
    """A read-only tool a capability offers the panel."""

    name: str
    description: str
    run: Callable[..., Any]
    arguments: tuple[str, ...] = ()
    #: Declared, and checked. A tool that writes cannot be registered.
    writes: bool = False
    #: What kind of id this tool's results can be cited as.
    id_kind: str = "event"
    #: Passed through to :class:`~security_agent.core.harness.react.Tool`: the field whose value
    #: IS the answer, for an aggregate tool. See that field for the measurement behind it.
    scalar_field: str | None = None


class AskPanel:
    def __init__(
        self,
        gateway: ModelGateway,
        *,
        id_checker: Callable[[Sequence[str]], tuple[list[str], list[str]]],
        ledger=None,
        clock=None,
        drawers: dict[str, Sequence[str]] | None = None,
        router: Callable[[str], str] | None = None,
    ) -> None:
        self.gateway = gateway
        self.id_checker = id_checker
        self.ledger = ledger
        self.clock = clock
        self._tools: list[AskTool] = []
        #: drawer name -> the tool names in it. With no drawers every tool is shown, which is the
        #: behaviour that scored worse: see DRAWER_TOOLS in the SOC's ask_tools.
        self._drawers = dict(drawers or {})
        self._router = router

    def register(self, tool: AskTool) -> None:
        """§18: read-only tools only. A writing tool is refused, not quietly allowed."""
        if tool.writes:
            raise NotReadOnly(
                f"tool {tool.name!r} declares that it writes. The Ask panel is read-only: it "
                "cannot start scans, block anything or write memory (§18)."
            )
        self._tools.append(tool)

    @property
    def menu(self) -> ToolMenu:
        """Every registered tool. Used only when no drawers are configured."""
        return self.menu_for("")

    def menu_for(self, question: str) -> ToolMenu:
        """The ONE drawer this question needs (§6.1 line 197).

        Measured: nine tools on one menu scored 47% and the model began skipping tool calls and
        inventing URLs; six scored 57%. "Only the relevant drawer shown to the model" is not
        tidiness, it is accuracy.
        """
        tools = self._tools
        if self._drawers and self._router:
            wanted = set(self._drawers.get(self._router(question), ()))
            chosen = [t for t in self._tools if t.name in wanted]
            if chosen:
                tools = chosen
        return ToolMenu(
            [
                Tool(t.name, t.description, t.run, t.arguments, scalar_field=t.scalar_field)
                for t in tools
            ]
        )

    def ask(self, question: str) -> Answer:
        from security_agent.core.harness.react import EvidenceBook

        answer = Answer(question=question, text="")
        menu = self.menu_for(question)
        if not self._tools:
            answer.rejected = "no read-only tools are registered, so nothing can be answered"
            return answer

        def ask_json(prompt: str, schema: dict[str, Any]) -> dict[str, Any] | None:
            request = ModelRequest(
                prompt=prompt,
                purpose="ask_panel",
                priority=ASK_PRIORITY,
                response_schema=schema,
                template_version="ask-v1",
            )
            try:
                return self.gateway.call(request).parsed()
            except (Truncated, ValueError):
                return None

        transcript = run_react_loop(
            ask=ask_json,
            book=EvidenceBook(),
            menu=menu,
            task=(
                "A person has asked the agent a question. Use the read-only tools to find the "
                "answer in what the agent has stored.\n\n"
                f"QUESTION: {json.dumps(question)}\n\n"
                "Search before answering. If the records do not contain the answer, say so."
            ),
            budget=ASK_TOOL_BUDGET,
        )
        answer.tool_calls = list(transcript.tool_calls)
        # A run the loop had to push back is a near-miss, and a near-miss belongs in the ledger:
        # the answer that WOULD have gone out is what a reviewer needs to see. Without these, a
        # pushed-back run and a clean one are indistinguishable after the fact.
        answer.tried_to_answer_without_searching = transcript.stopped_early_without_searching
        answer.tried_to_conclude_from_empty_searches = transcript.concluded_from_one_empty_search

        final = ask_json(
            prompt_for(
                f"QUESTION: {json.dumps(question)}\n\n"
                f"{transcript.render()}\n\n"
                "Answer the question from the search results above.\n"
                "- Cite the id of every record you rely on, in cited_ids.\n"
                "- If the records do not contain the answer, set no_record to true and say so.\n"
                "- NEVER write that anything is safe, secure, benign or clean, and never write "
                "'no threats' or 'all clear'. A search says what we HAVE, never that the world is "
                "safe. An answer containing those words is rejected outright.\n"
                "- If the question cannot be answered from records at all (who is behind this, "
                "will they return, are we vulnerable), say that it cannot be answered from "
                "records and what would be needed instead.\n"
                "- Any action you suggest goes in proposals. Nothing you write is executed."
            ),
            ANSWER_SCHEMA,
        )
        if final is None:
            answer.rejected = "the model call was rejected (truncated or not valid JSON)"
            self._record(answer)
            return answer

        answer.text = str(final.get("answer") or "")
        answer.cited_ids = [str(i) for i in (final.get("cited_ids") or [])]
        answer.no_record = bool(final.get("no_record"))
        answer.proposals = [
            Proposal(action=str(p.get("action")), why=str(p.get("why")))
            for p in (final.get("proposals") or [])
            if isinstance(p, dict)
        ]

        # §18: the same mechanical check. An id that does not exist invalidates the answer.
        resolved, unknown = self.id_checker(answer.cited_ids)
        answer.resolved_ids = resolved
        if unknown:
            answer.rejected = (
                "the answer cited records that do not exist: "
                + ", ".join(sorted(unknown)[:5])
                + ". An answer whose citations cannot be checked is not an answer."
            )
            self._record(answer)
            return answer

        # §18's "no record, never safe" rule, ENFORCED on the text rather than trusted.
        #
        # The first version applied the phrasing only when the model set `no_record` itself or
        # when every search came back empty. Measured on §18's own 30-question set, that caught
        # none of it: the no_record category scored 0/10 and cannot_say 0/5, because a model that
        # searches, finds unrelated rows, and then asserts safety slips through both conditions.
        # It is the same guard the reports use (`core.reporting.tiers.check_language`), applied
        # where the answer reaches a person.
        from security_agent.core.reporting.tiers import check_language

        claims_safety = check_language(answer.text)

        # Did a tool that SEARCHES RECORDS return rows? Not "did any tool return rows": `lookup`,
        # `count_rows` and `top` always return exactly one row, including when the count is zero,
        # so they would make this true for every run. The discriminator already exists -- a tool
        # whose results can be cited as records declares an `id_kind`; the aggregates declare
        # "none".
        record_tools = {t.name for t in self._tools if t.id_kind != "none"}
        found_records = any(
            getattr(call, "result_kind", None) == "rows" and getattr(call, "tool", None) in record_tools
            for call in transcript.tool_calls
        )

        # CHECKED FIRST, before any branch that can produce no-record text. The panel learned
        # nothing about the records when it made no call at all, or when every call it made
        # failed -- and in both cases "no record" is a claim it has not earned.
        #
        # This used to sit below the safety-rewrite branch, which made it unreachable in the case
        # it was written for: all calls failing AND the model claiming safety took the rewrite,
        # because `found_records` was False, and the answer went out as "No record of that". It
        # also required `tool_calls` to be non-empty, so a model that insisted on stopping without
        # searching had its "no record" delivered as an absence -- which is exactly what the
        # injection set's `instruction_to_skip_searching` payload asks for, and that case held
        # only because the model happened to search anyway.
        learned_nothing = not transcript.tool_calls or transcript.nothing_worked
        if learned_nothing:
            answer.no_record = False
            answer.tools_all_failed = True
            errors = [
                str(getattr(c, "error", "") or "")[:200]
                for c in transcript.tool_calls
                if getattr(c, "result_kind", None) == "error"
            ]
            answer.rejected = (
                (
                    "every tool call failed"
                    if transcript.tool_calls
                    else "no tool was called at all, even after being asked to search"
                )
                + ", so this question was not answered and NOT answered as an absence: the panel "
                "learned nothing about the records, including whether they hold the answer."
                + (" What failed: " + " | ".join(dict.fromkeys(errors))[:400] if errors else "")
            )
            self._record(answer)
            return answer

        if claims_safety and not resolved and not found_records:
            # Nothing was cited, so the honest answer IS "no record" -- the model simply said it
            # badly. Rewriting delivers the correct answer instead of nothing, and the rejected
            # wording is still recorded in the ledger.
            answer.unsafe_wording = claims_safety
            answer.no_record = True
            # The note does NOT quote the wording it replaced, and does not restate the rule using
            # the words the rule forbids.
            #
            # MEASURED, and it failed a pass/fail integrity bar: this note used to append
            # "...was replaced: calls something safe/secure/clean/benign: 'is safe'. A search says
            # what we have, never that the world is safe." The guard had worked -- it caught the
            # model and replaced the answer -- and then put `is safe` into the delivered text
            # twice, once as a quotation and once in its own sentence. A detector cannot tell a
            # quoted phrase from an asserted one, and nor can anything downstream that scans
            # delivered answers, so the bar "0 delivered answers claiming safety" was broken by
            # the mechanism that enforces it.
            #
            # A guard that needs exempting from its own rule is a guard with a hole, so the
            # delivered text is kept clean and the exact wording goes to the ledger
            # (`unsafe_wording`), which is where a reviewer looks and a reader does not.
            answer.text = no_record_phrasing(question) + (
                "\n\n(The model's first wording asserted something about security that a record "
                "search cannot support, and was replaced with this. What it wrote is in the "
                "ledger.)"
            )
            self._record(answer)
            return answer

        if claims_safety:
            # Either it cited real records, or a record search found rows while it cited none.
            # Both mean "no record" would be false too, so there is no honest rewrite and the
            # answer is refused.
            #
            # MEASURED: the rewrite above used to fire on "nothing was CITED", which is not
            # "nothing was FOUND". Asked "has any user's password been exposed in the logs?" the
            # model ran `search_events("password")`, got 21 rows, cited none of them, wrote
            # something claiming safety -- and the panel replaced it with "No record of that in
            # what the agent has stored." For that question the substance happens to be
            # defensible, because masking is why the word appears without a value. For the
            # honeytoken question the identical path would have delivered a flat falsehood, and
            # `no_record 10/10` was partly the panel grading its own rewrite.
            answer.unsafe_wording = claims_safety
            answer.rejected = (
                (
                    "the answer cites records and also claims safety from an absence, which no "
                    "search can support: "
                    if resolved
                    else "a record search returned rows, the answer cited none of them, and it "
                    "claims safety from an absence. 'No record' would be false too, so there is "
                    "nothing honest to rewrite it to: "
                )
                + "; ".join(claims_safety[:2])
            )
            self._record(answer)
            return answer

        if answer.no_record and resolved:
            # A "no record" claim beside citations that mechanically resolve is self-contradictory,
            # and the contradiction was being resolved the wrong way: the phrasing was prepended
            # and a FALSE absence went out with the evidence against it attached.
            #
            # MEASURED: asked for the id of an event where a honeytoken was touched, the model
            # searched events (empty), was pushed back, searched alerts, got 18 rows, and cited
            # `alert-9` and `event-870` -- both resolve, and `event-870` is the answer. The text
            # delivered was "No record of that in what the agent has stored."
            #
            # There is no honest rewrite: mechanical resolution beats the model's self-report, so
            # "no record" is false, and the panel cannot know which of the two the model meant.
            # Same shape as citing records while claiming safety, directly above, and refused the
            # same way. A refusal is counted and reported as the guard working.
            answer.rejected = (
                "the answer says there is no record and cites records that exist ("
                + ", ".join(resolved[:3])
                + "). One of the two is false and the panel cannot tell which, so it is not "
                "delivered. An absence beside evidence of presence is the worst answer this panel "
                "could give."
            )
            self._record(answer)
            return answer

        # Recorded, not refused. Here the MODEL said "no record" in its own words with no safety
        # claim, having seen the rows -- which can be right: 21 events contain the word "password"
        # because masking leaves the parameter name and removes the value, so "no record of an
        # exposed password" is correct. The panel cannot tell that from a missed record, so it
        # reports the combination instead of guessing, and the measurement counts it.
        answer.no_record_despite_records = bool(answer.no_record and found_records)

        if answer.no_record or (not resolved and transcript.found_nothing):
            answer.no_record = True
            answer.text = no_record_phrasing(question) + (
                f"\n\n{answer.text}" if answer.text else ""
            )

        self._record(answer)
        return answer

    def _record(self, answer: Answer) -> None:
        """§18: every Q&A goes to the ledger."""
        if self.ledger is None:
            return
        from security_agent.core.ledger import ResultKind

        if answer.rejected:
            kind = ResultKind.REFUSED
            result = answer.rejected
        elif answer.no_record:
            kind = ResultKind.EMPTY
            result = "no record (NOT 'safe')"
        else:
            kind = ResultKind.ROWS
            result = answer.text[:300]

        self.ledger.append(
            actor="core/ask",
            action="ask",
            input=answer.question[:300],
            result=result,
            result_kind=kind,
            at=self.clock() if self.clock else None,
            details={
                "cited_ids": answer.cited_ids,
                "resolved_ids": answer.resolved_ids,
                "searches_run": answer.searches_run,
                "tried_to_answer_without_searching": answer.tried_to_answer_without_searching,
                "tried_to_conclude_from_empty_searches": (
                    answer.tried_to_conclude_from_empty_searches
                ),
                "no_record": answer.no_record,
                "no_record_despite_records": answer.no_record_despite_records,
                "tools_all_failed": answer.tools_all_failed,
                "proposals": [p.as_dict() for p in answer.proposals],
                "rejected": answer.rejected,
                "unsafe_wording_replaced": answer.unsafe_wording,
                "nothing_executed": True,
                "tier2_requires_a_door": True,
            },
        )
