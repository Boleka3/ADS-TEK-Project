"""What the SOC remembers after triaging a case (BUILD-SPEC §14, §13).

`core/memory/` was the third subsystem found complete, tested and **unwired**: `TieredMemory` and
`RecallIndex` were instantiated nowhere outside tests, so nothing ever wrote a fact. The agent read
facts — the Ask panel's `search_facts`, the allow-list — and remembered nothing. §16's "Promote to
Tier 2" button had nothing to sign off for the same reason §19's had nothing to approve.

§14's rules, and which of them this module may apply by itself
--------------------------------------------------------------
**Tier 1 is an observation, and writing one needs no authority.** It is private to the capability
and expires in 30 days. So after a verdict the SOC records what it saw, with the case and the cited
events as evidence. That is bookkeeping, not judgement.

**Tier 2 is proven, and only Tier 2 may be cited in a verdict.** Four doors (§14):

1. `reproduced` — the pentest capability confirmed it. **From Combine on**, so not here.
2. `corroborated` — two independent sources agree. Deciding what counts as independent is
   judgement, so the AI may only **propose** it.
3. `by_design` — a honeytoken touch. **The only door needing no outside authority**, because the
   token sits in one known place that nothing legitimate reaches. The SOC takes this one itself.
4. `human` — Boleka confirms with a reason. The dashboard's button.

**"The AI proposes promotions; it never performs one on its own judgement" (§14).** So exactly one
door is automatic here, and it is the one settled by where the token was planted rather than by an
opinion. Everything else becomes a proposal with a rationale, for a person.

A dismissed case is remembered too
----------------------------------
Not only escalations. A case the agent dismissed is the one most worth having a record of, because
a dismissal that turns out wrong is the failure this whole project is built to avoid — and the
fact carries the verdict and the evidence it rested on.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Sequence

from security_agent.core.memory.tiers import HONEYTOKEN_KIND

#: What a remembered SOC observation is about. Not free text: a kind is how the Ask panel and a
#: later capability find facts without reading prose.
KIND_ATTACK_PATTERN = "soc_attack_pattern"
#: NOT namespaced, and imported rather than written: `by_design` only accepts this exact kind, and
#: a "soc_" prefix made the door refuse every honeytoken promotion. The kinds the doors recognise
#: are a SHARED vocabulary; only the kinds no door cares about are the capability's own.
KIND_HONEYTOKEN = HONEYTOKEN_KIND
KIND_DISMISSED = "soc_dismissed_case"

#: §14: the only door the SOC may take on its own.
DOOR_BY_DESIGN = "by_design"
#: Proposed, never taken here.
DOOR_CORROBORATED = "corroborated"


@dataclass(frozen=True)
class Remembered:
    """What was written, so the caller can report it rather than guess."""

    fact_id: str
    kind: str
    tier: str
    #: The door actually used, or None when nothing was promoted.
    door: str | None = None
    #: A door proposed for a human, or None.
    proposed_door: str | None = None

    def describe(self) -> str:
        if self.door:
            return f"{self.fact_id} remembered and promoted to Tier 2 through the {self.door} door"
        if self.proposed_door:
            return (
                f"{self.fact_id} remembered as Tier 1, with a {self.proposed_door} promotion "
                "proposed for a person"
            )
        return f"{self.fact_id} remembered as Tier 1"


def _fact_text(case: dict[str, Any], verdict: str, rule_titles: Sequence[str]) -> str:
    rules = ", ".join(dict.fromkeys(rule_titles)) or "no named rule"
    return (
        f"{case['source_ip']} against {case['destination']}: {rules}"
        f" — triaged {verdict}, evidence state {case.get('evidence_state')}"
    )


def remember_case(
    conn: sqlite3.Connection,
    memory: Any,
    *,
    case: dict[str, Any],
    verdict: str,
    cited_event_ids: Sequence[int],
    rule_titles: Sequence[str],
    at: str,
    ledger: Any = None,
) -> Remembered:
    """Record what triage observed, and take or propose a Tier-2 door per §14.

    Returns what happened. Raises nothing on a missing table: a capability that cannot remember is
    worth reporting, but it must not take a verdict down with it — the verdict is already correct
    and already in the ledger.
    """
    case_id = int(case["case_id"])
    is_honeytoken = bool(case.get("is_honeytoken"))
    kind = (
        KIND_HONEYTOKEN if is_honeytoken
        else KIND_DISMISSED if verdict == "dismiss"
        else KIND_ATTACK_PATTERN
    )
    fact_id = f"soc-case-{case_id:04d}"
    evidence = [f"case-{case_id}"] + [f"event-{int(e)}" for e in cited_event_ids]

    memory.ensure_schema()
    memory.observe(
        fact_id=fact_id,
        capability="soc",
        kind=kind,
        fact=_fact_text(case, verdict, rule_titles),
        at=at,
        evidence=evidence,
        scope=str(case["destination"]),
        subject_ip=str(case["source_ip"]),
    )

    door: str | None = None
    proposed: str | None = None

    if is_honeytoken:
        # §14's by_design door. Settled by where the token was planted, not by an opinion, so no
        # outside authority is needed and the SOC may take it. §11 and the deterministic floor
        # already refuse to let a honeytoken case be dismissed, so this is consistent with them.
        memory.promote(fact_id=fact_id, door=DOOR_BY_DESIGN, at=at)
        door = DOOR_BY_DESIGN
    elif verdict == "escalate" and len(set(evidence)) > 2:
        # More than the case itself plus one event: several independent events agree. Whether that
        # is really "two independent sources" is a judgement, so it is PROPOSED, never taken.
        memory.propose(
            fact_id=fact_id,
            door=DOOR_CORROBORATED,
            rationale=(
                f"{len(evidence) - 1} cited events on case {case_id} agree. Whether they are "
                "independent sources is for a person to decide (§14)."
            ),
            proposed_by="soc/triage",
            at=at,
        )
        proposed = DOOR_CORROBORATED

    if ledger is not None:
        from security_agent.core.ledger import ResultKind

        ledger.append(
            actor="soc/triage",
            action="remember",
            input=f"case {case_id}",
            case=str(case_id),
            result=Remembered(fact_id, kind, "unknown", door, proposed).describe(),
            result_kind=ResultKind.OK,
            at=at,
            details={
                "fact_id": fact_id,
                "kind": kind,
                "door_taken": door,
                "door_proposed": proposed,
                "evidence": evidence,
                "note": "Tier 1 is an observation and needs no authority. Only `by_design` is "
                        "taken automatically (§14); every other door is a person's.",
            },
        )

    fact = memory.get(fact_id)
    return Remembered(
        fact_id=fact_id,
        kind=kind,
        tier=getattr(fact, "tier", "unknown"),
        door=door,
        proposed_door=proposed,
    )
