"""What the SOC remembers after a verdict (BUILD-SPEC §14, §13).

`core/memory/` was the **third** subsystem found complete, tested and unwired -- after §19's task
contract and before nothing else, I hope. Nothing wrote a fact, so the agent read facts and
remembered none, and §16's "Promote to Tier 2" button had nothing to sign off for the same reason
§19's had nothing to approve.

The rule under every test here is §14's: *"The AI proposes promotions; it never performs one on its
own judgement."* Exactly one door is automatic, and it is the one settled by where a token was
planted rather than by an opinion.
"""

from __future__ import annotations

import pytest

from security_agent.capabilities.soc import remembering as R
from security_agent.core import store
from security_agent.core.memory.tiers import HONEYTOKEN_KIND, TieredMemory

pytestmark = pytest.mark.unit

NOW = "2026-12-02T12:00:00.000000Z"


def _memory():
    conn = store.connect(":memory:", journal_mode="memory")
    memory = TieredMemory(conn)
    memory.ensure_schema()
    return conn, memory


def _case(**over):
    base = {
        "case_id": 7,
        "source_ip": "172.18.0.1",
        "destination": "staging",
        "evidence_state": "observed",
        "is_honeytoken": 0,
    }
    base.update(over)
    return base


# --- Tier 1 needs no authority ------------------------------------------------------------------


def test_a_verdict_is_remembered_as_a_tier_1_observation() -> None:
    conn, memory = _memory()
    out = R.remember_case(
        conn, memory, case=_case(), verdict="escalate", cited_event_ids=[4],
        rule_titles=["SQL injection strings in the URI"], at=NOW,
    )

    assert out.fact_id == "soc-case-0007"
    assert out.kind == R.KIND_ATTACK_PATTERN
    fact = memory.get("soc-case-0007")
    assert fact.tier == 1, "an observation is Tier 1; only proven facts are Tier 2"
    assert fact.evidence_state == "observed"
    assert "SQL injection" in fact.fact
    assert fact.subject_ip == "172.18.0.1"


def test_the_case_and_its_cited_events_are_the_evidence() -> None:
    conn, memory = _memory()
    R.remember_case(conn, memory, case=_case(), verdict="escalate", cited_event_ids=[4, 9],
                    rule_titles=["x"], at=NOW)

    fact = memory.get("soc-case-0007")
    assert "case-7" in fact.evidence
    assert "event-4" in fact.evidence and "event-9" in fact.evidence


def test_a_dismissed_case_is_remembered_too() -> None:
    """The one most worth a record: a dismissal that turns out wrong is the failure this whole
    project is built to avoid."""
    conn, memory = _memory()
    out = R.remember_case(conn, memory, case=_case(), verdict="dismiss", cited_event_ids=[4],
                          rule_titles=["x"], at=NOW)

    assert out.kind == R.KIND_DISMISSED
    assert "triaged dismiss" in memory.get("soc-case-0007").fact


# --- by_design is the only automatic door -------------------------------------------------------


def test_a_honeytoken_case_is_promoted_through_by_design() -> None:
    """§14: by_design is "the only door needing no outside authority", because the token sits in
    one known place that nothing legitimate reaches."""
    conn, memory = _memory()
    out = R.remember_case(
        conn, memory, case=_case(is_honeytoken=1), verdict="needs_human",
        cited_event_ids=[1, 2], rule_titles=["Honeytoken touched"], at=NOW,
    )

    assert out.door == "by_design"
    fact = memory.get("soc-case-0007")
    assert fact.tier == 2
    assert fact.evidence_state == "verified"
    assert fact.door == "by_design"


def test_the_honeytoken_kind_is_the_shared_one_not_a_soc_prefixed_guess() -> None:
    """MEASURED on the real lab, and the guard was right to refuse: the SOC wrote
    `soc_honeytoken_touch`, the `by_design` door accepts only `honeytoken_touch`, so the
    promotion was refused and the honeytoken silently stayed a Tier-1 observation. The kinds the
    DOORS recognise are a shared vocabulary; core exports the constant so it cannot be guessed."""
    assert R.KIND_HONEYTOKEN == HONEYTOKEN_KIND
    assert not R.KIND_HONEYTOKEN.startswith("soc_")


def test_no_other_verdict_takes_a_door_by_itself() -> None:
    """§14: the AI never performs a promotion on its own judgement."""
    conn, memory = _memory()
    for verdict in ("escalate", "dismiss", "needs_human"):
        out = R.remember_case(
            conn, memory, case=_case(case_id=hash(verdict) % 900, is_honeytoken=0),
            verdict=verdict, cited_event_ids=[1], rule_titles=["x"], at=NOW,
        )
        assert out.door is None, f"{verdict} promoted itself"


def test_several_agreeing_events_PROPOSE_corroboration_rather_than_taking_it() -> None:
    """Whether events are "two independent sources" is judgement, so it is a proposal for a
    person -- which is also what finally gives §16's Promote-to-Tier-2 button something to sign
    off."""
    conn, memory = _memory()
    out = R.remember_case(
        conn, memory, case=_case(), verdict="escalate", cited_event_ids=[1, 2, 3],
        rule_titles=["x"], at=NOW,
    )

    assert out.door is None, "it must not promote itself"
    assert out.proposed_door == "corroborated"
    assert memory.get("soc-case-0007").tier == 1, "a proposal changes no tier"

    pending = memory.pending_proposals()
    assert len(pending) == 1
    assert pending[0]["door"] == "corroborated"
    assert "for a person to decide" in pending[0]["rationale"]


def test_one_event_is_not_corroboration() -> None:
    conn, memory = _memory()
    out = R.remember_case(conn, memory, case=_case(), verdict="escalate", cited_event_ids=[1],
                          rule_titles=["x"], at=NOW)
    assert out.proposed_door is None
    assert memory.pending_proposals() == []


# --- the ledger, and failing safely -------------------------------------------------------------


def test_what_was_remembered_reaches_the_ledger(tmp_path) -> None:
    import json

    from security_agent.core.ledger import Ledger

    conn, memory = _memory()
    ledger = Ledger(conn, head_path=tmp_path / "head")
    ledger.ensure_schema()

    R.remember_case(conn, memory, case=_case(is_honeytoken=1), verdict="needs_human",
                    cited_event_ids=[1], rule_titles=["Honeytoken touched"], at=NOW,
                    ledger=ledger)

    row = conn.execute(
        "SELECT case_id, result, details FROM ledger WHERE action = 'remember'"
    ).fetchone()
    assert row["case_id"] == "7", "findable from the case, like every other decision"
    assert "by_design" in row["result"]
    details = json.loads(row["details"])
    assert details["door_taken"] == "by_design"
    assert details["door_proposed"] is None
