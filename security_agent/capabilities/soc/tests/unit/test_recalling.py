"""Recalling past cases (BUILD-SPEC §14, §13).

§14 names two memory interfaces. `RecallIndex` was the second, built and tested and used by
nothing, so the agent wrote facts and never read them back — every case was triaged as though it
were the first.

Most of these tests are about the failure mode §14's own docstring warns about: **"no related
cases" from an empty index reads exactly like "no related cases" from a full one.** A caller that
cannot tell the two apart reports the first as the second, and the prompt would then tell the model
this case is unlike anything we have seen when in truth nothing had been looked at.
"""

from __future__ import annotations

import pytest

from security_agent.capabilities.soc import recalling as R
from security_agent.core import store
from security_agent.core.memory.tiers import HONEYTOKEN_KIND, TieredMemory

pytestmark = pytest.mark.unit

NOW = "2026-12-03T12:00:00.000000Z"

# Recall is pinned to the offline, lexical, in-process backend for all unit tests by the
# package-level conftest (security_agent/conftest.py). The lexical-wording and threshold
# assertions below are about exactly that path.


def _memory():
    conn = store.connect(":memory:", journal_mode="memory")
    memory = TieredMemory(conn)
    memory.ensure_schema()
    return conn, memory


def _case(case_id: int = 7, **over):
    base = {"case_id": case_id, "source_ip": "172.18.0.1", "destination": "staging"}
    base.update(over)
    return base


def _fact(memory, fact_id: str, text: str, *, kind: str = "soc_attack_pattern", tier2: bool = False):
    memory.observe(fact_id=fact_id, capability="soc", kind=kind, fact=text, at=NOW,
                   evidence=["case-1"])
    if tier2:
        memory.promote(fact_id=fact_id, door="human", at=NOW, approved_by="boleka")


# --- an empty index is not a finding ------------------------------------------------------------


def test_an_empty_memory_says_so_rather_than_claiming_novelty() -> None:
    """The failure §14 warns about. With nothing remembered, the prompt must NOT read as "this
    case resembles nothing we have seen"."""
    conn, _unused = _memory()
    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["SQL injection"])

    assert past == []
    block = R.recall_block(past, index)
    assert "holds no other facts yet" in block
    assert "NOT a finding" in block


def test_a_populated_index_with_no_match_is_a_different_sentence() -> None:
    conn, memory = _memory()
    _fact(memory, "soc-case-0001", "10.0.0.9 against staging: Honeytoken touched")
    past, index = R.recall_for_case(
        conn, case=_case(), rule_titles=["totally unrelated zzz-nothing"], min_score=0.99
    )

    assert past == []
    block = R.recall_block(past, index)
    assert "none of the 1 remembered fact(s) resemble" in block
    assert "weak evidence of novelty" in block


def test_a_failure_to_read_memory_is_not_a_finding_either() -> None:
    """A missing table is "could not look", and the summary must not look like "nothing there"."""
    conn = store.connect(":memory:", journal_mode="memory")
    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["x"])
    assert past == []
    assert len(index) == 0


# --- what gets recalled -------------------------------------------------------------------------


def test_a_similar_past_case_is_recalled() -> None:
    conn, memory = _memory()
    _fact(memory, "soc-case-0001",
          "172.18.0.1 against staging: SQL injection strings in the URI — triaged escalate")
    past, _index = R.recall_for_case(
        conn, case=_case(), rule_titles=["SQL injection strings in the URI"]
    )

    assert [p.fact_id for p in past] == ["soc-case-0001"]
    assert past[0].score > 0


def test_a_case_does_not_recall_itself() -> None:
    """Its own fact would match perfectly and crowd out everything that matters."""
    conn, memory = _memory()
    _fact(memory, "soc-case-0007", "172.18.0.1 against staging: SQL injection")
    _fact(memory, "soc-case-0001", "172.18.0.1 against staging: SQL injection")

    past, index = R.recall_for_case(conn, case=_case(case_id=7), rule_titles=["SQL injection"])
    assert "soc-case-0007" not in [p.fact_id for p in past], "a case must not recall itself"
    assert len(index) == 1, "the index reports OTHER facts; the case's own does not count"


def test_retriaging_the_only_case_still_reads_as_an_empty_index() -> None:
    """Re-triage (one_more_round) a case whose own fact is the ONLY one. The case's fact is
    indexed, but it must not count — the prompt must say "holds no other facts yet", not "none of
    the 1 remembered fact(s) resemble this case"."""
    conn, memory = _memory()
    _fact(memory, "soc-case-0007", "172.18.0.1 against staging: SQL injection")

    past, index = R.recall_for_case(conn, case=_case(case_id=7), rule_titles=["SQL injection"])
    assert past == []
    assert len(index) == 0
    assert "holds no other facts yet" in R.recall_block(past, index)


def test_a_revoked_fact_is_not_recalled() -> None:
    conn, memory = _memory()
    _fact(memory, "soc-case-0001", "172.18.0.1 against staging: SQL injection")
    conn.execute("UPDATE memory_facts SET revoked = 1 WHERE fact_id = 'soc-case-0001'")
    conn.commit()

    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["SQL injection"])
    assert past == []
    assert len(index) == 0


# --- §14: only Tier 2 may be cited --------------------------------------------------------------


def test_a_tier_1_recall_is_labelled_not_citable() -> None:
    """§14: "only Tier 2 can be cited in a verdict, by its fact ID". A triage verdict's schema
    takes event ids so a fact cannot be cited there anyway — but a model shown an unlabelled past
    "fact" reasons from it as though it were settled."""
    conn, memory = _memory()
    _fact(memory, "soc-case-0001", "172.18.0.1 against staging: SQL injection")
    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["SQL injection"])

    assert past[0].tier == 1
    assert past[0].citable is False
    rendered = R.recall_block(past, index)
    assert "NOT citable in a verdict" in rendered


def test_a_tier_2_recall_is_labelled_proven() -> None:
    conn, memory = _memory()
    _fact(memory, "soc-case-0001", "172.18.0.1 against staging: SQL injection", tier2=True)
    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["SQL injection"])

    assert past[0].tier == 2
    assert past[0].citable is True
    assert "PROVEN" in R.recall_block(past, index)


# --- the index is lexical, and says so ----------------------------------------------------------


def test_the_prompt_says_the_matching_is_lexical() -> None:
    """A lexical match on "login" is not evidence that two cases are related, and a model told
    otherwise will treat it as such. The embedding decision (§14) is still Boleka's."""
    conn, memory = _memory()
    _fact(memory, "soc-case-0001", "172.18.0.1 against staging: SQL injection")
    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["SQL injection"])

    block = R.recall_block(past, index)
    assert "LEXICALLY" in block
    assert "not the same as being related" in block
    assert "never as a conclusion" in block
    assert index.semantic is False


class _StubIndex:
    """A minimal index for exercising recall_block's wording branches without a model/server."""

    def __init__(self, *, total: int, semantic: bool) -> None:
        self._total = total
        self.semantic = semantic
        self.using_chroma = False

    def __len__(self) -> int:
        return self._total


def test_the_no_match_wording_follows_the_embedder_kind() -> None:
    """The no-match sentence must not call a SEMANTIC index lexical. With a populated semantic
    index and no match, the prompt says the matching was semantic; with a lexical one, lexical."""
    semantic_block = R.recall_block([], _StubIndex(total=3, semantic=True))
    assert "matching is semantic" in semantic_block
    assert "LEXICAL" not in semantic_block

    lexical_block = R.recall_block([], _StubIndex(total=3, semantic=False))
    assert "matching is LEXICAL" in lexical_block


def test_the_ledger_summary_distinguishes_empty_index_from_empty_result() -> None:
    conn, memory = _memory()

    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["x"])
    empty_index = R.recall_summary(past, index)
    assert empty_index["facts_in_index"] == 0

    _fact(memory, "soc-case-0001", "something entirely different")
    past, index = R.recall_for_case(conn, case=_case(), rule_titles=["x"], min_score=0.99)
    populated = R.recall_summary(past, index)
    assert populated["facts_in_index"] == 1
    assert populated["recalled"] == []
    assert populated["backend"] == "in-process"
    assert "different facts" in populated["note"]


def test_only_a_few_recalls_reach_the_prompt() -> None:
    """§13's budget is for searching THIS case. A long list of weak lexical matches is worse than
    none."""
    conn, memory = _memory()
    for n in range(10):
        _fact(memory, f"soc-case-{n:04d}", "172.18.0.1 against staging: SQL injection")

    past, _index = R.recall_for_case(conn, case=_case(case_id=99),
                                     rule_titles=["SQL injection"])
    assert len(past) <= R.RECALL_LIMIT


def test_a_weak_match_is_filtered_out() -> None:
    """The hashing embedder scores shared words, so a low bar would surface any two cases that
    both say "GET"."""
    conn, memory = _memory()
    _fact(memory, "soc-case-0001", "GET")
    past, _index = R.recall_for_case(conn, case=_case(), rule_titles=["Honeytoken touched"],
                                     min_score=0.9)
    assert past == []


# --- the index is derived from the facts, not a cache -------------------------------------------


def test_the_index_is_rebuilt_from_the_facts_table() -> None:
    """`RecallIndex`'s offline backend is a dict that dies with the process, so wiring it as a
    write-through cache would have produced an index that is ALWAYS empty and recall that always
    finds nothing -- the exact failure §14 warns about. `memory_facts` is the source of truth."""
    conn, memory = _memory()
    _fact(memory, "soc-case-0001", "172.18.0.1 against staging: SQL injection")

    # A brand-new index, as a fresh process would have.
    first = R.build_index(conn)
    assert len(first) == 1

    _fact(memory, "soc-case-0002", "172.18.0.1 against staging: Command injection")
    second = R.build_index(conn)
    assert len(second) == 2, "a new index must see facts written after the last one"
