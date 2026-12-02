"""Recalling what the SOC has seen before (BUILD-SPEC §14, §13).

§14 names **two** memory interfaces. `remembering.py` wired the first (FactStore/TieredMemory);
this is the second. `RecallIndex` was built, tested, and used by nothing, so the agent wrote facts
and never read them back — every case was triaged as though it were the first.

Why the index is rebuilt from the facts table each time
-------------------------------------------------------
`RecallIndex`'s offline backend is **in-process**: a dict that dies with the process. So an index
populated during one `security-agent triage` is empty in the next one, and wiring it as a
write-through cache would have produced an index that is always empty and recall that always finds
nothing — which §14's own docstring warns is the worst failure mode here, because "no related
cases" from an empty index reads exactly like "no related cases" from a full one.

So `memory_facts` is the source of truth and the index is **derived**: rebuilt on demand from the
rows, searched, discarded. Facts are few (one per triaged case, with a 30-day Tier-1 TTL), so this
is cheap, and it is correct without the Chroma server — which is still blocked on §14's embedding
decision. When that server arrives, `RecallIndex(chroma_client=...)` persists and this rebuild
becomes an optimisation to drop, not a design to unpick.

What a recalled fact may and may not do
---------------------------------------
§14: **"only Tier 2 can be cited in a verdict, by its fact ID."** A triage verdict's schema takes
event ids, so a fact cannot be cited there even by accident — but the prompt still says which tier
each recall is, because a model shown an unlabelled past "fact" will reason from it as though it
were settled.

And the index is **lexical** until the embedding decision is made. :func:`recall_block` says so in
the prompt, in those words, because a lexical match on "login" is not evidence that two cases are
related and a model told otherwise will treat it as such.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Sequence

#: How many past facts to put in front of the model. Small on purpose: §13's budget is for
#: searching this case, not for reading history, and a long list of weak lexical matches is worse
#: than none.
RECALL_LIMIT = 3

#: Below this similarity a match is noise. The hashing embedder scores shared words, so a low bar
#: would surface any two cases that both say "GET".
MIN_SCORE = 0.25


@dataclass(frozen=True)
class PastCase:
    """One remembered fact, with what the model is allowed to do with it."""

    fact_id: str
    tier: int
    kind: str
    text: str
    score: float
    citable: bool

    def render(self) -> str:
        tier = (
            "Tier 2, PROVEN — may be cited by its fact id"
            if self.citable
            else "Tier 1, OBSERVED ONLY — not proven, and NOT citable in a verdict (§14)"
        )
        return f"  {self.fact_id} [{tier}] ({self.kind}, similarity {self.score:.2f})\n      {self.text}"


def _facts(conn: sqlite3.Connection, *, exclude: str) -> list[dict[str, Any]]:
    """Every live fact except this case's own, which would otherwise match itself perfectly."""
    try:
        rows = conn.execute(
            "SELECT fact_id, tier, kind, fact, evidence, revoked, expires_at "
            "FROM memory_facts WHERE revoked = 0 AND fact_id != ?",
            (exclude,),
        ).fetchall()
    except sqlite3.Error:
        return []
    return [dict(r) for r in rows]


def build_index(conn: sqlite3.Connection, *, exclude: str = "", index: Any = None) -> Any:
    """A `RecallIndex` holding the live facts. Derived, not a cache — see the module docstring."""
    from security_agent.core.memory.recall import RecallIndex

    index = index if index is not None else RecallIndex()
    for fact in _facts(conn, exclude=exclude):
        index.add(
            str(fact["fact_id"]),
            str(fact["fact"]),
            tier=int(fact["tier"]),
            kind=str(fact["kind"]),
        )
    return index


def recall_for_case(
    conn: sqlite3.Connection,
    *,
    case: dict[str, Any],
    rule_titles: Sequence[str],
    limit: int = RECALL_LIMIT,
    min_score: float = MIN_SCORE,
    index: Any = None,
) -> tuple[list[PastCase], Any]:
    """Past cases that look like this one, and the index they came from.

    The index is returned so a caller can report whether it was empty and whether it was lexical.
    "Nothing recalled" from an empty index is not a finding; from a populated one it is.
    """
    fact_id = f"soc-case-{int(case['case_id']):04d}"
    index = build_index(conn, exclude=fact_id, index=index)

    query = f"{case.get('source_ip')} {case.get('destination')} " + " ".join(
        dict.fromkeys(str(t) for t in rule_titles)
    )
    found = index.search(query, limit=limit, min_score=min_score)

    past: list[PastCase] = []
    for item in found:
        meta = getattr(item, "metadata", None) or {}
        tier = int(meta.get("tier", 1) or 1)
        past.append(
            PastCase(
                fact_id=str(getattr(item, "doc_id", "") or meta.get("fact_id", "")),
                tier=tier,
                kind=str(meta.get("kind", "unknown")),
                text=str(getattr(item, "text", "")),
                score=float(getattr(item, "score", 0.0) or 0.0),
                citable=tier >= 2,
            )
        )
    return past, index


def recall_block(past: Sequence[PastCase], index: Any) -> str:
    """The prompt text, or "" when there is nothing worth showing.

    Three things it always states, because each one changes how the model should read the list:
    which tier each fact is, that the matching is lexical rather than semantic, and — when the
    index was empty — that nothing was recalled *because there is nothing to recall*.
    """
    total = len(index) if hasattr(index, "__len__") else 0
    if not total:
        return (
            "\n\nPAST CASES: the memory holds no other facts yet, so nothing could be recalled. "
            "That is an empty index, NOT a finding that this case is unlike anything we have seen."
        )
    if not past:
        return (
            f"\n\nPAST CASES: none of the {total} remembered fact(s) resemble this case. "
            "The matching is LEXICAL (shared words, not meaning), so this is weak evidence of "
            "novelty and no evidence at all about whether this case is serious."
        )

    semantic = bool(getattr(index, "semantic", False))
    how = (
        "These were matched semantically."
        if semantic
        else "These were matched LEXICALLY — they share words with this case, which is not the "
             "same as being related. Treat a match as a prompt to look, never as a conclusion."
    )
    lines = [
        f"\n\nPAST CASES the agent has recorded ({len(past)} of {total} remembered). {how}",
        "§14: only a Tier-2 fact may be cited in a verdict, and this case's own record is "
        "excluded from the list.",
    ]
    lines.extend(p.render() for p in past)
    return "\n".join(lines)


def recall_summary(past: Sequence[PastCase], index: Any) -> dict[str, Any]:
    """What to put in the ledger: enough to tell an empty index from an empty result."""
    return {
        "facts_in_index": len(index) if hasattr(index, "__len__") else 0,
        "recalled": [
            {"fact_id": p.fact_id, "tier": p.tier, "score": round(p.score, 3)} for p in past
        ],
        "semantic": bool(getattr(index, "semantic", False)),
        "backend": "chroma" if getattr(index, "using_chroma", False) else "in-process",
        "note": "an empty index and an empty result are different facts (§14)",
    }
