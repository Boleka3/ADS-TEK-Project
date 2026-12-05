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
is cheap. The embedder is now ONNX MiniLM when its model is cached (semantic, matching the pentest,
§14), with the hashing embedder as the offline fallback; the Chroma server on :8001 persists the
vectors when it is up, and `build_index` reconciles it to the live facts each rebuild (upsert live,
drop stale) rather than wiping it — so two processes triaging at once converge instead of clashing.

What a recalled fact may and may not do
---------------------------------------
§14: **"only Tier 2 can be cited in a verdict, by its fact ID."** A triage verdict's schema takes
event ids, so a fact cannot be cited there even by accident — but the prompt still says which tier
each recall is, because a model shown an unlabelled past "fact" will reason from it as though it
were settled.

When the index is lexical (the fallback), :func:`recall_block` says so in the prompt, in those
words, because a lexical match on "login" is not evidence that two cases are related and a model
told otherwise will treat it as such. When it is semantic, the prompt says that instead.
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

#: Below this similarity a match is noise, for the LEXICAL (hashing) embedder: it scores shared
#: words, so a low bar would surface any two cases that both say "GET".
MIN_SCORE = 0.25

#: The SEMANTIC (ONNX MiniLM) bar, measured on 2026-12-03 rather than picked. On representative
#: security facts: genuine related pairs scored 0.50-0.66, cross-category noise topped out at 0.36,
#: routine traffic against an attack scored 0.12. Confirmed on the real data/soc.db facts: a
#: honeytoken case recalled the other honeytoken facts at 0.74 and command-injection its matches at
#: 0.65, while cross-kind scored <= 0.26. 0.40 keeps every real match and drops the noise. (The
#: pentest's own de-dup bar is cosine distance 0.45 ~= score 0.55 — stricter, as it merges findings
#: where we only surface hints.)
MIN_SCORE_SEMANTIC = 0.40


class _OtherFactsView:
    """Wraps a RecallIndex so ``len()`` reports the number of OTHER live facts (excluding the case
    being triaged, whose own fact is indexed but must not count toward "how many could match").
    Everything else — ``semantic``, ``using_chroma`` — passes straight through."""

    def __init__(self, index: Any, other_count: int) -> None:
        self._index = index
        self._other_count = int(other_count)

    def __len__(self) -> int:
        return self._other_count

    def __getattr__(self, name: str) -> Any:
        return getattr(self._index, name)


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


#: Lazily-loaded config for the recall backend/embedder, so build_index does not read YAML on every
#: triage. Tests and callers can override with set_recall_config().
_CONFIG: Any = None


def set_recall_config(config: Any) -> None:
    """Override the config used to pick the embedder and backend (for tests, or a shared load)."""
    global _CONFIG
    _CONFIG = config


def _config() -> Any:
    global _CONFIG
    if _CONFIG is None:
        from security_agent.core.config import load_config

        _CONFIG = load_config()
    return _CONFIG


def _index_from_config() -> Any:
    """A `RecallIndex` wired per config: the ONNX embedder (semantic) when its model is cached,
    the Chroma server when it is up, and the honest fallbacks — in-process, lexical — when not."""
    from security_agent.core.memory.recall import RecallIndex, connect_chroma, make_embedder

    try:
        embedding = str(_config().get("memory.recall.embedding", "onnx"))
        backend = str(_config().get("memory.recall.backend", "chroma"))
    except Exception:  # noqa: BLE001 - config problems must not lose recall
        embedding, backend = "onnx", "chroma"
    client = connect_chroma() if backend == "chroma" else None
    return RecallIndex(embedder=make_embedder(embedding), chroma_client=client)


def build_index(conn: sqlite3.Connection, *, index: Any = None) -> Any:
    """A `RecallIndex` holding exactly the live facts. Derived, not a cache — see the module
    docstring. The index holds ALL live facts; a caller that must not recall one (a case excluding
    itself) filters the RESULT, because removing a fact from a shared index would churn it.

    # TEMPORARY: with the Chroma backend this re-embeds every live fact through ONNX on every
    # triage. Facts are few today (one per case, 30-day TTL) so it is cheap, but at scale the
    # scalable form is write-through on remember_case() plus a periodic TTL sweep, dropping this
    # per-triage rebuild. Tracked in STATUS.md.
    """
    index = index if index is not None else _index_from_config()
    live = {
        str(fact["fact_id"]): (
            str(fact["fact"]),
            {"tier": int(fact["tier"]), "kind": str(fact["kind"])},
        )
        for fact in _facts(conn, exclude="")
    }
    if hasattr(index, "reconcile"):
        index.reconcile(live)
    else:  # a bare stub in a test
        for doc_id, (text, meta) in live.items():
            index.add(doc_id, text, **meta)
    return index


def recall_for_case(
    conn: sqlite3.Connection,
    *,
    case: dict[str, Any],
    rule_titles: Sequence[str],
    limit: int = RECALL_LIMIT,
    min_score: float | None = None,
    index: Any = None,
) -> tuple[list[PastCase], Any]:
    """Past cases that look like this one, and the index they came from.

    The index is returned so a caller can report whether it was empty and whether it was lexical.
    "Nothing recalled" from an empty index is not a finding; from a populated one it is.
    """
    fact_id = f"soc-case-{int(case['case_id']):04d}"
    index = build_index(conn, index=index)

    semantic = bool(getattr(index, "semantic", False))

    # A semantic index and a lexical one score on different scales, so the noise bar differs. The
    # caller may still pin a value explicitly.
    if min_score is None:
        min_score = MIN_SCORE_SEMANTIC if semantic else MIN_SCORE

    # The query differs by embedder, because what each one treats as signal differs. For the
    # LEXICAL embedder the source IP and destination are shared tokens worth matching on. For the
    # SEMANTIC one they are noise that dilutes the meaning of the attack — measured 2026-12-03:
    # prepending "172.18.0.1 staging" roughly halved the cosine score (0.50 -> 0.34), dropping real
    # matches below the bar. So semantic recall queries on the attack description alone.
    rules = " ".join(dict.fromkeys(str(t) for t in rule_titles))
    if semantic:
        query = rules or f"{case.get('destination')}"
    else:
        query = f"{case.get('source_ip')} {case.get('destination')} {rules}"

    # The case's own fact is indexed like any other (removing it from a shared index would churn
    # it), so it is dropped from the RESULT here. It would score ~1.0 against its own summary, so
    # search one extra and then filter, to still return `limit` others.
    hits = index.search(query, limit=limit + 1, min_score=min_score)
    found = [h for h in hits if getattr(h, "doc_id", "") != fact_id][:limit]

    # recall_block / recall_summary ask the index "how many facts could have matched?". The real
    # index now also holds THIS case's own fact, so report the count of OTHER live facts instead —
    # otherwise a re-triage of a case whose fact is the only one would say "none of the 1 resemble"
    # rather than "holds no other facts yet". A thin view keeps the pipeline's signatures.
    index = _OtherFactsView(index, len(_facts(conn, exclude=fact_id)))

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
        how = (
            "The matching is semantic (meaning, not just shared words)"
            if getattr(index, "semantic", False)
            else "The matching is LEXICAL (shared words, not meaning)"
        )
        return (
            f"\n\nPAST CASES: none of the {total} remembered fact(s) resemble this case. "
            f"{how}, so this is weak evidence of novelty and no evidence at all about whether this "
            "case is serious."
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
