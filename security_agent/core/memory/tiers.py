"""Tier 1 and Tier 2 memory, and the four doors between them (BUILD-SPEC §14).

- **Tier 1 = observed.** Private to each capability, 30-day TTL. What one capability noticed.
- **Tier 2 = proven.** Shared by all capabilities, and **only Tier 2 may be cited in a verdict**,
  by its fact id.

A fact gets into Tier 2 through exactly one of four doors, and the ledger records which:

1. **reproduced** — the pentest capability confirmed it (from Combine on).
2. **corroborated** — two *independent* evidence sources agree; stored **marked** corroborated,
   because "two sources agreed" is weaker than "we reproduced it" and the difference must survive
   into the citation.
3. **by_design** — a honeytoken touch. The token sits in one known place nothing legitimate
   reaches, so the conclusion needs no corroboration.
4. **human** — Boleka confirms it, with a reason.

**The AI proposes; it never promotes.** :meth:`TieredMemory.propose` writes a proposal and nothing
else. :meth:`TieredMemory.promote` refuses any door except ``by_design`` unless it is given a
human approver or a pentest task id, so "the model was confident" can never become "proven". That
asymmetry is the whole point of having tiers at all: without it, a confident hallucination would
be promoted and then cited as established fact by every later verdict.

**IP facts carry their date** (§14): addresses change hands, so a fact about one is only a fact as
of a date, and :func:`ip_fact_is_stale` is how a reader finds out.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

from security_agent.core import store

SCHEMA_NAME = "core_memory_tiers"
SCHEMA_VERSION = 1

TIER_OBSERVED = 1
TIER_PROVEN = 2

#: §14's four doors. A promotion with any other door is refused.
DOORS = ("reproduced", "corroborated", "by_design", "human")

#: Doors that need outside confirmation, not the model's judgement.
DOORS_NEEDING_AUTHORITY = ("reproduced", "corroborated", "human")

#: The one fact kind the `by_design` door accepts. EXPORTED, because it used to be a bare literal
#: in the check and a capability had to guess it: the SOC wrote "soc_honeytoken_touch", the door
#: refused, and the honeytoken promotion silently became a Tier-1 observation. The guard was right
#: to refuse an unrecognised kind -- so the shared vocabulary has to be shared, not guessed.
HONEYTOKEN_KIND = "honeytoken_touch"

#: §14: Tier 1 has a 30-day TTL.
TIER1_TTL_DAYS = 30

#: §14: an IP fact is only a fact as of its date. Beyond this it is reported as stale rather than
#: silently trusted -- an address that was a scanner last year may be a customer's office today.
IP_FACT_STALE_DAYS = 90

SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS memory_facts (
        fact_id        TEXT    PRIMARY KEY,
        tier           INTEGER NOT NULL,
        capability     TEXT    NOT NULL,
        kind           TEXT    NOT NULL,
        fact           TEXT    NOT NULL,
        evidence_state TEXT    NOT NULL,
        door           TEXT,
        evidence       TEXT    NOT NULL DEFAULT '[]',
        scope          TEXT,
        subject_ip     TEXT,
        observed_at    TEXT    NOT NULL,
        promoted_at    TEXT,
        promoted_by    TEXT,
        expires_at     TEXT,
        revoked        INTEGER NOT NULL DEFAULT 0,
        revoked_reason TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS memory_tier ON memory_facts (tier, revoked)",
    "CREATE INDEX IF NOT EXISTS memory_capability ON memory_facts (capability, tier)",
    """
    CREATE TABLE IF NOT EXISTS memory_promotions_proposed (
        proposal_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        fact_id      TEXT    NOT NULL REFERENCES memory_facts (fact_id),
        door         TEXT    NOT NULL,
        rationale    TEXT    NOT NULL,
        proposed_by  TEXT    NOT NULL,
        proposed_at  TEXT    NOT NULL,
        decided_at   TEXT,
        decision     TEXT,
        decided_by   TEXT,
        UNIQUE (fact_id, door)
    )
    """,
)


class PromotionRefused(RuntimeError):
    """A promotion that the model is not allowed to make on its own."""


@dataclass(frozen=True)
class Fact:
    fact_id: str
    tier: int
    capability: str
    kind: str
    fact: str
    evidence_state: str
    observed_at: str
    door: str | None = None
    evidence: tuple[str, ...] = ()
    scope: str | None = None
    subject_ip: str | None = None
    promoted_at: str | None = None
    promoted_by: str | None = None
    expires_at: str | None = None
    revoked: bool = False
    revoked_reason: str | None = None

    @property
    def citable(self) -> bool:
        """§14: only Tier 2 may be cited in a verdict."""
        return self.tier == TIER_PROVEN and not self.revoked


def _parse(ts: str) -> datetime:
    return datetime.strptime(ts[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)


def _plus_days(ts: str, days: int) -> str:
    return (_parse(ts) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def ip_fact_is_stale(fact: Fact, *, now: str, max_age_days: int = IP_FACT_STALE_DAYS) -> bool:
    """§14: IP facts carry their date, because addresses change hands."""
    if not fact.subject_ip:
        return False
    return _parse(fact.observed_at) + timedelta(days=max_age_days) < _parse(now)


class TieredMemory:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def ensure_schema(self) -> None:
        store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    # -- Tier 1: what a capability observed ----------------------------------------------------

    def observe(
        self,
        *,
        fact_id: str,
        capability: str,
        kind: str,
        fact: str,
        at: str,
        evidence: Sequence[str] = (),
        scope: str | None = None,
        subject_ip: str | None = None,
    ) -> Fact:
        """Record a Tier-1 observation. Private to `capability`, expires after 30 days."""
        with store.transaction(self.conn):
            self.conn.execute(
                "INSERT INTO memory_facts (fact_id, tier, capability, kind, fact, "
                "evidence_state, evidence, scope, subject_ip, observed_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, 'observed', ?, ?, ?, ?, ?) "
                "ON CONFLICT (fact_id) DO UPDATE SET fact=excluded.fact, "
                "kind=excluded.kind, evidence=excluded.evidence, "
                "observed_at=excluded.observed_at, expires_at=excluded.expires_at",
                (
                    fact_id,
                    TIER_OBSERVED,
                    capability,
                    kind,
                    fact,
                    json.dumps(list(evidence)),
                    scope,
                    subject_ip,
                    at,
                    _plus_days(at, TIER1_TTL_DAYS),
                ),
            )
        return self.get(fact_id)  # type: ignore[return-value]

    # -- the doors -----------------------------------------------------------------------------

    def propose(
        self, *, fact_id: str, door: str, rationale: str, proposed_by: str, at: str
    ) -> int:
        """Propose a promotion. This is ALL the AI may do (§14).

        A proposal changes no tier and grants no citability. It is a row for a human to look at.
        """
        if door not in DOORS:
            raise ValueError(f"unknown promotion door {door!r}; expected one of {DOORS}")
        if not rationale.strip():
            raise ValueError("a promotion proposal needs a rationale")
        with store.transaction(self.conn):
            cursor = self.conn.execute(
                "INSERT INTO memory_promotions_proposed (fact_id, door, rationale, proposed_by, "
                "proposed_at) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT (fact_id, door) DO UPDATE SET rationale=excluded.rationale, "
                "proposed_at=excluded.proposed_at",
                (fact_id, door, rationale, proposed_by, at),
            )
        return int(cursor.lastrowid)

    def pending_proposals(self) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT * FROM memory_promotions_proposed WHERE decided_at IS NULL "
                "ORDER BY proposal_id"
            ).fetchall()
        ]

    def promote(
        self,
        *,
        fact_id: str,
        door: str,
        at: str,
        approved_by: str | None = None,
        pentest_task_id: str | None = None,
        corroborating_sources: Sequence[str] = (),
    ) -> Fact:
        """Move a fact into Tier 2 through one door, or refuse.

        Refusals are the feature. ``by_design`` is the only door that needs no outside authority,
        because a honeytoken touch is settled by where the token was planted, not by an opinion.
        Every other door demands a human approver, a pentest task that reproduced it, or two
        genuinely independent sources -- so "the model was confident" is never enough.
        """
        if door not in DOORS:
            raise ValueError(f"unknown promotion door {door!r}; expected one of {DOORS}")

        existing = self.get(fact_id)
        if existing is None:
            raise PromotionRefused(f"no fact {fact_id!r} to promote")

        if door == "human" and not approved_by:
            raise PromotionRefused(
                "the 'human' door needs the name of the person who signed it off (§14)"
            )
        if door == "reproduced" and not pentest_task_id:
            raise PromotionRefused(
                "the 'reproduced' door needs the pentest task id that confirmed it (§14); "
                "it is unavailable until Combine"
            )
        if door == "corroborated":
            distinct = {s for s in corroborating_sources if s}
            if len(distinct) < 2:
                raise PromotionRefused(
                    "the 'corroborated' door needs TWO independent evidence sources, "
                    f"got {len(distinct)}"
                )
        if door == "by_design" and existing.kind != HONEYTOKEN_KIND:
            raise PromotionRefused(
                "the 'by_design' door is only for a honeytoken touch (§14): it is the one "
                f"conclusion that needs no corroboration, and this fact is {existing.kind!r}"
            )

        # `corroborated` is stored MARKED as such: a verdict citing it should read differently
        # from one citing a reproduced fact, and that only works if the difference is recorded.
        evidence_state = "corroborated" if door == "corroborated" else "verified"
        promoted_by = approved_by or pentest_task_id or f"door:{door}"

        with store.transaction(self.conn):
            self.conn.execute(
                "UPDATE memory_facts SET tier = ?, door = ?, evidence_state = ?, "
                "promoted_at = ?, promoted_by = ?, expires_at = NULL WHERE fact_id = ?",
                (TIER_PROVEN, door, evidence_state, at, promoted_by, fact_id),
            )
            self.conn.execute(
                "UPDATE memory_promotions_proposed SET decided_at = ?, decision = 'promoted', "
                "decided_by = ? WHERE fact_id = ? AND door = ?",
                (at, promoted_by, fact_id, door),
            )
        return self.get(fact_id)  # type: ignore[return-value]

    def revoke(self, *, fact_id: str, reason: str, at: str) -> bool:
        """A fact that turned out to be wrong. Kept, marked, never deleted: a verdict that cited
        it must still be explainable afterwards."""
        if not reason.strip():
            raise ValueError("revoking a fact needs a reason")
        with store.transaction(self.conn):
            cursor = self.conn.execute(
                "UPDATE memory_facts SET revoked = 1, revoked_reason = ? WHERE fact_id = ?",
                (f"{reason} (revoked {at})", fact_id),
            )
        return cursor.rowcount > 0

    # -- reading -------------------------------------------------------------------------------

    def get(self, fact_id: str) -> Fact | None:
        row = self.conn.execute(
            "SELECT * FROM memory_facts WHERE fact_id = ?", (fact_id,)
        ).fetchone()
        return self._as_fact(row) if row else None

    def citable(self, fact_id: str) -> Fact | None:
        """A fact a verdict may cite: Tier 2 and not revoked. Anything else returns None."""
        fact = self.get(fact_id)
        return fact if fact and fact.citable else None

    def tier1_for(self, capability: str, *, now: str | None = None) -> list[Fact]:
        """Tier 1 is PRIVATE to a capability (§14). Another capability's observations are not
        returned here at all, which is what keeps the SOC's guesses out of pentest reasoning."""
        rows = self.conn.execute(
            "SELECT * FROM memory_facts WHERE tier = ? AND capability = ? AND revoked = 0 "
            "ORDER BY observed_at DESC",
            (TIER_OBSERVED, capability),
        ).fetchall()
        facts = [self._as_fact(row) for row in rows]
        if now is None:
            return facts
        return [f for f in facts if not f.expires_at or f.expires_at > now]

    def tier2(self) -> list[Fact]:
        """Tier 2 is shared by every capability."""
        return [
            self._as_fact(row)
            for row in self.conn.execute(
                "SELECT * FROM memory_facts WHERE tier = ? AND revoked = 0 "
                "ORDER BY promoted_at DESC",
                (TIER_PROVEN,),
            ).fetchall()
        ]

    def expire_tier1(self, *, now: str) -> int:
        """Tier 1's 30-day TTL. Expired observations are removed; Tier 2 is untouched."""
        with store.transaction(self.conn):
            cursor = self.conn.execute(
                "DELETE FROM memory_facts WHERE tier = ? AND expires_at IS NOT NULL "
                "AND expires_at <= ?",
                (TIER_OBSERVED, now),
            )
        return cursor.rowcount

    @staticmethod
    def _as_fact(row: sqlite3.Row) -> Fact:
        return Fact(
            fact_id=row["fact_id"],
            tier=int(row["tier"]),
            capability=row["capability"],
            kind=row["kind"],
            fact=row["fact"],
            evidence_state=row["evidence_state"],
            door=row["door"],
            evidence=tuple(json.loads(row["evidence"] or "[]")),
            scope=row["scope"],
            subject_ip=row["subject_ip"],
            observed_at=row["observed_at"],
            promoted_at=row["promoted_at"],
            promoted_by=row["promoted_by"],
            expires_at=row["expires_at"],
            revoked=bool(row["revoked"]),
            revoked_reason=row["revoked_reason"],
        )
