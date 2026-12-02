"""The Tier-2 fact table: exact-key facts with one writer (BUILD-SPEC §14, §11, I10).

§14 puts the fact store in P2 and §11 puts the allow-list in P1, and the allow-list's "one home" is
this table — so the minimum needed for the allow-list is built here in P1 and extended in P2
rather than duplicated. It is its own SQLite table inside `data/soc.db` and is connected to
nothing the pentest capability owns (§14, and the boundary tests enforce it).

**Exact keys, always.** §11: "``10.0.5.21`` never matches ``10.0.5.20``". There is deliberately no
prefix match, no CIDR, no glob and no regex anywhere in this module. A CIDR allow-list is how a
single over-broad entry silently disables detection for a whole subnet, and the reviewer who
approved `10.0.5.0/24` rarely pictures every host in it. If a range is ever genuinely needed it
must arrive as its own reviewed feature, not as a quiet widening of this lookup.

**Every fact carries why, who and when.** An allow-list entry with no reason is indistinguishable
from an attacker's edit, and the reason is what a reviewer actually reviews.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Iterable

from security_agent.core import store

SCHEMA_NAME = "core_facts"
SCHEMA_VERSION = 1

#: One statement per entry: `apply_schema` executes each separately (a single multi-statement
#: string would be iterated CHARACTER by character).
SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS facts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        kind        TEXT    NOT NULL,
        key         TEXT    NOT NULL,
        value       TEXT,
        reason      TEXT    NOT NULL,
        added_by    TEXT    NOT NULL,
        added_at    TEXT    NOT NULL,
        expires_at  TEXT,
        reviewed_by TEXT,
        reviewed_at TEXT,
        UNIQUE (kind, key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS facts_kind_key ON facts (kind, key)
    """,
)

#: Allow-list kinds. The kind is part of the key, so an allow-listed request id can never be
#: mistaken for an allow-listed IP.
ALLOW_REQUEST_ID = "allow.request_id"
ALLOW_SOURCE_IP = "allow.source_ip"
ALLOW_RULE_FOR_REQUEST = "allow.rule_for_request"

ALLOW_KINDS = frozenset({ALLOW_REQUEST_ID, ALLOW_SOURCE_IP, ALLOW_RULE_FOR_REQUEST})


@dataclass(frozen=True)
class Fact:
    kind: str
    key: str
    reason: str
    added_by: str
    added_at: str
    value: Any = None
    expires_at: str | None = None
    reviewed_by: str | None = None
    reviewed_at: str | None = None

    @property
    def is_reviewed(self) -> bool:
        return bool(self.reviewed_by)


class FactStore:
    """One writer, exact-key reads."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def ensure_schema(self) -> None:
        store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    # -- writing -------------------------------------------------------------------------------

    def put(
        self,
        kind: str,
        key: str,
        *,
        reason: str,
        added_by: str,
        added_at: str,
        value: Any = None,
        expires_at: str | None = None,
    ) -> None:
        """Add or replace one fact. A reason is required, by signature, not by convention."""
        if not reason.strip():
            raise ValueError("a fact needs a reason: an unexplained allow-list entry is a hole")
        if kind in ALLOW_KINDS and not key.strip():
            raise ValueError("an allow-list entry needs a key")
        with store.transaction(self.conn):
            self.conn.execute(
                "INSERT INTO facts (kind, key, value, reason, added_by, added_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (kind, key) DO UPDATE SET "
                "  value=excluded.value, reason=excluded.reason, "
                "  added_by=excluded.added_by, added_at=excluded.added_at, "
                "  expires_at=excluded.expires_at",
                (
                    kind,
                    key,
                    json.dumps(value) if value is not None else None,
                    reason,
                    added_by,
                    added_at,
                    expires_at,
                ),
            )

    def review(self, kind: str, key: str, *, reviewed_by: str, reviewed_at: str) -> bool:
        """Mark a fact reviewed (I10: allow-list changes are reviewed like rule changes)."""
        with store.transaction(self.conn):
            cursor = self.conn.execute(
                "UPDATE facts SET reviewed_by = ?, reviewed_at = ? WHERE kind = ? AND key = ?",
                (reviewed_by, reviewed_at, kind, key),
            )
        return cursor.rowcount > 0

    def remove(self, kind: str, key: str) -> bool:
        with store.transaction(self.conn):
            cursor = self.conn.execute(
                "DELETE FROM facts WHERE kind = ? AND key = ?", (kind, key)
            )
        return cursor.rowcount > 0

    # -- reading -------------------------------------------------------------------------------

    def get(self, kind: str, key: str, *, now: str | None = None) -> Fact | None:
        """One fact by EXACT (kind, key). Never a prefix, never a range."""
        row = self.conn.execute(
            "SELECT * FROM facts WHERE kind = ? AND key = ?", (kind, key)
        ).fetchone()
        if row is None:
            return None
        fact = self._as_fact(row)
        if now is not None and fact.expires_at is not None and fact.expires_at <= now:
            return None
        return fact

    def all_of(self, kind: str) -> list[Fact]:
        rows = self.conn.execute(
            "SELECT * FROM facts WHERE kind = ? ORDER BY key", (kind,)
        ).fetchall()
        return [self._as_fact(row) for row in rows]

    def count(self) -> int:
        return self.conn.execute("SELECT count(*) FROM facts").fetchone()[0]

    @staticmethod
    def _as_fact(row: sqlite3.Row) -> Fact:
        return Fact(
            kind=row["kind"],
            key=row["key"],
            value=json.loads(row["value"]) if row["value"] is not None else None,
            reason=row["reason"],
            added_by=row["added_by"],
            added_at=row["added_at"],
            expires_at=row["expires_at"],
            reviewed_by=row["reviewed_by"],
            reviewed_at=row["reviewed_at"],
        )


@dataclass(frozen=True)
class Suppression:
    """Why one alert was not raised. Recorded, never silent."""

    rule_id: str
    event_id: int
    matched_kind: str
    matched_key: str
    reason: str


class AllowList:
    """Exact-key allow-list over the fact table.

    Suppressing an alert is a decision with a reason attached, and the caller gets the list of
    suppressions back so it can be written to the ledger. An allow-list that silently swallowed
    alerts would be the single easiest place to hide a miss.
    """

    def __init__(self, facts: FactStore) -> None:
        self.facts = facts

    def suppression_for(
        self,
        *,
        rule_id: str,
        event_id: int,
        request_id: str | None,
        source_ip: str | None,
        now: str | None = None,
    ) -> Suppression | None:
        candidates: list[tuple[str, str]] = []
        if request_id:
            candidates.append((ALLOW_RULE_FOR_REQUEST, f"{rule_id}|{request_id}"))
            candidates.append((ALLOW_REQUEST_ID, request_id))
        if source_ip:
            candidates.append((ALLOW_SOURCE_IP, source_ip))

        for kind, key in candidates:
            fact = self.facts.get(kind, key, now=now)
            if fact is not None:
                return Suppression(
                    rule_id=rule_id,
                    event_id=event_id,
                    matched_kind=kind,
                    matched_key=key,
                    reason=fact.reason,
                )
        return None

    def unreviewed(self) -> list[Fact]:
        """Allow-list entries nobody has reviewed yet (I10). Surfaced, not tolerated."""
        out: list[Fact] = []
        for kind in sorted(ALLOW_KINDS):
            out.extend(f for f in self.facts.all_of(kind) if not f.is_reviewed)
        return out


def allow_request_ids(
    facts: FactStore,
    request_ids: Iterable[str],
    *,
    reason: str,
    added_by: str,
    added_at: str,
    rule_id: str | None = None,
) -> int:
    """Allow-list specific request ids — the narrowest possible entry.

    This is how the honeytoken seeding run is told apart from an attacker: the seeding script
    records the exact request ids of its own requests, and only those ids are allow-listed, for
    only the honeytoken rule when `rule_id` is given. Nothing about the source IP, the endpoint or
    the time window is widened.
    """
    added = 0
    for request_id in request_ids:
        if not request_id:
            continue
        if rule_id:
            facts.put(
                ALLOW_RULE_FOR_REQUEST,
                f"{rule_id}|{request_id}",
                reason=reason,
                added_by=added_by,
                added_at=added_at,
            )
        else:
            facts.put(
                ALLOW_REQUEST_ID,
                request_id,
                reason=reason,
                added_by=added_by,
                added_at=added_at,
            )
        added += 1
    return added
