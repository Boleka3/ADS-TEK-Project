"""Event retention (BUILD-SPEC §9, §20, I13).

``retention: {events_days: 30, purge_by: ingest_time, keep_cited: true, exempt: [datasets]}``.

Three decisions worth stating, because each prevents a specific failure:

- **Purge by ingest time, not by the event's own timestamp.** The event's time comes from the log,
  which the visitor influences: a forged future date would keep a line forever, and back-filled
  data would be deleted the moment it arrived. The ingest time is ours.
- **Keep cited events.** A case's evidence has to outlive the window, or a verdict ends up citing
  an event id that no longer exists — which the §22 integrity bar forbids. Anything in
  ``event_citations`` is kept.
- **Exempt datasets.** CSIC and friends are reference material, not traffic. Exemption categories
  are a closed set in code; the config only names them, so a config value can never become SQL.

The **ledger is never purged**. It is append-only by trigger, and nothing here touches it.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Sequence

from security_agent.capabilities.soc.event_store import EventStore
from security_agent.core import store as core_store
from security_agent.core.ledger import Ledger, ResultKind

SCHEMA_NAME = "soc_retention"
SCHEMA_VERSION = 1

SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS event_citations (
        event_id  TEXT NOT NULL,
        cited_by  TEXT NOT NULL,
        cited_at  TEXT NOT NULL,
        PRIMARY KEY (event_id, cited_by)
    )
    """,
    "CREATE INDEX IF NOT EXISTS event_citations_event ON event_citations (event_id)",
)


#: The event schema stores timestamps with six fractional digits, and the cutoff below is compared
#: against ``ingest_time`` **as text**. It must therefore use the same precision: ``…00Z`` would
#: sort *after* ``…00.000000Z`` (``.`` < ``Z``) and silently purge an event exactly on the cutoff.
_TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%f"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime(_TS_FORMAT) + "Z"


def _parse_iso(text: str) -> datetime:
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    return datetime.fromisoformat(candidate).astimezone(timezone.utc)


@dataclass(frozen=True)
class PurgeResult:
    cutoff: str
    deleted: int = 0
    kept_cited: int = 0
    kept_exempt: int = 0


class Retention:
    #: Closed set: the config names a category, never a SQL predicate.
    EXEMPT_CATEGORIES: dict[str, str] = {
        # Loaded by scripts/download_datasets.py, which prefixes the source with "dataset:".
        "datasets": "ingest_source LIKE 'dataset:%'",
    }

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        events: EventStore,
        ledger: Ledger,
        days: int = 30,
        keep_cited: bool = True,
        exempt: Sequence[str] = ("datasets",),
        clock: Callable[[], str] = _utc_now,
    ) -> None:
        unknown = [category for category in exempt if category not in self.EXEMPT_CATEGORIES]
        if unknown:
            raise ValueError(
                f"unknown exempt category/categories {unknown}; "
                f"known: {sorted(self.EXEMPT_CATEGORIES)}"
            )
        self.conn = conn
        self.events = events
        self.ledger = ledger
        self.days = days
        self.keep_cited = keep_cited
        self.exempt = tuple(exempt)
        self.clock = clock

    def ensure_schema(self) -> None:
        core_store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    # -- citations ------------------------------------------------------------------------------

    def cite(self, event_id: str, *, cited_by: str) -> None:
        """Mark an event as evidence, so retention keeps it. Called when a case cites it."""
        if self.events.get(event_id) is None:
            raise ValueError(f"cannot cite {event_id}: no such event")
        now = self.clock()
        with core_store.transaction(self.conn):
            self.conn.execute(
                "INSERT OR IGNORE INTO event_citations (event_id, cited_by, cited_at) "
                "VALUES (?, ?, ?)",
                (event_id, cited_by, now),
            )
        self.ledger.append(
            actor="soc/retention", action="cite_event", case=cited_by,
            input=f"{event_id} cited by {cited_by}",
            result="kept beyond the retention window as evidence",
            result_kind=ResultKind.OK, at=now,
            details={"event_id": event_id, "cited_by": cited_by},
        )

    def citations(self, event_id: str) -> list[str]:
        rows = self.conn.execute(
            "SELECT cited_by FROM event_citations WHERE event_id = ? ORDER BY cited_at, cited_by",
            (event_id,),
        ).fetchall()
        return [row["cited_by"] for row in rows]

    # -- purging --------------------------------------------------------------------------------

    def _keep_clauses(self) -> list[str]:
        clauses = [self.EXEMPT_CATEGORIES[category] for category in self.exempt]
        if self.keep_cited:
            clauses.append(
                "event_id IN (SELECT event_id FROM event_citations)"
            )
        return clauses

    def purge(self) -> PurgeResult:
        """Delete events ingested before the cutoff, keeping cited and exempt ones."""
        now = self.clock()
        cutoff = (_parse_iso(now) - timedelta(days=self.days)).strftime(_TS_FORMAT) + "Z"

        keep = self._keep_clauses()
        keep_sql = (" AND NOT (" + " OR ".join(keep) + ")") if keep else ""
        # Exactly as in the DELETE, so the counts explain the deletion rather than approximating it.
        old = "ingest_time < ?"

        kept_cited = kept_exempt = 0
        if self.keep_cited:
            kept_cited = int(
                self.conn.execute(
                    f"SELECT count(*) FROM events WHERE {old} "
                    "AND event_id IN (SELECT event_id FROM event_citations)",
                    (cutoff,),
                ).fetchone()[0]
            )
        for category in self.exempt:
            kept_exempt += int(
                self.conn.execute(
                    f"SELECT count(*) FROM events WHERE {old} "
                    f"AND ({self.EXEMPT_CATEGORIES[category]})",
                    (cutoff,),
                ).fetchone()[0]
            )

        with core_store.transaction(self.conn):
            cursor = self.conn.execute(
                f"DELETE FROM events WHERE {old}{keep_sql}", (cutoff,)
            )
            deleted = cursor.rowcount or 0

        result = PurgeResult(
            cutoff=cutoff, deleted=deleted, kept_cited=kept_cited, kept_exempt=kept_exempt
        )
        self.ledger.append(
            actor="soc/retention",
            action="retention_purge",
            input=f"events ingested before {cutoff} (window {self.days} days, by ingest time)",
            result=(
                f"{deleted} purged, {kept_cited} kept as cited evidence, "
                f"{kept_exempt} kept as exempt"
            ),
            result_kind=ResultKind.ROWS if deleted else ResultKind.EMPTY,
            at=now,
            details={
                "cutoff": cutoff,
                "days": self.days,
                "purge_by": "ingest_time",
                "deleted": deleted,
                "kept_cited": kept_cited,
                "kept_exempt": kept_exempt,
                "exempt": list(self.exempt),
            },
        )
        return result
