"""Event storage and the read queries detection and triage use (BUILD-SPEC §9, §10, I5, I14).

Two guarantees carry the P0 gate:

- **Idempotent ingest.** A unique key on ``(ingest_source, ingest_offset, raw_sha256)`` means
  re-ingesting a file produces **zero** duplicates. :meth:`EventStore.insert` reports a duplicate
  by returning ``None`` instead of raising, so a re-run is a normal event, not an error.
- **One request, not two rows.** An nginx access line and its Coraza audit entry share
  ``http.request.id``, so :meth:`EventStore.count_requests` counts them once (I14).

``search_text`` is the full-text column §11 needs: it holds the raw **and** decoded text, so Sigma
keyword rules match either. Only masked text ever reaches it, because only masked text is stored.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Iterable, Sequence

from security_agent.capabilities.soc.events import SYNTHETIC_DATASETS, Event
from security_agent.core import store as core_store

SCHEMA_NAME = "soc_events"
SCHEMA_VERSION = 1

#: Column order used by both INSERT and SELECT.
_COLUMNS: tuple[str, ...] = (
    "timestamp", "original_time", "dataset", "request_id", "source_ip", "destination_domain",
    "method", "url_path", "url_query", "status_code", "user_agent", "request_body", "decoded",
    "crs_matched_rules", "raw_line", "raw_sha256", "raw_masked", "ingest_source", "ingest_offset",
    "ingest_time",
)

_ALIAS_BY_COLUMN = {
    "timestamp": "@timestamp",
    "original_time": "event.original_time",
    "dataset": "event.dataset",
    "request_id": "http.request.id",
    "source_ip": "source.ip",
    "destination_domain": "destination.domain",
    "method": "http.request.method",
    "url_path": "url.path",
    "url_query": "url.query",
    "status_code": "http.response.status_code",
    "user_agent": "user_agent.original",
    "request_body": "http.request.body",
    "decoded": "event.decoded",
    "crs_matched_rules": "crs.matched_rules",
    "raw_line": "raw.line",
    "raw_sha256": "raw.sha256",
    "raw_masked": "raw.masked",
    "ingest_source": "ingest.source",
    "ingest_offset": "ingest.offset",
    "ingest_time": "ingest.time",
}

SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS events (
        id                 INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id           TEXT    UNIQUE,
        timestamp          TEXT    NOT NULL,
        original_time      TEXT    NOT NULL,
        dataset            TEXT    NOT NULL,
        request_id         TEXT,
        source_ip          TEXT,
        destination_domain TEXT,
        method             TEXT,
        url_path           TEXT,
        url_query          TEXT,
        status_code        INTEGER,
        user_agent         TEXT,
        request_body       TEXT,
        decoded            TEXT,
        crs_matched_rules  TEXT    NOT NULL DEFAULT '[]',
        raw_line           TEXT    NOT NULL,
        raw_sha256         TEXT    NOT NULL,
        raw_masked         INTEGER NOT NULL,
        ingest_source      TEXT    NOT NULL,
        ingest_offset      INTEGER NOT NULL,
        ingest_time        TEXT    NOT NULL,
        search_text        TEXT    NOT NULL,
        UNIQUE (ingest_source, ingest_offset, raw_sha256)
    )
    """,
    "CREATE INDEX IF NOT EXISTS events_source_ip   ON events (source_ip)",
    "CREATE INDEX IF NOT EXISTS events_timestamp   ON events (timestamp)",
    "CREATE INDEX IF NOT EXISTS events_request_id  ON events (request_id)",
    "CREATE INDEX IF NOT EXISTS events_ingest_time ON events (ingest_time)",
    "CREATE INDEX IF NOT EXISTS events_dataset     ON events (dataset)",
)


@dataclass(frozen=True)
class InsertStats:
    """What a batch insert did. ``duplicates`` is expected on a re-run, not a failure."""

    inserted: int = 0
    duplicates: int = 0


def _search_text(event: Event) -> str:
    """Everything a keyword rule should be able to match, raw and decoded (§11)."""
    parts = [
        event.raw_line, event.decoded, event.url_path, event.url_query,
        event.request_body, event.user_agent, event.method,
    ]
    return "\n".join(p for p in parts if p)


def _synthetic_clause(include_synthetic: bool) -> tuple[str, tuple[str, ...]]:
    """SQL fragment hiding the agent's own synthetic events (the canary) unless asked for."""
    if include_synthetic or not SYNTHETIC_DATASETS:
        return "", ()
    datasets = tuple(sorted(SYNTHETIC_DATASETS))
    placeholders = ", ".join("?" for _ in datasets)
    return f" AND dataset NOT IN ({placeholders})", datasets


class EventStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def ensure_schema(self) -> None:
        core_store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    # -- writes ---------------------------------------------------------------------------------

    def insert(self, event: Event) -> str | None:
        """Store one event and return its ``ev-<n>`` id, or ``None`` if it is already stored."""
        with core_store.transaction(self.conn):
            return self._insert_locked(event)

    def insert_many(self, events: Iterable[Event]) -> InsertStats:
        """Store a batch in one transaction. Duplicates are counted, not raised."""
        inserted = duplicates = 0
        with core_store.transaction(self.conn):
            for event in events:
                if self._insert_locked(event) is None:
                    duplicates += 1
                else:
                    inserted += 1
        return InsertStats(inserted=inserted, duplicates=duplicates)

    def _insert_locked(self, event: Event) -> str | None:
        values = [getattr(event, column) for column in _COLUMNS]
        values[_COLUMNS.index("crs_matched_rules")] = json.dumps(event.crs_matched_rules)
        values[_COLUMNS.index("raw_masked")] = int(event.raw_masked)

        placeholders = ", ".join("?" for _ in _COLUMNS)
        cursor = self.conn.execute(
            f"INSERT OR IGNORE INTO events ({', '.join(_COLUMNS)}, search_text) "
            f"VALUES ({placeholders}, ?)",
            (*values, _search_text(event)),
        )
        if cursor.rowcount == 0:
            return None  # the unique key already holds this line
        event_id = f"ev-{cursor.lastrowid}"
        self.conn.execute(
            "UPDATE events SET event_id = ? WHERE id = ?", (event_id, cursor.lastrowid)
        )
        return event_id

    # -- reads ----------------------------------------------------------------------------------

    def _rows_to_events(self, rows: Sequence[sqlite3.Row]) -> list[Event]:
        return [self._row_to_event(row) for row in rows]

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> Event:
        data: dict[str, object] = {"event.id": row["event_id"]}
        for column, alias in _ALIAS_BY_COLUMN.items():
            value = row[column]
            if column == "crs_matched_rules":
                value = json.loads(value)
            elif column == "raw_masked":
                value = bool(value)
            data[alias] = value
        return Event.model_validate(data)

    def get(self, event_id: str) -> Event | None:
        row = self.conn.execute("SELECT * FROM events WHERE event_id = ?", (event_id,)).fetchone()
        return self._row_to_event(row) if row else None

    def count(self, *, include_synthetic: bool = False) -> int:
        """Stored events (two rows for one request that appears in both logs).

        Excludes the agent's own canary events by default: they are not traffic.
        """
        clause, params = _synthetic_clause(include_synthetic)
        row = self.conn.execute(f"SELECT count(*) FROM events WHERE 1=1{clause}", params)
        return int(row.fetchone()[0])

    def count_requests(self, *, include_synthetic: bool = False) -> int:
        """Distinct requests (I14): rows sharing a request id count once; rows without one count
        individually, because they cannot be proven to be the same request.

        Synthetic events are excluded, or a quiet source would appear to be serving traffic.
        """
        clause, params = _synthetic_clause(include_synthetic)
        row = self.conn.execute(
            "SELECT (SELECT count(DISTINCT request_id) FROM events"
            f"         WHERE request_id IS NOT NULL{clause})"
            "     + (SELECT count(*) FROM events"
            f"         WHERE request_id IS NULL{clause})",
            params + params,
        ).fetchone()
        return int(row[0])

    def by_source_ip(
        self, ip: str, *, limit: int = 1000, include_synthetic: bool = False
    ) -> list[Event]:
        """Exact match only: ``10.0.5.21`` never matches ``10.0.5.20`` (§11)."""
        clause, params = _synthetic_clause(include_synthetic)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE source_ip = ?{clause} ORDER BY timestamp, id LIMIT ?",
            (ip, *params, limit),
        ).fetchall()
        return self._rows_to_events(rows)

    def by_request_id(
        self, request_id: str, *, limit: int = 1000, include_synthetic: bool = False
    ) -> list[Event]:
        clause, params = _synthetic_clause(include_synthetic)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE request_id = ?{clause} ORDER BY timestamp, id LIMIT ?",
            (request_id, *params, limit),
        ).fetchall()
        return self._rows_to_events(rows)

    def in_window(
        self, start: str, end: str, *, limit: int = 1000, include_synthetic: bool = False
    ) -> list[Event]:
        """Half-open window ``[start, end)`` on ISO-8601 UTC text, which sorts chronologically."""
        clause, params = _synthetic_clause(include_synthetic)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE timestamp >= ? AND timestamp < ?{clause} "
            "ORDER BY timestamp, id LIMIT ?",
            (start, end, *params, limit),
        ).fetchall()
        return self._rows_to_events(rows)

    def search_count(self, needle: str, *, include_synthetic: bool = False) -> int:
        """How many events contain ``needle`` in their raw or decoded text."""
        clause, params = _synthetic_clause(include_synthetic)
        row = self.conn.execute(
            f"SELECT count(*) FROM events WHERE instr(search_text, ?) > 0{clause}",
            (needle, *params),
        ).fetchone()
        return int(row[0])
