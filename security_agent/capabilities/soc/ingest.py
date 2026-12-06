"""The ingest runner (BUILD-SPEC §9, §10).

One pass over every configured source: tail the file, parse each line with its adapter, store the
events, and record what happened. The honesty rules are implemented here:

- a line that does not parse is **counted with its reason**, never guessed at;
- a run that ingested nothing is recorded with ``result_kind = "empty"`` — a real result, not
  "benign" and not "0 incidents";
- every run writes a **heartbeat** and a **synthetic canary** event, so "the pipeline ran but no
  traffic arrived" is distinguishable from "the pipeline was not running";
- a source whose last real event is older than the threshold is reported as **source silent**, an
  operations alert naming a **coverage gap** (§25 scenario 5).

Positions are persisted, so a restart neither re-reads nor skips.

**The transport is a local file, and that is a deliberate limit, not an oversight.**
Boleka asked on 2026-12-06 whether the agent could accept "most types of log formats and
transports". Formats: yes -- see `adapters/`, where `json_lines` reads any one-JSON-object-per-line
producer from a `field_map` in config, so a new vendor is a config block rather than a new file.
Transports: this runner reads **files on this machine**, through `FileTailer`, and nothing here
opens a socket or reaches off the Mac.

That is not as narrow as it sounds: a log shipped in by any means -- rsyslog writing to disk,
`vector`/`fluent-bit`, an SFTP or rsync pull on a timer, a Kafka or cloud-API consumer -- lands in a
file, and this runner then gives it rotation handling, persisted offsets, idempotent re-reads,
malformed-line counting, heartbeats and silence detection for free. A spool file is the seam.

What is deliberately NOT built: a listener of our own (a syslog UDP/TCP port, an HTTP push
endpoint) and any outbound pull from an external host. Both are Boleka's calls, not mine --
CLAUDE.md fixes the port list and scopes this agent to the local lab, and §7 names every port we
bind. A `transport:` config key with exactly one implementation is also the mistake this project
already made once and reverted (`BACKEND` in `staging/compose.yaml`, which looked like a switch and
changed nothing), so there is no such key until there is a second transport to choose.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from security_agent.capabilities.soc import adapters
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.tailer import FileTailer, TailState
from security_agent.core import store as core_store
from security_agent.core.ledger import Ledger, ResultKind

SCHEMA_NAME = "soc_ingest"
SCHEMA_VERSION = 1

SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS ingest_state (
        source          TEXT PRIMARY KEY,
        path            TEXT NOT NULL,
        offset          INTEGER NOT NULL DEFAULT 0,
        inode           INTEGER,
        size            INTEGER NOT NULL DEFAULT 0,
        -- Never updated. Silence for a source that has NEVER produced an event is measured from
        -- here; measuring from last_run_at would reset the clock on every quiet pass and hide the
        -- gap forever.
        first_run_at    TEXT,
        last_run_at     TEXT,
        last_event_at   TEXT,
        events_total    INTEGER NOT NULL DEFAULT 0,
        malformed_total INTEGER NOT NULL DEFAULT 0
    )
    """,
    # One row per pass. Gives the canary a strictly increasing run number, so two runs inside the
    # same clock second still each get their own canary, and lets a report state a coverage gap
    # ("no data 02:00-09:15") from when runs actually happened (§10).
    """
    CREATE TABLE IF NOT EXISTS ingest_runs (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at      TEXT NOT NULL,
        events_inserted INTEGER NOT NULL DEFAULT 0,
        malformed       INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS ingest_runs_started ON ingest_runs (started_at)",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def _parse_iso(text: str) -> datetime:
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    return datetime.fromisoformat(candidate).astimezone(timezone.utc)


@dataclass(frozen=True)
class SourceResult:
    """What one source's pass did."""

    source: str
    inserted: int = 0
    duplicates: int = 0
    malformed: int = 0
    #: ``(byte offset, reason)`` for a sample of the rejected lines.
    errors: list[tuple[int, str]] = field(default_factory=list)
    rotated: bool = False
    exists: bool = True

    @property
    def lines_read(self) -> int:
        return self.inserted + self.duplicates + self.malformed


@dataclass(frozen=True)
class SilentSource:
    """A source that has gone quiet. An operations alert, never an all-clear."""

    source: str
    silent_since: str | None
    seconds_silent: int


class Ingestor:
    #: Keep only a sample of rejection reasons: a broken source must not exhaust memory.
    MAX_ERROR_SAMPLES = 20
    #: The canary's dataset, so detection and metrics can exclude synthetic events.
    CANARY_DATASET = "soc.canary"

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        events: EventStore,
        ledger: Ledger,
        sources: Sequence[Mapping[str, Any]],
        clock: Callable[[], str] = _utc_now,
        max_lines_per_read: int | None = None,
    ) -> None:
        self.conn = conn
        self.events = events
        self.ledger = ledger
        self.clock = clock
        self.max_lines_per_read = max_lines_per_read

        # Build every adapter now, so an unknown type -- or a malformed `options` block -- fails at
        # startup rather than mid-run.
        #
        # `options` is the adapter's own configuration, passed straight through to its constructor.
        # It is what makes a generic adapter reachable from config: `json_lines` needs a
        # `field_map` describing the producer's key names, and without this the adapter would exist
        # and be registered while nothing could ever configure it -- the same dead-config defect as
        # `handoff.allowed_targets` being read by nothing. Declared as its own block rather than
        # scooped from the source's top-level keys, so a typo'd key is a visible error instead of
        # being silently swallowed as an adapter option.
        self._sources: list[dict[str, Any]] = []
        for source in sources:
            options = source.get("options") or {}
            if not isinstance(options, Mapping):
                raise TypeError(
                    f"ingest source {source.get('name') or source['type']!r}: `options` must be a "
                    f"mapping of adapter settings, got {type(options).__name__}"
                )
            adapter = adapters.get(source["type"], **dict(options))
            path = Path(source["path"])
            name = str(source.get("name") or f"{source['type']}:{path.name}")
            self._sources.append({"adapter": adapter, "path": path, "name": name})

    def ensure_schema(self) -> None:
        core_store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    # -- the run --------------------------------------------------------------------------------

    def run_once(self) -> dict[str, SourceResult]:
        """One pass over every source. Returns a result per source name."""
        now = self.clock()
        run_id = self._start_run(now)
        results: dict[str, SourceResult] = {}

        for source in self._sources:
            result = self._run_source(source, now)
            results[result.source] = result

        self._write_canary(now, run_id)
        self._finish_run(
            run_id,
            inserted=sum(r.inserted for r in results.values()),
            malformed=sum(r.malformed for r in results.values()),
        )
        return results

    def _start_run(self, now: str) -> int:
        with core_store.transaction(self.conn):
            cursor = self.conn.execute(
                "INSERT INTO ingest_runs (started_at) VALUES (?)", (now,)
            )
            return int(cursor.lastrowid or 0)

    def _finish_run(self, run_id: int, *, inserted: int, malformed: int) -> None:
        with core_store.transaction(self.conn):
            self.conn.execute(
                "UPDATE ingest_runs SET events_inserted = ?, malformed = ? WHERE id = ?",
                (inserted, malformed, run_id),
            )

    def runs(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """The most recent passes, newest first. A gap between them is a coverage gap."""
        rows = self.conn.execute(
            "SELECT * FROM ingest_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

    def _run_source(self, source: dict[str, Any], now: str) -> SourceResult:
        name: str = source["name"]
        adapter: adapters.Adapter = source["adapter"]
        path: Path = source["path"]

        tailer = FileTailer(
            path, state=self._load_state(name), max_lines_per_read=self.max_lines_per_read
        )
        lines = list(tailer.read_new())

        inserted = duplicates = malformed = 0
        errors: list[tuple[int, str]] = []
        parsed: list[Event] = []

        for line, offset in lines:
            outcome = adapter.parse(line, source=name, offset=offset, ingest_time=now)
            if outcome.event is None:
                malformed += 1
                if len(errors) < self.MAX_ERROR_SAMPLES:
                    errors.append((offset, outcome.error or "rejected"))
                continue
            parsed.append(outcome.event)

        if parsed:
            stats = self.events.insert_many(parsed)
            inserted, duplicates = stats.inserted, stats.duplicates

        self._save_state(
            name,
            path=path,
            state=tailer.state,
            now=now,
            new_events=inserted,
            new_malformed=malformed,
        )

        result = SourceResult(
            source=name, inserted=inserted, duplicates=duplicates, malformed=malformed,
            errors=errors, rotated=tailer.last_rotation_detected, exists=tailer.exists,
        )
        self._record(result, path=path, now=now)
        return result

    def _record(self, result: SourceResult, *, path: Path, now: str) -> None:
        """Write this pass to the ledger: an empty pass is recorded as empty, never as benign."""
        if not result.exists:
            self.ledger.append(
                actor="soc/ingest", action="source_missing", input=str(path),
                result=f"log file not found: coverage gap for source {result.source}",
                result_kind=ResultKind.EMPTY, at=now,
                details={"source": result.source, "path": str(path)},
            )
            return

        if result.rotated:
            self.ledger.append(
                actor="soc/ingest", action="log_rotated", input=str(path),
                result="file rotated or truncated; reading the new file from the start",
                result_kind=ResultKind.OK, at=now, details={"source": result.source},
            )

        self.ledger.append(
            actor="soc/ingest",
            action="ingest",
            input=f"{result.source} <- {path}",
            result=(
                f"{result.inserted} new, {result.duplicates} already stored, "
                f"{result.malformed} malformed"
            ),
            result_kind=ResultKind.ROWS if result.inserted else ResultKind.EMPTY,
            at=now,
            details={
                "source": result.source,
                "inserted": result.inserted,
                "duplicates": result.duplicates,
                "malformed": result.malformed,
                "lines_read": result.lines_read,
                "errors": [{"offset": o, "reason": r} for o, r in result.errors],
            },
        )

    # -- the canary -----------------------------------------------------------------------------

    def _write_canary(self, now: str, run_id: int) -> None:
        """A synthetic event per run, proving ingest -> store works even with no traffic.

        It is marked synthetic in its own dataset and carries no source IP, so it can never be
        mistaken for, or counted as, real traffic. The **run number** is in the payload, not just
        the time: two runs inside the same clock second would otherwise hash alike, and the
        idempotent-ingest key would silently drop the second canary.
        """
        payload = f"synthetic canary event, ingest run {run_id} at {now}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        event = Event.model_validate(
            {
                "@timestamp": now,
                "event.original_time": now,
                "event.dataset": self.CANARY_DATASET,
                "raw.line": payload,
                "raw.sha256": digest,
                "raw.masked": False,
                "ingest.source": "soc/ingest",
                "ingest.offset": 0,
                "ingest.time": now,
            }
        )
        event_id = self.events.insert(event)
        self.ledger.append(
            actor="soc/ingest", action="canary", input=payload,
            result=f"canary stored as {event_id}" if event_id else "canary already stored",
            result_kind=ResultKind.OK if event_id else ResultKind.EMPTY, at=now,
        )

    # -- heartbeat and silence ------------------------------------------------------------------

    def source_stats(self, source: str) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT * FROM ingest_state WHERE source = ?", (source,)
        ).fetchone()
        return dict(row) if row else {}

    def silent_sources(self, *, threshold_seconds: int) -> list[SilentSource]:
        """Sources whose last **real** event is older than the threshold.

        A source that has never produced an event counts from its first run, so a log that was
        never written is caught too.
        """
        now = _parse_iso(self.clock())
        cutoff = now - timedelta(seconds=threshold_seconds)
        silent: list[SilentSource] = []

        for row in self.conn.execute("SELECT * FROM ingest_state ORDER BY source").fetchall():
            # A source that has never produced an event is measured from its FIRST run, so the
            # gap keeps growing instead of being reset by each quiet pass.
            reference = row["last_event_at"] or row["first_run_at"]
            if reference is None:
                continue
            since = _parse_iso(reference)
            if since < cutoff:
                silent.append(
                    SilentSource(
                        source=row["source"],
                        silent_since=row["last_event_at"],
                        seconds_silent=int((now - since).total_seconds()),
                    )
                )
        return silent

    def report_silence(self, *, threshold_seconds: int) -> list[SilentSource]:
        """Record an operations alert for each silent source. Returns what was reported."""
        now = self.clock()
        silent = self.silent_sources(threshold_seconds=threshold_seconds)
        for item in silent:
            hours = item.seconds_silent / 3600
            self.ledger.append(
                actor="soc/ingest",
                action="source_silent",
                input=item.source,
                result=(
                    f"no data from {item.source} for {hours:.1f}h "
                    f"(since {item.silent_since or 'its first run'}): coverage gap, "
                    "not an absence of incidents"
                ),
                result_kind=ResultKind.EMPTY,
                at=now,
                details={
                    "source": item.source,
                    "silent_since": item.silent_since,
                    "seconds_silent": item.seconds_silent,
                },
            )
        return silent

    # -- position persistence -------------------------------------------------------------------

    def _load_state(self, source: str) -> TailState:
        row = self.conn.execute(
            "SELECT offset, inode, size FROM ingest_state WHERE source = ?", (source,)
        ).fetchone()
        if not row:
            return TailState()
        return TailState(
            offset=int(row["offset"]),
            inode=None if row["inode"] is None else int(row["inode"]),
            size=int(row["size"]),
        )

    def _save_state(
        self,
        source: str,
        *,
        path: Path,
        state: TailState,
        now: str,
        new_events: int,
        new_malformed: int,
    ) -> None:
        with core_store.transaction(self.conn):
            self.conn.execute(
                """
                INSERT INTO ingest_state
                    (source, path, offset, inode, size, first_run_at, last_run_at, last_event_at,
                     events_total, malformed_total)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source) DO UPDATE SET
                    path            = excluded.path,
                    offset          = excluded.offset,
                    inode           = excluded.inode,
                    size            = excluded.size,
                    -- first_run_at is deliberately NOT updated
                    last_run_at     = excluded.last_run_at,
                    -- only a real event moves last_event_at; a quiet run must not hide silence
                    last_event_at   = CASE WHEN ? > 0 THEN excluded.last_event_at
                                           ELSE ingest_state.last_event_at END,
                    events_total    = ingest_state.events_total + ?,
                    malformed_total = ingest_state.malformed_total + ?
                """,
                (
                    source, str(path), state.offset, state.inode, state.size, now, now,
                    now if new_events else None, new_events, new_malformed,
                    new_events, new_events, new_malformed,
                ),
            )

    def reset_positions(self) -> None:
        """Forget where we are in every file, so the next run re-reads from the start.

        Used to prove idempotence: re-reading a whole file must insert **zero** new events.
        """
        with core_store.transaction(self.conn):
            self.conn.execute("UPDATE ingest_state SET offset = 0, inode = NULL, size = 0")
