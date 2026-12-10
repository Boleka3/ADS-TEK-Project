"""One detection pass: L0 + L1 over the events that arrived, written to the ledger (§11, §24 P1).

The pass is deliberately boring and deterministic. No model is called, nothing is "assessed", and
nothing is ever marked benign:

- **Alerts** are stored with the rule stamp (§11: the rule version is on every alert).
- **Suppressions** are stored too, with the allow-list entry and reason that caused them. An
  allow-list that silently swallowed alerts would be the easiest place in the system to hide a
  miss, so a suppressed alert is a row, not an absence.
- **An empty pass** writes ``result_kind=empty`` to the ledger, never "clean" and never "benign"
  (CLAUDE.md). Zero alerts over a window where no logs arrived means something very different
  from zero alerts over a busy window, and the ledger entry records which it was.
- **Broken rules** are counted and reported. A detector whose rules failed to load looks exactly
  like a quiet night, which is why `validate_rules` runs every pass rather than once at startup.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from security_agent.capabilities.soc.detection import baselines as baselines_mod
from security_agent.capabilities.soc.detection.correlations import (
    WINDOW_MINUTES,
    Correlation,
    run_correlations,
)
from security_agent.capabilities.soc.detection.crs import crs_alerts
from security_agent.capabilities.soc.detection.rules import (
    Alert,
    BrokenRule,
    RuleSet,
    load_rules,
    run_rules,
    validate_rules,
)
from security_agent.core import store
from security_agent.core.ledger import Ledger, ResultKind
from security_agent.core.memory.facts import AllowList, FactStore, Suppression

SCHEMA_NAME = "soc_detection"
SCHEMA_VERSION = 1

#: One statement per entry: `apply_schema` executes each separately (a single multi-statement
#: string would be iterated CHARACTER by character).
SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id      INTEGER NOT NULL REFERENCES events (id),
        request_id    TEXT,
        source_ip     TEXT,
        rule_id       TEXT    NOT NULL,
        rule_title    TEXT    NOT NULL,
        rule_version  TEXT    NOT NULL,
        rule_sha256   TEXT    NOT NULL,
        severity      TEXT    NOT NULL,
        source        TEXT    NOT NULL,
        tags          TEXT,
        detected_at   TEXT    NOT NULL,
        run_id        INTEGER NOT NULL,
        UNIQUE (event_id, rule_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS alerts_request ON alerts (request_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS alerts_rule    ON alerts (rule_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS alerts_sev     ON alerts (severity)
    """,
    """
    CREATE TABLE IF NOT EXISTS suppressions (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id      INTEGER NOT NULL REFERENCES events (id),
        rule_id       TEXT    NOT NULL,
        matched_kind  TEXT    NOT NULL,
        matched_key   TEXT    NOT NULL,
        reason        TEXT    NOT NULL,
        suppressed_at TEXT    NOT NULL,
        run_id        INTEGER NOT NULL,
        UNIQUE (event_id, rule_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS detection_runs (
        run_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at    TEXT    NOT NULL,
        finished_at   TEXT,
        events_seen   INTEGER NOT NULL DEFAULT 0,
        alerts        INTEGER NOT NULL DEFAULT 0,
        suppressed    INTEGER NOT NULL DEFAULT 0,
        rules_loaded  INTEGER NOT NULL DEFAULT 0,
        rules_broken  INTEGER NOT NULL DEFAULT 0,
        last_event_id INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS correlations (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        kind          TEXT    NOT NULL,
        title         TEXT    NOT NULL,
        severity      TEXT    NOT NULL,
        source_ip     TEXT    NOT NULL,
        first_seen    TEXT    NOT NULL,
        last_seen     TEXT    NOT NULL,
        count         INTEGER NOT NULL,
        evidence      TEXT    NOT NULL,
        detected_at   TEXT    NOT NULL,
        run_id        INTEGER NOT NULL,
        UNIQUE (kind, source_ip, first_seen)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS detection_state (
        id            INTEGER PRIMARY KEY CHECK (id = 1),
        last_event_id INTEGER NOT NULL DEFAULT 0
    )
    """,
)


@dataclass
class DetectionResult:
    run_id: int
    events_seen: int
    alerts: list[Alert] = field(default_factory=list)
    suppressed: list[Suppression] = field(default_factory=list)
    rules_loaded: int = 0
    broken: list[BrokenRule] = field(default_factory=list)
    new_alerts: int = 0
    correlations: list[Correlation] = field(default_factory=list)
    new_correlations: int = 0
    baseline_deviations: list[Any] = field(default_factory=list)
    #: Endpoints whose baseline could not be used. A coverage gap, reported not hidden.
    baseline_gaps: list[str] = field(default_factory=list)

    @property
    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for alert in self.alerts:
            counts[alert.severity] = counts.get(alert.severity, 0) + 1
        return counts

    @property
    def requests_with_alerts(self) -> int:
        return len({a.event_id for a in self.alerts})


class DetectionEngine:
    def __init__(
        self,
        conn: sqlite3.Connection,
        ledger: Ledger,
        *,
        rules_dir: Path,
        clock,
        window_minutes: int = WINDOW_MINUTES,
    ) -> None:
        self.conn = conn
        self.ledger = ledger
        self.rules_dir = rules_dir
        self.clock = clock
        self.window_minutes = window_minutes
        self.facts = FactStore(conn)
        self.allow = AllowList(self.facts)

    def ensure_schema(self) -> None:
        store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)
        self.facts.ensure_schema()
        with store.transaction(self.conn):
            self.conn.execute(
                "INSERT INTO detection_state (id, last_event_id) VALUES (1, 0) "
                "ON CONFLICT (id) DO NOTHING"
            )

    # -- the pass ------------------------------------------------------------------------------

    def last_event_id(self) -> int:
        row = self.conn.execute(
            "SELECT last_event_id FROM detection_state WHERE id = 1"
        ).fetchone()
        return int(row["last_event_id"]) if row else 0

    def run_once(
        self, *, full: bool = False, limit: int | None = None, correlate: bool = True
    ) -> DetectionResult:
        """Detect over events newer than the last pass, or over everything with ``full=True``.

        ``limit`` caps one pass at that many unseen events (oldest id first) so a large backlog
        is drained over successive passes instead of in a single pass. This is REQUIRED by the
        60-second loop, not an optimisation: ``run_rules`` and ``crs_alerts`` bind one SQL host
        parameter per event id (``id IN (?, ?, …)``), and SQLite caps a statement at 32766 host
        parameters. An unbounded pass over a backlog larger than that raised
        ``sqlite3.OperationalError: too many SQL variables`` on every pass, the loop swallowed it
        (one stage must not end the loop), ingest kept advancing, and detection froze — no new
        alerts or cases reached the dashboard even though events were current. A bounded pass can
        never exceed the parameter cap, and the loop drains the backlog one batch at a time.
        ``full`` is a deliberate whole-store rescan and ignores ``limit``.

        ``correlate`` runs the L2 correlation and L3 baseline analyses, which scan the whole time
        window (not just this batch) and are the slow part of a pass. While DRAINING a backlog the
        loop sets this False on the intermediate batches and runs it once on a final pass, so
        catching up from a large backlog does not repeat a ~20s window scan on every 5000-event
        batch. The per-event L1/CRS detection (the part that actually raises alerts on the batch's
        events) always runs; only the window-wide analysis is deferred.
        """
        started = self.clock()
        since = 0 if full else self.last_event_id()

        sql = (
            "SELECT id, request_id, source_ip FROM events "
            "WHERE id > ? AND dataset NOT IN ('soc.canary') ORDER BY id"
        )
        params: list[object] = [since]
        if limit is not None and not full:
            # A batch bound. `ORDER BY id` already makes this the OLDEST `limit` unseen events, so
            # `high_water` below is the batch's last id and the next pass continues from exactly
            # there -- nothing is skipped, it is only spread across passes.
            sql += " LIMIT ?"
            params.append(int(limit))
        rows = self.conn.execute(sql, params).fetchall()
        event_ids = [int(r["id"]) for r in rows]
        context = {int(r["id"]): (r["request_id"], r["source_ip"]) for r in rows}
        high_water = max(event_ids) if event_ids else since

        with store.transaction(self.conn):
            cursor = self.conn.execute(
                "INSERT INTO detection_runs (started_at, events_seen) VALUES (?, ?)",
                (started, len(event_ids)),
            )
            run_id = int(cursor.lastrowid)

        ruleset = load_rules(self.rules_dir)
        # Every pass, not once at startup: a rule edited between passes must fail here, loudly,
        # rather than compile into SQL that matches nothing.
        validate_rules(ruleset, self.conn)

        raised: list[Alert] = []
        suppressed: list[Suppression] = []

        if event_ids:
            candidates = run_rules(ruleset, self.conn, event_ids=event_ids)
            candidates += crs_alerts(self.conn, event_ids=event_ids)

            for alert in candidates:
                request_id, source_ip = context.get(alert.event_id, (None, None))
                hit = self.allow.suppression_for(
                    rule_id=alert.rule_id,
                    event_id=alert.event_id,
                    request_id=request_id,
                    source_ip=source_ip,
                    now=started,
                )
                if hit is not None:
                    suppressed.append(hit)
                else:
                    raised.append(alert)

        new_alerts = self._store(run_id, started, raised, suppressed, context)

        correlations: list = []
        new_correlations = 0
        deviations: list = []
        gaps: list = []
        if correlate:
            # L2 runs over the WHOLE window, not only the new events: a correlation is by
            # definition a pattern across requests, and most of those requests arrived in earlier
            # passes.
            correlations = run_correlations(self.conn, now=started, window=self.window_minutes)
            new_correlations = self._store_correlations(run_id, started, correlations)

            # L3 compares the last hour against the learned benign baseline. `gaps` is every
            # endpoint that could NOT be checked, which is reported rather than counted as
            # "within baseline".
            benign = baselines_mod.benign_source_ips(self.conn)
            deviations, gaps = baselines_mod.deviations(
                self.conn, now=started, exclude_ips=benign
            )

        result = DetectionResult(
            run_id=run_id,
            events_seen=len(event_ids),
            alerts=raised,
            suppressed=suppressed,
            rules_loaded=len(ruleset.compiled),
            broken=list(ruleset.broken),
            new_alerts=new_alerts,
            correlations=correlations,
            new_correlations=new_correlations,
            baseline_deviations=deviations,
            baseline_gaps=gaps,
        )

        with store.transaction(self.conn):
            self.conn.execute(
                "UPDATE detection_runs SET finished_at = ?, alerts = ?, suppressed = ?, "
                "rules_loaded = ?, rules_broken = ?, last_event_id = ? WHERE run_id = ?",
                (
                    self.clock(),
                    len(raised),
                    len(suppressed),
                    len(ruleset.compiled),
                    len(ruleset.broken),
                    high_water,
                    run_id,
                ),
            )
            if not full:
                self.conn.execute(
                    "UPDATE detection_state SET last_event_id = ? WHERE id = 1", (high_water,)
                )

        self._write_ledger(result, at=started)
        return result

    def run_until_caught_up(
        self, *, limit: int = 5000, full: bool = False, correlate: bool = True
    ) -> DetectionResult:
        """Drain the whole unseen backlog in bounded batches, then one final window pass.

        A one-shot ``detect`` must examine everything that has arrived, but ``run_once`` binds one
        SQL host parameter per event id (``id IN (?, …)``) and SQLite caps a statement at 32766
        parameters, so a SINGLE unbounded pass over a backlog larger than that raises
        ``sqlite3.OperationalError: too many SQL variables``. That is why the 60-second loop
        batches; a one-shot command must batch for exactly the same reason. This drains the backlog
        across successive bounded passes (``correlate=False`` on each, so the ~20s whole-window
        L2/L3 analysis is not repeated per batch), then runs that window analysis once on a final
        pass. Counts are summed across passes; the correlations and baselines come from the single
        final pass, because they describe the whole window and summing them would double-count.

        ``full`` is a deliberate whole-store rescan: it resets the incremental cursor to 0 and
        drains forward, which both respects the parameter cap and leaves the cursor at the end so
        the next incremental pass continues from there.
        """
        if full:
            with store.transaction(self.conn):
                self.conn.execute("UPDATE detection_state SET last_event_id = 0 WHERE id = 1")

        alerts: list[Alert] = []
        suppressed: list[Suppression] = []
        new_alerts = 0
        events_seen = 0
        # Drain: each bounded pass advances the cursor, so the next pass sees the next batch. A
        # pass that returns fewer than `limit` events has reached the end of the backlog.
        while True:
            batch = self.run_once(limit=limit, correlate=False)
            alerts.extend(batch.alerts)
            suppressed.extend(batch.suppressed)
            new_alerts += batch.new_alerts
            events_seen += batch.events_seen
            if batch.events_seen < limit:
                break

        # One final pass runs the window-wide L2/L3 analysis once, over the drained store.
        final = self.run_once(limit=limit, correlate=correlate)
        alerts.extend(final.alerts)
        suppressed.extend(final.suppressed)
        new_alerts += final.new_alerts
        events_seen += final.events_seen

        return DetectionResult(
            run_id=final.run_id,
            events_seen=events_seen,
            alerts=alerts,
            suppressed=suppressed,
            rules_loaded=final.rules_loaded,
            broken=final.broken,
            new_alerts=new_alerts,
            correlations=final.correlations,
            new_correlations=final.new_correlations,
            baseline_deviations=final.baseline_deviations,
            baseline_gaps=final.baseline_gaps,
        )

    # -- storage -------------------------------------------------------------------------------

    def _store(
        self,
        run_id: int,
        at: str,
        alerts: Sequence[Alert],
        suppressions: Sequence[Suppression],
        context: dict[int, tuple[Any, Any]],
    ) -> int:
        inserted = 0
        with store.transaction(self.conn):
            for alert in alerts:
                request_id, source_ip = context.get(alert.event_id, (None, None))
                cursor = self.conn.execute(
                    "INSERT OR IGNORE INTO alerts (event_id, request_id, source_ip, rule_id, "
                    "rule_title, rule_version, rule_sha256, severity, source, tags, detected_at, "
                    "run_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        alert.event_id,
                        request_id,
                        source_ip,
                        alert.rule_id,
                        alert.rule_title,
                        alert.rule_version,
                        alert.rule_sha256,
                        alert.severity,
                        alert.source,
                        ",".join(alert.tags),
                        at,
                        run_id,
                    ),
                )
                inserted += cursor.rowcount
            for hit in suppressions:
                self.conn.execute(
                    "INSERT OR IGNORE INTO suppressions (event_id, rule_id, matched_kind, "
                    "matched_key, reason, suppressed_at, run_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        hit.event_id,
                        hit.rule_id,
                        hit.matched_kind,
                        hit.matched_key,
                        hit.reason,
                        at,
                        run_id,
                    ),
                )
        return inserted

    def _store_correlations(
        self, run_id: int, at: str, correlations: Sequence[Correlation]
    ) -> int:
        import json

        inserted = 0
        with store.transaction(self.conn):
            for found in correlations:
                cursor = self.conn.execute(
                    "INSERT OR IGNORE INTO correlations (kind, title, severity, source_ip, "
                    "first_seen, last_seen, count, evidence, detected_at, run_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        found.kind,
                        found.title,
                        found.severity,
                        found.source_ip,
                        found.first_seen,
                        found.last_seen,
                        found.count,
                        json.dumps(found.evidence, sort_keys=True),
                        at,
                        run_id,
                    ),
                )
                inserted += cursor.rowcount
        return inserted

    def _write_ledger(self, result: DetectionResult, *, at: str) -> None:
        """One entry per pass. Empty is its own kind, never 'benign' and never 'clean'."""
        if result.broken:
            self.ledger.append(
                actor="soc/detection",
                action="rules_broken",
                input=str(self.rules_dir),
                result=(
                    f"{len(result.broken)} rule(s) failed to load and detected NOTHING this pass: "
                    + "; ".join(f"{b.source_path.name}: {b.reason}" for b in result.broken[:5])
                ),
                result_kind=ResultKind.ERROR,
                at=at,
                details={"broken": [b.source_path.name for b in result.broken]},
            )

        if result.events_seen == 0:
            self.ledger.append(
                actor="soc/detection",
                action="detect",
                input=f"run {result.run_id}",
                result=(
                    "no new events to examine: this is a coverage statement, not an absence of "
                    "incidents. Check ingest and the source-silent report."
                ),
                result_kind=ResultKind.EMPTY,
                at=at,
                details={"rules_loaded": result.rules_loaded},
            )
            return

        if not result.alerts:
            self.ledger.append(
                actor="soc/detection",
                action="detect",
                input=f"run {result.run_id}",
                result=(
                    f"{result.rules_loaded} rules over {result.events_seen} events matched "
                    f"nothing. Empty, not benign: these rules cover what they cover."
                ),
                result_kind=ResultKind.EMPTY,
                at=at,
                details={
                    "events_seen": result.events_seen,
                    "rules_loaded": result.rules_loaded,
                    "suppressed": len(result.suppressed),
                },
            )
        else:
            self.ledger.append(
                actor="soc/detection",
                action="detect",
                input=f"run {result.run_id}",
                result=(
                    f"{len(result.alerts)} alert(s) on {result.events_seen} events "
                    f"from {result.rules_loaded} rules; severities {result.by_severity}"
                ),
                result_kind=ResultKind.ROWS,
                at=at,
                details={
                    "events_seen": result.events_seen,
                    "alerts": len(result.alerts),
                    "by_severity": result.by_severity,
                    "suppressed": len(result.suppressed),
                },
            )

        if result.correlations:
            self.ledger.append(
                actor="soc/detection",
                action="correlate",
                input=f"run {result.run_id}",
                result=(
                    f"{len(result.correlations)} L2 correlation(s): "
                    + ", ".join(sorted({c.kind for c in result.correlations}))
                ),
                result_kind=ResultKind.ROWS,
                at=at,
                details={"kinds": sorted({c.kind for c in result.correlations})},
            )

        if result.baseline_gaps:
            self.ledger.append(
                actor="soc/detection",
                action="baseline_gap",
                input=f"run {result.run_id}",
                result=(
                    f"{len(result.baseline_gaps)} endpoint(s) could NOT be compared against a "
                    "benign baseline. This is a coverage gap, not a statement that they are "
                    "normal."
                ),
                result_kind=ResultKind.EMPTY,
                at=at,
                details={"gaps": result.baseline_gaps[:20]},
            )

        if result.suppressed:
            self.ledger.append(
                actor="soc/detection",
                action="alerts_suppressed",
                input=f"run {result.run_id}",
                result=(
                    f"{len(result.suppressed)} alert(s) suppressed by the allow-list. "
                    "Suppressed is NOT benign: each one is stored with the entry that caused it."
                ),
                result_kind=ResultKind.ROWS,
                at=at,
                details={
                    "keys": sorted({f"{s.matched_kind}={s.matched_key}" for s in result.suppressed})
                },
            )


def alert_counts_by_rule(conn: sqlite3.Connection) -> list[tuple[str, str, int]]:
    return [
        (row["rule_id"], row["rule_title"], row["n"])
        for row in conn.execute(
            "SELECT rule_id, rule_title, count(*) AS n FROM alerts "
            "GROUP BY rule_id, rule_title ORDER BY n DESC, rule_id"
        ).fetchall()
    ]
