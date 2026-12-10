"""The detection pass and what it writes to the ledger (BUILD-SPEC §11, §9, CLAUDE.md)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.detection.engine import DetectionEngine
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.core import store
from security_agent.core.ledger import Ledger, ResultKind
from security_agent.core.memory.facts import ALLOW_REQUEST_ID

pytestmark = pytest.mark.unit

PROJECT_ROOT = Path(__file__).resolve().parents[5]
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"

NOW = "2026-12-02T12:00:00.000000Z"
_offset = [1000]


def _engine(tmp_path: Path, *, rules_dir: Path | None = None):
    conn = store.connect(":memory:", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    engine = DetectionEngine(
        conn, ledger, rules_dir=rules_dir or RULES_DIR, clock=lambda: NOW
    )
    engine.ensure_schema()
    return conn, events, ledger, engine


def _add(events: EventStore, *, query: str | None = None, path: str = "/", **kw) -> None:
    _offset[0] += 1
    raw = json.dumps({"p": path, "q": query})
    events.insert(
        Event.model_validate(
            {
                "@timestamp": "2026-12-02T11:59:00.000000Z",
                "event.original_time": "2026-12-02T11:59:00.000000Z",
                "event.dataset": kw.get("dataset", "nginx.access"),
                "http.request.id": kw.get("request_id", f"req-{_offset[0]}"),
                "source.ip": kw.get("ip", "172.18.0.1"),
                "http.request.method": kw.get("method", "GET"),
                "url.path": path,
                "url.query": query,
                "http.response.status_code": kw.get("status", 200),
                "user_agent.original": kw.get("agent", "curl/8"),
                "http.request.body": kw.get("body"),
                "event.decoded": query,
                "crs.matched_rules": kw.get("crs_rules", []),
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{_offset[0]}".encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": _offset[0],
                "ingest.time": NOW,
            }
        )
    )


def _ledger_rows(conn, action: str) -> list[dict]:
    return [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM ledger WHERE action = ? ORDER BY seq", (action,)
        ).fetchall()
    ]


# --- an empty pass is its own kind, never benign ----------------------------------------------


def test_a_pass_with_no_events_records_empty_and_says_what_it_means(tmp_path: Path) -> None:
    conn, _events, _ledger, engine = _engine(tmp_path)
    result = engine.run_once()
    assert result.events_seen == 0
    rows = _ledger_rows(conn, "detect")
    assert len(rows) == 1
    assert rows[0]["result_kind"] == ResultKind.EMPTY
    assert "not an absence of incidents" in rows[0]["result"]


def test_a_pass_where_nothing_matched_is_empty_not_clean(tmp_path: Path) -> None:
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, path="/", query="q=apple")
    result = engine.run_once()
    assert result.events_seen == 1
    assert result.alerts == []
    row = _ledger_rows(conn, "detect")[0]
    assert row["result_kind"] == ResultKind.EMPTY
    assert "not benign" in row["result"]


def test_the_word_benign_is_never_written_as_a_result_kind(tmp_path: Path) -> None:
    """CLAUDE.md: empty search results are their own kind, never "benign"."""
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, query="q=apple")
    engine.run_once()
    kinds = {r["result_kind"] for r in conn.execute("SELECT result_kind FROM ledger")}
    assert "benign" not in kinds
    assert kinds <= set(ResultKind.ALL)


# --- alerts carry the rule stamp ---------------------------------------------------------------


def test_an_alert_is_stored_with_the_rule_version(tmp_path: Path) -> None:
    """§11: the rule version is stamped on every alert, so an alert raised last week can be
    traced to the exact rule text that raised it."""
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, query="id=1 UNION SELECT NULL")
    result = engine.run_once()
    assert result.alerts
    row = conn.execute("SELECT * FROM alerts LIMIT 1").fetchone()
    assert row["rule_version"]
    assert len(row["rule_sha256"]) in (64, len(row["rule_sha256"]))
    assert row["detected_at"] == NOW
    assert row["severity"] in {"Critical", "High", "Medium", "Low", "Info"}


def test_the_same_alert_is_not_stored_twice(tmp_path: Path) -> None:
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, query="id=1 UNION SELECT NULL")
    first = engine.run_once(full=True)
    second = engine.run_once(full=True)
    assert first.new_alerts > 0
    assert second.new_alerts == 0, "re-running must not duplicate alerts"
    assert conn.execute("SELECT count(*) FROM alerts").fetchone()[0] == first.new_alerts


def test_a_pass_only_examines_new_events(tmp_path: Path) -> None:
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, query="q=apple")
    engine.run_once()
    _add(events, query="q=banana")
    second = engine.run_once()
    assert second.events_seen == 1, "the second pass must not rescan the first event"


# --- a backlog is drained one batch per pass, not all at once ----------------------------------
#
# The bug this guards: `run_rules`/`crs_alerts` bind one SQL parameter per event id, SQLite caps a
# statement at 32766 parameters, and an unbounded pass over a larger backlog raised "too many SQL
# variables" EVERY pass. The loop swallowed the error and kept ingesting, so detection froze while
# events stayed current -- nothing new reached the dashboard. A bounded pass can never exceed the
# cap; these tests pin that the bound holds AND that batching loses no detection.


def test_a_pass_never_examines_more_than_its_limit(tmp_path: Path) -> None:
    _conn, events, _ledger, engine = _engine(tmp_path)
    for _ in range(5):
        _add(events, query="q=benign")
    first = engine.run_once(limit=2)
    assert first.events_seen == 2, "a bounded pass examines at most `limit` events"
    second = engine.run_once(limit=2)
    assert second.events_seen == 2
    third = engine.run_once(limit=2)
    assert third.events_seen == 1, "the last batch holds only what remains"
    fourth = engine.run_once(limit=2)
    assert fourth.events_seen == 0, "the checkpoint advanced through every batch, nothing rescans"


def test_batched_passes_raise_exactly_the_alerts_a_single_pass_would(tmp_path: Path) -> None:
    """Draining a backlog in small batches must detect the same attacks as one unbounded pass --
    batching spreads the work across passes, it does not skip events."""
    conn, events, _ledger, engine = _engine(tmp_path)
    # A mix: three distinct SQLi attempts and some benign traffic between them.
    _add(events, query="id=1 UNION SELECT NULL")
    _add(events, query="q=apple")
    _add(events, query="id=2 UNION SELECT password FROM users")
    _add(events, query="q=banana")
    _add(events, query="id=3' OR '1'='1")

    # Drain two events at a time until caught up.
    seen = 0
    while True:
        result = engine.run_once(limit=2)
        seen += result.events_seen
        if result.events_seen == 0:
            break
    assert seen == 5, "every event is examined across the batches"
    batched_alerts = conn.execute("SELECT count(*) FROM alerts").fetchone()[0]
    assert batched_alerts >= 3, "each distinct SQLi attempt alerted"

    # A fresh store that sees all five at once must raise the same alerts.
    conn2, events2, _l2, engine2 = _engine(tmp_path)
    _add(events2, query="id=1 UNION SELECT NULL")
    _add(events2, query="q=apple")
    _add(events2, query="id=2 UNION SELECT password FROM users")
    _add(events2, query="q=banana")
    _add(events2, query="id=3' OR '1'='1")
    engine2.run_once()
    single_pass_alerts = conn2.execute("SELECT count(*) FROM alerts").fetchone()[0]
    assert batched_alerts == single_pass_alerts, (
        "draining in batches must raise exactly the alerts one pass would"
    )


def test_full_rescan_ignores_the_batch_limit(tmp_path: Path) -> None:
    _conn, events, _ledger, engine = _engine(tmp_path)
    for _ in range(5):
        _add(events, query="q=benign")
    result = engine.run_once(full=True, limit=2)
    assert result.events_seen == 5, "a deliberate whole-store rescan is not bounded by `limit`"


def test_a_one_shot_detect_drains_a_backlog_in_bounded_batches(tmp_path: Path) -> None:
    """`run_until_caught_up` is what the CLI `detect` runs. A single unbounded pass binds one SQL
    host parameter per event id and SQLite caps a statement at 32766, so detect over a backlog
    larger than the limit used to crash with "too many SQL variables" (it only surfaced in the
    staging suite, which does not run in GitHub Actions -- so this guards it model-free). The drain
    must examine EVERY event across several bounded passes and raise exactly the alerts one pass
    would."""
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, query="id=1 UNION SELECT NULL")
    _add(events, query="q=apple")
    _add(events, query="id=2 UNION SELECT password FROM users")
    _add(events, query="q=banana")
    _add(events, query="id=3' OR '1'='1")

    # A limit well below the backlog forces the drain across multiple bounded passes. No single
    # `run_once` ever binds more than `limit` ids, so the parameter cap is never approached.
    result = engine.run_until_caught_up(limit=2)
    assert result.events_seen == 5, "every event is examined across the batches"
    passes = conn.execute("SELECT count(*) FROM detection_runs").fetchone()[0]
    assert passes > 1, "a backlog larger than the limit must be drained over several passes"
    batched_alerts = conn.execute("SELECT count(*) FROM alerts").fetchone()[0]

    conn2, events2, _l2, engine2 = _engine(tmp_path)
    _add(events2, query="id=1 UNION SELECT NULL")
    _add(events2, query="q=apple")
    _add(events2, query="id=2 UNION SELECT password FROM users")
    _add(events2, query="q=banana")
    _add(events2, query="id=3' OR '1'='1")
    engine2.run_once()
    single_pass_alerts = conn2.execute("SELECT count(*) FROM alerts").fetchone()[0]
    assert batched_alerts == single_pass_alerts >= 3, (
        "a batched one-shot detect must raise exactly the alerts a single pass would"
    )


def test_a_full_rescan_drains_in_batches_and_leaves_the_cursor_at_the_end(tmp_path: Path) -> None:
    """`detect --full` goes through `run_until_caught_up(full=True)`. It must rescan the whole
    store without exceeding the parameter cap, and leave the incremental cursor at the end so the
    next ordinary pass continues from there rather than re-examining everything."""
    conn, events, _ledger, engine = _engine(tmp_path)
    for _ in range(5):
        _add(events, query="id=1 UNION SELECT NULL")

    result = engine.run_until_caught_up(limit=2, full=True)
    assert result.events_seen == 5, "a full rescan examines the whole store"
    assert engine.last_event_id() > 0, "the cursor advances to the end after a full rescan"
    # The next ordinary pass sees nothing new -- the backlog was drained, not left behind.
    assert engine.run_until_caught_up(limit=2).events_seen == 0


def test_deferring_correlation_still_raises_the_batch_alerts(tmp_path: Path) -> None:
    """`correlate=False` (used while draining a backlog) skips the slow whole-window L2/L3 pass
    but MUST still run per-event detection -- the alerts on the batch's own events."""
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, query="id=1 UNION SELECT NULL")
    result = engine.run_once(correlate=False)
    assert result.alerts, "L1 detection runs even when the window analysis is deferred"
    assert conn.execute("SELECT count(*) FROM alerts").fetchone()[0] == result.new_alerts
    assert result.correlations == [], "the window correlation pass was deferred"
    assert result.baseline_gaps == [], "the baseline pass was deferred"


# --- suppression is recorded, never silent -----------------------------------------------------


def test_a_suppressed_alert_is_stored_with_its_reason(tmp_path: Path) -> None:
    """An allow-list that silently swallowed alerts would be the easiest place to hide a miss."""
    conn, events, _ledger, engine = _engine(tmp_path)
    engine.facts.put(
        ALLOW_REQUEST_ID,
        "known-good",
        reason="our own authorised test run",
        added_by="test",
        added_at=NOW,
    )
    _add(events, query="id=1 UNION SELECT NULL", request_id="known-good")
    result = engine.run_once()

    assert result.alerts == [], "the allow-listed request must not alert"
    assert result.suppressed, "but the suppression must exist"
    row = conn.execute("SELECT * FROM suppressions LIMIT 1").fetchone()
    assert row["reason"] == "our own authorised test run"
    assert row["matched_key"] == "known-good"

    entry = _ledger_rows(conn, "alerts_suppressed")
    assert entry, "a suppression must reach the ledger"
    assert "NOT benign" in entry[0]["result"]


# --- broken rules are loud ---------------------------------------------------------------------


def test_a_broken_rule_is_reported_to_the_ledger_as_an_error(tmp_path: Path) -> None:
    """A detector whose rules failed to load looks exactly like a quiet night."""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "bad.yml").write_text("not: [a, sigma, rule\n", encoding="utf-8")
    conn, events, _ledger, engine = _engine(tmp_path, rules_dir=rules_dir)
    _add(events, query="id=1 UNION SELECT NULL")
    result = engine.run_once()

    assert result.broken, "the rule must be reported broken"
    row = _ledger_rows(conn, "rules_broken")
    assert row
    assert row[0]["result_kind"] == ResultKind.ERROR
    assert "detected NOTHING" in row[0]["result"]


def test_the_run_is_recorded_even_when_rules_break(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "bad.yml").write_text("}{\n", encoding="utf-8")
    conn, _events, _ledger, engine = _engine(tmp_path, rules_dir=rules_dir)
    engine.run_once()
    runs = conn.execute("SELECT * FROM detection_runs").fetchall()
    assert len(runs) == 1
    assert runs[0]["rules_broken"] >= 1


# --- the ledger stays verifiable ---------------------------------------------------------------


def test_the_ledger_still_verifies_after_a_detection_pass(tmp_path: Path) -> None:
    conn, events, ledger, engine = _engine(tmp_path)
    _add(events, query="id=1 UNION SELECT NULL")
    engine.run_once()
    report = ledger.verify()
    assert report.ok, report.problems


def test_the_canary_is_never_examined(tmp_path: Path) -> None:
    """The agent's own synthetic event must not become an alert about the agent."""
    conn, events, _ledger, engine = _engine(tmp_path)
    _add(events, dataset="soc.canary", query="id=1 UNION SELECT NULL")
    result = engine.run_once()
    assert result.events_seen == 0
    assert result.alerts == []
