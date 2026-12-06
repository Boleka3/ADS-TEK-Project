"""Period reports: the time windows, the three tiers, and the freshness honesty (§24 P3, §28).

`incident.py` reports on a case; this reports on a **window**. The tests that matter most here are
not the ones checking a count -- they are the ones checking that an EMPTY window says *why* it is
empty. "Nothing happened in the last hour" and "nothing was read in the last hour" look identical
in a report and mean opposite things, and only one of them is a reason to relax.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import SCHEMA as DETECTION_SCHEMA
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.ingest import SCHEMA as INGEST_SCHEMA
from security_agent.capabilities.soc.reporting import period
from security_agent.core import store
from security_agent.core.reporting.tiers import TIERS, ReportRefused, check_language

pytestmark = pytest.mark.unit

NOW = "2026-12-06T12:00:00.000000Z"
_n = [40000]


def _lab():
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DETECTION_SCHEMA, name="soc_detection", version=1)
    store.apply_schema(conn, INGEST_SCHEMA, name="soc_ingest", version=1)
    builder = CaseBuilder(conn)
    builder.ensure_schema()
    return conn, builder


def _ingest_run(conn, *, at: str, events: int = 1, malformed: int = 0) -> None:
    conn.execute(
        "INSERT INTO ingest_runs (started_at, events_inserted, malformed) VALUES (?, ?, ?)",
        (at, events, malformed),
    )


def _ingest_state(conn, *, first_run: str, last_run: str, last_event: str | None) -> None:
    conn.execute(
        "INSERT INTO ingest_state (source, path, offset, size, first_run_at, last_run_at, "
        "last_event_at, events_total, malformed_total) VALUES ('t', '/t', 0, 0, ?, ?, ?, 1, 0)",
        (first_run, last_run, last_event),
    )


def _event(conn, *, at: str, query: str | None = "q=x", ip: str = "172.18.0.1") -> int:
    _n[0] += 1
    raw = json.dumps({"q": query, "n": _n[0]})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": at,
                "event.original_time": at,
                "event.dataset": "nginx.access",
                "http.request.id": f"rid-{_n[0]}",
                "source.ip": ip,
                "destination.domain": "staging",
                "http.request.method": "GET",
                "url.path": "/search",
                "url.query": query,
                "http.response.status_code": 200,
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(raw.encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": _n[0],
                "ingest.time": at,
            }
        )
    )
    return conn.execute(
        "SELECT id FROM events WHERE request_id = ?", (f"rid-{_n[0]}",)
    ).fetchone()["id"]


def _alert(conn, event_id: int, *, title: str, severity: str = "High", at: str,
           ip: str = "172.18.0.1") -> None:
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, detected_at, run_id) "
        "VALUES (?, ?, ?, ?, ?, 'v1', 'x', ?, 'sigma', ?, 1)",
        (event_id, f"rid-{event_id}", ip, f"rule-{title[:12]}", title, severity, at),
    )


def _busy_lab():
    """A window with real traffic in it, and ingest runs to prove the pipeline was alive."""
    conn, builder = _lab()
    _ingest_state(
        conn,
        first_run="2026-11-01T00:00:00.000000Z",
        last_run="2026-12-06T11:59:00.000000Z",
        last_event="2026-12-06T11:58:00.000000Z",
    )
    for minute in (10, 20, 30, 40, 50):
        _ingest_run(conn, at=f"2026-12-06T11:{minute}:00.000000Z")
    for index, (title, severity) in enumerate(
        [
            ("SQL injection strings in the URI or decoded request", "High"),
            ("Path traversal attempt", "High"),
            ("Honeytoken touched", "Critical"),
        ]
    ):
        at = f"2026-12-06T11:{30 + index}:00.000000Z"
        _alert(conn, _event(conn, at=at), title=title, severity=severity, at=at)
    with store.transaction(conn):
        builder.build(now="2026-12-06T11:59:00.000000Z")
    return conn, builder


# --- the windows -------------------------------------------------------------------------------


def test_the_six_windows_the_dashboard_offers_are_the_ones_the_code_accepts() -> None:
    """ONE list, so the picker cannot drift from what `build` will take -- the defect this project
    has already met twice (config read by nothing)."""
    assert list(period.WINDOWS) == ["1h", "12h", "24h", "72h", "week", "month"]


@pytest.mark.parametrize(
    "token,hours", [("1h", 1), ("12h", 12), ("24h", 24), ("72h", 72), ("week", 168), ("month", 720)]
)
def test_each_window_is_a_closed_interval_ending_now(token: str, hours: int) -> None:
    start, end = period.window_bounds(token, now=NOW)
    assert (end - start).total_seconds() == pytest.approx(hours * 3600)
    assert end.isoformat().startswith("2026-12-06T12:00:00")


def test_an_unknown_window_is_refused_rather_than_defaulted() -> None:
    with pytest.raises(KeyError, match="unknown window"):
        period.window_bounds("fortnight", now=NOW)
    conn, _ = _lab()
    with pytest.raises(KeyError, match="unknown window"):
        period.build(conn, tier="summary", window="fortnight", now=NOW)


def test_an_unknown_tier_is_refused() -> None:
    conn, _ = _lab()
    with pytest.raises(KeyError, match="unknown tier"):
        period.build(conn, tier="executive", window="24h", now=NOW)


def test_every_tier_in_the_shared_contract_has_a_period_builder() -> None:
    """The period reports use the SAME three tiers as the case reports and the pentest code."""
    assert set(period.BUILDERS) == set(TIERS)


# --- the three tiers render on real content ----------------------------------------------------


@pytest.mark.parametrize("tier", sorted(TIERS))
def test_every_tier_renders_for_a_busy_window(tier: str) -> None:
    conn, _ = _busy_lab()
    text = period.build(conn, tier=tier, window="24h", now=NOW).render()
    assert "Not covered" in text
    assert "Recommend-only" in text
    assert "How current this is" in text


def test_the_summary_counts_what_the_window_contains() -> None:
    conn, _ = _busy_lab()
    text = period.build(conn, tier="summary", window="24h", now=NOW).render()
    assert "**3** alert(s)" in text
    assert "Honeytoken touched" in text
    assert "172.18.0.1" in text


def test_the_engineer_tier_cites_every_case_it_details() -> None:
    """A claim with no citation is refused by the renderer, so this would fail loudly -- the test
    exists so a future change cannot quietly switch to `allow_uncited`."""
    conn, _ = _busy_lab()
    report = period.build(conn, tier="engineer", window="24h", now=NOW)
    assert report.uncited_claims == []
    assert "case-" in report.render()


def test_the_remediation_tier_puts_a_honeytoken_case_in_fix_now() -> None:
    conn, _ = _busy_lab()
    text = period.build(conn, tier="remediation", window="24h", now=NOW).render()
    fix_now = text[text.index("Fix now"):text.index("Fix next")]
    assert "honeytoken" in fix_now.lower()


# --- the part that matters: an empty window says WHY it is empty -------------------------------


def test_a_window_with_no_ingest_run_says_the_pipeline_was_not_running() -> None:
    """The headline test of this module. The loop being stopped and the hour being quiet produce
    the same zeroes, and only one of them is a reason to relax."""
    conn, _ = _lab()
    # The pipeline ran yesterday and has not run since.
    _ingest_state(
        conn,
        first_run="2026-11-01T00:00:00.000000Z",
        last_run="2026-12-05T01:00:00.000000Z",
        last_event="2026-12-05T01:00:00.000000Z",
    )
    _ingest_run(conn, at="2026-12-05T01:00:00.000000Z")

    text = period.build(conn, tier="summary", window="1h", now=NOW).render()
    assert "**0** request(s)" in text
    gaps = text[text.index("## Not covered"):]
    assert "No ingest run happened inside this window" in gaps
    assert "NOT because the window was quiet" in gaps
    assert "2026-12-05T01:00:00" in gaps, "it must say when the pipeline last ran"


def test_a_window_reaching_back_before_the_agent_existed_is_called_a_blind_spot() -> None:
    """Ask for a month three days after switching the agent on and 27 of those days were never
    observed. An unqualified monthly report would imply they were quiet."""
    conn, _ = _lab()
    _ingest_state(
        conn,
        first_run="2026-12-03T00:00:00.000000Z",
        last_run="2026-12-06T11:59:00.000000Z",
        last_event="2026-12-06T11:58:00.000000Z",
    )
    _ingest_run(conn, at="2026-12-06T11:59:00.000000Z")
    gaps = period.build(conn, tier="summary", window="month", now=NOW).render()
    assert "blind spot, not a quiet period" in gaps
    assert "first ingest run was" in gaps


def test_malformed_lines_and_suppressions_in_the_window_are_declared() -> None:
    conn, _ = _lab()
    _ingest_state(
        conn, first_run="2026-11-01T00:00:00.000000Z",
        last_run="2026-12-06T11:59:00.000000Z", last_event="2026-12-06T11:58:00.000000Z",
    )
    _ingest_run(conn, at="2026-12-06T11:30:00.000000Z", malformed=7)
    event_id = _event(conn, at="2026-12-06T11:31:00.000000Z")
    conn.execute(
        "INSERT INTO suppressions (event_id, rule_id, matched_kind, matched_key, reason, "
        "suppressed_at, run_id) VALUES (?, 'r', 'source_ip', '10.0.0.1', 'allow-listed', ?, 1)",
        (event_id, "2026-12-06T11:31:00.000000Z"),
    )
    text = period.build(conn, tier="summary", window="24h", now=NOW).render()
    assert "7 log line(s) in this window were rejected as malformed" in text
    assert "1 alert(s) in this window were suppressed" in text


def test_an_empty_window_never_reads_as_an_all_clear() -> None:
    """§28 and `check_language`: an absence is never safety. The renderer already refuses the
    forbidden phrasings; this proves a genuinely empty window does not trip them, so the guard
    cannot be satisfied by simply never producing an empty report."""
    conn, _ = _lab()
    _ingest_state(
        conn, first_run="2026-11-01T00:00:00.000000Z",
        last_run="2026-12-06T11:59:00.000000Z", last_event="2026-12-06T11:58:00.000000Z",
    )
    _ingest_run(conn, at="2026-12-06T11:30:00.000000Z")
    for tier in TIERS:
        text = period.build(conn, tier=tier, window="24h", now=NOW).render()
        assert check_language(text) == [], f"{tier} tier used forbidden language"
        assert "not a conclusion" in text or "not a finding" in text or "still apply" in text


# --- a case is "in the window" when it was ACTIVE in it ----------------------------------------


def test_a_long_running_case_attacked_again_inside_the_window_is_included() -> None:
    """Filtering on opened_at alone would hide exactly the long-running intrusion a reader most
    needs to see: a case opened last week and hit again ten minutes ago."""
    conn, builder = _lab()
    _ingest_state(
        conn, first_run="2026-11-01T00:00:00.000000Z",
        last_run="2026-12-06T11:59:00.000000Z", last_event="2026-12-06T11:58:00.000000Z",
    )
    _ingest_run(conn, at="2026-12-06T11:50:00.000000Z")
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) VALUES "
        "(901, '10.0.0.9', 'staging', '2026-11-20T00:00:00.000000Z', "
        "'2026-12-06T11:50:00.000000Z', 'needs_human', 'observed', 'High', 3, 12)"
    )
    # ...and one that was active only long ago, which must NOT appear.
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) VALUES "
        "(902, '10.0.0.8', 'staging', '2026-11-20T00:00:00.000000Z', "
        "'2026-11-20T01:00:00.000000Z', 'needs_human', 'observed', 'High', 3, 4)"
    )
    conn.commit()

    window = period.collect(conn, window="1h", now=NOW)
    ids = {c["case_id"] for c in window.cases}
    assert 901 in ids, "a case attacked inside the window must be included"
    assert 902 not in ids, "a case dormant since November must not be"


def test_the_detail_cap_is_declared_rather_than_truncating_silently() -> None:
    conn, _ = _lab()
    _ingest_state(
        conn, first_run="2026-11-01T00:00:00.000000Z",
        last_run="2026-12-06T11:59:00.000000Z", last_event="2026-12-06T11:58:00.000000Z",
    )
    _ingest_run(conn, at="2026-12-06T11:50:00.000000Z")
    for n in range(period.MAX_CASES_DETAILED + 4):
        conn.execute(
            "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, "
            "status, evidence_state, severity, priority, alert_count) VALUES "
            f"({1000 + n}, '10.0.0.{n % 250}', 'staging', '2026-12-06T11:40:00.000000Z', "
            "'2026-12-06T11:45:00.000000Z', 'needs_human', 'observed', 'High', 3, 2)"
        )
    conn.commit()
    text = period.build(conn, tier="engineer", window="1h", now=NOW).render()
    assert "4 further case(s)" in text
    assert f"capped at {period.MAX_CASES_DETAILED}" in text


def test_a_period_report_always_declares_what_it_does_not_cover() -> None:
    """Inherited from the renderer, but pinned here: a period report that forgot its gaps would
    raise at render time in production, and this is cheaper than finding out there."""
    conn, _ = _busy_lab()
    for tier in TIERS:
        report = period.build(conn, tier=tier, window="24h", now=NOW)
        assert report.not_covered, f"{tier} produced no 'Not covered' content"
        report.not_covered = []
        with pytest.raises(ReportRefused, match="does NOT cover"):
            report.render()
