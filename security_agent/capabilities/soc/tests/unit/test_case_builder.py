"""Case building (BUILD-SPEC §12). Each merging rule is specific, so each gets a test."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.cases.builder import (
    EVIDENCE_STATES,
    FLOOD_CAP,
    STATUSES,
    WINDOW_MINUTES,
    CaseBuilder,
)
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.core import store

pytestmark = pytest.mark.unit

_n = [9000]


def _lab():
    conn = store.connect(":memory:", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    # alerts/case tables, without running detection: these tests are about MERGING, so the alerts
    # are inserted directly and precisely rather than coaxed out of a rule.
    from security_agent.capabilities.soc.detection.engine import SCHEMA as DETECTION_SCHEMA

    store.apply_schema(conn, DETECTION_SCHEMA, name="soc_detection", version=1)
    builder = CaseBuilder(conn)
    builder.ensure_schema()
    return conn, events, builder


def _alert(
    conn,
    events: EventStore,
    *,
    at: str,
    ip: str = "172.18.0.1",
    destination: str = "staging",
    rule_id: str = "rule-sqli",
    title: str = "SQL injection strings in the URI",
    severity: str = "High",
) -> int:
    _n[0] += 1
    raw = json.dumps({"n": _n[0]})
    events.insert(
        Event.model_validate(
            {
                "@timestamp": at,
                "event.original_time": at,
                "event.dataset": "nginx.access",
                "http.request.id": f"rid-{_n[0]}",
                "source.ip": ip,
                "destination.domain": destination,
                "url.path": "/search",
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(raw.encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": _n[0],
                "ingest.time": at,
            }
        )
    )
    event_id = conn.execute(
        "SELECT id FROM events WHERE request_id = ?", (f"rid-{_n[0]}",)
    ).fetchone()["id"]
    cursor = conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, "
        "rule_version, rule_sha256, severity, source, detected_at, run_id) "
        "VALUES (?, ?, ?, ?, ?, 'v1', 'x', ?, 'sigma', ?, 1)",
        (event_id, f"rid-{_n[0]}", ip, rule_id, title, severity, at),
    )
    return int(cursor.lastrowid)


def _build(conn, builder, now: str):
    with store.transaction(conn):
        return builder.build(now=now)


# --- the correlation key and the window --------------------------------------------------------


def test_alerts_sharing_the_key_inside_the_window_join_one_case() -> None:
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z")
    _alert(conn, events, at="2026-12-02T12:10:00.000000Z")
    result = _build(conn, builder, "2026-12-02T12:11:00.000000Z")
    assert len(result.opened) == 1
    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 1


def test_a_different_source_ip_is_a_different_case() -> None:
    """§12's key is source.ip + destination.domain. On staging this is what keeps the pentest
    traffic and the benign generator from merging into one case (B8)."""
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z", ip="172.18.0.1")
    _alert(conn, events, at="2026-12-02T12:01:00.000000Z", ip="172.18.0.3")
    _build(conn, builder, "2026-12-02T12:02:00.000000Z")
    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 2


def test_a_different_destination_is_a_different_case() -> None:
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z", destination="site-a")
    _alert(conn, events, at="2026-12-02T12:01:00.000000Z", destination="site-b")
    _build(conn, builder, "2026-12-02T12:02:00.000000Z")
    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 2


def test_a_different_technique_is_a_different_case() -> None:
    """Boleka's §12 amendment (2026-12-10): the key includes the technique, so SQLi and a scanner
    from the same address within the window are SEPARATE cases — not one case holding both. This is
    what stops a whole pentest scan from one IP collapsing into a single 500-alert case."""
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z",
           rule_id="rule-sqli", title="SQL injection strings in the URI")
    _alert(conn, events, at="2026-12-02T12:01:00.000000Z",
           rule_id="rule-scanner", title="Scanner user agent seen")
    _build(conn, builder, "2026-12-02T12:02:00.000000Z")
    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 2
    techniques = {
        r["technique"] for r in conn.execute("SELECT technique FROM cases").fetchall()
    }
    assert techniques == {"sql-injection", "scanner"}


def test_same_technique_from_one_source_still_joins_one_case() -> None:
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z", title="SQL injection strings in the URI")
    _alert(conn, events, at="2026-12-02T12:05:00.000000Z", title="SQL injection boolean tautology")
    _build(conn, builder, "2026-12-02T12:06:00.000000Z")
    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 1


def test_technique_of_maps_titles_and_crs_ids() -> None:
    from security_agent.capabilities.soc.cases.builder import technique_of

    assert technique_of("rule-sqli", "SQL injection in the URI") == "sql-injection"
    assert technique_of("rule-xss", "Reflected XSS in query") == "xss"
    assert technique_of("r", "Path traversal to /etc/passwd") == "path-traversal"
    assert technique_of("r", "Command injection via shell metacharacters") == "command-injection"
    assert technique_of("r", "Honeytoken touched") == "honeytoken"
    assert technique_of("942100", "CRS anomaly") == "sql-injection"   # CRS SQLi range
    assert technique_of("930100", "CRS anomaly") == "path-traversal"  # CRS LFI range
    assert technique_of("", "Something unrecognised") == "other"


def test_a_gap_longer_than_the_window_opens_a_new_case_linked_to_the_quiet_one() -> None:
    """§12: no new alert for 30 minutes and the case goes quiet; a later alert opens a NEW case,
    linked to it. Linking keeps the history visible without pretending one case ran for hours."""
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z")
    _alert(conn, events, at="2026-12-02T12:45:00.000000Z")
    result = _build(conn, builder, "2026-12-02T12:46:00.000000Z")

    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 2
    reasons = [r for _f, _t, r in result.linked]
    assert "quiet_predecessor" in reasons
    quiet = conn.execute("SELECT count(*) FROM cases WHERE quiet = 1").fetchone()[0]
    assert quiet == 1


def test_the_window_matches_the_spec() -> None:
    assert WINDOW_MINUTES == 30


# --- de-duplication ----------------------------------------------------------------------------


def test_building_twice_places_nothing_twice() -> None:
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z")
    first = _build(conn, builder, "2026-12-02T12:01:00.000000Z")
    second = _build(conn, builder, "2026-12-02T12:02:00.000000Z")
    assert first.alerts_placed == 1
    assert second.alerts_placed == 0
    assert conn.execute("SELECT count(*) FROM case_alerts").fetchone()[0] == 1


# --- the flood cap -----------------------------------------------------------------------------


def test_beyond_the_flood_cap_alerts_are_counted_and_summarised_not_dropped() -> None:
    """§12: one attacker spamming 10,000 payloads is ONE case. The excess is counted, so the
    report can say "+N similar" rather than quietly losing them."""
    conn, events, builder = _lab()
    for i in range(FLOOD_CAP + 7):
        _alert(conn, events, at="2026-12-02T12:00:00.000000Z")
    result = _build(conn, builder, "2026-12-02T12:01:00.000000Z")

    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 1
    assert result.alerts_placed == FLOOD_CAP
    assert result.overflowed == 7
    case_id = conn.execute("SELECT case_id FROM cases").fetchone()["case_id"]
    summary = builder.overflow_summary(case_id)
    assert summary and "+7 more" in summary[0]
    row = builder.case(case_id)
    assert row["suppressed_overflow"] == 7


# --- honeytokens -------------------------------------------------------------------------------


def test_a_honeytoken_hit_opens_its_own_high_priority_case() -> None:
    """§12. Folded into a noisy case it would be one line among 500; its own case is the point."""
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z", rule_id="rule-sqli",
           title="SQL injection strings in the URI")
    _alert(conn, events, at="2026-12-02T12:01:00.000000Z", rule_id="rule-honey",
           title="Honeytoken touched", severity="Critical")
    _build(conn, builder, "2026-12-02T12:02:00.000000Z")

    cases = {bool(c["is_honeytoken"]): c for c in builder.open_cases()}
    assert len(cases) == 2, "the honeytoken alert must not join the SQL injection case"
    assert cases[True]["priority"] == 1
    assert cases[True]["severity"] == "Critical"


def test_a_honeytoken_case_links_to_other_cases_from_the_same_address() -> None:
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z", rule_id="rule-sqli",
           title="SQL injection strings in the URI")
    _alert(conn, events, at="2026-12-02T12:01:00.000000Z", rule_id="rule-honey",
           title="Honeytoken touched", severity="Critical")
    result = _build(conn, builder, "2026-12-02T12:02:00.000000Z")
    assert any(reason == "same_source_honeytoken" for _f, _t, reason in result.linked)


# --- kill-chain linking, not merging -----------------------------------------------------------


def test_a_kill_chain_links_cases_without_merging_them() -> None:
    """Each case keeps its own alerts and its own verdict; the link shows the sequence. Merging
    would destroy the per-case evidence that makes a verdict auditable."""
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z", ip="10.0.0.5",
           rule_id="rule-scanner", title="Known scanner or exploitation tool user agent")
    _build(conn, builder, "2026-12-02T12:01:00.000000Z")
    # ...then, long enough later to be its own case, an injection from the same address.
    _alert(conn, events, at="2026-12-02T13:00:00.000000Z", ip="10.0.0.5",
           rule_id="rule-sqli", title="SQL injection strings in the URI")
    result = _build(conn, builder, "2026-12-02T13:01:00.000000Z")

    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 2
    assert any(reason == "kill_chain" for _f, _t, reason in result.linked)
    # Both cases still hold their own alert: linked, not merged.
    for case in conn.execute("SELECT case_id FROM cases").fetchall():
        assert len(builder.alerts_of(case["case_id"])) == 1


# --- status and evidence state are two fields --------------------------------------------------


def test_status_and_evidence_state_are_independent() -> None:
    """§24 P2 asks for them as two fields, and this is why: a case can be CLOSED while its
    evidence is only a LEAD. One field could not say that."""
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z")
    _build(conn, builder, "2026-12-02T12:01:00.000000Z")
    case_id = conn.execute("SELECT case_id FROM cases").fetchone()["case_id"]

    builder.set_status(case_id, "closed", at="2026-12-02T12:05:00.000000Z")
    builder.set_evidence_state(case_id, "lead")
    row = builder.case(case_id)
    assert row["status"] == "closed"
    assert row["evidence_state"] == "lead"


def test_an_unknown_status_or_evidence_state_is_refused() -> None:
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z")
    _build(conn, builder, "2026-12-02T12:01:00.000000Z")
    case_id = conn.execute("SELECT case_id FROM cases").fetchone()["case_id"]
    with pytest.raises(ValueError):
        builder.set_status(case_id, "probably-fine", at="x")
    with pytest.raises(ValueError):
        builder.set_evidence_state(case_id, "pretty-sure")


def test_the_vocabularies_match_the_spec() -> None:
    assert set(EVIDENCE_STATES) == {"observed", "lead", "corroborated", "verified"}
    assert set(STATUSES) == {"new", "triaging", "needs_human", "closed"}
    assert "benign" not in STATUSES and "benign" not in EVIDENCE_STATES


def test_a_case_takes_the_worst_severity_of_its_alerts() -> None:
    conn, events, builder = _lab()
    _alert(conn, events, at="2026-12-02T12:00:00.000000Z", severity="Low")
    _alert(conn, events, at="2026-12-02T12:01:00.000000Z", severity="Critical")
    _alert(conn, events, at="2026-12-02T12:02:00.000000Z", severity="Medium")
    _build(conn, builder, "2026-12-02T12:03:00.000000Z")
    case_id = conn.execute("SELECT case_id FROM cases").fetchone()["case_id"]
    assert builder.case(case_id)["severity"] == "Critical"
