"""The three report tiers, timelines, scoping and the postmortem (§24 P3, §6.1)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import SCHEMA as DETECTION_SCHEMA
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.reporting.incident import (
    BUILDERS,
    engineer_report,
    ingest_lag,
    postmortem,
    remediation_report,
    scope,
    summary_report,
    timeline,
    write_all,
)
from security_agent.core import store
from security_agent.core.reporting.tiers import (
    TIERS,
    Citation,
    Claim,
    Report,
    ReportRefused,
    Section,
    check_language,
    remediation_sections,
    severity_table,
)

pytestmark = pytest.mark.unit

_n = [20000]


def _lab():
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DETECTION_SCHEMA, name="soc_detection", version=1)
    builder = CaseBuilder(conn)
    builder.ensure_schema()
    return conn, builder


def _event(conn, *, at: str, path: str = "/", query: str | None = None, status: int = 200,
           ip: str = "172.18.0.1", ingest_at: str | None = None) -> int:
    _n[0] += 1
    raw = json.dumps({"p": path, "q": query})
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
                "url.path": path,
                "url.query": query,
                "http.response.status_code": status,
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{_n[0]}".encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": _n[0],
                "ingest.time": ingest_at or at,
            }
        )
    )
    return conn.execute(
        "SELECT id FROM events WHERE request_id = ?", (f"rid-{_n[0]}",)
    ).fetchone()["id"]


def _alert(conn, event_id: int, *, title: str, severity: str = "High",
           at: str = "2026-12-02T12:00:00.000000Z", ip: str = "172.18.0.1") -> None:
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, detected_at, run_id) "
        "VALUES (?, ?, ?, ?, ?, 'v1', 'x', ?, 'sigma', ?, 1)",
        (event_id, f"rid-{event_id}", ip, f"rule-{title[:12]}", title, severity, at),
    )


def _case_with(conn, builder, alerts: list[tuple[str, str]]):
    """alerts: (rule_title, severity)."""
    for index, (title, severity) in enumerate(alerts):
        event_id = _event(conn, at=f"2026-12-02T12:0{index}:00.000000Z", query="q=x")
        _alert(conn, event_id, title=title, severity=severity)
    with store.transaction(conn):
        builder.build(now="2026-12-02T12:30:00.000000Z")
    return conn.execute("SELECT case_id FROM cases ORDER BY case_id LIMIT 1").fetchone()["case_id"]


# --- the tier contract --------------------------------------------------------------------------


def test_the_tiers_match_the_pentest_conventions() -> None:
    """Read off `reporting.py`, so the two merge at Combine rather than colliding."""
    assert TIERS == ("engineer", "summary", "remediation")
    assert set(BUILDERS) == set(TIERS)


def test_a_report_must_say_what_it_does_not_cover() -> None:
    """Every honest finding in this project came from noticing a gap, and a report listing only
    what was found reads as though nothing else exists."""
    report = Report(tier="summary", title="t", generated_at="now", scope="s")
    report.sections.append(Section(title="x", claims=[Claim("something", is_absence=True)]))
    with pytest.raises(ReportRefused, match="does NOT cover"):
        report.render()

    report.not_covered = ["the parts of the network with no logging"]
    assert "Not covered" in report.render()


def test_a_claim_with_no_citation_is_refused() -> None:
    report = Report(
        tier="engineer", title="t", generated_at="now", scope="s", not_covered=["x"]
    )
    report.sections.append(Section(title="x", claims=[Claim("the attacker got in")]))
    with pytest.raises(ReportRefused, match="cite nothing"):
        report.render()


def test_a_claim_about_an_absence_needs_no_citation_but_carries_a_caveat() -> None:
    report = Report(
        tier="engineer", title="t", generated_at="now", scope="s", not_covered=["x"]
    )
    report.sections.append(
        Section(title="x", claims=[Claim("No successful login was logged", is_absence=True)])
    )
    text = report.render()
    assert "not about what happened" in text


def test_a_cited_claim_renders_its_citation() -> None:
    claim = Claim("a payload was sent", citations=(Citation("event", "1447"),))
    assert "[event-1447]" in claim.render()


@pytest.mark.parametrize(
    "phrase",
    [
        "The environment is secure.",
        "No threats were found.",
        "All clear for this window.",
        "Nothing malicious occurred.",
        "The application is fully protected.",
        "This endpoint looks safe.",
    ],
)
def test_a_report_claiming_safety_from_an_absence_is_refused(phrase: str) -> None:
    """The lie a report is most likely to tell. Checked against the rendered text, not the
    author's intent."""
    report = Report(
        tier="summary", title="t", generated_at="now", scope="s", not_covered=["x"]
    )
    report.sections.append(Section(title="x", body=[phrase]))
    with pytest.raises(ReportRefused, match="absence means safety"):
        report.render()


def test_the_language_check_finds_each_phrase() -> None:
    assert check_language("the system is secure")
    assert check_language("no attacks detected")
    assert check_language("a normal report with counts and citations") == []


def test_an_empty_severity_table_is_a_count_not_a_conclusion() -> None:
    assert "not a conclusion" in " ".join(severity_table({}))


def test_an_empty_fix_bucket_is_printed_not_omitted() -> None:
    """A bucket silently omitted reads as though it had been considered and found clear."""
    sections = remediation_sections({"fix_now": [], "fix_next": ["a thing"], "fix_later": []})
    assert len(sections) == 3
    rendered = "\n".join(line for s in sections for line in s.render())
    assert rendered.count("Nothing in this tier.") == 2


# --- timeline and scope -------------------------------------------------------------------------


def test_the_timeline_includes_requests_that_did_not_alert() -> None:
    """The first request an attacker sends is almost never the one that alerts, and a timeline
    that starts at the alert starts in the middle."""
    conn, builder = _lab()
    quiet = _event(conn, at="2026-12-02T11:00:00.000000Z", path="/")
    loud_event = _event(conn, at="2026-12-02T11:05:00.000000Z", path="/search", query="q=x")
    _alert(conn, loud_event, title="SQL injection strings in the URI")
    with store.transaction(conn):
        builder.build(now="2026-12-02T11:30:00.000000Z")
    case_id = conn.execute("SELECT case_id FROM cases LIMIT 1").fetchone()["case_id"]

    entries = timeline(conn, case_id)
    assert [e.event_id for e in entries] == [quiet, loud_event]
    assert [e.alerting for e in entries] == [False, True]
    assert entries[0].citation.render() == f"event-{quiet}"


def test_the_timeline_is_in_event_order_not_ingest_order() -> None:
    """An attack is fast and ingest can lag, so an ingest-time timeline would show the attacker's
    steps in the order we happened to read them."""
    conn, builder = _lab()
    # Happened first, read second.
    early = _event(conn, at="2026-12-02T11:00:00.000000Z",
                   ingest_at="2026-12-02T11:20:00.000000Z")
    late = _event(conn, at="2026-12-02T11:10:00.000000Z",
                  ingest_at="2026-12-02T11:11:00.000000Z")
    _alert(conn, late, title="SQL injection strings in the URI")
    with store.transaction(conn):
        builder.build(now="2026-12-02T11:30:00.000000Z")
    case_id = conn.execute("SELECT case_id FROM cases LIMIT 1").fetchone()["case_id"]

    assert [e.event_id for e in timeline(conn, case_id)] == [early, late]


def test_the_ingest_lag_is_reported() -> None:
    conn, builder = _lab()
    event_id = _event(conn, at="2026-12-02T11:00:00.000000Z",
                      ingest_at="2026-12-02T11:00:30.000000Z")
    _alert(conn, event_id, title="SQL injection strings in the URI")
    with store.transaction(conn):
        builder.build(now="2026-12-02T11:30:00.000000Z")
    case_id = conn.execute("SELECT case_id FROM cases LIMIT 1").fetchone()["case_id"]
    assert "30s" in ingest_lag(conn, case_id)


def test_scope_counts_the_quiet_requests_separately() -> None:
    """"What else did they touch" is a different question from "what alerted"."""
    conn, builder = _lab()
    for i in range(5):
        _event(conn, at=f"2026-12-02T11:0{i}:00.000000Z", path=f"/page{i}")
    loud = _event(conn, at="2026-12-02T11:06:00.000000Z", path="/search", query="q=x")
    _alert(conn, loud, title="SQL injection strings in the URI")
    with store.transaction(conn):
        builder.build(now="2026-12-02T11:30:00.000000Z")
    case_id = conn.execute("SELECT case_id FROM cases LIMIT 1").fetchone()["case_id"]

    found = scope(conn, case_id)
    assert found.total_requests == 6
    assert found.alerting_requests == 1
    assert found.quiet_requests == 5
    assert found.distinct_paths == 6


# --- the reports on a real case -----------------------------------------------------------------


def test_all_three_tiers_render(tmp_path: Path) -> None:
    conn, builder = _lab()
    case_id = _case_with(
        conn,
        builder,
        [
            ("Honeytoken touched", "Critical"),
            ("SQL injection strings in the URI", "High"),
            ("Known scanner or exploitation tool user agent", "Medium"),
        ],
    )
    for tier, build in BUILDERS.items():
        text = build(conn, case_id).render()
        assert text.startswith("# ")
        assert "Not covered" in text
        assert "Recommend-only" in text


def test_every_report_says_nothing_was_carried_out() -> None:
    conn, builder = _lab()
    case_id = _case_with(conn, builder, [("SQL injection strings in the URI", "High")])
    for _tier, build in BUILDERS.items():
        assert "Recommend-only" in build(conn, case_id).render()


def test_the_remediation_report_deduplicates_by_proposal_not_by_rule() -> None:
    """Five CRS SQL-injection rules are five detections and ONE thing to do about them. A list
    that repeats the same sentence five times gets skimmed."""
    conn, builder = _lab()
    case_id = _case_with(
        conn,
        builder,
        [
            ("CRS 942100: SQL injection", "High"),
            ("CRS 942190: SQL injection", "High"),
            ("CRS 942360: SQL injection", "High"),
        ],
    )
    text = remediation_report(conn, case_id).render()
    assert text.count("propose a verification task") == 1


def test_a_summary_rule_proposes_nothing() -> None:
    """CRS 949110 is a summary of the rules already listed; proposing an application change for
    it would add an item that duplicates several others and names nothing."""
    conn, builder = _lab()
    case_id = _case_with(
        conn,
        builder,
        [
            ("CRS 942100: SQL injection", "High"),
            ("CRS 949110: inbound anomaly score exceeded", "High"),
        ],
    )
    text = remediation_report(conn, case_id).render()
    assert "949110" not in text


def test_the_crs_family_wording_is_understood() -> None:
    """A CRS alert's title says "local file inclusion", not "traversal". Without the mapping,
    thirteen CRS rules each produced a generic "review the detection X" line.

    Since 2026-12-10 the case key includes the technique, so an LFI alert and an RCE alert from the
    same address are SEPARATE cases (path-traversal vs command-injection). This renders every case
    and checks that each family's wording is produced across them."""
    conn, builder = _lab()
    _case_with(conn, builder, [("CRS 930100: local file inclusion", "High")])
    _case_with(conn, builder, [("CRS 932160: remote command execution", "Critical")])
    blob = "\n".join(
        remediation_report(conn, row["case_id"]).render()
        for row in conn.execute("SELECT case_id FROM cases ORDER BY case_id").fetchall()
    )
    assert "allow-list, not a path join" in blob
    assert "reaches a shell" in blob
    assert "decide whether it needs an application change" not in blob


def test_the_summary_explains_what_needs_human_means() -> None:
    conn, builder = _lab()
    case_id = _case_with(conn, builder, [("SQL injection strings in the URI", "High")])
    text = summary_report(conn, case_id).render()
    assert "Evidence state" in text
    # With no ledger table at all, the report must still render and say so plainly.
    assert "none recorded" in text


def test_a_report_survives_a_missing_ledger_table() -> None:
    """A report that cannot be produced because a table is absent is the least useful possible
    outcome. The absence is already covered under "Not covered"."""
    conn, builder = _lab()
    case_id = _case_with(conn, builder, [("SQL injection strings in the URI", "High")])
    for _tier, build in BUILDERS.items():
        assert build(conn, case_id).render().startswith("# ")


# --- the postmortem -----------------------------------------------------------------------------


def test_the_postmortem_fills_the_facts_and_leaves_the_judgements() -> None:
    """A postmortem the agent wrote by itself would be a summary pretending to be a reflection."""
    conn, builder = _lab()
    case_id = _case_with(conn, builder, [("Honeytoken touched", "Critical")])
    text = postmortem(conn, case_id).render()

    assert "What happened (facts, from the database)" in text
    assert "Detection lag" in text
    # The judgement sections are present and unanswered.
    assert text.count("_(for a person to answer)_") >= 4
    assert "What were we lucky about?" in text
    assert "deliberately unanswered" in text


def test_write_all_produces_four_files(tmp_path: Path) -> None:
    conn, builder = _lab()
    case_id = _case_with(conn, builder, [("SQL injection strings in the URI", "High")])
    paths = write_all(conn, case_id, tmp_path)
    assert len(paths) == 4
    names = sorted(Path(p).name for p in paths)
    assert names == [
        f"case-{case_id}-engineer.md",
        f"case-{case_id}-postmortem.md",
        f"case-{case_id}-remediation.md",
        f"case-{case_id}-summary.md",
    ]
    for path in paths:
        assert Path(path).read_text(encoding="utf-8").startswith("# ")


def test_a_case_with_no_alerts_reports_that_as_an_absence() -> None:
    conn, builder = _lab()
    _event(conn, at="2026-12-02T11:00:00.000000Z")
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) VALUES "
        "(99, '172.18.0.1', 'staging', '2026-12-02T11:00:00.000000Z', "
        "'2026-12-02T11:00:00.000000Z', 'new', 'observed', 'Low', 3, 0)"
    )
    text = engineer_report(conn, 99).render()
    assert "holds no alerts" in text
    assert "not about what happened" in text
