"""When the SOC pings the phone, and what the brief counts (BUILD-SPEC §17).

`core/notify.py` was the **fourth** subsystem found complete, tested and with no caller — after
§19's task contract, §14's fact store and §14's recall index. §17 was an entire spec section that
could not fire.

No test here reaches the network. The pinger is injected, so a test cannot pass by accidentally
sending to a real topic, and `NTFY_TOPIC` is unset in the environment anyway (§17: "unset =
notifications off").
"""

from __future__ import annotations

import hashlib
import json

import pytest

from security_agent.capabilities.soc import notifying as N
from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
from security_agent.capabilities.soc.event_store import Event, EventStore
from security_agent.core import store
from security_agent.core.ledger import Ledger, ResultKind
from security_agent.core.notify import PING_REASONS, UnsafeNotification, assert_safe

pytestmark = pytest.mark.unit

NOW = "2026-12-03T12:00:00.000000Z"


def _lab(tmp_path):
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    CaseBuilder(conn).ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "head")
    ledger.ensure_schema()
    return conn, ledger


def _case(**over):
    base = {
        "case_id": 3, "source_ip": "172.18.0.1", "destination": "staging",
        "severity": "High", "evidence_state": "observed", "is_honeytoken": 0,
        "status": "needs_human", "opened_at": NOW,
    }
    base.update(over)
    return base


def _insert_case(conn, case: dict) -> None:
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count, is_honeytoken) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 3, 1, ?)",
        (case["case_id"], case["source_ip"], case["destination"], case["opened_at"],
         case["opened_at"], case["status"], case["evidence_state"], case["severity"],
         case["is_honeytoken"]),
    )
    conn.commit()


class Spy:
    """A pinger that records instead of sending."""

    def __init__(self, sent: bool = True) -> None:
        self.calls: list[dict] = []
        self.sent = sent

    def __call__(self, case_id, *, reason, severity, technique=None, alert_count=None,
                 ledger=None, at=None):
        self.calls.append({"case_id": case_id, "reason": reason, "severity": severity,
                           "technique": technique, "alert_count": alert_count})
        return self.sent


# --- §17's triggers -----------------------------------------------------------------------------


def test_a_honeytoken_case_pings() -> None:
    assert N.reason_for(_case(is_honeytoken=1, severity="Low")) == "honeytoken"


def test_a_honeytoken_wins_over_critical() -> None:
    """The more specific fact. "Critical case opened" for a honeytoken tells a reader less."""
    assert N.reason_for(_case(is_honeytoken=1, severity="Critical")) == "honeytoken"


def test_a_critical_case_pings() -> None:
    assert N.reason_for(_case(severity="Critical")) == "critical"


def test_a_high_case_pings(tmp_path) -> None:
    """Boleka's 2026-12-12 amendment: High-severity cases ping too, not only Critical."""
    assert N.reason_for(_case(severity="High")) == "high"
    assert "high" in N.TRIGGERS


def test_critical_still_wins_over_high() -> None:
    """High is checked AFTER Critical, so a Critical case still reads 'critical', not 'high'."""
    assert N.reason_for(_case(severity="Critical")) == "critical"


def test_a_medium_case_still_does_not_ping() -> None:
    """The floor stays at High: Medium/Low/Info do not ping (unless the evidence says it succeeded)."""
    assert N.reason_for(_case(severity="Medium")) is None
    assert N.reason_for(_case(severity="Low")) is None


def test_the_ping_carries_a_safe_technique_label_and_count(tmp_path) -> None:
    """The enrichment Boleka asked for: a FIXED technique label and the alert count reach the
    pinger, so a ping reads 'SQL injection, N alerts' -- but still no IP/URL/payload (§17)."""
    conn, ledger = _lab(tmp_path)
    case = _case(severity="High", technique="sql-injection", alert_count=12)
    _insert_case(conn, case)
    spy = Spy()
    N.ping_for_case(conn, case=case, verdict=None, ledger=ledger, at=NOW, pinger=spy)
    assert spy.calls[0]["technique"] == "SQL injection"
    assert spy.calls[0]["alert_count"] == 12

    # And the real rendered message carries them while staying safe.
    from security_agent.core.notify import Ping, assert_safe
    text = Ping(reason="high", case_id=3, severity="High",
                technique="SQL injection", alert_count=12).render()
    assert "A High case opened" in text and "SQL injection" in text and "12 alerts" in text
    assert_safe(text)  # must not trip §17's forbidden patterns


def test_every_ping_technique_label_is_safe() -> None:
    """None of the fixed labels may trip a §17 forbidden-pattern (no slashes, paths, payloads)."""
    from security_agent.core.notify import Ping, assert_safe
    for slug in N.PING_TECHNIQUE_LABELS:
        label = N.ping_technique_label(slug)
        assert_safe(Ping(reason="high", case_id=1, severity="High",
                         technique=label, alert_count=3).render())


def test_a_likely_successful_attack_pings() -> None:
    """§17's third trigger: "an attack LIKELY SUCCEEDED (success corroborated or verified)"."""
    for state in ("corroborated", "verified"):
        assert N.reason_for(_case(severity="Medium", evidence_state=state)) == "likely_succeeded"


def test_an_ordinary_case_does_not_ping() -> None:
    """"Ordinary" now means below High: since Boleka's amendment, High and above ping, so an
    ordinary case is Medium or lower with no succeeded-evidence."""
    assert N.reason_for(_case(severity="Medium")) is None


def test_a_dismissed_case_does_not_ping_whatever_its_severity() -> None:
    """§17's pings mean "this needs your attention", and a case the agent closed does not. The
    honeytoken floor (§11) already forbids dismissing a honeytoken case, so this cannot silence
    one."""
    assert N.reason_for(_case(severity="Critical"), verdict="dismiss") is None
    assert N.reason_for(_case(is_honeytoken=1), verdict="dismiss") is None


def test_handoff_reproduced_is_not_a_soc_trigger() -> None:
    """`core/notify` knows the reason and §17 marks it "from Combine on" -- nothing can reproduce
    anything until the pentest capability answers tasks."""
    assert "handoff_reproduced" in PING_REASONS
    assert "handoff_reproduced" not in N.TRIGGERS


# --- §17: one ping per case ----------------------------------------------------------------------


def test_one_ping_per_case(tmp_path) -> None:
    """`notify.ping` sends whatever it is given, so the rule lives in the SOC and is asked of the
    LEDGER -- which survives restarts, where a process-local set would not. Re-triage is normal:
    §16's "ask one more round" sends a case back deliberately."""
    conn, ledger = _lab(tmp_path)
    case = _case(is_honeytoken=1)
    _insert_case(conn, case)
    spy = Spy()

    first = N.ping_for_case(conn, case=case, verdict="needs_human", ledger=ledger, at=NOW,
                            pinger=spy)
    assert first["pinged"] is True
    # The spy does not write the ledger entry, so stand in for what `notify.ping` would.
    ledger.append(actor="core/notify", action="ntfy_ping", input="case 3 (honeytoken)",
                  case="3", result="sent", result_kind=ResultKind.OK, at=NOW)

    second = N.ping_for_case(conn, case=case, verdict="needs_human", ledger=ledger, at=NOW,
                             pinger=spy)
    assert second["pinged"] is False
    assert "already sent" in second["why"]
    assert len(spy.calls) == 1


def test_the_ping_is_keyed_on_the_ledgers_case_column(tmp_path) -> None:
    """MEASURED on the real lab: `notify.ping` left `case_id` NULL, so the once-per-case query
    could never match and a re-triage pinged again."""
    conn, ledger = _lab(tmp_path)
    case = _case(is_honeytoken=1)
    _insert_case(conn, case)
    ledger.append(actor="core/notify", action="ntfy_ping", input="case 3 (honeytoken)",
                  result="sent", result_kind=ResultKind.OK, at=NOW)  # no case=

    assert N.already_pinged(conn, 3) is False, "a NULL case column cannot match, by design"

    ledger.append(actor="core/notify", action="ntfy_ping", input="case 3 (honeytoken)",
                  case="3", result="sent", result_kind=ResultKind.OK, at=NOW)
    assert N.already_pinged(conn, 3) is True


# --- §17 real-time: the ping fires as the case OPENS, not only in model-paced triage ------------


def _alert(conn, events: EventStore, *, at: str, ip: str, rule_id: str, title: str,
           severity: str) -> None:
    """One real alert+event, so `builder.build` opens a real case we can ping (not a hand-inserted
    row). Mirrors the proven helper in test_case_builder."""
    raw = json.dumps({"at": at, "ip": ip})
    rid = hashlib.sha256(raw.encode()).hexdigest()[:16]
    events.insert(Event.model_validate({
        "@timestamp": at, "event.original_time": at, "event.dataset": "nginx.access",
        "http.request.id": rid, "source.ip": ip, "destination.domain": "staging",
        "url.path": "/search", "raw.line": raw,
        "raw.sha256": hashlib.sha256(raw.encode()).hexdigest(), "raw.masked": False,
        "ingest.source": "t", "ingest.offset": 1, "ingest.time": at,
    }))
    event_id = conn.execute("SELECT id FROM events WHERE request_id = ?", (rid,)).fetchone()["id"]
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, detected_at, run_id) "
        "VALUES (?, ?, ?, ?, ?, 'v1', 'x', ?, 'sigma', ?, 1)",
        (event_id, rid, ip, rule_id, title, severity, at),
    )
    conn.commit()


def test_a_critical_case_pings_the_instant_it_opens(tmp_path) -> None:
    """The fix §17 needed: a Critical case used to ping only inside triage (model-paced, 3 cases a
    pass), so under a flood a Critical ping arrived minutes late or never. detect_once now pings as
    the case OPENS. This exercises the REAL builder, so it also proves a freshly opened case already
    carries its Critical severity (open-then-attach) by the time we read it — the gap the advisor
    flagged."""
    conn, ledger = _lab(tmp_path)
    events = EventStore(conn)
    _alert(conn, events, at=NOW, ip="203.0.113.5", rule_id="rule-sqli",
           title="SQL injection strings in the URI", severity="Critical")

    builder = CaseBuilder(conn)
    with store.transaction(conn):
        cases = builder.build(now=NOW)
    assert cases.touched, "the Critical alert must open a case"

    spy = Spy()
    pinged = 0
    for case_id in sorted(cases.touched):
        case = builder.case(case_id)
        assert case["severity"] == "Critical", "severity must be set at open, before any triage"
        if N.ping_for_case(conn, case=case, verdict=None, ledger=ledger, at=NOW,
                           pinger=spy).get("pinged"):
            pinged += 1
            # Stand in for the ledger row `notify.ping` writes (the spy does not touch the ledger).
            ledger.append(actor="core/notify", action="ntfy_ping", input=f"case {case_id}",
                          case=str(case_id), result="sent", result_kind=ResultKind.OK, at=NOW)

    assert pinged == 1, "one Critical case opened → exactly one ping"
    assert spy.calls[0]["reason"] == "critical"

    # A SECOND pass (re-ingest, re-build) must not ping again: the dedup is the ledger.
    with store.transaction(conn):
        builder.build(now=NOW)
    again = 0
    for case_id in sorted(cases.touched):
        if N.ping_for_case(conn, case=builder.case(case_id), verdict=None, ledger=ledger, at=NOW,
                           pinger=spy).get("pinged"):
            again += 1
    assert again == 0, "§17: one ping per case, even across passes"
    assert len(spy.calls) == 1


def test_an_unreadable_ledger_suppresses_the_ping(tmp_path) -> None:
    """A missed ping is a nuisance; a duplicated one at 03:00 trains a person to ignore the
    channel."""
    conn = store.connect(":memory:", journal_mode="memory")
    assert N.already_pinged(conn, 3) is True


def test_notifications_being_off_is_recorded_not_silent(tmp_path) -> None:
    """§17: "unset = notifications off". That must be visible in the result, otherwise "off" is
    indistinguishable from "nothing happened"."""
    conn, ledger = _lab(tmp_path)
    case = _case(severity="Critical")
    _insert_case(conn, case)

    out = N.ping_for_case(conn, case=case, verdict="needs_human", ledger=ledger, at=NOW,
                          pinger=Spy(sent=False))
    assert out["pinged"] is False
    assert out["reason"] == "critical"
    assert "NTFY_TOPIC unset" in out["why"]


# --- §17: never on the phone ---------------------------------------------------------------------


def test_this_module_never_builds_message_text() -> None:
    """§17: "Never on the phone: IPs, URLs, payloads, usernames or log text." This module chooses
    a REASON from a closed set and hands over a case id and severity; `core/notify` renders the
    sentence and runs `assert_safe` over it. A capability that could write its own message text
    could leak, so it cannot."""
    source = (
        __import__("pathlib").Path(N.__file__).read_text()
    )
    assert "notify.send(" not in source, "the SOC must not compose its own notification text"
    for reason in N.TRIGGERS:
        assert reason in PING_REASONS


def test_the_guard_would_catch_a_leak() -> None:
    """If a reason ever rendered a detail, `assert_safe` has to stop it -- otherwise the rule is
    a comment."""
    with pytest.raises(UnsafeNotification):
        assert_safe("A honeytoken was touched by 172.18.0.1")
    assert_safe("A honeytoken was touched. Case 3 (Critical). Details on the dashboard.")


# --- §17's daily brief: counts only --------------------------------------------------------------


def test_the_brief_counts_and_names_nothing(tmp_path) -> None:
    conn, _ledger = _lab(tmp_path)
    _insert_case(conn, _case(case_id=1, severity="Critical"))
    _insert_case(conn, _case(case_id=2, severity="Low", status="new"))

    brief = N.daily_brief(conn, now=NOW)
    text = brief.render()

    assert "2 new cases" in text
    assert "Critical" in text and "Low" in text
    assert "waiting for you" in text
    assert "coverage: no gaps" in text
    assert "AI backlog 1" in text, "only the 'new' case is queued for the AGENT"
    # The rule, checked on the rendered text: no address, path or payload may appear.
    assert "172.18.0.1" not in text
    assert "staging" not in text
    assert_safe(text)


def test_a_late_brief_says_so_and_reports_the_gap(tmp_path) -> None:
    """§17: "If the Mac was asleep, send it on wake, marked late, with the gap reported."""
    conn, _ledger = _lab(tmp_path)
    _insert_case(conn, _case(case_id=1))

    text = N.daily_brief(conn, now=NOW, late=True, gap_hours=19).render()
    assert text.startswith("[late (gap 19h)]")


def test_the_oldest_waiting_case_is_reported_in_hours(tmp_path) -> None:
    conn, _ledger = _lab(tmp_path)
    _insert_case(conn, _case(case_id=1, opened_at="2026-12-02T12:00:00.000000Z"))

    brief = N.daily_brief(conn, now=NOW)
    assert brief.oldest_waiting_hours == 24


def test_an_empty_lab_briefs_zero_rather_than_failing(tmp_path) -> None:
    conn, _ledger = _lab(tmp_path)
    text = N.daily_brief(conn, now=NOW).render()
    assert "0 new cases" in text
    assert_safe(text)


def test_the_brief_uses_the_same_coverage_gap_definition_as_metrics(tmp_path) -> None:
    """One definition, not two. §10's gap is a request seen in one log and not the other, and
    `metrics` already computes it -- a second implementation would drift."""
    conn, _ledger = _lab(tmp_path)
    assert N._coverage_gaps(conn) == 0
    assert "coverage: no gaps" in N.daily_brief(conn, now=NOW).render()
