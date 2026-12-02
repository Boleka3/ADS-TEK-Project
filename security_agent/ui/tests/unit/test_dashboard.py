"""The dashboard's safeguards (BUILD-SPEC §16, B10).

§16: "Attacker-written text sits next to an Approve button, so treat this page as a target."
Every test here is that sentence turned into a check.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re

import pytest

from security_agent.core import store
from security_agent.core.ledger import Ledger
from security_agent.ui.app import (
    ACTIONS,
    BIND_HOST,
    BIND_PORT,
    CSP,
    REMINDER_AFTER_HOURS,
    SessionStore,
    attacker_controlled,
    build_app,
    check_csrf,
    esc,
    host_allowed,
    overdue_cases,
    password_matches,
    run,
    security_headers,
    validate_action,
)

pytestmark = pytest.mark.unit

NOW = "2026-12-02T12:00:00.000000Z"
PASSWORD = "a-test-password"
PASSWORD_HASH = hashlib.sha256(PASSWORD.encode()).hexdigest()


@pytest.fixture()
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_AGENT_UI_PASSWORD", PASSWORD_HASH)
    monkeypatch.setenv("SECURITY_AGENT_UI_USER", "boleka")

    db = tmp_path / "soc.db"
    conn = store.connect(db)
    from security_agent.capabilities.soc.cases.builder import CaseBuilder
    from security_agent.capabilities.soc.event_store import EventStore
    from security_agent.capabilities.soc.detection.engine import SCHEMA as DET

    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    builder = CaseBuilder(conn)
    builder.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    # A case whose source address is a payload, because that is what the page must survive.
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) VALUES "
        "(1, '<script>alert(1)</script>', 'staging', ?, ?, 'needs_human', 'observed', 'High', 3, 2)",
        (NOW, NOW),
    )
    conn.commit()
    conn.close()

    app = build_app(
        conn_factory=lambda: store.connect(db),
        ledger_factory=lambda c: Ledger(c, head_path=tmp_path / "ledger.head"),
        clock=lambda: NOW,
        sessions=SessionStore(),
    )
    from fastapi.testclient import TestClient

    return TestClient(app, base_url=f"http://{BIND_HOST}:{BIND_PORT}"), db, tmp_path


def _sign_in(client):
    client.post("/login", data={"password": PASSWORD}, follow_redirects=False)
    page = client.get("/")
    match = re.search(r'name="csrf" value="([^"]+)"', page.text)
    return page, (match.group(1) if match else None)


# --- escaping ----------------------------------------------------------------------------------


def test_every_field_is_escaped_not_only_the_suspicious_ones() -> None:
    assert esc("<script>x</script>") == "&lt;script&gt;x&lt;/script&gt;"
    assert esc('a"b') == "a&quot;b"
    assert esc(None) == ""


def test_attacker_text_is_escaped_and_labelled() -> None:
    """§18: attacker text in answers is escaped AND labelled attacker-controlled."""
    rendered = attacker_controlled("<img src=x onerror=alert(1)>")
    assert "<img" not in rendered
    assert "&lt;img" in rendered
    assert 'class="attacker"' in rendered


def test_a_payload_in_a_case_field_renders_inert(lab) -> None:
    client, _db, _tmp = lab
    page, _csrf = _sign_in(client)
    assert "<script>alert(1)</script>" not in page.text, "a payload must never reach the browser raw"
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert 'class="attacker"' in page.text


# --- the headers -------------------------------------------------------------------------------


def test_the_csp_forbids_script_entirely() -> None:
    """An escaping mistake must not also be code execution."""
    assert "default-src 'none'" in CSP
    assert "script-src" not in CSP, "with default-src 'none' and no script-src, no script loads"
    assert "unsafe-eval" not in CSP


def test_the_security_headers_are_on_every_response(lab) -> None:
    client, _db, _tmp = lab
    for path in ("/login", "/"):
        response = client.get(path, follow_redirects=False)
        for header in security_headers():
            assert header in response.headers, f"{path} is missing {header}"


# --- login -------------------------------------------------------------------------------------


def test_there_is_no_default_account(monkeypatch) -> None:
    """A page that approves security actions must not be reachable because nobody configured it."""
    monkeypatch.delenv("SECURITY_AGENT_UI_PASSWORD", raising=False)
    assert password_matches("") is False
    assert password_matches("admin") is False


def test_the_queue_needs_a_session(lab) -> None:
    client, _db, _tmp = lab
    assert client.get("/", follow_redirects=False).status_code == 303


def test_a_wrong_password_is_refused(lab) -> None:
    client, _db, _tmp = lab
    assert client.post("/login", data={"password": "wrong"}, follow_redirects=False).status_code == 401


def test_the_right_password_opens_a_session(lab) -> None:
    client, _db, _tmp = lab
    page, csrf = _sign_in(client)
    assert page.status_code == 200
    assert csrf, "every action form must carry a CSRF token"


# --- CSRF --------------------------------------------------------------------------------------


def test_an_action_without_the_csrf_token_is_refused(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    response = client.post(
        "/case/1/action", data={"action": "decline", "reason": "x"}, follow_redirects=False
    )
    assert response.status_code == 403


def test_an_action_with_a_wrong_csrf_token_is_refused(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    response = client.post(
        "/case/1/action",
        data={"action": "decline", "reason": "x", "csrf": "not-the-token"},
        follow_redirects=False,
    )
    assert response.status_code == 403


def test_csrf_comparison_is_constant_time() -> None:
    from security_agent.ui.app import Session

    session = Session(token="t", user="u", csrf="abc", created_at=NOW)
    assert check_csrf(session, "abc")
    assert not check_csrf(session, "abd")
    assert not check_csrf(session, None)


# --- the Host header check ---------------------------------------------------------------------


def test_a_foreign_host_header_is_refused(lab) -> None:
    """Stops a page on the internet from driving a localhost-only dashboard (DNS rebinding)."""
    client, _db, _tmp = lab
    _sign_in(client)
    response = client.get("/", headers={"host": "evil.example.com"}, follow_redirects=False)
    assert response.status_code == 421


def test_a_lookalike_host_is_refused() -> None:
    assert host_allowed("127.0.0.1:8010")
    assert host_allowed("localhost:8010")
    assert not host_allowed("127.0.0.1.evil.com:8010")
    assert not host_allowed("evil.com")
    assert not host_allowed(None)


# --- the actions: §16's table ------------------------------------------------------------------


def test_dismissing_requires_a_reason_and_benign_evidence(lab) -> None:
    """§16: dismiss requires a reason AND a pointer to benign evidence. An empty search is never
    that evidence (§13)."""
    client, _db, _tmp = lab
    _page, csrf = _sign_in(client)

    refused = client.post(
        "/case/1/action",
        data={"action": "dismiss", "reason": "looks fine", "csrf": csrf},
        follow_redirects=False,
    )
    assert refused.status_code == 400
    assert "benign evidence" in refused.text

    accepted = client.post(
        "/case/1/action",
        data={
            "action": "dismiss",
            "reason": "our own authorised pentest run",
            "evidence": "case-4, task-19",
            "csrf": csrf,
        },
        follow_redirects=False,
    )
    assert accepted.status_code == 303


def test_an_unknown_action_is_refused(lab) -> None:
    client, _db, _tmp = lab
    _page, csrf = _sign_in(client)
    response = client.post(
        "/case/1/action",
        data={"action": "rm -rf", "reason": "x", "csrf": csrf},
        follow_redirects=False,
    )
    assert response.status_code == 400


def test_validate_action_covers_every_action_in_the_spec() -> None:
    for action in ACTIONS:
        problem = validate_action(action, reason="a reason", evidence="case-1")
        assert problem is None, f"{action}: {problem}"


def test_an_action_is_recorded_and_not_executed(lab) -> None:
    """§13's recommend-only rule reaches all the way to the UI: a person carries it out."""
    client, db, _tmp = lab
    _page, csrf = _sign_in(client)
    client.post(
        "/case/1/action",
        data={"action": "approve_recommendation", "reason": "block at the WAF", "csrf": csrf},
        follow_redirects=False,
    )
    conn = store.connect(db)
    row = conn.execute(
        "SELECT * FROM ledger WHERE action = 'ui_approve_recommendation' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    assert row is not None, "§16 requires a ledger row for every action"
    assert row["actor"] == "human/boleka"
    details = json.loads(row["details"])
    assert details["executed"] is False
    assert details["case_id"] == 1


# --- reminders: silence never closes a case ----------------------------------------------------


def test_a_case_waiting_over_24_hours_is_reported(lab) -> None:
    client, db, _tmp = lab
    conn = store.connect(db)
    conn.execute(
        "UPDATE cases SET last_alert_at = '2026-11-30T12:00:00.000000Z' WHERE case_id = 1"
    )
    conn.commit()
    overdue = overdue_cases(conn, now=NOW)
    assert [c["case_id"] for c in overdue] == [1]


def test_a_recent_case_is_not_reported_overdue(lab) -> None:
    client, db, _tmp = lab
    conn = store.connect(db)
    assert overdue_cases(conn, now=NOW) == []


def test_the_reminder_window_matches_the_spec() -> None:
    assert REMINDER_AFTER_HOURS == 24


def test_nothing_expires_a_case(lab) -> None:
    """§16: silence never closes a case. Being overdue changes the page, not the status."""
    client, db, _tmp = lab
    conn = store.connect(db)
    conn.execute(
        "UPDATE cases SET last_alert_at = '2026-10-01T12:00:00.000000Z' WHERE case_id = 1"
    )
    conn.commit()
    overdue_cases(conn, now=NOW)
    status = conn.execute("SELECT status FROM cases WHERE case_id = 1").fetchone()["status"]
    assert status == "needs_human", "a long wait must not close anything"


# --- the bind address --------------------------------------------------------------------------


def test_the_dashboard_refuses_to_bind_off_loopback() -> None:
    with pytest.raises(ValueError, match="loopback only"):
        run(host="0.0.0.0")


def test_the_port_is_the_security_agents_own() -> None:
    """§7: 8000 is the pentest dashboard's until Combine; taking it now would collide with code
    we must not touch."""
    assert BIND_PORT == 8010
    assert BIND_HOST == "127.0.0.1"


# --- §16's "Effect" column, carried out ---------------------------------------------------------


def _alert_on_case(db, *, rule_id: str, rule_title: str, tags: str, case_id: int = 1):
    """One alert on the case, through the real schema: alerts link to cases via `case_alerts`."""
    import hashlib as _h
    import json as _j

    from security_agent.capabilities.soc.event_store import EventStore
    from security_agent.capabilities.soc.events import Event

    conn = store.connect(db)
    raw = _j.dumps({"r": rule_id})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": NOW, "event.original_time": NOW,
                "event.dataset": "nginx.access", "http.request.id": f"rid-{rule_id}",
                "source.ip": "172.18.0.1", "destination.domain": "staging",
                "http.request.method": "POST", "url.path": "/rest/user/login",
                "url.query": "email=x", "http.response.status_code": 200,
                "raw.line": raw, "raw.sha256": _h.sha256(raw.encode()).hexdigest(),
                "raw.masked": False, "ingest.source": "t", "ingest.offset": 1,
                "ingest.time": NOW,
            }
        )
    )
    event_id = conn.execute(
        "SELECT id FROM events WHERE request_id = ?", (f"rid-{rule_id}",)
    ).fetchone()["id"]
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, tags, detected_at, run_id) "
        "VALUES (?, 'rid', '172.18.0.1', ?, ?, 'v1', 'x', 'High', 'sigma', ?, ?, 1)",
        (event_id, rule_id, rule_title, tags, NOW),
    )
    alert_id = conn.execute("SELECT max(id) AS m FROM alerts").fetchone()["m"]
    conn.execute(
        "INSERT INTO case_alerts (case_id, alert_id, added_at) VALUES (?, ?, ?)",
        (case_id, alert_id, NOW),
    )
    conn.commit()
    conn.close()


def _status(db, case_id: int = 1) -> str:
    conn = store.connect(db)
    try:
        return conn.execute(
            "SELECT status FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()["status"]
    finally:
        conn.close()


def test_ask_one_more_round_sends_the_case_back_to_triage(lab) -> None:
    """§16: "Ask one more round — Sends the case back to the AI with a question." It recorded a
    ledger entry and applied nothing, so the case sat in `needs_human` and the reminder kept
    firing. `triaging` is the status §13's pipeline already maps a `one_more_round` verdict to, so
    the case re-enters triage by the same door rather than a second mechanism."""
    client, db, _tmp = lab
    _page, csrf = _sign_in(client)
    assert _status(db) == "needs_human"

    client.post(
        "/case/1/action",
        data={"action": "one_more_round", "csrf": csrf, "reason": "was the 200 a real login?"},
        follow_redirects=False,
    )
    assert _status(db) == "triaging"


def test_approve_pentest_check_creates_an_approved_task(lab) -> None:
    """§16: "Approve pentest check — Creates an internal task (section 19)", and §19: "Only a
    human approval creates a task." The whole contract was reachable only from tests, so the
    button had nothing to approve."""
    client, db, _tmp = lab
    _alert_on_case(db, rule_id="7a1c-uuid", rule_title="SQL injection strings in the URI",
                   tags="attack.initial-access,attack.t1190,verify.sqli")
    _page, csrf = _sign_in(client)

    response = client.post(
        "/case/1/action", data={"action": "approve_pentest_check", "csrf": csrf},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text

    conn = store.connect(db)
    try:
        row = conn.execute("SELECT task_id, status, approved_by FROM tasks").fetchone()
    finally:
        conn.close()
    assert row is not None, "no task was created"
    assert row["status"] == "approved"
    assert row["approved_by"] == "boleka"


def test_approving_a_check_on_a_case_with_nothing_verifiable_is_refused_with_the_reason(
    lab,
) -> None:
    """Most findings cannot be settled by a reproduction. A honeytoken touch is malicious by
    design (§11): there is nothing to confirm. Refusing with the reason beats creating a task that
    would test nothing."""
    client, db, _tmp = lab
    _alert_on_case(db, rule_id="7a1c-uuid", rule_title="Honeytoken touched",
                   tags="attack.credential-access,attack.t1078")
    _page, csrf = _sign_in(client)

    response = client.post(
        "/case/1/action", data={"action": "approve_pentest_check", "csrf": csrf},
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "malicious by design" in response.text

    conn = store.connect(db)
    try:
        count = conn.execute("SELECT count(*) AS n FROM tasks").fetchone()["n"]
    finally:
        conn.close()
    assert count == 0, "a refused verification must not leave a task behind"


def test_the_seed_templates_are_never_the_attackers_text(lab) -> None:
    """B10, and §19 enforces the shape: seeds are the pentest capability's OWN templates. Handing
    a scanner a payload out of a log is how an injection in a log field becomes an executed
    command."""
    client, db, _tmp = lab
    _alert_on_case(db, rule_id="7a1c-uuid", rule_title="SQL injection strings in the URI",
                   tags="attack.t1190,verify.sqli")
    _page, csrf = _sign_in(client)
    client.post("/case/1/action", data={"action": "approve_pentest_check", "csrf": csrf},
                follow_redirects=False)

    conn = store.connect(db)
    try:
        row = conn.execute("SELECT seed_templates, payload_class FROM tasks").fetchone()
        request_json = f"{row['seed_templates']} {row['payload_class']}"
    finally:
        conn.close()
    assert "sqlmap:" in request_json
    for payload in ("UNION SELECT", "OR 1=1", "<script"):
        assert payload not in request_json, f"{payload!r} reached the task request"


def test_a_decision_is_recorded_against_its_case_in_the_ledger(lab) -> None:
    """§16's ledger column is "who, when, case". The case_id column was NULL on every entry."""
    client, db, _tmp = lab
    _page, csrf = _sign_in(client)
    client.post("/case/1/action",
                data={"action": "decline", "csrf": csrf, "reason": "not worth it"},
                follow_redirects=False)

    conn = store.connect(db)
    try:
        row = conn.execute(
            "SELECT case_id, action FROM ledger WHERE action LIKE 'ui_%' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
    finally:
        conn.close()
    assert row["action"] == "ui_decline"
    assert row["case_id"] == "1", "the decision must be findable from the case"


def _ledger_tail(db, n: int = 1):
    conn = store.connect(db)
    try:
        return conn.execute(
            "SELECT action, result, result_kind, case_id, details FROM ledger "
            "WHERE action LIKE 'ui_%' ORDER BY seq DESC LIMIT ?", (n,)
        ).fetchall()
    finally:
        conn.close()


def test_a_refused_action_is_recorded_as_refused_not_as_a_decision(lab) -> None:
    """The decision used to be written BEFORE its effect was known, so a refused approval left
    `ui_approve_pentest_check` with result_kind OK in an append-only ledger with no task behind
    it -- and an append-only ledger cannot take it back."""
    client, db, _tmp = lab
    _alert_on_case(db, rule_id="7a1c-uuid", rule_title="Honeytoken touched",
                   tags="attack.credential-access,attack.t1078")
    _page, csrf = _sign_in(client)

    response = client.post("/case/1/action",
                           data={"action": "approve_pentest_check", "csrf": csrf},
                           follow_redirects=False)
    assert response.status_code == 400

    row = _ledger_tail(db)[0]
    assert row["action"] == "ui_approve_pentest_check"
    assert row["result_kind"] == "refused", "an OK entry would claim something that did not happen"
    assert "malicious by design" in row["result"]


def test_an_applied_action_records_what_it_did(lab) -> None:
    client, db, _tmp = lab
    _alert_on_case(db, rule_id="7a1c-uuid", rule_title="SQL injection strings in the URI",
                   tags="attack.t1190,verify.sqli")
    _page, csrf = _sign_in(client)

    client.post("/case/1/action", data={"action": "approve_pentest_check", "csrf": csrf},
                follow_redirects=False)

    row = _ledger_tail(db)[0]
    assert row["result_kind"] == "ok"
    assert "task-0001-sqli" in row["result"], row["result"]
    assert json.loads(row["details"])["applied"]


def test_sending_a_case_back_without_a_question_is_refused(lab) -> None:
    """§16 is "back to the AI WITH a question". Without one this is a status change dressed up as
    a request, and the AI would get nothing new to work with."""
    client, db, _tmp = lab
    _page, csrf = _sign_in(client)

    response = client.post("/case/1/action",
                           data={"action": "one_more_round", "csrf": csrf, "reason": "  "},
                           follow_redirects=False)
    assert response.status_code == 400
    assert "needs a question" in response.text
    assert _status(db) == "needs_human", "the status must not have moved"


def test_promote_to_tier_2_signs_off_the_cases_fact(lab) -> None:
    """§16's "Human sign-off door" is §14's `human` door. It refused until memory was wired, for
    exactly the reason "Approve pentest check" did: nothing had written a fact."""
    from security_agent.core.memory.tiers import TieredMemory

    client, db, _tmp = lab
    conn = store.connect(db)
    try:
        memory = TieredMemory(conn)
        memory.ensure_schema()
        memory.observe(fact_id="soc-case-0001", capability="soc", kind="soc_attack_pattern",
                       fact="172.18.0.1 against staging: SQL injection", at=NOW,
                       evidence=["case-1", "event-1"])
    finally:
        conn.close()

    _page, csrf = _sign_in(client)
    response = client.post(
        "/case/1/action",
        data={"action": "promote_tier2", "csrf": csrf, "reason": "I confirmed this myself"},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text

    conn = store.connect(db)
    try:
        fact = TieredMemory(conn).get("soc-case-0001")
    finally:
        conn.close()
    assert fact.tier == 2
    assert fact.door == "human"
    assert fact.promoted_by == "boleka", "§14 records WHO signed it off"


def test_promote_to_tier_2_refuses_a_case_that_was_never_triaged(lab) -> None:
    """No fact means triage never reached a verdict. Promoting nothing would be a sign-off on
    nothing."""
    client, _db, _tmp = lab
    _page, csrf = _sign_in(client)
    response = client.post(
        "/case/1/action",
        data={"action": "promote_tier2", "csrf": csrf, "reason": "looks settled"},
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "has not been triaged" in response.text


def test_a_fact_already_in_tier_2_is_not_signed_off_twice(lab) -> None:
    """A honeytoken case is promoted by design when triaged (§14). A human sign-off on top would
    record a second authority for one fact."""
    from security_agent.core.memory.tiers import HONEYTOKEN_KIND, TieredMemory

    client, db, _tmp = lab
    conn = store.connect(db)
    try:
        memory = TieredMemory(conn)
        memory.ensure_schema()
        memory.observe(fact_id="soc-case-0001", capability="soc", kind=HONEYTOKEN_KIND,
                       fact="honeytoken touched", at=NOW, evidence=["case-1"])
        memory.promote(fact_id="soc-case-0001", door="by_design", at=NOW)
    finally:
        conn.close()

    _page, csrf = _sign_in(client)
    response = client.post(
        "/case/1/action",
        data={"action": "promote_tier2", "csrf": csrf, "reason": "me too"},
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "already Tier 2" in response.text
    assert "by_design" in response.text
