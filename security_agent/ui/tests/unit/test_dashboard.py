"""The dashboard's safeguards (BUILD-SPEC §16, B10).

§16: "Attacker-written text sits next to an Approve button, so treat this page as a target."
Every test here is that sentence turned into a check.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
from typing import Any

import pytest

from security_agent.core import store
from security_agent.core.ledger import Ledger
from security_agent.ui.app import (
    ACTIONS,
    BIND_HOST,
    BIND_PORT,
    CSP,
    QUEUE_REFRESH_SECONDS,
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
        # Never the repository's real `reports/`: the first run of the report route's tests wrote
        # two files into it, which is `ci.sh` contaminating `data/soc.db` in a new place.
        report_dir=tmp_path / "reports",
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


def test_the_csp_allows_only_our_own_self_hosted_script() -> None:
    """The console runs one self-hosted script (2026-12-13), so the CSP allows `script-src 'self'`
    — and NOTHING more: no inline script (so an escaping slip still cannot execute), no remote/CDN
    origin, no eval. That is the whole point of keeping it 'self' rather than relaxing further."""
    assert "default-src 'none'" in CSP
    assert "script-src 'self'" in CSP, "the one self-hosted console script is allowed"
    assert "'unsafe-inline'" not in CSP.split("script-src")[1].split(";")[0], \
        "inline script must stay forbidden — attacker text must never execute"
    assert "unsafe-eval" not in CSP
    assert "http://" not in CSP and "https://" not in CSP, "no remote origin is allowed"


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


# --- the Ask panel, wired to the page (BUILD-SPEC §18) -----------------------------------------
#
# §18's panel logic is tested elsewhere against the real model; these tests are about the ROUTE
# that puts it behind the dashboard -- login, CSRF, escaping, and honest reporting of "could not
# ask". A fake panel stands in for the model so the rails can be asserted without one.

from security_agent.core.harness.ask import Answer, Proposal


class _FakePanel:
    """Records the question it was asked and returns a scripted Answer.

    ``history`` is accepted because the real panel takes it (§18 "a chat panel"; amendment
    2026-12-05) and a fake whose signature has drifted from the real one tests nothing. It is
    recorded rather than ignored, so a test can assert the conversation actually reaches the panel.
    """

    def __init__(self, answer: Answer | list[Answer]) -> None:
        self._answers = list(answer) if isinstance(answer, list) else [answer]
        self.asked: list[str] = []
        self.histories: list[list[Any]] = []

    def ask(self, question: str, history: Any = None) -> Answer:
        import dataclasses

        self.asked.append(question)
        self.histories.append(list(history or []))
        # Several scripted answers let one test drive a multi-turn conversation; one answer is
        # returned for every turn, which is what the single-turn tests expect.
        answer = self._answers[min(len(self.asked) - 1, len(self._answers) - 1)]
        # Stamp the real question on, because the real panel does (`Answer(question=question)`).
        # Without this the fake returns its scripted placeholder and the transcript tests pass or
        # fail on the placeholder rather than on what the route actually did with the input.
        # Copied rather than mutated: one scripted Answer may be returned for several turns.
        return dataclasses.replace(answer, question=question)


def _ask_app(db, tmp_path, panel):
    """Build the app with an Ask-panel factory that yields `panel` (or None for unreachable)."""
    from fastapi.testclient import TestClient

    app = build_app(
        conn_factory=lambda: store.connect(db),
        ledger_factory=lambda c: Ledger(c, head_path=tmp_path / "ledger.head"),
        clock=lambda: NOW,
        sessions=SessionStore(),
        ask_panel_factory=(lambda conn, ledger: panel),
    )
    return TestClient(app, base_url=f"http://{BIND_HOST}:{BIND_PORT}")


def test_ask_requires_login(lab) -> None:
    client, _db, _tmp = lab
    page = client.get("/ask", follow_redirects=False)
    assert page.status_code == 303 and page.headers["location"] == "/login"
    posted = client.post("/ask", data={"question": "anything"}, follow_redirects=False)
    assert posted.status_code == 303 and posted.headers["location"] == "/login"


def test_ask_rejects_a_missing_csrf_token(lab) -> None:
    """The panel is read-only, but the POST still carries the session's CSRF like every other."""
    client, _db, _tmp = lab
    _sign_in(client)
    response = client.post("/ask", data={"question": "How many cases?", "csrf": "wrong"})
    assert response.status_code == 403


def test_ask_is_linked_from_the_review_queue(lab) -> None:
    client, _db, _tmp = lab
    page, _csrf = _sign_in(client)
    assert 'href="/ask"' in page.text, "a person must be able to reach the Ask panel from the queue"


def test_ask_passes_the_question_through_unchanged(lab, tmp_path) -> None:
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(question="q", text="42 cases are waiting.",
                              cited_ids=["1"], resolved_ids=["1"]))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    client.post("/ask", data={"question": "  How many cases are waiting?  ", "csrf": csrf})
    assert panel.asked == ["How many cases are waiting?"], "the route trims but never rewrites"


def test_ask_renders_the_answer_with_its_cited_records(lab, tmp_path) -> None:
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(question="q", text="Two cases are open.",
                              cited_ids=["1", "2"], resolved_ids=["1", "2"],
                              proposals=[Proposal(action="open a pentest check on case 1",
                                                  why="to confirm the SQLi is reproducible")]))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    r = client.post("/ask", data={"question": "What is open?", "csrf": csrf})
    assert r.status_code == 200
    assert "Two cases are open." in r.text
    assert "cited records" in r.text and ">1<" in r.text
    # §13/§18: a suggestion is a recommendation, shown as not executed.
    assert "not executed" in r.text
    assert "open a pentest check on case 1" in r.text


def test_ask_escapes_a_payload_in_the_answer_and_proposal(lab, tmp_path) -> None:
    """The model's output is attacker-influenced (it summarises attacker-written logs), so the
    answer text is escaped exactly like a case field — §16's whole reason for this page."""
    _client, db, _tmp = lab
    xss = "<script>alert(1)</script>"
    panel = _FakePanel(Answer(question="q", text=f"The host sent {xss}",
                              proposals=[Proposal(action=xss, why=xss)]))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    r = client.post("/ask", data={"question": "what happened?", "csrf": csrf})
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text


def test_ask_shows_why_an_answer_was_refused(lab, tmp_path) -> None:
    """§18 rejects an answer that cites a record which does not exist. Showing the reason beats a
    blank — a refusal is the guard working."""
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(question="q", text="",
                              rejected="the answer cited records that do not exist: event_999"))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    r = client.post("/ask", data={"question": "trust me", "csrf": csrf})
    assert "Refused" in r.text
    assert "event_999" in r.text


def test_ask_says_the_model_is_unreachable_rather_than_faking_no_record(lab, tmp_path) -> None:
    """CLAUDE.md: "could not look" is never "looked and found nothing". A None panel means the
    gateway is down, and the page must say so — not render an empty, reassuring answer."""
    _client, db, _tmp = lab
    client = _ask_app(db, tmp_path, None)  # factory returns None -> model unreachable
    _page, csrf = _sign_in(client)
    r = client.post("/ask", data={"question": "How many cases?", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 503
    assert "unreachable" in r.text
    assert "no record" in r.text.lower()  # it explicitly distinguishes itself from one


# --- the Ask panel as a CHAT (§18 "a chat panel"; amendment 2026-12-05) ------------------------
#
# What was wrong: /ask rendered exactly one question and one answer, then a fresh empty form. Every
# turn therefore stood alone -- there was no transcript on screen and no history reaching the
# panel, so a follow-up ("and that address?") could not resolve against anything.


def test_the_transcript_survives_the_next_question(lab, tmp_path) -> None:
    """The point of the change. Two questions, and BOTH are on the page afterwards."""
    _client, db, _tmp = lab
    panel = _FakePanel([
        Answer(question="q1", text="First answer.", cited_ids=["1"], resolved_ids=["1"]),
        Answer(question="q2", text="Second answer.", cited_ids=["2"], resolved_ids=["2"]),
    ])
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    client.post("/ask", data={"question": "How many cases are waiting?", "csrf": csrf})
    page = client.post("/ask", data={"question": "And the alerts?", "csrf": csrf})
    assert "How many cases are waiting?" in page.text
    assert "And the alerts?" in page.text
    assert "First answer." in page.text
    assert "Second answer." in page.text


def test_the_conversation_reaches_the_panel_as_history(lab, tmp_path) -> None:
    """A transcript the person can see but the panel cannot is not a chat: the first turn must be
    handed to the panel when the second is asked, or no follow-up can ever resolve."""
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(question="q", text="An answer.", resolved_ids=["event-1"]))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    client.post("/ask", data={"question": "is 172.18.0.1 in our records?", "csrf": csrf})
    client.post("/ask", data={"question": "and what happened with it?", "csrf": csrf})
    assert panel.histories[0] == [], "the first turn has no history"
    assert len(panel.histories[1]) == 1, "the second turn must be given the first"
    assert panel.histories[1][0].question == "is 172.18.0.1 in our records?"


def test_a_reply_that_searched_nothing_is_labelled_as_such(lab, tmp_path) -> None:
    """A friendly reply with no citations must not look, on screen, like a records answer that
    found nothing worth citing. Those two mean opposite things."""
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(question="hello", text="Noted. Ask me anything.", kind="smalltalk"))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    page = client.post("/ask", data={"question": "hello", "csrf": csrf})
    assert "Not from the records" in page.text
    assert "nothing was searched" in page.text.lower()


def test_a_general_knowledge_reply_says_the_model_wrote_it(lab, tmp_path) -> None:
    """§18 amendment 2. "Nothing was searched" is true of a greeting and of a general-knowledge
    answer, but it undersells the second: it reads as "there was nothing to look up", when what a
    reader needs to know is that an 8B model wrote it from its own training and no part of it was
    checked against anything. The louder label is the thing the amendment trades for."""
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(
        question="what is a honeytoken?",
        text="Bait that nobody legitimate has a reason to touch.",
        kind="general"))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    page = client.post("/ask", data={"question": "what is a honeytoken?", "csrf": csrf})
    assert "Not from the records" in page.text
    assert "general knowledge" in page.text
    assert "written by the model" in page.text
    assert "none of it is verified" in page.text
    assert "cited records" not in page.text, "a general reply cites nothing, so no citation row"


def test_a_rewritten_follow_up_is_shown_not_substituted_silently(lab, tmp_path) -> None:
    """If the agent searched something other than what was typed, that has to be visible --
    otherwise a good answer to the wrong question is indistinguishable from a good answer."""
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(
        question="and that one?", text="An answer.", resolved_ids=["event-1"],
        standalone_question="what happened with 172.18.0.1?"))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    page = client.post("/ask", data={"question": "and that one?", "csrf": csrf})
    assert "and that one?" in page.text, "what the person typed"
    assert "what happened with 172.18.0.1?" in page.text, "what was actually searched"
    assert "read as" in page.text


def test_clearing_the_conversation_needs_csrf_and_clears_only_the_screen(lab, tmp_path) -> None:
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(question="q", text="An answer.", resolved_ids=["1"]))
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    client.post("/ask", data={"question": "How many cases?", "csrf": csrf})
    bad = client.post("/ask/clear", data={"csrf": "wrong"}, follow_redirects=False)
    assert bad.status_code == 403
    assert "An answer." in client.get("/ask").text, "a bad token must not clear anything"
    client.post("/ask/clear", data={"csrf": csrf})
    page = client.get("/ask")
    assert "An answer." not in page.text
    assert "Nothing asked yet" in page.text


def test_the_ask_page_requires_a_login(lab, tmp_path) -> None:
    _client, db, _tmp = lab
    panel = _FakePanel(Answer(question="q", text="An answer."))
    client = _ask_app(db, tmp_path, panel)
    assert client.get("/ask", follow_redirects=False).status_code == 303
    assert client.post("/ask/clear", data={"csrf": "x"},
                       follow_redirects=False).status_code == 303


def test_a_payload_in_the_transcript_stays_inert_on_every_later_turn(lab, tmp_path) -> None:
    """The transcript holds answer text, which quotes stored log content and is therefore
    attacker-controlled (B10). It is re-rendered on every turn, so the escaping has to hold on
    re-render and not only the first time."""
    _client, db, _tmp = lab
    payload = '<img src=x onerror=alert(1)>'
    panel = _FakePanel([
        Answer(question="q1", text=f"The request carried {payload}", resolved_ids=["1"]),
        Answer(question="q2", text="Second answer.", resolved_ids=["2"]),
    ])
    client = _ask_app(db, tmp_path, panel)
    _page, csrf = _sign_in(client)
    client.post("/ask", data={"question": "what did it send?", "csrf": csrf})
    page = client.post("/ask", data={"question": "and then?", "csrf": csrf})
    assert payload not in page.text
    assert "&lt;img" in page.text


# --- the --port flag (2026-12-05) --------------------------------------------------------------
#
# FOUND BY USING IT. Starting a second dashboard with `--port 8019`, to verify the Ask panel
# without touching the one Boleka had running, returned 421 "bad host" for every request --
# including /login. The CLI accepted the flag, printed the port and bound to it; `ALLOWED_HOSTS`
# only ever contained 8010, so the Host header never matched and the whole dashboard was
# unreachable. The flag had never been exercised.


def test_the_host_check_follows_the_port_the_dashboard_bound() -> None:
    from security_agent.ui.app import allowed_hosts_for, host_allowed

    assert host_allowed("127.0.0.1:8019", port=8019)
    assert host_allowed("localhost:8019", port=8019)
    assert not host_allowed("127.0.0.1:8010", port=8019), (
        "a dashboard on 8019 must not answer to another port's address"
    )
    assert "127.0.0.1:8019" in allowed_hosts_for(8019)


def test_only_loopback_names_are_ever_allowed_whatever_the_port() -> None:
    """The protection this check exists for is DNS rebinding: a page on the internet resolving an
    attacker-controlled name to 127.0.0.1 and driving this dashboard through the browser. Making
    the port follow the binding must not widen the NAMES."""
    from security_agent.ui.app import host_allowed

    for port in (8010, 8019, 65000):
        assert not host_allowed(f"evil.example.com:{port}", port=port)
        assert not host_allowed(f"attacker.local:{port}", port=port)
        assert not host_allowed(f"0.0.0.0:{port}", port=port)
        assert not host_allowed(f"192.168.1.5:{port}", port=port)
        assert not host_allowed("", port=port)
        assert not host_allowed(None, port=port)


def test_a_comma_separated_host_header_is_still_judged_on_its_first_value() -> None:
    from security_agent.ui.app import host_allowed

    assert host_allowed("127.0.0.1:8019, evil.example.com", port=8019)
    assert not host_allowed("evil.example.com, 127.0.0.1:8019", port=8019)


def test_the_default_port_behaviour_is_unchanged() -> None:
    from security_agent.ui.app import BIND_PORT, host_allowed

    assert host_allowed(f"127.0.0.1:{BIND_PORT}")
    assert host_allowed("localhost")
    assert not host_allowed("evil.example.com")


def test_the_configured_allow_list_reaches_the_approval_path() -> None:
    """The dashboard is the ONLY production caller that builds a TaskQueue (approving a pentest
    verification), so if it does not pass the configured list, `handoff.allowed_targets` stays
    unread however configurable `tasks.py` is -- which is exactly the state this was found in on
    2026-12-05. This pins the wire, not the mechanism."""
    import inspect

    from security_agent.ui import app as ui

    # build_app accepts it, _apply_effect accepts it, and the call site forwards it.
    assert "allowed_targets" in inspect.signature(ui.build_app).parameters
    assert "allowed_targets" in inspect.signature(ui._apply_effect).parameters

    source = inspect.getsource(ui)
    assert "TaskQueue(conn, allowed_targets=allowed_targets)" in source, (
        "the approval path must pass the configured list, not TaskQueue(conn)"
    )
    assert "allowed_targets=allowed_targets_from(config)" in source, (
        "run() must read handoff.allowed_targets from the real config"
    )


# --- the dark console restyle (2026-12-05): still pure, no remote fetch ------------------------
#
# The page was restyled to match docs/purple-team-console.html. The CSP is `default-src 'none'`,
# which `img-src`, `font-src` and `script-src` all fall back to -- so the look must be inline CSS
# and inline SVG only. A `<script>` would be the XSS §16 forbids; a `<link>`, `@import` or `url(...)`
# would be blocked and silently drop the styling. This pins "no remote asset, no script" across the
# login, review-queue and every Ask-answer state.


#: The console's one allowed script: self-hosted, same-origin, no inline body. Every page may carry
#: exactly this tag and nothing else script-shaped.
SELF_SCRIPT = '<script src="/static/console.js" defer></script>'


def test_rendered_pages_fetch_no_remote_asset_and_run_no_inline_script(lab, tmp_path) -> None:
    client, db, _tmp = lab
    forbidden = ("<link", "@import", "url(", "http://", "https://")

    def clean(where: str, text: str) -> None:
        # The ONE self-hosted console script is allowed; strip it, then nothing script-shaped may
        # remain (no inline <script>, no second/remote src) and no remote asset of any kind.
        stripped = text.replace(SELF_SCRIPT, "")
        assert "<script" not in stripped, f"only the self-hosted console script is allowed in {where}"
        for bad in forbidden:
            assert bad not in stripped, f"{bad!r} must not appear in {where}"

    clean("the login page", client.get("/login").text)  # unauthenticated
    page, _csrf = _sign_in(client)
    clean("the review queue", page.text)  # carries a <script> payload case, escaped

    # Every Ask state in one transcript: a records answer with a citation and a proposal, a
    # general-knowledge reply, and a refused answer -- the three branches of _ask_turn.
    panel = _FakePanel([
        Answer(question="q", text="A records answer.", cited_ids=["1"], resolved_ids=["1"],
               proposals=[Proposal(action="open a pentest check", why="to confirm it reproduces")]),
        Answer(question="q", text="A general reply.", kind="general"),
        Answer(question="q", text="", rejected="the answer cited a record that does not exist"),
    ])
    ask = _ask_app(db, tmp_path, panel)
    _p, csrf = _sign_in(ask)
    for question in ("what is open?", "what is a honeytoken?", "trust me"):
        ask.post("/ask", data={"question": question, "csrf": csrf})
    clean("the Ask transcript", ask.get("/ask").text)


def test_the_review_queue_auto_refreshes_but_login_and_ask_do_not(lab) -> None:
    """The live-monitor queue updates in place: console.js re-fetches and swaps the #queue-live
    region every QUEUE_REFRESH_SECONDS (no full-page reload, so the filter/sort/scroll survive). The
    hook is a `data-refresh` attribute. Login and the Ask page carry no live region — a refresh
    would wipe a half-typed password or question. (The old `<meta refresh>` is gone.)"""
    client, _db, _tmp = lab
    assert QUEUE_REFRESH_SECONDS > 0

    login = client.get("/login").text
    assert 'id="queue-live"' not in login and 'http-equiv="refresh"' not in login
    page, _csrf = _sign_in(client)
    assert 'id="queue-live"' in page.text, "the queue needs a live region for console.js to refresh"
    assert f'data-refresh="{QUEUE_REFRESH_SECONDS}"' in page.text
    assert 'http-equiv="refresh"' not in page.text, "no meta-refresh; JS updates in place now"
    ask = client.get("/ask").text
    assert 'id="queue-live"' not in ask, "the Ask page must not live-refresh mid-question"


def test_the_review_queue_can_sort_by_recent_activity(lab) -> None:
    """ui.queue_order='recent' puts the most-recently-active case on top (for watching an attack);
    the default 'priority' keeps §16's triage order (honeytokens/Critical first). The value is
    chosen from a fixed map and never interpolated into SQL."""
    import re

    from fastapi.testclient import TestClient

    client, db, tmp = lab
    conn = store.connect(db)
    # case 1 (fixture) is priority 3, last alert at NOW (2026-12-02). Add two more:
    #   case 2 — top priority (1) but the OLDEST last alert
    #   case 3 — low priority (9) but the NEWEST last alert
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) VALUES "
        "(2,'10.0.0.2','staging',?,?, 'needs_human','observed','Critical',1,6),"
        "(3,'10.0.0.3','staging',?,?, 'needs_human','observed','Low',9,300)",
        ("2026-12-01T00:00:00.000000Z", "2026-12-01T00:00:00.000000Z",
         "2026-12-05T23:00:00.000000Z", "2026-12-05T23:00:00.000000Z"),
    )
    conn.commit()
    conn.close()

    def case_order(page_text: str) -> list[int]:
        # each queue row carries data-href="/case/N" (the whole row is clickable in the console)
        return [int(n) for n in re.findall(r'data-href="/case/(\d+)"', page_text)]

    _p, _c = _sign_in(client)  # default app = priority order
    priority_ids = case_order(client.get("/").text)

    recent = TestClient(
        build_app(
            conn_factory=lambda: store.connect(db),
            ledger_factory=lambda c: Ledger(c, head_path=tmp / "ledger.head"),
            clock=lambda: NOW, sessions=SessionStore(), queue_order="recent",
        ),
        base_url=f"http://{BIND_HOST}:{BIND_PORT}",
    )
    _sign_in(recent)
    recent_ids = case_order(recent.get("/").text)

    assert priority_ids.index(2) < priority_ids.index(3), "priority: case 2 (priority 1) before 3"
    assert recent_ids.index(3) < recent_ids.index(2), "recent: case 3 (newest alert) before 2"


def test_an_unknown_queue_order_falls_back_to_the_default_and_never_reaches_sql(lab) -> None:
    """A bad config value must not break the page or inject SQL: it falls back to the triage order."""
    from fastapi.testclient import TestClient

    client, db, tmp = lab
    app = build_app(
        conn_factory=lambda: store.connect(db),
        ledger_factory=lambda c: Ledger(c, head_path=tmp / "ledger.head"),
        clock=lambda: NOW, sessions=SessionStore(),
        queue_order="'; DROP TABLE cases; --",
    )
    bad = TestClient(app, base_url=f"http://{BIND_HOST}:{BIND_PORT}")
    _sign_in(bad)
    assert bad.get("/").status_code == 200
    # the table is intact
    conn = store.connect(db)
    try:
        assert conn.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] >= 1
    finally:
        conn.close()


def test_the_case_page_shows_times_in_the_configured_timezone(lab) -> None:
    """Storage/correlation always use UTC (ingest §9); the dashboard displays `ui.timezone`
    (default UTC) so an operator reads a real wall-clock time, not a raw UTC ISO string. The queue
    now shows relative age; the absolute wall-clock times live on the case page, so that is where
    this is pinned."""
    from fastapi.testclient import TestClient

    client, db, tmp = lab
    # default app (no display_timezone passed) renders the fixture case's timestamps as plain UTC.
    _p, _c = _sign_in(client)
    utc_page = client.get("/case/1").text
    assert "2026-12-02 12:00:00 UTC" in utc_page
    assert "2026-12-02T12:00:00.000000Z" not in utc_page  # raw ISO string is gone, not just appended

    cairo = TestClient(
        build_app(
            conn_factory=lambda: store.connect(db),
            ledger_factory=lambda c: Ledger(c, head_path=tmp / "ledger.head"),
            clock=lambda: NOW, sessions=SessionStore(), display_timezone="Africa/Cairo",
        ),
        base_url=f"http://{BIND_HOST}:{BIND_PORT}",
    )
    _sign_in(cairo)
    # Africa/Cairo is UTC+2 year-round (no DST since 2023): 12:00 UTC -> 14:00 EET.
    assert "2026-12-02 14:00:00 EET" in cairo.get("/case/1").text


def test_an_unknown_timezone_falls_back_to_utc_instead_of_crashing_the_page(lab) -> None:
    """A typo'd IANA name in config must not take the dashboard down."""
    from fastapi.testclient import TestClient

    client, db, tmp = lab
    app = build_app(
        conn_factory=lambda: store.connect(db),
        ledger_factory=lambda c: Ledger(c, head_path=tmp / "ledger.head"),
        clock=lambda: NOW, sessions=SessionStore(), display_timezone="Not/A_Real_Zone",
    )
    bad = TestClient(app, base_url=f"http://{BIND_HOST}:{BIND_PORT}")
    _sign_in(bad)
    assert bad.get("/").status_code == 200           # queue still renders
    page = bad.get("/case/1")                         # absolute times live on the case page
    assert page.status_code == 200
    assert "2026-12-02 12:00:00 UTC" in page.text


# --- the "Generate a report" button (§24 P3's tiers, over a chosen window) ----------------------


def test_the_report_picker_offers_exactly_the_windows_and_tiers_the_builder_accepts(lab) -> None:
    """ONE list. A page offering a window the builder would refuse is the config-read-by-nothing
    defect wearing a form, and this project has met that defect twice already."""
    from security_agent.capabilities.soc.reporting.period import BUILDERS, WINDOWS

    client, _db, _tmp = lab
    _sign_in(client)
    page = client.get("/report")
    assert page.status_code == 200
    for token in WINDOWS:
        assert f'value="{token}"' in page.text, f"the picker does not offer {token}"
    for tier in BUILDERS:
        assert f'value="{tier}"' in page.text, f"the picker does not offer {tier}"
    # the queue links to it
    assert "/report" in client.get("/").text


def test_the_report_page_needs_a_session(lab) -> None:
    from fastapi.testclient import TestClient

    client, _db, _tmp = lab
    fresh = TestClient(client.app, base_url=f"http://{BIND_HOST}:{BIND_PORT}")
    assert fresh.get("/report", follow_redirects=False).status_code == 303
    assert fresh.post(
        "/report", data={"window": "24h", "tier": "summary"}, follow_redirects=False
    ).status_code == 303


def test_generating_a_report_returns_it_and_says_what_it_does_not_cover(lab) -> None:
    client, _db, _tmp = lab
    _page, csrf = _sign_in(client)
    got = client.post("/report", data={"csrf": csrf, "window": "24h", "tier": "summary"})
    assert got.status_code == 200, got.text[:400]
    assert "SOC period report" in got.text
    assert "Not covered" in got.text
    assert "How current this is" in got.text
    # recommend-only, stated on the artefact itself
    assert "Recommend-only" in got.text


@pytest.mark.parametrize("tier", ["summary", "engineer", "remediation"])
def test_every_tier_can_be_generated_from_the_page(lab, tier: str) -> None:
    client, _db, _tmp = lab
    _page, csrf = _sign_in(client)
    got = client.post("/report", data={"csrf": csrf, "window": "72h", "tier": tier})
    assert got.status_code == 200, got.text[:300]
    assert "Not covered" in got.text


def test_a_window_or_tier_the_builder_does_not_know_is_refused(lab) -> None:
    """Chosen from a fixed table, never passed through: an unknown value must not reach a builder
    or a file path."""
    client, _db, _tmp = lab
    _page, csrf = _sign_in(client)
    for data in (
        {"csrf": csrf, "window": "fortnight", "tier": "summary"},
        {"csrf": csrf, "window": "24h", "tier": "executive"},
        {"csrf": csrf, "window": "../../etc/passwd", "tier": "summary"},
        {"csrf": csrf, "window": "24h", "tier": "../../../tmp/x"},
    ):
        got = client.post("/report", data=data)
        assert got.status_code == 400, f"{data} was not refused"
        assert "Pick one of the offered windows" in got.text


def test_generating_a_report_needs_the_csrf_token(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    got = client.post("/report", data={"csrf": "wrong", "window": "24h", "tier": "summary"})
    assert got.status_code == 403


def test_the_report_page_runs_no_script_and_fetches_nothing_remote(lab) -> None:
    """The report quotes attacker-written log content and sits in the same app as an Approve
    button, which is why it is shown as TEXT and never rendered from Markdown to HTML."""
    client, _db, _tmp = lab
    _page, csrf = _sign_in(client)
    for page in (
        client.get("/report"),
        client.post("/report", data={"csrf": csrf, "window": "24h", "tier": "engineer"}),
    ):
        stripped = page.text.replace(SELF_SCRIPT, "")
        assert "<script" not in stripped, "only the self-hosted console script is allowed"
        assert "<link" not in stripped
        assert "@import" not in stripped
        assert "url(" not in stripped


def test_a_generated_report_is_saved_where_it_was_told_and_nowhere_else(lab, tmp_path) -> None:
    """The saved copy goes to the injected folder. Pinned because the first version of this route
    wrote into the repository's real `reports/` even from the test suite -- the same shape as
    `ci.sh` writing into the live `data/soc.db`, which cost three contaminated cases."""
    client, _db, lab_tmp = lab
    _page, csrf = _sign_in(client)
    got = client.post("/report", data={"csrf": csrf, "window": "24h", "tier": "summary"})
    assert got.status_code == 200

    written = sorted((lab_tmp / "reports").glob("period-24h-summary-*.md"))
    assert len(written) == 1, "the report should be saved once, in the injected folder"
    assert "SOC period report" in written[0].read_text(encoding="utf-8")
    assert str(lab_tmp) in got.text, "the page should say where it saved the copy"


def test_generating_a_report_is_recorded_in_the_ledger(lab) -> None:
    """CLAUDE.md: everything the agent does is written to the ledger. A report that left no trace
    would make "which report did we act on?" unanswerable."""
    client, db, _tmp = lab
    _page, csrf = _sign_in(client)
    client.post("/report", data={"csrf": csrf, "window": "72h", "tier": "remediation"})

    conn = store.connect(db)
    try:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ledger WHERE action = 'ui_period_report'"
            ).fetchall()
        ]
    finally:
        conn.close()
    assert len(rows) == 1
    assert "remediation" in rows[0]["input"]
    assert "72h" in rows[0]["input"]
    assert rows[0]["actor"] == "human/boleka"


# --- the case detail page, the sort toggle, and the report back link ---------------------------


def _seed_case_journey(db) -> None:
    """Give case 1 a linked alert, the event behind it, and a ledger trail."""
    conn = store.connect(db)
    try:
        ev = conn.execute(
            "INSERT INTO events (event_id, timestamp, original_time, dataset, request_id, "
            "source_ip, method, url_path, url_query, decoded, status_code, raw_line, raw_sha256, "
            "raw_masked, ingest_source, ingest_offset, ingest_time, search_text) VALUES "
            "('event-1', ?, ?, 'nginx.access', 'req-1', '203.0.113.9', 'GET', '/search', "
            "'q=1 UNION SELECT NULL', 'q=1 UNION SELECT NULL', 200, '{}', 'h1', 0, 't', 1, ?, "
            "'/search q=1 union select null')",
            (NOW, NOW, NOW),
        )
        event_rowid = int(ev.lastrowid)
        # alerts.event_id references events.id (the rowid), not the text event_id.
        cur = conn.execute(
            "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, "
            "rule_version, rule_sha256, severity, source, tags, detected_at, run_id) VALUES "
            "(?, 'req-1', '203.0.113.9', 'crs:942100', 'SQL Injection', '1', 'rs', "
            "'High', 'crs', '[]', ?, 1)",
            (event_rowid, NOW),
        )
        conn.execute(
            "INSERT INTO case_alerts (case_id, alert_id, added_at) VALUES (1, ?, ?)",
            (int(cur.lastrowid), NOW),
        )
        conn.execute(
            "INSERT INTO ledger (seq, at, case_id, actor, action, input, result, result_kind, "
            "details, prev_hash, hash) VALUES "
            "(900, ?, '1', 'soc/triage', 'verdict', 'case 1', 'needs_human: looks like SQLi', "
            "'rows', '{}', 'p', 'hh900')",
            (NOW,),
        )
        conn.commit()
    finally:
        conn.close()


def test_the_queue_links_each_case_to_its_detail_page(lab) -> None:
    client, _db, _tmp = lab
    page, _csrf = _sign_in(client)
    assert 'href="/case/1"' in page.text, "a case id must link to its detail page"


def test_a_case_detail_page_shows_journey_rules_and_requests(lab) -> None:
    client, db, _tmp = lab
    _seed_case_journey(db)
    _sign_in(client)
    page = client.get("/case/1")
    assert page.status_code == 200
    assert "SQL Injection" in page.text, "the rule that fired is shown"
    assert "needs_human: looks like SQLi" in page.text, "the triage verdict from the ledger is shown"
    assert "/search" in page.text, "the request path behind the alert is shown"
    assert 'href="/"' in page.text, "there is a link back to the queue"


def test_a_payload_in_the_case_detail_renders_inert(lab) -> None:
    client, db, _tmp = lab
    _seed_case_journey(db)
    _sign_in(client)
    page = client.get("/case/1")
    # case 1's source_ip is a script payload; it must be escaped and labelled on the detail page too
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert 'class="attacker"' in page.text


def test_an_unknown_case_is_404(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    assert client.get("/case/99999").status_code == 404


def test_a_non_numeric_case_id_is_rejected(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    assert client.get("/case/abc").status_code == 400


def test_the_case_detail_needs_a_session(lab) -> None:
    client, _db, _tmp = lab
    assert client.get("/case/1", follow_redirects=False).status_code == 303


def test_the_queue_sort_toggle_offers_both_orders(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    page = client.get("/")
    assert "/?order=recent" in page.text or "/?order=priority" in page.text
    # an unknown order falls back rather than reaching SQL
    assert client.get("/?order=; DROP TABLE cases--").status_code == 200


def test_the_report_page_links_back_to_the_queue(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    page = client.get("/report")
    assert 'href="/"' in page.text, "the report page offers a way back to the queue"


# --- timing: attack time vs detection time -----------------------------------------------------


def _seed_case_with_split_times(db) -> None:
    """Case 1 with an event that ARRIVED at 08:00 but was DETECTED at NOW (12:00) — the backlog
    situation. The detail page must show both, not conflate them."""
    attack_time = "2026-12-02T08:00:00.000000Z"  # four hours before NOW/detected_at
    conn = store.connect(db)
    try:
        ev = conn.execute(
            "INSERT INTO events (event_id, timestamp, original_time, dataset, request_id, "
            "source_ip, method, url_path, url_query, decoded, status_code, raw_line, raw_sha256, "
            "raw_masked, ingest_source, ingest_offset, ingest_time, search_text) VALUES "
            "('event-1', ?, ?, 'nginx.access', 'req-1', '203.0.113.9', 'GET', '/admin', "
            "'x=1', 'x=1', 404, '{}', 'h1', 0, 't', 1, ?, '/admin x=1')",
            (attack_time, attack_time, NOW),
        )
        event_rowid = int(ev.lastrowid)
        cur = conn.execute(
            "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, "
            "rule_version, rule_sha256, severity, source, tags, detected_at, run_id) VALUES "
            "(?, 'req-1', '203.0.113.9', 'crs:913100', 'Scanner', '1', 'rs', "
            "'High', 'crs', '[]', ?, 1)",
            (event_rowid, NOW),
        )
        conn.execute(
            "INSERT INTO case_alerts (case_id, alert_id, added_at) VALUES (1, ?, ?)",
            (int(cur.lastrowid), NOW),
        )
        conn.commit()
    finally:
        conn.close()


def test_the_case_detail_shows_the_real_attack_time_not_only_detection_time(lab) -> None:
    client, db, _tmp = lab
    _seed_case_with_split_times(db)
    _sign_in(client)
    page = client.get("/case/1").text
    assert "attack window" in page, "the case shows when the requests actually arrived"
    assert "08:00" in page, "the real attack time (08:00) is rendered, not only the 12:00 detection"
    assert "detected" in page, "the detection-time fields are labelled 'detected', not 'opened'"


# --- live feed ---------------------------------------------------------------------------------


def test_the_queue_links_to_the_live_feed(lab) -> None:
    client, _db, _tmp = lab
    _sign_in(client)
    page = client.get("/").text
    assert 'href="/feed"' in page, "the queue offers a link to the live feed"


def test_the_live_feed_shows_recent_alerts_and_log_lines(lab) -> None:
    client, db, _tmp = lab
    _seed_case_journey(db)  # inserts an event + an alert
    _sign_in(client)
    page = client.get("/feed")
    assert page.status_code == 200
    assert "Latest alerts" in page.text and "Latest log lines" in page.text
    assert "SQL Injection" in page.text, "a raised alert appears in the feed"
    assert "/search" in page.text, "an ingested log line appears in the feed"
    assert "up to 200" in page.text, "the log-lines feed shows up to 200 lines"


def test_the_live_feed_escapes_attacker_text(lab) -> None:
    client, db, _tmp = lab
    conn = store.connect(db)
    try:
        conn.execute(
            "INSERT INTO events (event_id, timestamp, original_time, dataset, request_id, "
            "source_ip, method, url_path, url_query, decoded, status_code, raw_line, raw_sha256, "
            "raw_masked, ingest_source, ingest_offset, ingest_time, search_text) VALUES "
            "('event-x', ?, ?, 'nginx.access', 'req-x', '10.0.0.1', 'GET', "
            "'/<script>alert(1)</script>', '', '', 404, '{}', 'hx', 0, 't', 1, ?, '/x')",
            (NOW, NOW, NOW),
        )
        conn.commit()
    finally:
        conn.close()
    _sign_in(client)
    page = client.get("/feed").text
    assert "<script>alert(1)</script>" not in page, "payload must not render live"
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert 'class="attacker"' in page


def test_the_live_feed_needs_a_session(lab) -> None:
    client, _db, _tmp = lab
    assert client.get("/feed", follow_redirects=False).status_code == 303


# --- the dashboard rework (2026-12-11): status bar, technique/age queue, filters, -----------------
# --- the agent verdict panel, linked cases, and front-and-centre decision buttons. ----------------


def _add_case(db, case_id: int, *, technique: str = "other", severity: str = "High",
              status: str = "needs_human", source_ip: str = "198.51.100.9",
              is_honeytoken: int = 0, alert_count: int = 4) -> None:
    """Insert one open case straight into the store, so a test can set its technique/severity."""
    conn = store.connect(db)
    try:
        conn.execute(
            "INSERT INTO cases (case_id, source_ip, destination, technique, opened_at, "
            "last_alert_at, status, evidence_state, severity, priority, alert_count, "
            "is_honeytoken) VALUES (?, ?, 'staging', ?, ?, ?, ?, 'observed', ?, 3, ?, ?)",
            (case_id, source_ip, technique, NOW, NOW, status, severity, alert_count,
             is_honeytoken),
        )
        conn.commit()
    finally:
        conn.close()


def _add_verdict(db, case_id: int, *, verdict: str = "likely_malicious",
                 reason: str = "sqlmap fingerprint in the query string",
                 evidence_state: str = "corroborated", searches_run: int = 3,
                 searches_empty: int = 1, recommendations=None) -> None:
    """Write a `verdict` ledger row the detail page reads. Inserted directly (dummy hashes): the UI
    only ever SELECTs at/result/details, never re-verifies the chain here."""
    recommendations = recommendations if recommendations is not None else [
        "Keep watching 198.51.100.9", "Confirm the WAF blocked the payload"
    ]
    details = json.dumps({
        "verdict": verdict,
        "evidence_state": evidence_state,
        "searches_run": searches_run,
        "searches_empty": searches_empty,
        "recommended_actions": recommendations,
    })
    conn = store.connect(db)
    try:
        conn.execute(
            "INSERT INTO ledger (at, case_id, actor, action, input, result, result_kind, "
            "details, prev_hash, hash) VALUES (?, ?, 'triage', 'verdict', '{}', ?, 'ok', ?, "
            "'prev', ?)",
            (NOW, str(case_id), f"{verdict}: {reason}", details, f"hash-{case_id}"),
        )
        conn.commit()
    finally:
        conn.close()


def test_the_status_bar_reports_live_counts(lab) -> None:
    """§16 rework: the queue opens with a strip of counts, not just a table."""
    client, db, _tmp = lab  # fixture already holds case 1 (open, High)
    _add_case(db, 2, severity="Critical")
    _add_case(db, 3, is_honeytoken=1)
    page, _ = _sign_in(client)
    assert 'class="statbar"' in page.text
    for label in ("open cases", "Critical open", "honeytokens", "waiting for you",
                  "alerts stored", "ntfy", "last ingest"):
        assert label in page.text, f"status bar is missing the {label!r} tile"


def test_the_queue_has_technique_attack_and_age_columns(lab) -> None:
    client, db, _tmp = lab
    _add_case(db, 2, technique="sql-injection")
    page, _ = _sign_in(client)
    assert "technique · ATT&amp;CK" in page.text
    assert ">age</th>" in page.text
    assert "SQL injection" in page.text, "the technique label must render, not the raw slug"
    assert "T1190" in page.text, "the ATT&CK id must show next to the technique"


def test_the_queue_filters_by_technique(lab) -> None:
    client, db, _tmp = lab
    _add_case(db, 2, technique="sql-injection", source_ip="203.0.113.7")
    _add_case(db, 3, technique="xss", source_ip="203.0.113.8")
    _sign_in(client)
    only_sqli = client.get("/?technique=sql-injection").text
    assert "203.0.113.7" in only_sqli
    assert "203.0.113.8" not in only_sqli, "the XSS case must be filtered out"
    assert "SQL injection" in only_sqli


def test_an_unknown_technique_filter_is_ignored_not_injected(lab) -> None:
    """A bogus ?technique= must neither reach SQL nor hide every case — it just means no filter."""
    client, db, _tmp = lab
    _add_case(db, 2, technique="sql-injection", source_ip="203.0.113.7")
    _sign_in(client)
    page = client.get("/?technique=' OR 1=1 --")
    assert page.status_code == 200
    assert "203.0.113.7" in page.text, "an invalid filter must fall back to showing all cases"


def test_the_filter_bar_only_offers_techniques_with_open_cases(lab) -> None:
    client, db, _tmp = lab  # case 1 is 'other'
    _add_case(db, 2, technique="sql-injection")
    page, _ = _sign_in(client)
    assert "SQL injection (1)" in page.text
    assert "Command injection" not in page.text, "a technique with no open case must not be offered"


def test_the_case_page_shows_the_agent_verdict_and_recommendations(lab) -> None:
    client, db, _tmp = lab
    _add_verdict(db, 1)
    _sign_in(client)
    page = client.get("/case/1").text
    assert "Agent verdict" in page
    assert "likely_malicious" in page
    assert "corroborated" in page
    assert "3 run" in page and "1 returned nothing" in page
    assert "Recommended actions" in page
    assert "Confirm the WAF blocked the payload" in page


def test_a_verdict_reason_is_escaped_and_labelled_attacker_text(lab) -> None:
    """The model's 'why' is ABOUT attacker input, so it must be inert and marked, like §18 answers."""
    client, db, _tmp = lab
    _add_verdict(db, 1, reason="<img src=x onerror=alert(1)> looks crafted")
    _sign_in(client)
    page = client.get("/case/1").text
    assert "<img src=x onerror=alert(1)>" not in page
    assert "&lt;img" in page
    assert 'class="attacker"' in page


def test_an_untriaged_case_says_the_verdict_is_pending(lab) -> None:
    client, _db, _tmp = lab  # fixture case 1 has no verdict row
    _sign_in(client)
    page = client.get("/case/1").text
    assert "Agent verdict" in page
    assert "Not triaged yet" in page


def test_the_case_page_links_related_cases(lab) -> None:
    client, db, _tmp = lab
    _add_case(db, 2, technique="sql-injection")
    conn = store.connect(db)
    try:
        conn.execute(
            "INSERT INTO case_links (from_case, to_case, reason, linked_at) VALUES "
            "(1, 2, 'same_source_honeytoken', ?)",
            (NOW,),
        )
        conn.commit()
    finally:
        conn.close()
    _sign_in(client)
    page = client.get("/case/1").text
    assert 'href="/case/2"' in page, "a linked case must be one click away"


def test_the_case_page_has_a_button_per_decision(lab) -> None:
    """compact=False: each action is its own front-and-centre button, not a dropdown."""
    client, _db, _tmp = lab
    _sign_in(client)
    page = client.get("/case/1").text
    for action in ACTIONS:
        assert f'name="action" value="{action}"' in page, f"{action} needs its own button"
    assert 'class="actions"' in page
    assert "Benign evidence" in page, "dismiss still needs its evidence input (§16)"


# --- the analyst-workflow actions: assign, disposition, note ------------------------------------


def _do_action(client, case_id, action, *, reason="", evidence=""):
    _page, csrf = _sign_in(client)
    return client.post(
        f"/case/{case_id}/action",
        data={"action": action, "csrf": csrf, "reason": reason, "evidence": evidence},
        follow_redirects=False,
    )


def _case_row(db, case_id):
    conn = store.connect(db)
    try:
        conn.row_factory = __import__("sqlite3").Row
        return conn.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
    finally:
        conn.close()


def test_assign_to_me_sets_the_owner_and_stays_on_the_case(lab) -> None:
    client, db, _tmp = lab
    resp = _do_action(client, 1, "assign_me")
    assert resp.status_code == 303 and resp.headers["location"] == "/case/1"
    assert _case_row(db, 1)["assignee"] == "boleka"


def test_unassign_clears_the_owner(lab) -> None:
    client, db, _tmp = lab
    _do_action(client, 1, "assign_me")
    _do_action(client, 1, "unassign")
    assert _case_row(db, 1)["assignee"] is None


def test_close_true_positive_records_status_and_disposition(lab) -> None:
    client, db, _tmp = lab
    resp = _do_action(client, 1, "close_true_positive", reason="confirmed SQLi, WAF bypassed")
    assert resp.status_code == 303 and resp.headers["location"] == "/"
    row = _case_row(db, 1)
    assert row["status"] == "closed" and row["disposition"] == "true_positive"


def test_close_false_positive_records_its_disposition(lab) -> None:
    client, db, _tmp = lab
    _do_action(client, 1, "close_false_positive", reason="rule misfired on a benign query")
    row = _case_row(db, 1)
    assert row["status"] == "closed" and row["disposition"] == "false_positive"


def test_dismiss_now_records_the_benign_disposition(lab) -> None:
    client, db, _tmp = lab
    _do_action(client, 1, "dismiss", reason="authorised scanner", evidence="scan from our IP")
    row = _case_row(db, 1)
    assert row["status"] == "closed" and row["disposition"] == "benign"


def test_a_disposition_close_requires_a_reason(lab) -> None:
    client, _db, _tmp = lab
    resp = _do_action(client, 1, "close_true_positive", reason="")
    assert resp.status_code == 400, "closing with a disposition must state why"


def test_a_note_requires_text_and_is_recorded_in_the_ledger(lab) -> None:
    client, db, tmp = lab
    assert _do_action(client, 1, "add_note", reason="").status_code == 400
    resp = _do_action(client, 1, "add_note", reason="handing off to night shift")
    assert resp.status_code == 303 and resp.headers["location"] == "/case/1"
    conn = store.connect(db)
    try:
        hit = conn.execute(
            "SELECT result FROM ledger WHERE action='ui_add_note' AND case_id='1'"
        ).fetchone()
    finally:
        conn.close()
    assert hit is not None and "night shift" in hit[0]
