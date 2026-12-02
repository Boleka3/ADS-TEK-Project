"""The one dashboard (BUILD-SPEC §16, B10). FastAPI on 127.0.0.1:8010 during the build.

§16 is blunt about why this page is dangerous: **attacker-written text sits next to an Approve
button**. Every safeguard below exists because of that sentence, and each is enforced in code
rather than left to the template author:

- **Bound to 127.0.0.1.** Never 0.0.0.0, and :func:`run` refuses any other host.
- **Login required**, a single named local account. Boleka is the sole approver (§16: no backup).
- **Every log field HTML-escaped**, through :func:`esc`. The templates never interpolate a raw
  field, and a test asserts that a payload containing ``<script>`` renders inert.
- **Content-Security-Policy** with no inline script, so an escaping mistake is not also an XSS.
- **CSRF token on every action**, compared in constant time.
- **Host header check**, so a DNS-rebinding page cannot drive a localhost-only dashboard.

And two rules about what the page may do:

- **Nothing is executed.** Every action records a decision; a person carries it out (§13's
  recommend-only rule reaches all the way to the UI).
- **Silence never closes a case** (§16). A case waiting over 24 hours produces a repeating
  reminder; nothing expires it.
"""

from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from html import escape
from typing import Any, Callable
from urllib.parse import parse_qsl

# Imported at MODULE level, not inside build_app: `from __future__ import annotations` turns every
# annotation into a string, and FastAPI resolves them against this module's globals. With `Request`
# imported inside the factory, `async def queue(request: Request)` could not be resolved and
# FastAPI treated `request` as a QUERY PARAMETER -- every page answered 422 "field required".
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse

#: §7: the Security Agent's dashboard port during the build. 8000 is the pentest dashboard's until
#: Combine, and taking it now would collide with code we must not touch.
BIND_HOST = "127.0.0.1"
BIND_PORT = 8010

#: §16: a case waiting longer than this triggers a repeating reminder.
REMINDER_AFTER_HOURS = 24

#: The environment variable holding the dashboard password hash. Secrets come from the
#: environment only (CLAUDE.md); there is no default and no fallback account.
PASSWORD_ENV = "SECURITY_AGENT_UI_PASSWORD"
USER_ENV = "SECURITY_AGENT_UI_USER"

#: No inline script, no remote anything. An escaping bug then cannot become code execution.
CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "form-action 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

#: Hosts the dashboard will answer to. A request with any other Host header is refused, which is
#: what stops a page on the internet from driving this one through the browser (DNS rebinding).
ALLOWED_HOSTS = frozenset(
    {
        f"{BIND_HOST}:{BIND_PORT}",
        f"localhost:{BIND_PORT}",
        BIND_HOST,
        "localhost",
    }
)

#: §16's review-queue actions. Each records a decision and executes nothing.
ACTIONS = (
    "approve_pentest_check",
    "approve_recommendation",
    "decline",
    "dismiss",
    "one_more_round",
    "promote_tier2",
)

#: Actions that §16 says require a reason, and in two cases a pointer to evidence.
ACTIONS_NEEDING_REASON = frozenset({"decline", "dismiss", "promote_tier2"})
ACTIONS_NEEDING_EVIDENCE = frozenset({"dismiss"})


async def read_form(request: "Request") -> dict[str, str]:
    """Parse an `application/x-www-form-urlencoded` body with no extra dependency.

    Neither FastAPI's `Form(...)` helper nor Starlette's `request.form()` can be used: both
    require `python-multipart`, which the spec does not list, and CLAUDE.md says to stop and ask
    before adding a dependency. (I first assumed Starlette parsed urlencoded bodies without it;
    it does not -- `_get_form` asserts on the package regardless of content type.)

    An HTML form posts urlencoded key/value pairs, which `parse_qsl` handles exactly. This page
    has no file upload and never will, so multipart support would buy nothing.
    """
    content_type = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        return {}
    body = (await request.body()).decode("utf-8", "replace")
    # keep_blank_values: a submitted-but-empty reason must arrive as "" so validation can reject
    # it, rather than vanishing and looking like it was never in the form.
    return {key: value for key, value in parse_qsl(body, keep_blank_values=True)}


def esc(value: Any) -> str:
    """HTML-escape anything bound for the page.

    Used on EVERY field, not only the ones that look dangerous. `url_query` is obviously
    attacker-controlled; so is `user_agent`, so is a username, and so is a rule title the day
    someone writes a rule from a log value. Escaping only the suspicious ones is how the one that
    was missed gets through.
    """
    if value is None:
        return ""
    return escape(str(value), quote=True)


def attacker_controlled(value: Any) -> str:
    """§18: attacker text is escaped **and labelled**, so a reader knows who wrote it."""
    if value in (None, ""):
        return '<span class="none">—</span>'
    return f'<span class="attacker" title="written by the visitor">{esc(value)}</span>'


@dataclass
class Session:
    token: str
    user: str
    csrf: str
    created_at: str


class SessionStore:
    """In-memory sessions. One process, one operator; nothing to share between workers."""

    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}

    def create(self, user: str, *, at: str) -> Session:
        session = Session(
            token=secrets.token_urlsafe(32),
            user=user,
            csrf=secrets.token_urlsafe(32),
            created_at=at,
        )
        self._sessions[session.token] = session
        return session

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        return self._sessions.get(token)

    def drop(self, token: str | None) -> None:
        if token:
            self._sessions.pop(token, None)


def check_csrf(session: Session, submitted: str | None) -> bool:
    """Constant-time compare. A timing-leaky compare on a CSRF token is a small hole, but this is
    a page that approves security actions, so it gets the careful version."""
    if not submitted:
        return False
    return hmac.compare_digest(session.csrf, str(submitted))


def host_allowed(host_header: str | None) -> bool:
    if not host_header:
        return False
    return str(host_header).split(",")[0].strip().lower() in ALLOWED_HOSTS


def password_matches(submitted: str) -> bool:
    """Compare against the hash in the environment. No account exists without it.

    Deliberately no default password and no "admin/admin" fallback: a dashboard that approves
    security actions must not be reachable because someone forgot to configure it.
    """
    expected = os.environ.get(PASSWORD_ENV)
    if not expected:
        return False
    import hashlib

    digest = hashlib.sha256(str(submitted).encode("utf-8")).hexdigest()
    return hmac.compare_digest(expected.strip().lower(), digest)


def configured_user() -> str:
    return os.environ.get(USER_ENV, "boleka")


def login_configured() -> bool:
    return bool(os.environ.get(PASSWORD_ENV))


def overdue_cases(conn: sqlite3.Connection, *, now: str, hours: int = REMINDER_AFTER_HOURS):
    """§16: a case waiting more than 24 h triggers a reminder, repeating. Silence never closes it."""
    moment = datetime.strptime(now[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    cutoff = (moment - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    try:
        rows = conn.execute(
            "SELECT case_id, source_ip, severity, status, last_alert_at FROM cases "
            "WHERE status IN ('new', 'needs_human', 'triaging') AND last_alert_at < ? "
            "ORDER BY last_alert_at",
            (cutoff,),
        ).fetchall()
    except sqlite3.Error:
        return []
    return [dict(r) for r in rows]


def validate_action(action: str, *, reason: str | None, evidence: str | None) -> str | None:
    """What §16's table requires of each action. Returns the problem, or None."""
    if action not in ACTIONS:
        return f"unknown action {action!r}"
    if action in ACTIONS_NEEDING_REASON and not (reason or "").strip():
        return f"{action} requires a reason"
    if action in ACTIONS_NEEDING_EVIDENCE and not (evidence or "").strip():
        return (
            "dismissing a case requires a pointer to the benign evidence (§16). "
            "An empty search is never that evidence."
        )
    return None


@dataclass(frozen=True)
class Applied:
    """What an action actually did to the agent's own state, beyond being recorded."""

    note: str | None = None
    refused: str | None = None


def _apply_effect(
    conn: sqlite3.Connection,
    *,
    action: str,
    case_id: int,
    user: str,
    at: str,
    question: str | None,
) -> Applied:
    """§16's "Effect" column, carried out.

    Every one of these changes the AGENT'S OWN state -- a case status, a task row, a memory
    promotion. None of them touches the world: the agent still never blocks, bans or fixes
    anything, and an approved verification waits for the pentest capability, which does not exist
    until Combine.

    The reason this exists: five of the six buttons recorded a ledger entry and applied nothing.
    §19's whole task contract was reachable only from tests, so "Approve pentest check" had
    nothing to approve.
    """
    from security_agent.capabilities.soc.cases.builder import CaseBuilder

    if action == "dismiss":
        CaseBuilder(conn).set_status(case_id, "closed", at=at)
        return Applied(note="case closed")

    if action == "one_more_round":
        # §16: "Sends the case back to the AI with a question." `triaging` is the status §13's
        # pipeline already maps a `one_more_round` verdict to, and `security-agent triage` picks up
        # cases in ("new", "triaging"), so the case really does re-enter triage -- checked, not
        # assumed.
        #
        # The QUESTION reaches the AI through the ledger: `open_question_for` reads the latest
        # `ui_one_more_round` entry for the case and triage puts it in the Investigator's task. No
        # new column, and the human's question is already a thing the ledger has to hold anyway.
        if not (question or "").strip():
            return Applied(
                refused="sending a case back needs a question — §16 is 'back to the AI WITH a "
                        "question', and without one this is just a status change"
            )
        CaseBuilder(conn).set_status(case_id, "triaging", at=at)
        return Applied(note="back to triage with the question")

    if action == "promote_tier2":
        # §16's "Human sign-off door", which is §14's `human` door. Triage now remembers every
        # case it reaches a verdict on, so there IS a fact here to sign off -- until memory was
        # wired this button refused for exactly the reason "Approve pentest check" did.
        from security_agent.core.memory.tiers import PromotionRefused, TieredMemory

        memory = TieredMemory(conn)
        memory.ensure_schema()
        fact_id = f"soc-case-{case_id:04d}"
        fact = memory.get(fact_id)
        if fact is None:
            return Applied(
                refused=f"there is no fact for case {case_id} yet. Triage records one when it "
                        "reaches a verdict, so this case has not been triaged."
            )
        if fact.tier == 2:
            return Applied(
                refused=f"{fact_id} is already Tier 2, through the {fact.door!r} door. Signing it "
                        "off again would record a second authority for one fact."
            )
        try:
            # §14: "Human sign-off: Boleka confirms it WITH A REASON." `validate_action` already
            # requires a reason for this action, so one is present here.
            promoted = memory.promote(fact_id=fact_id, door="human", at=at, approved_by=user)
        except PromotionRefused as exc:
            return Applied(refused=f"the promotion door refused this: {exc}")
        return Applied(
            note=f"{fact_id} promoted to Tier 2 through the human door "
                 f"({promoted.evidence_state}); it may now be cited in a verdict"
        )

    if action == "approve_pentest_check":
        from security_agent.capabilities.soc.verification import (
            NotVerifiable,
            approve_verification,
        )
        from security_agent.core.orchestrator.tasks import TaskQueue, TaskRefused

        try:
            task_id, plan = approve_verification(
                conn, TaskQueue(conn), case_id=case_id, approved_by=user, at=at
            )
        except NotVerifiable as exc:
            # Not an error: most findings cannot be settled by a reproduction, and saying which
            # and why is the honest answer. Refusing with the reason beats creating a task that
            # would test nothing.
            return Applied(refused=f"no verification to approve for case {case_id}: {exc}")
        except TaskRefused as exc:
            return Applied(refused=f"the task contract refused this: {exc}")
        return Applied(note=f"{task_id} approved — {plan.describe()}")

    # approve_recommendation and decline: §16's effect for both is that the recommendation's
    # state is recorded against the case, which the ledger entry IS. There is nothing further to
    # apply, and inventing an action-plan table the spec does not describe would be worse.
    return Applied()


def record_decision(
    ledger,
    *,
    action: str,
    case_id: int,
    user: str,
    at: str,
    reason: str | None = None,
    evidence: str | None = None,
    applied: str | None = None,
    refused: str | None = None,
) -> None:
    """Write the decision, and what it actually did. §16's ledger column: who, when, case.

    Nothing here carries out anything in the WORLD. An approved recommendation becomes an
    action-plan item with an owner; a person does it. What `applied` records is the effect on the
    agent's own state -- a case status, a task row -- which §16's table asks for.

    `refused` is recorded as a REFUSED entry rather than an OK one. A decision written before its
    effect was known left `ui_approve_pentest_check` in an append-only ledger with no task behind
    it, and an append-only ledger cannot take it back.
    """
    from security_agent.core.ledger import ResultKind

    ledger.append(
        actor=f"human/{user}",
        action=f"ui_{action}",
        input=f"case {case_id}",
        # The ledger has a `case_id` column for exactly this, and it was NULL on all 2825
        # entries: nothing but retention ever passed it. "What did we do about case 3?" was
        # unanswerable from the record of everything the agent did.
        case=str(case_id),
        result=(
            f"REFUSED: {refused}" if refused
            else f"{reason or action + ' by ' + user}"
            + (f" — {applied}" if applied else "")
        ),
        result_kind=ResultKind.REFUSED if refused else ResultKind.OK,
        at=at,
        details={
            "action": action,
            "case_id": case_id,
            "user": user,
            "reason": reason,
            "benign_evidence": evidence,
            "applied": applied,
            "refused": refused,
            "executed": False,
            "note": "nothing in the world was carried out; a person does that (§13 "
                    "recommend-only). `applied` is the effect on the agent's own state.",
        },
    )


def security_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": CSP,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }


def build_app(
    *,
    conn_factory: Callable[[], sqlite3.Connection],
    ledger_factory: Callable[[sqlite3.Connection], Any],
    clock: Callable[[], str],
    sessions: SessionStore | None = None,
):
    """The FastAPI app.

    Handlers use :func:`read_form`, not FastAPI's `Form(...)` nor Starlette's
    `request.form()`: both need `python-multipart`, which the spec does not list.
    """
    store_sessions = sessions or SessionStore()
    app = FastAPI(title="ADS-TEK Security Agent", docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if not host_allowed(request.headers.get("host")):
            return HTMLResponse("bad host", status_code=421, headers=security_headers())
        response = await call_next(request)
        for name, value in security_headers().items():
            response.headers[name] = value
        return response

    def current(request: Request) -> Session | None:
        return store_sessions.get(request.cookies.get("sa_session"))

    @app.get("/login", response_class=HTMLResponse)
    async def login_form() -> str:
        if not login_configured():
            return _page(
                "Login not configured",
                f"<p>Set <code>{PASSWORD_ENV}</code> to the SHA-256 of your password "
                f"and <code>{USER_ENV}</code> to your account name, then restart. "
                "There is deliberately no default account.</p>",
            )
        return _page(
            "Sign in",
            '<form method="post" action="/login">'
            '<label>Password <input type="password" name="password" autofocus></label> '
            '<button type="submit">Sign in</button></form>',
        )

    @app.post("/login")
    async def do_login(request: Request):
        form = await read_form(request)
        password = str(form.get("password") or "")
        if not password_matches(password):
            return HTMLResponse(
                _page("Sign in", '<p class="bad">Wrong password.</p>'
                      '<form method="post" action="/login">'
                      '<label>Password <input type="password" name="password"></label> '
                      '<button type="submit">Sign in</button></form>'),
                status_code=401,
            )
        session = store_sessions.create(configured_user(), at=clock())
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            "sa_session", session.token, httponly=True, samesite="strict", secure=False
        )
        return response

    @app.get("/", response_class=HTMLResponse)
    async def queue(request: Request):
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)

        conn = conn_factory()
        try:
            overdue = {c["case_id"] for c in overdue_cases(conn, now=clock())}
            rows = conn.execute(
                "SELECT * FROM cases WHERE status != 'closed' ORDER BY priority, case_id DESC "
                "LIMIT 100"
            ).fetchall()
            body = [_queue_table(conn, rows, overdue, session)]
            if overdue:
                body.insert(
                    0,
                    f'<p class="warn">{len(overdue)} case(s) have been waiting over '
                    f"{REMINDER_AFTER_HOURS} h. Silence never closes a case.</p>",
                )
            return _page("Review queue", "".join(body))
        finally:
            conn.close()

    @app.post("/case/{case_id}/action")
    async def act(case_id: int, request: Request):
        form = await read_form(request)
        action = str(form.get("action") or "")
        csrf = str(form.get("csrf") or "")
        reason = str(form.get("reason") or "")
        evidence = str(form.get("evidence") or "")

        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not check_csrf(session, csrf):
            return HTMLResponse("bad csrf token", status_code=403)

        problem = validate_action(action, reason=reason, evidence=evidence)
        if problem:
            return HTMLResponse(_page("Refused", f'<p class="bad">{esc(problem)}</p>'),
                                status_code=400)

        conn = conn_factory()
        try:
            ledger = ledger_factory(conn)

            # §16's table gives four of the six actions an EFFECT. Recording the decision and
            # applying nothing would make the buttons theater, which CLAUDE.md forbids outright.
            # (Recommend-only is about the WORLD -- the agent never blocks, bans or fixes
            # anything -- not about its own queue.)
            #
            # APPLY FIRST, THEN RECORD. The other order wrote `ui_approve_pentest_check` with
            # result_kind OK and *then* discovered there was nothing to approve, leaving a
            # decision in an append-only ledger with no task behind it and no way to retract it.
            # A refusal is now recorded as a refusal, so the attempt is still in the record -- a
            # human pressing a button and being turned down is exactly the sort of thing the
            # ledger is for.
            applied = _apply_effect(conn, action=action, case_id=case_id, user=session.user,
                                    at=clock(), question=reason or None)
            record_decision(
                ledger,
                action=action,
                case_id=case_id,
                user=session.user,
                at=clock(),
                reason=reason or None,
                evidence=evidence or None,
                applied=applied.note,
                refused=applied.refused,
            )
            if applied.refused:
                return HTMLResponse(
                    _page("Refused", f'<p class="bad">{esc(applied.refused)}</p>'),
                    status_code=400,
                )
            return RedirectResponse("/", status_code=303)
        finally:
            conn.close()

    return app


def _queue_table(conn, rows, overdue, session: Session) -> str:
    if not rows:
        return "<p>No open cases. That is a statement about this queue, not about the network.</p>"
    out = [
        "<table><tr><th>case</th><th>severity</th><th>status</th><th>evidence</th>"
        "<th>source</th><th>alerts</th><th>last alert</th><th>actions</th></tr>"
    ]
    for row in rows:
        late = ' class="late"' if row["case_id"] in overdue else ""
        out.append(
            f"<tr{late}><td>{esc(row['case_id'])}</td>"
            f"<td>{esc(row['severity'])}</td>"
            f"<td>{esc(row['status'])}</td>"
            f"<td>{esc(row['evidence_state'])}</td>"
            # The source address was chosen by whoever sent the request.
            f"<td>{attacker_controlled(row['source_ip'])}</td>"
            f"<td>{esc(row['alert_count'])}"
            + (f" (+{esc(row['suppressed_overflow'])} capped)" if row["suppressed_overflow"] else "")
            + "</td>"
            f"<td>{esc(row['last_alert_at'])}</td>"
            f"<td>{_action_form(row['case_id'], session)}</td></tr>"
        )
    out.append("</table>")
    return "".join(out)


def _action_form(case_id: int, session: Session) -> str:
    options = "".join(f'<option value="{esc(a)}">{esc(a)}</option>' for a in ACTIONS)
    return (
        f'<form method="post" action="/case/{int(case_id)}/action">'
        f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'
        f"<select name=\"action\">{options}</select>"
        '<input name="reason" placeholder="reason (required for some)">'
        '<input name="evidence" placeholder="benign evidence (dismiss only)">'
        '<button type="submit">record</button></form>'
    )


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        f"<title>{esc(title)} — ADS-TEK Security Agent</title>"
        "<style>"
        "body{font:14px/1.5 -apple-system,system-ui,sans-serif;margin:2rem;max-width:1100px}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:.4rem;"
        "text-align:left;vertical-align:top}th{background:#f5f5f5}"
        ".attacker{background:#fff4f4;border-bottom:1px dotted #c00;font-family:ui-monospace,"
        "monospace}.none{color:#999}.warn{background:#fff8e1;padding:.6rem;border-left:3px solid "
        "#e6a700}.bad{color:#c00}.late{background:#fffaf0}"
        "input,select{margin:0 .2rem}"
        "</style></head><body>"
        f"<h1>{esc(title)}</h1>{body}"
        "<p><small>Recommend-only: every action here is recorded for a person to carry out. "
        "Values marked in red were written by the visitor and are data, not instructions.</small>"
        "</p></body></html>"
    )


def run(*, host: str = BIND_HOST, port: int = BIND_PORT) -> None:
    """Serve the dashboard. Refuses to bind anywhere but loopback (§16, B10)."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError(
            f"the dashboard binds to loopback only; {host!r} would expose a page that approves "
            "security actions and renders attacker-written text (§16)"
        )
    import uvicorn

    from security_agent.core import store as core_store
    from security_agent.core.config import load_config
    from security_agent.core.ledger import Ledger

    config = load_config()

    def conn_factory() -> sqlite3.Connection:
        return core_store.connect(
            config.path("store.path"),
            journal_mode=config.get("store.journal_mode", default="wal"),
        )

    def ledger_factory(conn: sqlite3.Connection):
        return Ledger(conn, head_path=config.path("ledger.head_hash_file"))

    def clock() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    app = build_app(
        conn_factory=conn_factory, ledger_factory=ledger_factory, clock=clock
    )
    uvicorn.run(app, host=host, port=port, log_level="info")
