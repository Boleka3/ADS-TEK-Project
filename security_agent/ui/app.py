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
import json
import os
import secrets
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl
from zoneinfo import ZoneInfo

# Imported at MODULE level, not inside build_app: `from __future__ import annotations` turns every
# annotation into a string, and FastAPI resolves them against this module's globals. With `Request`
# imported inside the factory, `async def queue(request: Request)` could not be resolved and
# FastAPI treated `request` as a QUERY PARAMETER -- every page answered 422 "field required".
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

#: The console's self-hosted assets live here (served by the /static route). One small vanilla-JS
#: file, no build step, no dependency, nothing fetched from the network.
STATIC_DIR = Path(__file__).resolve().parent / "static"

# Starlette ships with FastAPI, so this adds no dependency the spec does not already list (§20).
# It is how a blocking call is kept off the event loop -- see `ask_do` for why that matters here.
from starlette.concurrency import run_in_threadpool

# The severity ladder, from the ONE place it is defined (§ scoring). Imported at module level so the
# severity-chip table can be built from it rather than re-spelling the names (a guard test forbids a
# second copy). `scoring` is a leaf module — no import cycle with the UI.
from security_agent.core.scoring import SEVERITIES as _SEVERITIES_ORDER

#: §7: the Security Agent's dashboard port during the build. 8000 is the pentest dashboard's until
#: Combine, and taking it now would collide with code we must not touch.
BIND_HOST = "127.0.0.1"
BIND_PORT = 8010

#: §16: a case waiting longer than this triggers a repeating reminder.
REMINDER_AFTER_HOURS = 24

#: The live-monitor review queue reloads itself this often so an operator watching an attack sees
#: alert counts climb without a manual refresh. It is a `<meta http-equiv="refresh">`, NOT script:
#: the CSP is `default-src 'none'` and would run no JavaScript. Only the queue auto-refreshes --
#: login and the Ask page must not, or a reload would wipe a half-typed password or question.
QUEUE_REFRESH_SECONDS = 10

#: How the review queue is ordered (config `ui.queue_order`). 'priority' is §16's triage order --
#: honeytokens and Critical first; 'recent' puts the most-recently-active cases on top, for watching
#: an attack unfold. The ORDER BY clause is chosen from this fixed map, so the config value (or any
#: other input) NEVER reaches SQL directly.
DEFAULT_QUEUE_ORDER = "priority"
QUEUE_ORDERS = {
    "priority": "priority, case_id DESC",
    "recent": "last_alert_at DESC, case_id DESC",
}
#: The two orderings the queue's sort toggle offers, with the plain words a person reads. The link
#: carries the KEY (?order=priority|recent), which is looked up in the fixed `QUEUE_ORDERS` map, so
#: nothing a visitor types reaches SQL. "severity" is §16's triage order (honeytokens and Critical
#: first); "time" is most-recently-active first, for watching an attack unfold.
QUEUE_ORDER_LABELS = {"priority": "severity", "recent": "time"}

#: Human-readable names for the case technique (the third part of the case key, §12 amendment
#: 2026-12-10). Only presentation; the stored value is the slug. An unknown slug is shown as-is.
TECHNIQUE_LABELS = {
    "sql-injection": "SQL injection",
    "xss": "XSS",
    "path-traversal": "Path traversal",
    "command-injection": "Command injection",
    "prompt-injection": "Prompt injection",
    "scanner": "Scanner",
    "session-fixation": "Session fixation",
    "crs": "WAF / CRS",
    "honeytoken": "Honeytoken",
    "other": "Other",
}


def _technique_label(slug: str | None) -> str:
    return TECHNIQUE_LABELS.get(str(slug or ""), str(slug or "—"))


def _age_seconds(from_ts: str | None, now: str) -> int:
    """Seconds between two stored timestamps, or -1 if either is unparseable. Used as the numeric
    sort key for the age column (so the JS sorts by real duration, not by the '3m'/'2h' label)."""
    try:
        a = datetime.strptime(str(from_ts)[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
        b = datetime.strptime(str(now)[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return -1
    return max(0, int((b - a).total_seconds()))


def _age(from_ts: str | None, now: str) -> str:
    """A short 'how long ago' for the queue: 3m, 2h, 4d. Robust to odd timestamps."""
    secs = _age_seconds(from_ts, now)
    if secs < 0:
        return "—"
    if secs < 90:
        return f"{secs}s"
    if secs < 5400:
        return f"{secs // 60}m"
    if secs < 172800:
        return f"{secs // 3600}h"
    return f"{secs // 86400}d"

#: The report picker's options, imported from the builder so the page cannot offer a window or a
#: tier that `period.build` would refuse. ONE list: a page offering "last fortnight" while the
#: builder knows nothing about it is the config-read-by-nothing defect wearing a form.
def _period_windows() -> dict[str, str]:
    from security_agent.capabilities.soc.reporting.period import WINDOWS

    return {token: label for token, (label, _delta) in WINDOWS.items()}


PERIOD_WINDOWS: dict[str, str] = _period_windows()

#: tier -> what it is for, in the picker. The tiers themselves are §24 P3's and the pentest
#: capability's, not this page's.
PERIOD_TIERS: dict[str, str] = {
    "summary": "the brief view: counts, busiest sources, what is waiting on a person",
    "engineer": "full detail, per case, with the evidence each claim rests on",
    "remediation": "prioritised proposals: fix now / fix next / fix later",
}

#: Where a generated report is kept, so pressing the button builds a history rather than a
#: throwaway. Relative to the repository root, like `store.path` in config.
REPORT_DIR = Path(__file__).resolve().parents[2] / "reports"

#: Everything is stored in UTC (ingest §9) so correlation and the ledger never depend on a
#: machine's local clock. The dashboard displays times in `ui.timezone` (config, default UTC;
#: Boleka's machine sets it in local.yaml) so "last alert" reads as a real wall-clock time rather
#: than a UTC offset the operator has to do mental arithmetic on while watching a live attack.
DEFAULT_DISPLAY_TIMEZONE = "UTC"


def _resolve_timezone(name: str) -> ZoneInfo:
    """An unknown IANA name (typo in config) falls back to UTC rather than crashing the page."""
    try:
        return ZoneInfo(name)
    except Exception:
        return ZoneInfo("UTC")


def _local_time(ts: str, tz: ZoneInfo) -> str:
    """Render a stored UTC ISO timestamp (e.g. ``2026-12-06T08:23:07.123456Z``) as a human-readable
    wall-clock time in ``tz``, e.g. ``2026-12-06 10:23:07 EET``. A value that isn't a timestamp
    (defensive only -- the column is always agent-written) is shown as-is rather than hidden."""
    try:
        moment = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return ts
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z")

#: The environment variable holding the dashboard password hash. Secrets come from the
#: environment only (CLAUDE.md); there is no default and no fallback account.
PASSWORD_ENV = "SECURITY_AGENT_UI_PASSWORD"
USER_ENV = "SECURITY_AGENT_UI_USER"

#: The console runs ONE self-hosted script (`/static/console.js`) for the live, sortable, filterable
#: analyst view. The CSP is still tight on everything that would let attacker-written text execute:
#: `script-src 'self'` allows only our own same-origin file -- NO inline script (so an escaping slip
#: still cannot become XSS, exactly as before) and NO remote/CDN origin. `connect-src 'self'` lets
#: that script poll this origin for the live refresh and nothing else. Every field is still escaped.
CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

#: Hosts the dashboard will answer to on its default port. A request with any other Host header is
#: refused, which is what stops a page on the internet from driving this one through the browser
#: (DNS rebinding).
ALLOWED_HOSTS = frozenset(
    {
        f"{BIND_HOST}:{BIND_PORT}",
        f"localhost:{BIND_PORT}",
        BIND_HOST,
        "localhost",
    }
)

#: The port actually bound, which `run()` sets. `--port` was BROKEN before this existed: the CLI
#: accepted the flag, printed the port, bound to it -- and then every single request was refused
#: with 421, because the Host header carried the real port and `ALLOWED_HOSTS` only ever contained
#: 8010. Found on 2026-12-05 trying to start a second dashboard to verify the Ask panel against.
#:
#: The protection is unchanged in substance: only loopback NAMES are ever allowed, and only with
#: the port this process is actually listening on. A rebinding page resolves an attacker-controlled
#: name, which is still refused whatever the port.
_bound_port: int = BIND_PORT


def allowed_hosts_for(port: int) -> frozenset[str]:
    """The acceptable Host headers for a dashboard listening on ``port``."""
    return frozenset({
        f"{BIND_HOST}:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        BIND_HOST,
        "localhost",
    })

#: §16's review-queue actions, plus the analyst-workflow actions the console adds (assign, close
#: with a disposition, add a note). Each records a decision; none of them touches the WORLD -- the
#: agent still never blocks, bans or fixes anything (§13 recommend-only). They change only the
#: agent's own case state (owner, status, disposition) or append a note to the record.
ACTIONS = (
    "approve_pentest_check",
    "approve_recommendation",
    "decline",
    "dismiss",
    "one_more_round",
    "promote_tier2",
    # Analyst workflow (§16 console):
    "assign_me",
    "unassign",
    "close_true_positive",
    "close_false_positive",
    "add_note",
)

#: Actions that keep the case in the queue, so after them the console returns to the CASE, not the
#: top of the queue -- the analyst is still working it.
ACTIONS_STAY_ON_CASE = frozenset({"assign_me", "unassign", "add_note", "one_more_round"})

#: Actions that require a reason, and the one that also requires a pointer to benign evidence. §16
#: already required a reason to decline/dismiss/escalate; a disposition and a note are a judgement
#: too, so they state why.
ACTIONS_NEEDING_REASON = frozenset({
    "decline", "dismiss", "promote_tier2",
    "close_true_positive", "close_false_positive", "add_note",
})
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


#: How many turns of the Ask conversation a session keeps. The panel only ever uses the last few
#: to resolve a follow-up (`ask.HISTORY_TURNS`); this larger number is what the person sees
#: scrolled back on the page.
ASK_HISTORY_MAX = 40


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
    #: The Ask panel's conversation, oldest first (§18 "a chat panel"; amendment 2026-12-05).
    #: Server-side on purpose. The transcript holds answer text, which quotes stored log content
    #: and is therefore attacker-controlled (B10); keeping it in a hidden form field would hand
    #: that text back to the browser to resubmit, and a tampered transcript would then steer the
    #: next search. In the session it is ours, and it dies with the login.
    #:
    #: Capped at ASK_HISTORY_MAX by `remember`: a conversation that grows without limit is a slow
    #: memory leak in a process that is meant to run for weeks.
    chat: list[Any] = field(default_factory=list)

    def remember(self, answer: Any) -> None:
        self.chat.append(answer)
        if len(self.chat) > ASK_HISTORY_MAX:
            del self.chat[: len(self.chat) - ASK_HISTORY_MAX]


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


def host_allowed(host_header: str | None, *, port: int | None = None) -> bool:
    """Whether to answer a request carrying this Host header.

    ``port`` defaults to the port this process bound (``_bound_port``), so a dashboard started
    with ``--port`` accepts its own address and nothing else new.
    """
    if not host_header:
        return False
    allowed = allowed_hosts_for(port if port is not None else _bound_port)
    return str(host_header).split(",")[0].strip().lower() in allowed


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
    allowed_targets: Any = None,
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

    if action == "assign_me":
        CaseBuilder(conn).set_assignee(case_id, user)
        return Applied(note=f"assigned to {user}")

    if action == "unassign":
        CaseBuilder(conn).set_assignee(case_id, None)
        return Applied(note="unassigned")

    if action == "add_note":
        # The note itself is the `reason`, already recorded by `record_decision`; there is no case
        # state to change. A note is how an analyst leaves a trail for the next shift.
        return Applied(note="note added")

    if action == "close_true_positive":
        CaseBuilder(conn).close_with_disposition(case_id, "true_positive", at=at)
        return Applied(note="closed — true positive")

    if action == "close_false_positive":
        CaseBuilder(conn).close_with_disposition(case_id, "false_positive", at=at)
        return Applied(note="closed — false positive")

    if action == "dismiss":
        # §16's "dismiss (benign)": a true-but-not-malicious positive. Recorded as the `benign`
        # disposition so the SOC's false-positive / benign / true-positive numbers stay meaningful,
        # not just an undifferentiated "closed".
        CaseBuilder(conn).close_with_disposition(case_id, "benign", at=at)
        return Applied(note="closed — benign")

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
                conn,
                # §19's declared staging list, from `handoff.allowed_targets`. None means the
                # restrictive default in `tasks.py`, so a caller that does not pass it cannot
                # widen what may be attacked.
                TaskQueue(conn, allowed_targets=allowed_targets),
                case_id=case_id, approved_by=user, at=at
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
    ask_panel_factory: Callable[[sqlite3.Connection, Any], Any] | None = None,
    allowed_targets: Any = None,
    queue_order: str = DEFAULT_QUEUE_ORDER,
    display_timezone: str = DEFAULT_DISPLAY_TIMEZONE,
    report_dir: Path | None = None,
):
    """The FastAPI app.

    Handlers use :func:`read_form`, not FastAPI's `Form(...)` nor Starlette's
    `request.form()`: both need `python-multipart`, which the spec does not list.

    ``ask_panel_factory`` is §18's Ask panel, wired to the page. It is a seam, not a default:
    ``run`` passes the real one (routed through §15's gateway on :8002); a test passes a fake so
    the route can be exercised without a model. It returns an object with an ``ask(question)``
    method, or ``None`` when the model is unreachable -- which the page reports honestly rather
    than pretending an empty answer is "no record" (CLAUDE.md).
    """
    store_sessions = sessions or SessionStore()
    # Chosen from the fixed map, never interpolated from caller input -- an unknown value falls back
    # to the triage default rather than reaching SQL.
    order_clause = QUEUE_ORDERS.get(queue_order, QUEUE_ORDERS[DEFAULT_QUEUE_ORDER])
    display_tz = _resolve_timezone(display_timezone)
    # Injectable so a TEST never writes into the repository's real `reports/`. Found by doing it:
    # the first run of the route's own tests left two files there. `ci.sh` writing into the live
    # `data/soc.db` is the same mistake, and it cost three contaminated cases (10, 13, 15).
    reports_to = Path(report_dir) if report_dir else REPORT_DIR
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

    @app.get("/static/{name}")
    async def static_asset(name: str):
        """Serve the console's own assets. No login required (it is inert JS/CSS, no data), but the
        name is strictly validated so this can never read outside the static dir (path traversal)."""
        if name not in {"console.js"}:
            return Response("not found", status_code=404)
        path = STATIC_DIR / name
        try:
            body = path.read_text(encoding="utf-8")
        except OSError:
            return Response("not found", status_code=404)
        media = "application/javascript" if name.endswith(".js") else "text/plain"
        # The global middleware adds the security headers (CSP, nosniff, no-store) to this too.
        return Response(body, media_type=media)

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

        # The sort is chosen per request from the fixed map (never from raw input): an unknown or
        # missing ?order= falls back to the configured default.
        requested_order = request.query_params.get("order")
        active_order = requested_order if requested_order in QUEUE_ORDERS else queue_order
        if active_order not in QUEUE_ORDERS:
            active_order = DEFAULT_QUEUE_ORDER
        request_order_clause = QUEUE_ORDERS[active_order]

        # Filters: technique and severity, each chosen from a fixed allow-list and bound as a
        # parameter — never interpolated from raw input. An unknown value means "no filter".
        from security_agent.capabilities.soc.cases.builder import TECHNIQUES
        from security_agent.core.scoring import SEVERITIES

        want_technique = request.query_params.get("technique")
        if want_technique not in TECHNIQUES:
            want_technique = None
        want_severity = request.query_params.get("severity")
        if want_severity not in SEVERITIES:
            want_severity = None

        conn = conn_factory()
        try:
            overdue = {c["case_id"] for c in overdue_cases(conn, now=clock())}
            where = ["status != 'closed'"]
            params: list[object] = []
            if want_technique:
                where.append("technique = ?")
                params.append(want_technique)
            if want_severity:
                where.append("severity = ?")
                params.append(want_severity)
            rows = conn.execute(
                f"SELECT * FROM cases WHERE {' AND '.join(where)} "
                f"ORDER BY {request_order_clause} LIMIT 100",
                params,
            ).fetchall()
            now = clock()
            overdue_banner = (
                f'<p class="warn">{len(overdue)} case(s) have been waiting over '
                f"{REMINDER_AFTER_HOURS} h. Silence never closes a case.</p>" if overdue else ""
            )
            # The live region (#queue-live) is what console.js re-fetches and swaps every few
            # seconds, so the counts and rows update in place without a full-page reload that would
            # lose the filter, the sort, and the scroll position. The toolbar sits OUTSIDE it so the
            # instant-filter text survives a refresh. With JS off, this is just static HTML.
            live = (
                '<div id="queue-live" data-refresh="' + str(QUEUE_REFRESH_SECONDS) + '">'
                + _status_bar(conn, now, display_tz)
                + overdue_banner
                + _sort_toggle(active_order)
                + _filter_bar(conn, want_technique, want_severity, active_order)
                + _queue_table(conn, rows, overdue, session, display_tz, now=now)
                + "</div>"
            )
            body = (
                '<p><a class="nav" href="/ask" style="margin-left:0">Ask the agent →</a> '
                '<a class="nav" href="/feed">Live feed →</a> '
                '<a class="nav" href="/report">Generate a report →</a> '
                '<small>read-only questions about what it has stored (§18)</small></p>'
                '<div class="toolbar">'
                '<input id="q-filter" type="search" placeholder="Filter cases…  ( / )" '
                'autocomplete="off" aria-label="Filter cases">'
                '<span id="q-count" class="meta"></span>'
                f'<span class="grow"></span>'
                f'<span class="meta live-note"><span id="live-dot" class="live-dot"></span> live · '
                f'every {QUEUE_REFRESH_SECONDS}s · press <kbd>r</kbd> to refresh, '
                f'<kbd>j</kbd>/<kbd>k</kbd> to move</span>'
                "</div>"
                + live
            )
            # No meta-refresh: console.js live-updates the region above. (A no-JS client just sees a
            # static snapshot, which §16's threat model is fine with — it is still fully usable.)
            return _page("Review queue", body)
        finally:
            conn.close()

    @app.get("/case/{case_id}", response_class=HTMLResponse)
    async def case_detail(request: Request):
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        try:
            case_id = int(request.path_params["case_id"])
        except (ValueError, TypeError):
            return HTMLResponse("bad case id", status_code=400)

        conn = conn_factory()
        try:
            body = _case_detail(conn, case_id, session, display_tz)
        finally:
            conn.close()
        if body is None:
            return HTMLResponse(
                _page("Case not found", '<p><a class="nav" href="/">← review queue</a></p>'
                      f"<p>No case {esc(case_id)} is stored.</p>"),
                status_code=404,
            )
        return _page(f"Case {case_id}", body)

    @app.get("/feed", response_class=HTMLResponse)
    async def live_feed(request: Request):
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        conn = conn_factory()
        try:
            body = _live_feed(conn, display_tz)
        finally:
            conn.close()
        return _page("Live feed", body, refresh_seconds=QUEUE_REFRESH_SECONDS)

    @app.get("/report", response_class=HTMLResponse)
    async def report_form(request: Request):
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        return _page(
            "Generate a report",
            '<p><a class="nav" href="/">← review queue</a></p>' + _report_picker(session),
        )

    @app.post("/report", response_class=HTMLResponse)
    async def report_build(request: Request):
        """Build a period report for the chosen window and tier.

        Read-only with respect to the world AND to the store: it runs SELECTs and writes a copy of
        the report to `reports/`. Nothing here is a security action, so §16's recommend-only rule
        is untouched -- but the generation IS recorded in the ledger, because "who generated what,
        when" is part of the record of everything the agent did (CLAUDE.md).
        """
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        form = await read_form(request)
        if not check_csrf(session, str(form.get("csrf") or "")):
            return HTMLResponse("bad csrf token", status_code=403)

        window = str(form.get("window") or "")
        tier = str(form.get("tier") or "")
        # Chosen from the fixed tables, never passed through: an unknown value is refused rather
        # than reaching a builder or a path.
        if window not in PERIOD_WINDOWS or tier not in PERIOD_TIERS:
            return HTMLResponse(
                _page(
                    "Generate a report",
                    '<p class="bad">Pick one of the offered windows and one tier.</p>'
                    + _report_picker(session),
                ),
                status_code=400,
            )

        def build_in_thread() -> tuple[str, str | None, str | None]:
            """Report text, the file it was saved to, and an error -- in a worker thread.

            Same reason as the Ask route: this is synchronous sqlite work, and an engineer-tier
            month over a busy store is not instant. Blocking the event loop would freeze the
            review queue while a report was being built.
            """
            from security_agent.capabilities.soc.reporting.period import build as build_period
            from security_agent.core.ledger import ResultKind

            conn = conn_factory()
            try:
                report = build_period(conn, tier=tier, window=window)
                text = report.render()
                saved: str | None = None
                try:
                    out_dir = reports_to
                    out_dir.mkdir(parents=True, exist_ok=True)
                    stamp = report.generated_at.replace(":", "").replace("-", "")
                    path = out_dir / f"period-{window}-{tier}-{stamp}.md"
                    path.write_text(text, encoding="utf-8")
                    saved = str(path)
                except OSError as exc:
                    saved = None
                    text += f"\n\n(could not save a copy to disk: {exc})"
                try:
                    ledger_factory(conn).append(
                        actor=f"human/{session.user}",
                        action="ui_period_report",
                        input=f"{tier} report for {window}",
                        result=f"generated{f' and saved to {saved}' if saved else ''}",
                        result_kind=ResultKind.OK,
                        at=clock(),
                        details={"window": window, "tier": tier, "saved_to": saved},
                    )
                except Exception:  # noqa: BLE001 - a ledger failure must not lose the report
                    pass
                return text, saved, None
            except Exception as exc:  # noqa: BLE001 - reported on the page, not a 500
                return "", None, f"{type(exc).__name__}: {exc}"
            finally:
                conn.close()

        text, saved, error = await run_in_threadpool(build_in_thread)
        if error:
            return HTMLResponse(
                _page(
                    "Generate a report",
                    f'<p class="bad">The report could not be built: {esc(error)}</p>'
                    + _report_picker(session, window=window, tier=tier),
                ),
                status_code=500,
            )

        body = [
            '<p><a class="nav" href="/">← review queue</a> '
            '<a class="nav" href="/report">↻ new report</a></p>',
            _report_picker(session, window=window, tier=tier),
        ]
        if saved:
            body.append(
                f'<p class="hint">A copy was saved to <code>{esc(saved)}</code>.</p>'
            )
        # The report is Markdown, shown as text. Deliberately NOT rendered to HTML: it quotes
        # attacker-written log content, and a Markdown-to-HTML step in the one page that sits next
        # to an Approve button is exactly the kind of surface §16 exists to avoid.
        body.append(f"<pre class=\"report\">{esc(text)}</pre>")
        return _page(f"{tier} report — {PERIOD_WINDOWS[window]}", "".join(body))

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
            applied = _apply_effect(conn, allowed_targets=allowed_targets,
                                    action=action, case_id=case_id, user=session.user,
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
            # Stay on the case for actions that keep it open (assign, note, send-back); otherwise
            # go back to the queue, where the just-closed/approved case has left the list.
            dest = f"/case/{int(case_id)}" if action in ACTIONS_STAY_ON_CASE else "/"
            return RedirectResponse(dest, status_code=303)
        finally:
            conn.close()

    @app.get("/ask", response_class=HTMLResponse)
    async def ask_form(request: Request):
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        return _page("Ask the agent", _ask_chat(session))

    @app.post("/ask/clear", response_class=HTMLResponse)
    async def ask_clear(request: Request):
        """Start a fresh conversation. Clears only this session's transcript -- the ledger keeps
        every Q&A regardless (§18), so clearing the screen is not erasing the record."""
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        form = await read_form(request)
        if not check_csrf(session, str(form.get("csrf") or "")):
            return HTMLResponse("bad csrf token", status_code=403)
        session.chat.clear()
        return RedirectResponse("/ask", status_code=303)

    @app.post("/ask", response_class=HTMLResponse)
    async def ask_do(request: Request):
        session = current(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        form = await read_form(request)
        if not check_csrf(session, str(form.get("csrf") or "")):
            return HTMLResponse("bad csrf token", status_code=403)

        question = str(form.get("question") or "").strip()
        if not question:
            return HTMLResponse(
                _page("Ask the agent",
                      '<p class="bad">Ask a question first.</p>' + _ask_chat(session)),
                status_code=400,
            )

        # §18: the panel is READ-ONLY. It cannot start a scan, block anything or write memory --
        # that is enforced in the panel (a writing tool is refused on registration), not here, so
        # this route cannot widen it. It only reads what the agent has already stored.
        if ask_panel_factory is None:
            return HTMLResponse(
                _page("Ask the agent",
                      '<p class="warn">The Ask panel is not configured on this server.</p>'
                      + _ask_chat(session, question)),
                status_code=503,
            )

        # Run the panel in a WORKER THREAD, with its own connection.
        #
        # `panel.ask` is synchronous and takes tens of seconds: a ReAct loop of model calls plus
        # the final answer. Awaiting it inline blocked the event loop, so for as long as one
        # question was being answered the WHOLE dashboard was frozen -- the review queue would not
        # load, a case could not be approved, and the operator had no way to tell the agent had
        # not crashed. Starlette's threadpool is already there and needs no new dependency.
        #
        # The connection is opened INSIDE the thread because sqlite3 connections are bound to the
        # thread that created them by default, and the alternative (check_same_thread=False) would
        # share one connection across threads with no locking of our own.
        def answer_in_thread() -> Any:
            conn = conn_factory()
            try:
                ledger = ledger_factory(conn)
                panel = ask_panel_factory(conn, ledger)
                if panel is None:
                    return None
                return panel.ask(question, history=list(session.chat))
            finally:
                conn.close()

        answer = await run_in_threadpool(answer_in_thread)
        if answer is None:
            # The model is unreachable. "Could not ask" is not "asked and found nothing":
            # saying which is the honest answer (CLAUDE.md), and §7 says where to start it.
            return HTMLResponse(
                _page("Ask the agent",
                      '<p class="warn">The model is unreachable, so no question can be '
                      'answered right now. Start the gateway (<code>security-agent gateway</code>) '
                      'and Ollama, then ask again. Nothing was searched — this is not a '
                      '"no record" answer.</p>' + _ask_chat(session, question)),
                status_code=503,
            )
        session.remember(answer)
        return _page("Ask the agent", _ask_chat(session))

    return app


def _ask_chat(session: Session, draft: str = "") -> str:
    """The whole conversation, then the box (§18 "a chat panel"; amendment 2026-12-05).

    This replaced a one-shot form that showed exactly one question and one answer and then forgot
    both. The transcript is the visible half of the change; the half that makes follow-ups work is
    that `session.chat` is also what the panel is given as history.
    """
    # NEWEST FIRST in the markup, oldest first on screen. The container is `flex-direction:
    # column-reverse`, which flips the visual order back AND pins the scroll position to the
    # newest turn -- so the latest answer is visible without scrolling and without a line of
    # JavaScript, which the page's CSP would not run anyway.
    turns = "".join(_ask_turn(a) for a in reversed(session.chat))
    if not turns:
        turns = (
            '<div class="ans"><div class="atag">Nothing asked yet</div>'
            '<div class="atext">Ask in your own words. Follow-ups work — once something has been '
            'answered you can say "and that address?" and it will be read against what you just '
            'asked.</div></div>'
        )
    clear = ""
    if session.chat:
        # Clearing is about this screen, not about the record: §18 sends every Q&A to the ledger
        # and nothing here removes it. Said explicitly, because "clear" usually means "delete".
        clear = (
            '<form method="post" action="/ask/clear" class="inline">'
            f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'
            '<button type="submit" class="quiet" title="Clears this screen only. Every question '
            'and answer stays in the ledger.">Start a new conversation</button>'
            '</form>'
        )
    return (
        '<p class="hint">Read-only. The agent searches what it has stored, cites the record '
        'behind every claim, and never calls anything safe — a search says what we <em>have</em>, '
        'not that the world is clear. Any action it suggests is a recommendation; nothing is '
        'carried out.</p>'
        f'<div class="chat">{turns}</div>'
        '<form method="post" action="/ask">'
        f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'
        f'<textarea name="question" rows="3" autofocus '
        f'placeholder="Ask anything about what the agent has stored — or just say hello.">'
        f'{esc(draft)}</textarea>'
        '<div><button type="submit">Send</button> '
        f'{clear} '
        '<a class="nav" href="/">← review queue</a></div>'
        '</form>'
    )


def _ask_turn(answer: Any) -> str:
    """One turn of the conversation: what was asked, and what came back.

    EVERYTHING here goes inside ONE `div.turn`. That is load-bearing, not tidiness: `.chat` is
    `flex-direction: column-reverse`, which reverses its DIRECT CHILDREN. Returning the question,
    the rewrite note and the answer as three siblings therefore flipped them individually, and
    each turn rendered **answer first, question last** -- the reply above the question that
    prompted it. Checking the order of the question lines alone did not catch it, because the
    questions were in the right order relative to each other.
    """
    out = [f'<div class="asked"><span class="qlabel">Q</span> {esc(answer.question)}</div>']

    # A rewritten follow-up is SHOWN, never silently substituted. The person asked "and that one?"
    # and the agent searched something else; if that is not on screen there is no way to tell a
    # good answer to the wrong question from a good answer to theirs.
    standalone = getattr(answer, "standalone_question", None)
    if standalone:
        out.append(
            '<div class="rewritten"><span class="k">read as</span> '
            f'{esc(standalone)}</div>'
        )

    if getattr(answer, "rejected", None):
        # A refusal is the integrity guard working, not a failure to hide. §18 rejects an answer
        # that cites a record which does not exist, or that claims safety from an absence; showing
        # WHY it was refused is more useful to a person than a blank.
        out.append(
            '<div class="ans refused"><div class="atag">Refused — the answer did not pass the '
            'integrity check</div>'
            f'<p>{esc(answer.rejected)}</p></div>'
        )
        return '<div class="turn">' + "".join(out) + "</div>"

    # A chat turn searched nothing, so it is labelled as what it is. Without this label a friendly
    # reply with no citations is indistinguishable, on screen, from a records answer that found
    # nothing worth citing -- and those two mean opposite things.
    if not getattr(answer, "from_records", True):
        # A general-knowledge reply gets a louder label than a greeting does, because it is the one
        # chat reply a model WROTE (§18 amendment 2). "Nothing was searched" undersells that: it
        # reads as "we had nothing to look up", when what a reader needs to know is that an 8B
        # model wrote this from its own training and no part of it was checked against anything.
        if getattr(answer, "kind", "") == "general":
            tag = ("Not from the records — general knowledge, written by the model. Nothing was "
                   "searched and none of it is verified")
        else:
            tag = "Not from the records — nothing was searched to answer this"
        out.append(
            f'<div class="ans chatty"><div class="atag">{esc(tag)}</div>'
            f'<div class="atext">{esc(answer.text)}</div></div>'
        )
        return '<div class="turn">' + "".join(out) + "</div>"

    body = [f'<div class="atag">Answer</div><div class="atext">{esc(answer.text)}</div>']

    resolved = list(getattr(answer, "resolved_ids", []) or [])
    if resolved:
        chips = " ".join(f'<code class="cite">{esc(i)}</code>' for i in resolved[:12])
        body.append(f'<div class="cites"><span class="k">cited records</span> {chips}</div>')

    if getattr(answer, "tools_all_failed", False):
        body.append('<p class="warn">Every lookup failed, so the agent could not look at the '
                    'records at all — this is "could not look", not "looked and found nothing".</p>')
    elif getattr(answer, "no_record", False):
        body.append('<p class="hint">The agent found no matching record. That is a statement '
                    'about what is stored, not that the network is safe.</p>')

    searches = getattr(answer, "searches_run", 0)
    if searches:
        body.append(f'<div class="meta">searched the records {esc(searches)} time(s) before '
                    'answering</div>')

    for proposal in getattr(answer, "proposals", []) or []:
        pd = proposal.as_dict() if hasattr(proposal, "as_dict") else {}
        body.append(
            '<div class="prop"><span class="ptag">recommended · not executed</span> '
            f'<b>{esc(pd.get("action", ""))}</b>'
            + (f' — {esc(pd.get("why", ""))}' if pd.get("why") else "")
            + '</div>'
        )

    out.append('<div class="ans">' + "".join(body) + '</div>')
    # No form here any more: `_ask_chat` renders the box ONCE below the whole transcript. The
    # previous version appended a fresh form after every answer, which is why the page could only
    # ever show one turn.
    return '<div class="turn">' + "".join(out) + "</div>"


def _case_detail(conn, case_id: int, session: Session, tz: ZoneInfo) -> str | None:
    """One case's full journey: its header, the triage/action trail from the ledger, the rules
    that fired, and a sample of the actual requests behind the alerts.

    Returns None when no such case exists (the route turns that into a 404). All attacker-chosen
    text (addresses, URLs, decoded payloads) goes through `attacker_controlled`, so it is escaped
    and labelled — the CSP already forbids any script, so this page adds no new execution surface.
    """
    case = conn.execute(
        "SELECT * FROM cases WHERE case_id = ?", (case_id,)
    ).fetchone()
    if case is None:
        return None

    # --- header ---------------------------------------------------------------------------------
    honeytoken = " · <b>honeytoken</b>" if case["is_honeytoken"] else ""
    closed = f" · closed {esc(_local_time(case['closed_at'], tz))}" if case["closed_at"] else ""
    # TWO different clocks, shown separately so neither is mistaken for the other:
    #   * opened_at / last_alert_at come from alerts.detected_at -- when the SOC NOTICED. A backlog
    #     detected in one pass stamps every alert with that one instant, so these are "detected"
    #     times, not attack times.
    #   * the attack window below is min/max of events.timestamp -- when the requests ACTUALLY
    #     arrived at the WAF. This is what an analyst means by "when did it happen".
    span = conn.execute(
        "SELECT min(e.timestamp) AS first_attack, max(e.timestamp) AS last_attack "
        "FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "JOIN events e ON e.id = a.event_id WHERE ca.case_id = ?",
        (case_id,),
    ).fetchone()
    if span and span["first_attack"]:
        attack_row = (
            "<tr><th>attack window</th><td>"
            f"{esc(_local_time(span['first_attack'], tz))} → "
            f"{esc(_local_time(span['last_attack'], tz))} "
            "<small class='meta'>(when the requests actually arrived at the WAF)</small>"
            "</td></tr>"
        )
    else:
        attack_row = ""
    keys = case.keys() if hasattr(case, "keys") else []
    technique = case["technique"] if "technique" in keys else "other"
    header = (
        '<p><a class="nav" href="/">← review queue</a></p>'
        f"<h2>Case {esc(case['case_id'])} — {esc(_technique_label(technique))} — "
        f"{esc(case['severity'])}{honeytoken}</h2>"
        '<table class="kv">'
        f"<tr><th>technique</th><td>{esc(_technique_label(technique))} "
        f"<small class='meta'>({esc(technique)})</small></td></tr>"
        f"<tr><th>status</th><td>{esc(case['status'])} ({esc(case['evidence_state'])})</td></tr>"
        f"<tr><th>source</th><td>{attacker_controlled(case['source_ip'])}</td></tr>"
        f"<tr><th>destination</th><td>{attacker_controlled(case['destination'])}</td></tr>"
        f"<tr><th>alerts</th><td>{esc(case['alert_count'])}"
        + (f" (+{esc(case['suppressed_overflow'])} capped)" if case["suppressed_overflow"] else "")
        + "</td></tr>"
        + attack_row
        + f"<tr><th>first detected</th><td>{esc(_local_time(case['opened_at'], tz))} "
        "<small class='meta'>(when the SOC noticed)</small></td></tr>"
        f"<tr><th>last detected</th><td>{esc(_local_time(case['last_alert_at'], tz))}{closed}</td></tr>"
        "</table>"
    )

    # --- rules that fired (grouped) -------------------------------------------------------------
    # first/last are the real request times (events.timestamp), not detected_at, for the same
    # reason the header shows an attack window: a one-pass backlog would otherwise collapse them.
    rule_rows = conn.execute(
        "SELECT a.rule_id, a.rule_title, a.severity, count(*) AS n, "
        "min(e.timestamp) AS first_at, max(e.timestamp) AS last_at "
        "FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "JOIN events e ON e.id = a.event_id "
        "WHERE ca.case_id = ? GROUP BY a.rule_id, a.rule_title, a.severity "
        "ORDER BY n DESC, a.rule_id LIMIT 50",
        (case_id,),
    ).fetchall()
    if rule_rows:
        rules = ["<h3>Rules that fired</h3>",
                 "<table><tr><th>rule</th><th>severity</th><th>alerts</th>"
                 "<th>first seen</th><th>last seen</th></tr>"]
        for r in rule_rows:
            rules.append(
                f"<tr><td>{esc(r['rule_title'] or r['rule_id'])} "
                f"<small class='meta'>{esc(r['rule_id'])}</small></td>"
                f"<td>{esc(r['severity'])}</td><td>{esc(r['n'])}</td>"
                f"<td>{esc(_local_time(r['first_at'], tz))}</td>"
                f"<td>{esc(_local_time(r['last_at'], tz))}</td></tr>"
            )
        rules.append("</table>")
        rules_html = "".join(rules)
    else:
        rules_html = "<h3>Rules that fired</h3><p>No alerts are linked to this case.</p>"

    # --- a sample of the real requests behind the alerts ----------------------------------------
    event_rows = conn.execute(
        "SELECT DISTINCT e.event_id, e.method, e.url_path, e.url_query, e.decoded, "
        "e.status_code, e.source_ip, e.timestamp "
        # alerts.event_id is the events ROWID (events.id), not the text events.event_id.
        "FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "JOIN events e ON e.id = a.event_id "
        "WHERE ca.case_id = ? ORDER BY e.timestamp LIMIT 25",
        (case_id,),
    ).fetchall()
    if event_rows:
        evs = ["<h3>Requests behind the alerts <small class='meta'>(up to 25)</small></h3>",
               "<table><tr><th>time</th><th>method</th><th>path</th><th>query / decoded</th>"
               "<th>status</th><th>source</th></tr>"]
        for e in event_rows:
            payload = e["decoded"] or e["url_query"]
            evs.append(
                f"<tr><td>{esc(_local_time(e['timestamp'], tz))}</td>"
                f"<td>{esc(e['method'])}</td>"
                f"<td>{attacker_controlled(e['url_path'])}</td>"
                f"<td>{attacker_controlled(payload)}</td>"
                f"<td>{esc(e['status_code'])}</td>"
                f"<td>{attacker_controlled(e['source_ip'])}</td></tr>"
            )
        evs.append("</table>")
        events_html = "".join(evs)
    else:
        events_html = ""

    # --- the journey (ledger trail for this case) -----------------------------------------------
    trail = conn.execute(
        "SELECT at, actor, action, result_kind, result FROM ledger "
        "WHERE case_id = ? ORDER BY seq",
        (str(case_id),),
    ).fetchall()
    if trail:
        steps = ["<h3>Journey</h3>",
                 "<table><tr><th>when</th><th>who</th><th>step</th><th>result</th></tr>"]
        for s in trail:
            # Ledger result text can quote stored (attacker-written) log content, so it is labelled.
            steps.append(
                f"<tr><td>{esc(_local_time(s['at'], tz))}</td>"
                f"<td>{esc(s['actor'])}</td>"
                f"<td>{esc(s['action'])} <small class='meta'>{esc(s['result_kind'])}</small></td>"
                f"<td>{attacker_controlled(s['result'])}</td></tr>"
            )
        steps.append("</table>")
        trail_html = "".join(steps)
    else:
        trail_html = ("<h3>Journey</h3><p>No ledger entries reference this case yet "
                      "(it may be waiting for triage).</p>")

    verdict_html = _verdict_section(conn, case_id, tz)
    links_html = _links_section(conn, case_id)

    actions = (
        "<h3>Record a decision</h3>"
        + _action_form(case["case_id"], session, compact=False)
    )
    return (header + verdict_html + links_html + rules_html + events_html
            + trail_html + actions)


def _verdict_section(conn, case_id: int, tz: ZoneInfo) -> str:
    """The agent's own conclusion, read out of the latest `verdict` ledger row for this case and
    shown as a readable panel — the verdict, why, what it recommends, how well the evidence is
    known, and how hard it looked — instead of leaving it as one cryptic line in the Journey.

    The reason and recommendations are model-written text ABOUT attacker input, so they go through
    `attacker_controlled` (escaped and labelled), exactly like every other stored string here."""
    row = conn.execute(
        "SELECT at, result, details FROM ledger WHERE case_id = ? AND action = 'verdict' "
        "ORDER BY seq DESC LIMIT 1",
        (str(case_id),),
    ).fetchone()
    if row is None:
        return ("<h3>Agent verdict</h3><p class='meta'>Not triaged yet — this case is still queued "
                "for the AI. Alerts and evidence below are already stored; the verdict is what is "
                "pending.</p>")
    try:
        details = json.loads(row["details"] or "{}")
    except (ValueError, TypeError):
        details = {}

    verdict = str(details.get("verdict") or "—")
    evidence = str(details.get("evidence_state") or "—")
    reason = str(row["result"] or "")
    # `result` is stored as "<verdict>: <reason>"; show the reason part on its own.
    if ": " in reason:
        reason = reason.split(": ", 1)[1]
    searches = details.get("searches_run")
    empties = details.get("searches_empty")
    recs = details.get("recommended_actions") or []

    parts = [
        "<h3>Agent verdict</h3>",
        '<table class="kv">',
        f"<tr><th>verdict</th><td><b>{esc(verdict)}</b> "
        f"<small class='meta'>decided {esc(_local_time(row['at'], tz))}</small></td></tr>",
        f"<tr><th>evidence</th><td>{esc(evidence)}</td></tr>",
    ]
    if searches is not None:
        parts.append(
            f"<tr><th>searches</th><td>{esc(searches)} run"
            + (f", {esc(empties)} returned nothing" if empties is not None else "")
            + "</td></tr>"
        )
    parts.append(f"<tr><th>why</th><td>{attacker_controlled(reason)}</td></tr>")
    parts.append("</table>")

    if recs:
        parts.append("<h4>Recommended actions <small class='meta'>(recommend-only — the agent "
                     "never acts)</small></h4><ul>")
        for rec in recs:
            parts.append(f"<li>{attacker_controlled(str(rec))}</li>")
        parts.append("</ul>")
    return "".join(parts)


def _links_section(conn, case_id: int) -> str:
    """Cases linked to this one — a honeytoken from the same address, a scan→exploit kill chain, or
    the quiet predecessor a 30-minute gap split off. Linking never merges, so this is how the whole
    story stays one click away without pretending separate cases were one."""
    try:
        rows = conn.execute(
            "SELECT to_case AS other, reason FROM case_links WHERE from_case = ? "
            "UNION SELECT from_case AS other, reason FROM case_links WHERE to_case = ? "
            "ORDER BY other",
            (case_id, case_id),
        ).fetchall()
    except sqlite3.Error:
        rows = []
    if not rows:
        return ""
    label = {
        "quiet_predecessor": "earlier activity (same key, after a quiet gap)",
        "same_source_honeytoken": "honeytoken from the same address",
        "kill_chain": "part of the same kill chain",
    }
    items = "".join(
        f'<li><a class="nav" href="/case/{int(r["other"])}">Case {esc(r["other"])}</a> — '
        f'{esc(label.get(r["reason"], r["reason"]))}</li>'
        for r in rows
    )
    return f"<h3>Linked cases</h3><ul>{items}</ul>"


def _live_feed(conn, tz: ZoneInfo) -> str:
    """A read-only window on the raw stream: the most recent alerts raised and the most recent log
    lines as ingested. This is the "show me the logs, not just the finished cases" view.

    Ordered by rowid DESC (newest first). Like every page here, every attacker-written field goes
    through `attacker_controlled`, and there are NO action buttons — nothing on this page changes
    state. The page reloads itself with the same meta-refresh the queue uses (no JavaScript; the
    CSP forbids it)."""
    alert_rows = conn.execute(
        "SELECT a.detected_at, a.severity, a.rule_id, a.rule_title, a.source_ip, "
        "e.method, e.url_path, e.url_query, e.decoded, e.status_code "
        "FROM alerts a LEFT JOIN events e ON e.id = a.event_id "
        "ORDER BY a.id DESC LIMIT 60"
    ).fetchall()
    event_rows = conn.execute(
        "SELECT timestamp, source_ip, method, url_path, url_query, decoded, status_code, dataset "
        "FROM events WHERE dataset NOT IN ('soc.canary') ORDER BY id DESC LIMIT 200"
    ).fetchall()

    out = [
        '<p><a class="nav" href="/">← review queue</a></p>',
        f'<p class="meta">live — this page reloads every {QUEUE_REFRESH_SECONDS}s, newest first. '
        "Read-only: nothing here changes state.</p>",
        "<h3>Latest alerts <small class='meta'>(up to 60)</small></h3>",
    ]
    if alert_rows:
        out.append("<table><tr><th>detected</th><th>severity</th><th>rule</th><th>method</th>"
                   "<th>path</th><th>query / decoded</th><th>status</th><th>source</th></tr>")
        for a in alert_rows:
            payload = a["decoded"] or a["url_query"]
            out.append(
                f"<tr><td>{esc(_local_time(a['detected_at'], tz))}</td>"
                f"<td>{esc(a['severity'])}</td>"
                f"<td>{esc(a['rule_title'] or a['rule_id'])} "
                f"<small class='meta'>{esc(a['rule_id'])}</small></td>"
                f"<td>{esc(a['method'])}</td>"
                f"<td>{attacker_controlled(a['url_path'])}</td>"
                f"<td>{attacker_controlled(payload)}</td>"
                f"<td>{esc(a['status_code'])}</td>"
                f"<td>{attacker_controlled(a['source_ip'])}</td></tr>"
            )
        out.append("</table>")
    else:
        out.append("<p>No alerts raised yet.</p>")

    out.append("<h3>Latest log lines <small class='meta'>(as ingested, up to 200)</small></h3>")
    if event_rows:
        out.append("<table><tr><th>time</th><th>source</th><th>method</th><th>path</th>"
                   "<th>query / decoded</th><th>status</th><th>log</th></tr>")
        for e in event_rows:
            payload = e["decoded"] or e["url_query"]
            out.append(
                f"<tr><td>{esc(_local_time(e['timestamp'], tz))}</td>"
                f"<td>{attacker_controlled(e['source_ip'])}</td>"
                f"<td>{esc(e['method'])}</td>"
                f"<td>{attacker_controlled(e['url_path'])}</td>"
                f"<td>{attacker_controlled(payload)}</td>"
                f"<td>{esc(e['status_code'])}</td>"
                f"<td>{esc(e['dataset'])}</td></tr>"
            )
        out.append("</table>")
    else:
        out.append("<p>No log lines ingested yet.</p>")
    return "".join(out)


def _sort_toggle(active_order: str) -> str:
    """The queue's severity/time sort switch. Plain links (CSP runs no JavaScript), each carrying
    the order KEY, which `queue` looks up in the fixed `QUEUE_ORDERS` map."""
    links = []
    for key, label in QUEUE_ORDER_LABELS.items():
        if key == active_order:
            links.append(f'<b class="sort-on">{esc(label)}</b>')
        else:
            links.append(f'<a class="nav" href="/?order={esc(key)}">{esc(label)}</a>')
    return (
        '<p class="meta">sort by: ' + " · ".join(links)
        + " <small>— severity = honeytokens &amp; Critical first; time = most recently active "
        "first</small></p>"
    )


#: Severity → (css class, sort rank). Rank 0 is worst, so a numeric sort puts Critical on top. The
#: severity NAMES come from `core.scoring` (one ladder, never re-spelled here); only the CSS classes,
#: aligned to that order, live in this module.
_SEV_CLASS_BY_RANK = ("sev-critical", "sev-high", "sev-medium", "sev-low", "sev-info")
_SEV_META = {
    name: (_SEV_CLASS_BY_RANK[i] if i < len(_SEV_CLASS_BY_RANK) else "sev-info", i)
    for i, name in enumerate(_SEVERITIES_ORDER)
}

_STATUS_CLASS = {
    "new": "st-new",
    "triaging": "st-triaging",
    "needs_human": "st-needs",
    "closed": "st-closed",
}


def _sev_chip(severity: str | None) -> str:
    cls, _rank = _SEV_META.get(str(severity or ""), ("sev-info", 5))
    return f'<span class="chip {cls}">{esc(severity or "—")}</span>'


def _sev_rank(severity: str | None) -> int:
    return _SEV_META.get(str(severity or ""), ("", 5))[1]


def _status_badge(status: str | None) -> str:
    cls = _STATUS_CLASS.get(str(status or ""), "st-new")
    label = str(status or "").replace("_", " ")
    return f'<span class="badge {cls}">{esc(label)}</span>'


def _sla_cell(severity: str | None, opened_at: str | None, now: str, *, closed: bool = False) -> str:
    """The SLA state as a coloured cell with a numeric sort key (age in hours, so a sort surfaces
    the most-overdue first)."""
    from security_agent.capabilities.soc.analyst import sla_for

    sla = sla_for(severity, opened_at=opened_at, now=now, closed=closed)
    cls = {"breached": "sla-breached", "due_soon": "sla-soon",
           "on_track": "sla-ok", "none": "sla-none"}[sla.state]
    return (f'<td data-sortkey="{sla.age_hours:.4f}"><span class="sla {cls}">'
            f'{esc(sla.label)}</span></td>')


def _queue_table(conn, rows, overdue, session: Session, tz: ZoneInfo, *, now: str = "") -> str:
    if not rows:
        return ('<p class="empty">No open cases match this view. That is a statement about this '
                "queue, not about the network.</p>")
    from security_agent.capabilities.soc.analyst import attack_for

    # data-sort marks a column console.js can sort; the severity and SLA cells carry data-sortkey so
    # the sort is by real rank/age, not alphabetical. Columns are the ones an analyst triages on.
    out = [
        '<div class="tablewrap"><table id="queue-table"><thead><tr>'
        '<th data-sort>#</th>'
        '<th data-sort>severity</th>'
        '<th data-sort>technique · ATT&amp;CK</th>'
        '<th data-sort>status</th>'
        '<th data-sort>SLA</th>'
        '<th data-sort>source</th>'
        '<th data-sort>owner</th>'
        '<th data-sort>alerts</th>'
        '<th data-sort>age</th>'
        '<th>actions</th>'
        '</tr></thead><tbody id="queue-rows">'
    ]
    for row in rows:
        keys = row.keys() if hasattr(row, "keys") else []
        late = " late" if row["case_id"] in overdue else ""
        technique = row["technique"] if "technique" in keys else "other"
        honey = ' <span title="honeytoken">🍯</span>' if row["is_honeytoken"] else ""
        attack = attack_for(technique)
        assignee = (row["assignee"] if "assignee" in keys else None) or ""
        owner = (f'<span class="owner">{esc(assignee)}</span>' if assignee
                 else '<span class="none">unassigned</span>')
        capped = (f' <span class="meta">(+{esc(row["suppressed_overflow"])})</span>'
                  if row["suppressed_overflow"] else "")
        out.append(
            f'<tr class="qrow{late}" data-href="/case/{int(row["case_id"])}">'
            f'<td class="mono"><a class="nav" href="/case/{int(row["case_id"])}">'
            f'{esc(row["case_id"])}</a></td>'
            f'<td data-sortkey="{_sev_rank(row["severity"])}">{_sev_chip(row["severity"])}</td>'
            f'<td>{esc(_technique_label(technique))}{honey}'
            f'<span class="attack">{esc(attack.id)}</span></td>'
            f"<td>{_status_badge(row['status'])}</td>"
            + _sla_cell(row["severity"], row["opened_at"] if "opened_at" in keys else None, now)
            + f"<td>{attacker_controlled(row['source_ip'])}</td>"
            f"<td>{owner}</td>"
            f'<td class="mono num" data-sortkey="{int(row["alert_count"])}">'
            f'{esc(row["alert_count"])}{capped}</td>'
            f'<td class="mono" data-sortkey="{_age_seconds(row["last_alert_at"], now) if now else 0}">'
            f'{esc(_age(row["last_alert_at"], now)) if now else ""}</td>'
            f"<td>{_action_form(row['case_id'], session)}</td></tr>"
        )
    out.append("</tbody></table></div>")
    return "".join(out)


def _status_bar(conn, now: str, tz: ZoneInfo) -> str:
    """A compact live strip at the top of the queue: how much is open, how much waits on a person,
    whether the phone is wired, and when the pipeline last ran. Every value is a count or a time —
    no attacker-written text — so it is plain `esc`, not `attacker_controlled`."""
    def one(sql: str, params: tuple = ()) -> int:
        try:
            return int(conn.execute(sql, params).fetchone()[0] or 0)
        except sqlite3.Error:
            return 0

    open_cases = one("SELECT count(*) FROM cases WHERE status != 'closed'")
    backlog = one("SELECT count(*) FROM cases WHERE status = 'new'")
    waiting = one("SELECT count(*) FROM cases WHERE status IN ('needs_human', 'triaging')")
    crit = one("SELECT count(*) FROM cases WHERE status != 'closed' AND severity = 'Critical'")
    honey = one("SELECT count(*) FROM cases WHERE status != 'closed' AND is_honeytoken = 1")
    alerts = one("SELECT count(*) FROM alerts")
    try:
        last_ingest = conn.execute(
            "SELECT max(at) FROM ledger WHERE action = 'ingest'"
        ).fetchone()[0]
    except sqlite3.Error:
        last_ingest = None

    # ntfy is driven by the LOOP's environment (NTFY_TOPIC), a different process from this
    # dashboard -- so `notify.enabled()` here would report the dashboard's own env, which is
    # usually unset, and wrongly say "off" while the loop is pinging. Read the fact the loop
    # actually writes instead: a `ntfy_ping` ledger row with result_kind 'ok' is a ping that was
    # sent; 'empty' is a ping the loop WANTED to send but could not (topic unset / unreachable).
    try:
        sent_ping = conn.execute(
            "SELECT max(at) FROM ledger WHERE action = 'ntfy_ping' AND result_kind = 'ok'"
        ).fetchone()[0]
        wanted_ping = conn.execute(
            "SELECT max(at) FROM ledger WHERE action = 'ntfy_ping'"
        ).fetchone()[0]
    except sqlite3.Error:
        sent_ping = wanted_ping = None
    if sent_ping:
        ntfy_label, ntfy_value, ntfy_good, ntfy_warn = "last ntfy ping", _local_time(sent_ping, tz), True, False
    elif wanted_ping:
        ntfy_label, ntfy_value, ntfy_good, ntfy_warn = "ntfy", "off (wanted)", False, True
    else:
        ntfy_label, ntfy_value, ntfy_good, ntfy_warn = "ntfy", "no pings yet", False, False

    def tile(label: str, value: str, *, warn: bool = False, good: bool = False) -> str:
        cls = " t-warn" if warn else (" t-good" if good else "")
        return (f'<div class="tile"><div class="tile-v{cls}">{esc(value)}</div>'
                f'<div class="tile-l">{esc(label)}</div></div>')

    tiles = [
        tile("open cases", str(open_cases)),
        tile("Critical open", str(crit), warn=crit > 0),
        tile("honeytokens", str(honey), warn=honey > 0),
        tile("AI backlog", str(backlog)),
        tile("waiting for you", str(waiting), warn=waiting > 0),
        tile("alerts stored", f"{alerts:,}"),
        tile(ntfy_label, ntfy_value, good=ntfy_good, warn=ntfy_warn),
        tile("last ingest", _local_time(last_ingest, tz) if last_ingest else "never",
             warn=not last_ingest),
    ]
    return '<div class="statbar">' + "".join(tiles) + "</div>"


def _filter_bar(conn, active_technique: str | None, active_severity: str | None,
                active_order: str) -> str:
    """Filter the queue by technique and severity. Plain links (no JavaScript): each carries
    ?technique= / ?severity= which the route validates against a fixed allow-list before it ever
    reaches SQL. Only techniques that actually have an open case are offered."""
    from security_agent.core.scoring import SEVERITIES

    def q(technique: str | None, severity: str | None) -> str:
        parts = [f"order={esc(active_order)}"]
        if technique:
            parts.append(f"technique={esc(technique)}")
        if severity:
            parts.append(f"severity={esc(severity)}")
        return "/?" + "&amp;".join(parts)

    try:
        present = [
            (r["technique"], int(r["n"]))
            for r in conn.execute(
                "SELECT technique, count(*) AS n FROM cases WHERE status != 'closed' "
                "GROUP BY technique ORDER BY n DESC"
            ).fetchall()
        ]
    except sqlite3.Error:
        present = []

    tech_links = [
        (f'<b class="sort-on">all techniques</b>' if active_technique is None
         else f'<a class="nav" href="{q(None, active_severity)}">all techniques</a>')
    ]
    for slug, n in present:
        label = f"{_technique_label(slug)} ({n})"
        if slug == active_technique:
            tech_links.append(f'<b class="sort-on">{esc(label)}</b>')
        else:
            tech_links.append(f'<a class="nav" href="{q(slug, active_severity)}">{esc(label)}</a>')

    sev_links = [
        (f'<b class="sort-on">any severity</b>' if active_severity is None
         else f'<a class="nav" href="{q(active_technique, None)}">any severity</a>')
    ]
    for sev in SEVERITIES:
        if sev == active_severity:
            sev_links.append(f'<b class="sort-on">{esc(sev)}</b>')
        else:
            sev_links.append(f'<a class="nav" href="{q(active_technique, sev)}">{esc(sev)}</a>')

    return (
        '<p class="meta">technique: ' + " · ".join(tech_links) + "</p>"
        '<p class="meta">severity: ' + " · ".join(sev_links) + "</p>"
    )


def _report_picker(
    session: Session, *, window: str | None = None, tier: str | None = None
) -> str:
    """§24 P3's three tiers over a chosen time window, as a plain form.

    No JavaScript: the CSP is `default-src 'none'` and would run none, so the picker is radio
    buttons and a submit button. The options come from `period.WINDOWS` and `period.BUILDERS`, so
    the page cannot offer a window or tier the builder would reject.
    """
    windows = "".join(
        f'<label class="pick"><input type="radio" name="window" value="{esc(token)}"'
        + (" checked" if token == (window or "24h") else "")
        + f"> {esc(label)}</label>"
        for token, label in PERIOD_WINDOWS.items()
    )
    tiers = "".join(
        f'<label class="pick"><input type="radio" name="tier" value="{esc(name)}"'
        + (" checked" if name == (tier or "summary") else "")
        + f"> <b>{esc(name)}</b> — {esc(blurb)}</label>"
        for name, blurb in PERIOD_TIERS.items()
    )
    return (
        '<form method="post" action="/report">'
        f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'
        '<fieldset><legend>Period</legend>' + windows + "</fieldset>"
        '<fieldset><legend>Level of detail</legend>' + tiers + "</fieldset>"
        '<button type="submit">Generate a report</button> '
        '<small class="meta">built from the store when you press it, so it is current to the '
        "last ingest run — which every report states</small>"
        "</form>"
    )


#: Plain-English labels for the decision buttons, and which are reassuring vs weighty, so the
#: detail page can colour them. The action VALUES are unchanged — only how they are shown.
ACTION_LABELS = {
    "approve_recommendation": "Approve recommendation",
    "approve_pentest_check": "Approve pentest check",
    "one_more_round": "Ask one more round",
    "promote_tier2": "Escalate (tier 2)",
    "decline": "Decline",
    "dismiss": "Dismiss (benign)",
    "assign_me": "Assign to me",
    "unassign": "Unassign",
    "close_true_positive": "Close — True positive",
    "close_false_positive": "Close — False positive",
    "add_note": "Add note",
}

#: How each action button is coloured: `primary` (accent — the routine forward actions), `danger`
#: (red — confirming something malicious, or declining), or neutral (everything else).
_ACTION_KIND = {
    "approve_recommendation": "primary",
    "approve_pentest_check": "primary",
    "assign_me": "primary",
    "close_true_positive": "danger",
    "decline": "danger",
}

#: The action buttons grouped the way an analyst works a case, each group a labelled row.
_ACTION_GROUPS = (
    ("Ownership", ("assign_me", "unassign")),
    ("Triage", ("approve_recommendation", "approve_pentest_check", "one_more_round",
                "promote_tier2", "decline")),
    ("Close", ("close_true_positive", "close_false_positive", "dismiss")),
    ("Note", ("add_note",)),
)


def _action_form(case_id: int, session: Session, *, compact: bool = True) -> str:
    """Record a decision on a case (§16). POSTs action/reason/evidence to /case/<id>/action.

    compact=True (the queue rows): a dropdown + one button, to stay in a table cell.
    compact=False (the case page): each action is its own button, front-and-centre, so a decision
    is one obvious click — plus the reason/evidence inputs §16 requires for some of them."""
    if compact:
        options = "".join(
            f'<option value="{esc(a)}">{esc(ACTION_LABELS.get(a, a))}</option>' for a in ACTIONS
        )
        return (
            f'<form method="post" action="/case/{int(case_id)}/action">'
            f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'
            f'<select name="action">{options}</select>'
            '<input name="reason" placeholder="reason">'
            '<input name="evidence" placeholder="evidence (dismiss)">'
            '<button type="submit">record</button></form>'
        )

    # Front-and-centre: a button per action (same name="action", so the clicked one is submitted),
    # laid out in the groups an analyst works in — ownership, triage, close, note.
    groups_html = []
    for group_label, actions in _ACTION_GROUPS:
        buttons = "".join(
            f'<button type="submit" name="action" value="{esc(a)}" '
            f'class="act {_ACTION_KIND.get(a, "")}">{esc(ACTION_LABELS.get(a, a))}</button>'
            for a in actions
        )
        groups_html.append(
            f'<div class="act-group"><span class="act-group-l">{esc(group_label)}</span>'
            f'<div class="act-row">{buttons}</div></div>'
        )
    return (
        f'<form method="post" action="/case/{int(case_id)}/action" class="actions">'
        f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'
        '<div class="act-inputs">'
        '<label>Reason / note <input name="reason" '
        'placeholder="required to decline, close, escalate, or add a note"></label>'
        '<label>Benign evidence <input name="evidence" '
        'placeholder="required to dismiss — what proves it benign"></label>'
        "</div>"
        + "".join(groups_html)
        + '<p class="meta">The agent only ever recommends — these buttons are where a person '
        "decides, and nothing is carried out in the world. Decline, close (any disposition), "
        "escalate and notes need a reason; dismiss also needs the evidence that it is benign "
        "(§16).</p>"
        "</form>"
    )


def _page(title: str, body: str, *, refresh_seconds: int | None = None) -> str:
    """The page chrome and the one stylesheet (§16/B10 dashboard; §18 Ask panel).

    ``refresh_seconds`` adds a ``<meta http-equiv="refresh">`` so a page reloads itself. Only the
    review queue passes it (live monitoring); login and Ask do not, since a reload mid-typing would
    discard the field. It is a meta refresh, not script -- the CSP would run no JavaScript.

    DARK CONSOLE THEME (2026-12-05), restyled to match ``docs/purple-team-console.html``. This is a
    PRESENTATION change only -- every route, field name, action, security header and escaping path
    is untouched, so §16's safeguards and the review-queue behaviour are identical.

    Two hard constraints shape the CSS, both from the Content-Security-Policy above:

    - ``default-src 'none'`` means ``img-src``, ``font-src`` and ``script-src`` all fall back to
      none. So the stylesheet uses NO ``<script>``, NO ``<link>``/``@import``, and NO ``url(...)``
      (not even a data-URI): any of those would be blocked, and a script would be the very XSS §16
      exists to prevent. Everything is system fonts, inline CSS and one inline SVG. A unit test
      pins this.
    - Red is reserved for attacker-written text (the footer promises it). Severity and status are
      left in the plain ink colour so the one thing in red on the page is the value the visitor
      chose -- the ``.attacker`` span.
    """
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        + (f"<meta http-equiv=\"refresh\" content=\"{int(refresh_seconds)}\">"
           if refresh_seconds else "")
        + f"<title>{esc(title)} — ADS-TEK Security Agent</title>"
        # The one self-hosted script. `defer` so it runs after the DOM is parsed. It progressively
        # enhances pages that carry its hooks (the queue's live region, sortable tables); on a page
        # without them it does nothing, and with JS off every page still works as plain HTML+forms.
        "<script src=\"/static/console.js\" defer></script>"
        "<style>"
        ":root{--bg:#0b0f16;--panel:#131a25;--panel2:#0e141e;--line:#1f2a3a;--ink:#e8edf4;"
        "--dim:#95a3ba;--faint:#5d6b82;--accent:#6ea8fe;--good:#39c07d;--warn:#f0b24a;--bad:#f06a74;"
        "--sans:-apple-system,system-ui,'Segoe UI',Roboto,sans-serif;"
        "--mono:ui-monospace,'SF Mono',Menlo,Consolas,monospace;color-scheme:dark}"
        "*{box-sizing:border-box}html,body{margin:0}"
        "body{background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:14.5px;"
        "line-height:1.5;padding:22px 16px 48px;-webkit-font-smoothing:antialiased}"
        ".wrap{max-width:1140px;margin:0 auto}"
        "h1{font-size:19px;font-weight:600;letter-spacing:.2px;margin:0}"
        "a{color:var(--accent)}"
        "code{font-family:var(--mono);font-size:.86em;background:#0a1019;border:1px solid var(--line);"
        "border-radius:4px;padding:.06em .36em;color:#c6d3e6}"
        # header chrome
        "header{display:flex;align-items:flex-start;gap:14px;flex-wrap:wrap;margin-bottom:18px}"
        ".mark{width:40px;height:40px;border-radius:10px;flex:none;display:grid;place-items:center;"
        "background:#0f1a2b;border:1px solid var(--line)}.mark svg{width:22px;height:22px}"
        ".sub{color:var(--dim);font-size:12.5px;margin-top:3px}.grow{flex:1}"
        ".asof{font-family:var(--mono);font-size:11px;color:var(--faint);text-align:right;line-height:1.6}"
        # tables
        "table{border-collapse:collapse;width:100%;font-size:13px;background:var(--panel);"
        "border:1px solid var(--line);border-radius:12px;overflow:hidden}"
        "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #16202e;vertical-align:top}"
        "th{color:var(--faint);font-weight:600;font-size:11px;text-transform:uppercase;"
        "letter-spacing:.4px;background:var(--panel2)}tr:last-child td{border-bottom:0}"
        ".late{background:#1a150a}"
        # status bar: a row of small stat tiles
        ".statbar{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}"
        ".tile{flex:1 1 auto;min-width:92px;background:var(--panel);border:1px solid var(--line);"
        "border-radius:10px;padding:8px 12px}"
        ".tile-v{font-size:19px;font-weight:600;font-family:var(--mono);color:var(--ink)}"
        ".tile-v.t-warn{color:var(--warn)}.tile-v.t-good{color:var(--good)}"
        ".tile-l{font-size:11px;color:var(--dim);margin-top:2px}"
        # decision buttons on the case page
        ".actions{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px}"
        ".act-inputs{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:10px}"
        ".act-inputs label{font-size:12px;color:var(--dim);display:flex;flex-direction:column;gap:3px;flex:1 1 240px}"
        ".act-row{display:flex;flex-wrap:wrap;gap:8px}"
        ".act{font-family:var(--sans);font-size:13px;padding:.5rem .9rem;border-radius:8px;"
        "border:1px solid var(--line);background:var(--panel2);color:var(--ink);cursor:pointer}"
        ".act:hover{border-color:var(--accent)}"
        ".act.primary{background:#10361f;border-color:var(--good);color:#bdebcf}"
        ".act.danger{background:#2a1013;border-color:var(--bad);color:#f3c2c6}"
        # attacker-controlled text: unmistakable red, mono, dotted underline -- the footer's promise.
        ".attacker{color:var(--bad);background:#1a0d0f;border-bottom:1px dotted var(--bad);"
        "border-radius:3px;padding:0 .2em;font-family:var(--mono)}.none{color:var(--faint)}"
        # --- the console (2026-12-13): toolbar, chips, badges, SLA, sortable/clickable rows -------
        ".mono{font-family:var(--mono)}.num{text-align:right}"
        ".empty{color:var(--dim);background:var(--panel2);border:1px solid var(--line);"
        "border-radius:10px;padding:1rem}"
        # toolbar above the live table
        ".toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:4px 0 12px}"
        "#q-filter{flex:1 1 260px;max-width:360px;margin:0}"
        ".live-note{display:flex;align-items:center;gap:6px}"
        ".live-dot{width:8px;height:8px;border-radius:50%;background:var(--good);display:inline-block;"
        "box-shadow:0 0 0 0 var(--good)}"
        ".live-dot.pulse{animation:ping 1.1s ease-out}"
        "@keyframes ping{0%{box-shadow:0 0 0 0 #39c07d88}100%{box-shadow:0 0 0 7px #39c07d00}}"
        "kbd{font-family:var(--mono);font-size:10.5px;background:var(--panel2);border:1px solid "
        "var(--line);border-bottom-width:2px;border-radius:4px;padding:0 4px;color:var(--dim)}"
        # sortable headers + clickable rows
        ".tablewrap{overflow-x:auto;border-radius:12px}"
        "#queue-table th[data-sort]{cursor:pointer;user-select:none;white-space:nowrap}"
        "#queue-table th[data-sort]:hover{color:var(--accent)}"
        "#queue-table th[aria-sort=ascending]::after{content:' ▲';color:var(--accent)}"
        "#queue-table th[aria-sort=descending]::after{content:' ▼';color:var(--accent)}"
        ".qrow{cursor:pointer}.qrow:hover{background:#121c2b}"
        ".qrow.row-sel{background:#15233a;box-shadow:inset 3px 0 0 var(--accent)}"
        # severity chips
        ".chip{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;"
        "letter-spacing:.3px;border:1px solid transparent;white-space:nowrap}"
        ".sev-critical{background:#2a0e12;color:#ff9aa3;border-color:#f06a7455}"
        ".sev-high{background:#2a1c0a;color:#f6c477;border-color:#f0b24a55}"
        ".sev-medium{background:#2a2608;color:#ece08a;border-color:#d9cf5a44}"
        ".sev-low{background:#0e2130;color:#9fcbe6;border-color:#6ea8fe44}"
        ".sev-info{background:#161d28;color:var(--dim);border-color:var(--line)}"
        # status badges
        ".badge{display:inline-block;font-size:10.5px;text-transform:uppercase;letter-spacing:.4px;"
        "padding:2px 7px;border-radius:5px;border:1px solid var(--line);color:var(--dim);"
        "background:var(--panel2);white-space:nowrap}"
        ".st-needs{color:#f6c477;border-color:#f0b24a55}.st-triaging{color:#9fcbe6;border-color:#6ea8fe55}"
        ".st-new{color:var(--dim)}.st-closed{color:var(--faint)}"
        # SLA pill
        ".sla{font-size:11px;font-family:var(--mono);padding:1px 7px;border-radius:5px;white-space:nowrap}"
        ".sla-breached{background:#2a0e12;color:#ff9aa3}.sla-soon{background:#2a1c0a;color:#f6c477}"
        ".sla-ok{background:#0f2418;color:#8fe3b4}.sla-none{color:var(--faint)}"
        # ATT&CK id next to the technique; owner
        ".attack{display:inline-block;font-family:var(--mono);font-size:10.5px;color:var(--faint);"
        "margin-left:6px}.owner{color:var(--ink)}"
        # grouped action rows on the case page
        ".act-group{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:.35rem 0}"
        ".act-group-l{font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;color:var(--faint);"
        "min-width:70px}"
        # verdict/observable panels on the case page
        ".panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;"
        "padding:12px 14px;margin:0 0 14px}"
        # responsive: tiles/toolbar already wrap; the dense table scrolls sideways on a phone
        "@media(max-width:760px){body{padding:14px 10px 40px}.tile{min-width:72px;padding:6px 9px}"
        ".tile-v{font-size:16px}#q-filter{max-width:none}.live-note{font-size:10px}"
        "th,td{padding:7px 8px}}"
        # notices
        ".warn{background:#1a150a;border-left:3px solid var(--warn);color:#f3d9a6;"
        "padding:.6rem .8rem;border-radius:0 8px 8px 0}.bad{color:var(--bad)}"
        ".hint{color:var(--dim);background:var(--panel2);border:1px solid var(--line);"
        "padding:.6rem .8rem;border-radius:8px}"
        ".nav{margin-left:.6rem;color:var(--accent);text-decoration:none}.nav:hover{text-decoration:underline}"
        # form controls
        "input,select,textarea{font:14px/1.5 var(--sans);background:var(--panel2);color:var(--ink);"
        "border:1px solid var(--line);border-radius:7px;padding:.45rem .6rem;margin:0 .2rem}"
        "input::placeholder,textarea::placeholder{color:var(--faint)}"
        "input:focus,select:focus,textarea:focus{outline:2px solid var(--accent);outline-offset:1px}"
        "textarea{width:100%;box-sizing:border-box;margin:.4rem 0;resize:vertical}"
        "button{cursor:pointer;font:600 13px var(--sans);padding:.45rem .9rem;border-radius:7px;"
        "border:1px solid var(--line);background:var(--panel2);color:var(--ink)}"
        "button:hover{border-color:var(--accent);color:var(--accent)}"
        "button.quiet{color:var(--dim);font-weight:400}form.inline{display:inline;margin:0}"
        # the report picker and the report itself
        "fieldset{border:1px solid var(--line);border-radius:9px;background:var(--panel2);"
        "margin:0 0 .9rem;padding:.7rem .9rem}"
        "legend{color:var(--dim);font-size:11.5px;text-transform:uppercase;letter-spacing:.08em;"
        "padding:0 .35rem}"
        ".pick{display:block;padding:.2rem 0;color:var(--ink)}.pick b{color:var(--accent)}"
        "pre.report{background:var(--panel2);border:1px solid var(--line);border-radius:9px;"
        "padding:1rem;overflow-x:auto;white-space:pre-wrap;font-family:var(--mono);"
        "font-size:12.5px;line-height:1.55;color:#cfdaea;margin-top:1rem}"
        # ask: the question bubble
        ".asked{background:var(--panel2);border:1px solid var(--line);padding:.6rem .8rem;"
        "border-radius:8px;margin:1rem 0 .4rem}"
        ".qlabel{font-weight:700;color:var(--accent);margin-right:.4rem}"
        # ask: the answer card
        ".ans{border:1px solid var(--line);background:var(--panel);border-radius:10px;"
        "padding:.9rem 1rem;margin:.2rem 0 1rem}.ans.refused{border-color:#f06a7455;background:#160d0f}"
        ".atag{font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--faint);"
        "margin-bottom:.3rem}.ans.refused .atag{color:var(--bad)}"
        ".atext{white-space:pre-wrap;font-size:14.5px}"
        ".cites{margin-top:.7rem}.cites .k,.meta{font-size:11px;color:var(--faint);font-family:var(--mono)}"
        ".cite{font-family:var(--mono);font-size:11px;background:#0c1a13;border:1px solid #39c07d44;"
        "border-radius:4px;padding:1px 6px;margin-right:4px;color:#8fe3b4}"
        ".meta{margin-top:.5rem}"
        ".prop{margin-top:.6rem;background:#101826;border-left:3px solid var(--accent);"
        "border-radius:0 7px 7px 0;padding:.5rem .75rem;font-size:12.5px}"
        ".ptag{font-family:var(--mono);font-size:10px;text-transform:uppercase;color:var(--accent);"
        "font-weight:700;margin-right:.4rem}"
        # The chat transcript (§18 "a chat panel"). It scrolls on its own so the box you type in
        # stays put as the conversation grows; `column-reverse` keeps the newest turn in view with
        # no JavaScript (which the CSP would not run anyway).
        ".chat{max-height:62vh;overflow-y:auto;padding:.1rem .4rem;margin:.6rem 0 1rem;"
        "border:1px solid var(--line);border-radius:10px;background:var(--panel2);"
        "display:flex;flex-direction:column-reverse}"
        ".chat>.turn{flex:0 0 auto}"
        # Inside a turn, normal order: question, then the rewrite note, then the answer. Only the
        # TURNS are reversed by the container above.
        ".turn{display:block}"
        # A reply that searched nothing is styled differently from one that did: a friendly reply
        # with no citations must not look like a records answer that found nothing worth citing.
        ".ans.chatty{border-style:dashed;border-color:#2a3647;background:var(--panel2)}"
        ".ans.chatty .atag{color:var(--dim)}"
        # A rewritten follow-up, shown rather than substituted silently.
        ".rewritten{font-size:13px;color:#f3d9a6;background:#1a150a;border-left:3px solid var(--warn);"
        "padding:.35rem .6rem;border-radius:0 5px 5px 0;margin:0 0 .4rem}"
        ".rewritten .k{text-transform:uppercase;font-size:11px;letter-spacing:.5px;color:var(--warn);"
        "margin-right:.4rem;font-weight:700}"
        "footer{color:var(--faint);font-size:11.5px;margin-top:26px;line-height:1.6}"
        "</style></head><body><div class=\"wrap\">"
        "<header><div class=\"mark\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#6ea8fe\" "
        "stroke-width=\"1.7\" stroke-linecap=\"round\" stroke-linejoin=\"round\">"
        "<path d=\"M12 2l8 3v6c0 5-3.5 8-8 11-4.5-3-8-6-8-11V5z\"/>"
        "<path d=\"M9 12l2 2 4-4\"/></svg></div>"
        f"<div><h1>{esc(title)}</h1>"
        "<div class=\"sub\">ADS-TEK Security Agent — SOC · recommend-only</div></div>"
        "<div class=\"grow\"></div>"
        "<div class=\"asof\">local-first · nothing leaves the Mac<br>"
        "dashboard 127.0.0.1:8010 · staging 127.0.0.1:8088</div></header>"
        f"<main>{body}</main>"
        "<footer>Recommend-only: every action here is recorded for a person to carry out. "
        "Values marked in red were written by the visitor and are data, not instructions.</footer>"
        "</div></body></html>"
    )


def run(*, host: str = BIND_HOST, port: int = BIND_PORT) -> None:
    """Serve the dashboard. Refuses to bind anywhere but loopback (§16, B10)."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError(
            f"the dashboard binds to loopback only; {host!r} would expose a page that approves "
            "security actions and renders attacker-written text (§16)"
        )
    # Tell the Host-header check which port we are actually on. Without this, `--port` bound
    # successfully and then refused every request with 421 (see `_bound_port`).
    global _bound_port
    _bound_port = int(port)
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

    def ask_panel_factory(conn: sqlite3.Connection, ledger):
        """§18's panel, routed through §15's one gateway process on :8002 (no Ollama fallback,
        so the dashboard does not become a second queue). Returns None when the model is
        unreachable, which the route reports rather than faking an empty answer."""
        from security_agent.capabilities.soc.ask_tools import build_soc_panel
        from security_agent.core.model.gateway import ModelGateway
        from security_agent.core.model.remote import RemoteGatewayBackend

        backend = RemoteGatewayBackend(
            config.get("gateway.url", default="http://127.0.0.1:8002"),
            model=config.get("model.name", default="qwen3:8b"),
            ollama_fallback=False,
        )
        if not backend.available():
            return None
        gateway = ModelGateway(backend, ledger=ledger, clock=clock)
        return build_soc_panel(conn, gateway, ledger=ledger, clock=clock)

    # §19's declared staging list, read from `handoff.allowed_targets`. Threaded from HERE because
    # this is the only place a real config exists: the dashboard is the one production caller that
    # constructs a TaskQueue (approving a verification), so without this the config key stays
    # unread no matter how configurable `tasks.py` is. A malformed list raises at startup rather
    # than at the moment somebody approves a check.
    from security_agent.core.orchestrator.tasks import allowed_targets_from

    # A store built before the technique key (schema v1) has no `technique` column. The loop's
    # CaseBuilder migrates it on start, but a person may open the dashboard FIRST, and the queue's
    # ?technique= filter queries that column directly -- so migrate here too (idempotent, additive,
    # the same call the loop makes). Without this, `/?technique=xss` on a fresh v1 store would 500.
    try:
        from security_agent.capabilities.soc.cases.builder import CaseBuilder

        _mconn = conn_factory()
        try:
            CaseBuilder(_mconn).ensure_schema()
        finally:
            _mconn.close()
    except sqlite3.Error:
        # A missing or unreadable store is reported per-request by the routes, not here; startup
        # must not crash on it.
        pass

    app = build_app(
        conn_factory=conn_factory,
        ledger_factory=ledger_factory,
        clock=clock,
        ask_panel_factory=ask_panel_factory,
        allowed_targets=allowed_targets_from(config),
        queue_order=config.get("ui.queue_order", default=DEFAULT_QUEUE_ORDER),
        display_timezone=config.get("ui.timezone", default=DEFAULT_DISPLAY_TIMEZONE),
        # The same folder `security-agent period-report --out` and `report` write to, so a report
        # generated from the button and one generated from the CLI land together.
        report_dir=config.root / "reports",
    )
    uvicorn.run(app, host=host, port=port, log_level="info")
