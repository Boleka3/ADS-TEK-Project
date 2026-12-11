"""When the SOC pings the phone, and what the daily brief counts (BUILD-SPEC §17).

`core/notify.py` was the **fourth** subsystem found complete, tested and with no caller — after
§19's task contract, §14's fact store and §14's recall index. Nothing imported it, so §17 was an
entire spec section that could not fire.

This module is the SOC's side of it: which cases earn a ping, and what the 09:00 brief counts.
`core/notify` stays generic — it knows about topics, redaction and rendering, and nothing about
cases.

The three rules that shape it
-----------------------------
**"Unset = notifications off" (§17).** `NTFY_TOPIC` is a secret from the environment. With it
unset `send` returns False and nothing leaves the Mac, which is also why wiring this is safe: the
default is silence. Every call is recorded in the ledger either way, so "off" is visible rather
than indistinguishable from "nothing happened".

**"Instant ping, ONCE per case (bursts grouped)" (§17).** `notify.ping` does not dedupe -- it
sends what it is given -- so the once-per-case rule lives here, in :func:`already_pinged`, which
asks the ledger. The ledger is the right place: it is the record of everything the agent did, it
survives restarts, and a second mechanism would be a second truth.

**"Never on the phone: IPs, URLs, payloads, usernames or log text" (§17).** This module never
builds message text. It chooses a REASON from a closed set and hands `core/notify` the case id and
severity; that module renders the sentence and runs `assert_safe` over it. A capability that could
write its own message text is a capability that could leak -- so it cannot.
"""

from __future__ import annotations

import sqlite3
from typing import Any

#: §17's triggers, in the order they are checked. A honeytoken touch wins over Critical because it
#: is the more specific fact, and a reader seeing "Critical case opened" for a honeytoken would
#: learn less from it.
#:
#: `handoff_reproduced` is the fourth reason `core/notify` knows and is deliberately NOT here:
#: §17 marks it "from Combine on", and nothing can reproduce anything until the pentest capability
#: answers tasks.
#: `high` is Boleka's amendment (2026-12-12): §17 as written triggers on honeytoken, Critical and
#: likely-succeeded only. He asked for High-severity cases to ping too, so a High case now earns a
#: (lower-priority) ping. It is checked AFTER critical so a Critical case still reads "Critical".
TRIGGERS = ("honeytoken", "critical", "high", "likely_succeeded")

#: Evidence states that mean an attack likely succeeded (§11's vocabulary, §17's trigger).
SUCCEEDED_STATES = frozenset({"corroborated", "verified"})

#: Short, FIXED technique labels for the phone. These are classifications from a closed set, never
#: attacker-written text, so they carry nothing §17 forbids -- and `notify.assert_safe` still checks
#: the finished message. Deliberately plain words: no slashes, paths or payload shapes that a
#: forbidden-pattern would (rightly) stop. Anything unmapped falls back to "activity".
PING_TECHNIQUE_LABELS = {
    "sql-injection": "SQL injection",
    "xss": "XSS",
    "path-traversal": "path traversal",
    "command-injection": "command injection",
    "prompt-injection": "prompt injection",
    "scanner": "scanner activity",
    "session-fixation": "session fixation",
    "crs": "WAF rule hit",
    "honeytoken": "honeytoken",
    "other": "activity",
}


def ping_technique_label(slug: str | None) -> str:
    return PING_TECHNIQUE_LABELS.get(str(slug or ""), "activity")


def reason_for(case: dict[str, Any], *, verdict: str | None = None) -> str | None:
    """Which of §17's reasons this case earns, or None.

    A dismissed case earns no ping whatever its severity: §17's pings are "something needs your
    attention", and a case the agent closed does not. The honeytoken floor (§11) already forbids
    dismissing a honeytoken case, so this cannot silence one.
    """
    if verdict == "dismiss":
        return None
    if case.get("is_honeytoken"):
        return "honeytoken"
    if str(case.get("severity")) == "Critical":
        return "critical"
    if str(case.get("severity")) == "High":
        return "high"
    if str(case.get("evidence_state")) in SUCCEEDED_STATES:
        return "likely_succeeded"
    return None


def already_pinged(conn: sqlite3.Connection, case_id: int) -> bool:
    """§17's "once per case", asked of the ledger.

    `notify.ping` sends whatever it is given, so without this a re-triage would ping again -- and
    re-triage is normal: §16's "ask one more round" sends a case back deliberately.
    """
    try:
        row = conn.execute(
            "SELECT 1 FROM ledger WHERE action = 'ntfy_ping' AND case_id = ? LIMIT 1",
            (str(case_id),),
        ).fetchone()
    except sqlite3.Error:
        # Cannot tell. Treat it as already pinged: a missed ping is a nuisance, a duplicated one
        # at 03:00 trains a person to ignore the channel.
        return True
    return row is not None


def ping_for_case(
    conn: sqlite3.Connection,
    *,
    case: dict[str, Any],
    verdict: str | None,
    ledger: Any = None,
    at: str | None = None,
    pinger: Any = None,
) -> dict[str, Any]:
    """Ping the phone if §17 says this case earns one. Returns what was decided, for the ledger.

    `pinger` is injectable so tests never touch the network -- and so that a test cannot pass by
    accidentally sending to a real topic.
    """
    from security_agent.core import notify

    reason = reason_for(case, verdict=verdict)
    if reason is None:
        return {"pinged": False, "why": "no §17 trigger applies to this case"}

    case_id = int(case["case_id"])
    if already_pinged(conn, case_id):
        return {"pinged": False, "reason": reason, "why": "§17: one ping per case, already sent"}

    # A little SAFE context for the phone (Boleka, 2026-12-12): the technique (a fixed label, not
    # attacker text) and the alert count (a number). Enough to triage "SQLi, 12 alerts" without
    # opening the dashboard; still no IP, URL, payload or log text -- those stay local (§17), and
    # `notify.assert_safe` re-checks the finished message.
    alert_count = case.get("alert_count")
    try:
        alert_count = int(alert_count) if alert_count is not None else None
    except (TypeError, ValueError):
        alert_count = None

    send_ping = pinger if pinger is not None else notify.ping
    sent = send_ping(
        case_id,
        reason=reason,
        severity=str(case.get("severity") or "unknown"),
        technique=ping_technique_label(case.get("technique")),
        alert_count=alert_count,
        ledger=ledger,
        at=at,
    )
    return {
        "pinged": bool(sent),
        "reason": reason,
        "why": (
            "sent" if sent
            else "notifications are off (NTFY_TOPIC unset) or ntfy was unreachable"
        ),
    }


# --- §17's 09:00 brief: counts only -------------------------------------------------------------


def _count(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> int:
    try:
        return int(conn.execute(sql, params).fetchone()[0] or 0)
    except sqlite3.Error:
        return 0


def daily_brief(conn: sqlite3.Connection, *, now: str, late: bool = False,
                gap_hours: int | None = None) -> Any:
    """§17's brief, built from counts. No IPs, URLs, payloads, usernames or log text — by
    construction, because nothing here reads any of those columns.
    """
    from security_agent.core.notify import DailyBrief

    since = _minus_hours(now, 24)

    by_severity: dict[str, int] = {}
    try:
        for row in conn.execute(
            "SELECT severity, count(*) AS n FROM cases WHERE opened_at >= ? GROUP BY severity",
            (since,),
        ).fetchall():
            by_severity[str(row["severity"])] = int(row["n"])
    except sqlite3.Error:
        by_severity = {}

    waiting = _count(
        conn, "SELECT count(*) FROM cases WHERE status IN ('new', 'needs_human', 'triaging')"
    )
    oldest = None
    try:
        row = conn.execute(
            "SELECT min(opened_at) AS o FROM cases "
            "WHERE status IN ('new', 'needs_human', 'triaging')"
        ).fetchone()
        if row and row["o"]:
            oldest = _hours_between(str(row["o"]), now)
    except sqlite3.Error:
        oldest = None

    return DailyBrief(
        new_cases=sum(by_severity.values()),
        by_severity=by_severity,
        waiting_for_you=waiting,
        oldest_waiting_hours=oldest,
        handoffs=_count(conn, "SELECT count(*) FROM tasks WHERE status = 'approved'"),
        # A coverage gap is a request seen in one log and not the other (§10, I14) -- the same
        # definition `metrics` reports, not a second one.
        coverage_gaps=_coverage_gaps(conn),
        # Cases the agent has not reached a verdict on. "AI backlog" is work queued for the agent,
        # which is not the same as `waiting_for_you`: that is work queued for a person.
        ai_backlog=_count(conn, "SELECT count(*) FROM cases WHERE status = 'new'"),
        late=late,
        gap_hours=gap_hours,
    )


def _coverage_gaps(conn: sqlite3.Connection) -> int:
    from security_agent.capabilities.soc.metrics import _volume

    volume = _volume(conn)
    return sum(volume.one_sided.values()) if volume else 0


def _minus_hours(timestamp: str, hours: int) -> str:
    from datetime import timedelta

    moment = _parse(timestamp)
    if moment is None:
        return timestamp
    return (moment - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _hours_between(start: str, end: str) -> int | None:
    a, b = _parse(start), _parse(end)
    if a is None or b is None:
        return None
    return max(0, int((b - a).total_seconds() // 3600))


def _parse(value: str):
    from security_agent.capabilities.soc.metrics import _parse as parse_timestamp

    return parse_timestamp(value)
