"""ntfy notifications: counts only (BUILD-SPEC §17, CLAUDE.md).

This is the **only** thing in the whole system that leaves the Mac, so §17's rule is absolute:

    Never on the phone: IPs, URLs, payloads, usernames or log text. The free topic is effectively
    a password; the details stay on the local dashboard.

That rule is enforced **structurally**, not by being careful. A caller cannot pass a message
string: it passes counts, and this module builds the text. Then :func:`assert_safe` checks the
built text against patterns for everything §17 forbids and **refuses to send** if any match --
including on messages this module built itself, because a future edit here is exactly how a
payload would start leaking.

``NTFY_TOPIC`` unset means notifications are off (§17). Off is the default, and a missing topic is
never treated as an error: the system works without a phone.
"""

from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

#: §17: the topic is a secret, from the environment only. Unset = off.
TOPIC_ENV = "NTFY_TOPIC"
SERVER_ENV = "NTFY_SERVER"
DEFAULT_SERVER = "https://ntfy.sh"

#: §17's daily brief time.
BRIEF_HOUR_LOCAL = 9
BRIEF_TIMEZONE = "Africa/Cairo"

#: What may never appear in an outgoing message. These are checked against the FINAL text.
_FORBIDDEN = (
    # An IPv4 address, in any of the forms a log would carry it.
    (re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "an IP address"),
    # An IPv6 address, loosely.
    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F]{0,4}\b"), "an IPv6 address"),
    # A URL or a path. `/` alone is too common in prose, so a path needs a second segment or a
    # scheme, which is what a real URL or endpoint always has.
    (re.compile(r"https?://|\bwww\.", re.I), "a URL"),
    (re.compile(r"(?<![\w)])/[A-Za-z0-9_.-]+/"), "a URL path"),
    (re.compile(r"(?<![\w)])/(?:rest|api|admin|ftp|assets)\b", re.I), "an endpoint"),
    # An email address or a username@host.
    (re.compile(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}"), "an email address"),
    # Attack payload shapes. If any of these reach the phone, log text got through.
    (re.compile(r"<\s*script|onerror\s*=|javascript:", re.I), "a script payload"),
    (re.compile(r"\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\b", re.I), "a SQL payload"),
    (re.compile(r"\.\./|%2e%2e|/etc/passwd", re.I), "a traversal payload"),
    # A query string.
    (re.compile(r"[?&][A-Za-z0-9_]+="), "a query string"),
    # A long opaque token: a request id, a hash, a session value.
    (re.compile(r"\b[0-9a-f]{16,}\b", re.I), "an identifier or hash"),
    # A user agent.
    (re.compile(r"\b(?:Mozilla|curl|sqlmap|nikto|gobuster|python-requests)\b", re.I),
     "a user agent"),
)

#: §17's instant-ping reasons, each once per case. `high` is Boleka's 2026-12-12 amendment (he
#: asked for High-severity cases to ping, not only Critical); the SOC layer decides when it applies.
PING_REASONS = ("honeytoken", "critical", "high", "likely_succeeded", "handoff_reproduced")


class UnsafeNotification(RuntimeError):
    """The message would have carried something §17 forbids. Nothing was sent."""


def topic() -> str | None:
    value = os.environ.get(TOPIC_ENV, "").strip()
    return value or None


def enabled() -> bool:
    """§17: unset topic = notifications off. Off is not an error."""
    return topic() is not None


def assert_safe(text: str) -> None:
    """Refuse any message carrying what §17 forbids.

    Applied to every message, including the ones built here. The point is not to catch a careless
    caller -- callers cannot pass text at all -- but to catch a careless *edit to this file*, which
    is the only realistic way a payload would ever reach the phone.
    """
    for pattern, what in _FORBIDDEN:
        match = pattern.search(text)
        if match:
            raise UnsafeNotification(
                f"refusing to send: the message contains {what} ({match.group(0)!r}). "
                "§17 allows counts only; the details stay on the local dashboard."
            )


@dataclass(frozen=True)
class Ping:
    """One instant ping. Counts, a reason, and a little FIXED context -- never a detail.

    ``technique`` and ``alert_count`` are the 2026-12-12 enrichment: a classification label from a
    closed set (not attacker text) and a number. They make a ping triageable on the lock screen
    ("SQL injection, 12 alerts") while carrying nothing §17 forbids. ``assert_safe`` still runs over
    the finished text, so even these can never smuggle a payload through.
    """

    reason: str
    case_id: int
    severity: str
    technique: str | None = None
    alert_count: int | None = None

    def render(self) -> str:
        if self.reason not in PING_REASONS:
            raise ValueError(f"unknown ping reason {self.reason!r}; expected {PING_REASONS}")
        what = {
            "honeytoken": "A honeytoken was touched",
            "critical": "A Critical case opened",
            "high": "A High case opened",
            "likely_succeeded": "An attack likely succeeded",
            "handoff_reproduced": "A hand-off reproduced a vulnerability",
        }[self.reason]
        # The case id is a small integer, not an identifier that leaks anything, and it is the one
        # thing that makes the dashboard reachable: "open case 41".
        context = ""
        if self.technique:
            context = f" {self.technique}"
            if self.alert_count is not None:
                context += f", {self.alert_count} alert" + ("s" if self.alert_count != 1 else "")
            context += "."
        elif self.alert_count is not None:
            context = f" {self.alert_count} alert" + ("s" if self.alert_count != 1 else "") + "."
        return f"{what}. Case {self.case_id} ({self.severity}).{context} Details on the dashboard."


@dataclass(frozen=True)
class DailyBrief:
    """§17's 09:00 brief: counts only."""

    new_cases: int
    by_severity: dict[str, int]
    waiting_for_you: int
    oldest_waiting_hours: int | None
    handoffs: int
    coverage_gaps: int
    ai_backlog: int
    late: bool = False
    gap_hours: int | None = None

    def render(self) -> str:
        severities = ", ".join(
            f"{count} {name}" for name, count in sorted(self.by_severity.items()) if count
        )
        parts = [f"SOC 24h: {self.new_cases} new cases" + (f" ({severities})" if severities else "")]
        waiting = f"{self.waiting_for_you} waiting for you"
        if self.waiting_for_you and self.oldest_waiting_hours is not None:
            waiting += f" (oldest {self.oldest_waiting_hours}h)"
        parts.append(waiting)
        parts.append(f"{self.handoffs} hand-off" + ("s" if self.handoffs != 1 else ""))
        parts.append(
            "coverage: no gaps" if not self.coverage_gaps
            else f"coverage: {self.coverage_gaps} gap(s)"
        )
        parts.append(f"AI backlog {self.ai_backlog}")
        text = " · ".join(parts)
        if self.late:
            # §17: if the Mac was asleep, send it on wake, MARKED late, with the gap reported.
            gap = f" (gap {self.gap_hours}h)" if self.gap_hours is not None else ""
            text = f"[late{gap}] {text}"
        return text


def send(text: str, *, title: str = "ADS-TEK Security Agent", priority: str = "default",
         timeout: int = 10) -> bool:
    """Send one message, after checking it. Returns False when notifications are off.

    A failure to reach ntfy is NOT raised: the phone is a convenience, and an unreachable public
    server must never stop detection. It returns False so a caller can record the miss.
    """
    assert_safe(text)
    assert_safe(title)

    current_topic = topic()
    if current_topic is None:
        return False

    server = os.environ.get(SERVER_ENV, DEFAULT_SERVER).rstrip("/")
    request = urllib.request.Request(
        f"{server}/{current_topic}",
        data=text.encode("utf-8"),
        headers={"Title": title, "Priority": priority},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except (urllib.error.URLError, OSError):
        return False


def ping(case_id: int, *, reason: str, severity: str, technique: str | None = None,
         alert_count: int | None = None, ledger=None, at: str | None = None) -> bool:
    """§17: one instant ping per case, for the reasons it lists.

    `technique`/`alert_count` are optional SAFE context (a fixed label and a number). A High case
    pings at "default" priority, below honeytoken/Critical, so the phone still ranks them."""
    message = Ping(
        reason=reason, case_id=case_id, severity=severity,
        technique=technique, alert_count=alert_count,
    ).render()
    sent = send(message, priority="high" if reason in ("honeytoken", "critical") else "default")
    if ledger is not None:
        from security_agent.core.ledger import ResultKind

        ledger.append(
            actor="core/notify",
            action="ntfy_ping",
            input=f"case {case_id} ({reason})",
            # The ledger's case column, which this was leaving NULL. §17's "one ping per case" is
            # enforced by asking the ledger whether this case was pinged, and that query cannot
            # match a NULL -- so a re-triage would have pinged again, and §16's "ask one more
            # round" sends cases back deliberately.
            case=str(case_id),
            result=("sent" if sent else "not sent: notifications are off or ntfy was unreachable"),
            result_kind=ResultKind.OK if sent else ResultKind.EMPTY,
            at=at,
            # The MESSAGE is recorded locally, which is fine: the ledger never leaves the Mac.
            details={"message": message, "reason": reason, "enabled": enabled()},
        )
    return sent


def brief_due(now: datetime | None = None) -> bool:
    """Whether the 09:00 Africa/Cairo brief is due in this hour."""
    try:
        from zoneinfo import ZoneInfo

        local = (now or datetime.now(timezone.utc)).astimezone(ZoneInfo(BRIEF_TIMEZONE))
    except Exception:  # noqa: BLE001 - no tz database; fall back to UTC and say so by being late
        local = now or datetime.now(timezone.utc)
    return local.hour == BRIEF_HOUR_LOCAL
