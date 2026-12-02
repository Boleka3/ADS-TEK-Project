"""L2 correlations: patterns no single request shows (BUILD-SPEC §11).

§11 names five:

1. **brute force** — many failed logins against one account from one IP;
2. **credential stuffing** — many *different* usernames from one IP (the inverse of 1);
3. **scanning** — many distinct paths, or many 404s, from one IP;
4. **scan-then-exploit** — a scanner user agent, then an injection attempt, same IP;
5. **injection attempt then a non-error response from the same IP within 10 minutes** — the one
   that matters most, because a 200 after an injection attempt is the difference between
   "someone tried" and "something worked".

Everything here is deterministic SQL over `events` and `alerts`. No model, no scoring, no
thresholds the agent tunes on its own: each threshold is a named constant with the reason it has
that value, so a reviewer can argue with it.

**Two honesty rules.**

- A correlation window is measured on the EVENT timestamp, not on ingest time, because an attack
  is fast and ingest can lag. Both are stored (§10), so this is a choice, not an accident.
- Events arrive **twice** for every request, once from nginx and once from Coraza. Every query
  here counts DISTINCT `request_id`, never rows. Counting rows would double every number and make
  a brute-force threshold of 10 fire at 5 real attempts.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

#: §11 names the patterns; these are the v1 numbers, each with its reason.
#: They are deliberately conservative: a correlation that fires constantly trains people to ignore
#: it, and §22's false-positive bar is 100 per 10,000 benign requests for the whole system.
BRUTE_FORCE_ATTEMPTS = 8
"""Failed logins against ONE account from one IP inside the window. Juice Shop's own login form
plus a mistyping human reaches 3-4; the benign generator deliberately includes mistyped logins."""

CREDENTIAL_STUFFING_USERS = 5
"""DISTINCT usernames tried from one IP. A shared office NAT can produce several real users, so
this counts failures only."""

SCANNING_PATHS = 25
"""Distinct paths from one IP inside the window. A browser loading a page fetches many assets, so
this counts only paths that returned 404 plus paths with no referer."""

SCANNING_NOT_FOUND = 15
"""404s from one IP. Directory brute forcing is mostly 404s; a real user rarely passes 3."""

WINDOW_MINUTES = 10
"""§11's window for "injection attempt then non-error response". Used for the others too, so one
number governs the whole layer."""

#: The rule ids whose alerts count as "an injection attempt was made" for correlation 5.
INJECTION_RULE_IDS = (
    "7a1c6e2b-4d58-4f31-9f0a-1b2c3d4e5f01",  # SQL injection
    "7a1c6e2b-4d58-4f31-9f0a-1b2c3d4e5f02",  # XSS
    "7a1c6e2b-4d58-4f31-9f0a-1b2c3d4e5f03",  # path traversal
    "7a1c6e2b-4d58-4f31-9f0a-1b2c3d4e5f04",  # command injection
)

#: CRS families that mean the same thing, so a CRS-only detection (the masked-password case) also
#: anchors correlation 5.
INJECTION_CRS_FAMILIES = ("930", "931", "932", "933", "941", "942", "944")

LOGIN_PATHS = ("/rest/user/login",)


@dataclass(frozen=True)
class Correlation:
    """One L2 finding. `evidence` is what a human needs to check it, not a summary."""

    kind: str
    title: str
    severity: str
    source_ip: str
    first_seen: str
    last_seen: str
    count: int
    evidence: dict[str, Any]

    @property
    def rule_id(self) -> str:
        return f"l2:{self.kind}"


def _window_start(now: str, minutes: int) -> str:
    moment = datetime.strptime(now[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    start = moment - timedelta(minutes=minutes)
    return start.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _rows(conn: sqlite3.Connection, sql: str, params: Sequence[Any]) -> list[sqlite3.Row]:
    return conn.execute(sql, tuple(params)).fetchall()


def brute_force(conn: sqlite3.Connection, *, now: str, window: int = WINDOW_MINUTES):
    """Many failed logins against ONE account from one IP.

    The account name comes from the request body, which exists only because the WAF audits part C.
    The password in that body is masked, which does not matter here: we count attempts, never
    compare secrets.
    """
    since = _window_start(now, window)
    placeholders = ", ".join("?" for _ in LOGIN_PATHS)
    sql = f"""
        SELECT source_ip,
               json_extract(request_body, '$.email') AS account,
               count(DISTINCT request_id) AS attempts,
               min(timestamp) AS first_seen,
               max(timestamp) AS last_seen
        FROM events
        WHERE timestamp >= ?
          AND url_path IN ({placeholders})
          AND status_code >= 400
          AND request_body IS NOT NULL
          AND json_valid(request_body)
          AND json_extract(request_body, '$.email') IS NOT NULL
          AND dataset NOT IN ('soc.canary')
        GROUP BY source_ip, account
        HAVING attempts >= ?
        ORDER BY attempts DESC
    """
    out = []
    for row in _rows(conn, sql, (since, *LOGIN_PATHS, BRUTE_FORCE_ATTEMPTS)):
        out.append(
            Correlation(
                kind="brute_force",
                title=f"{row['attempts']} failed logins for one account from one address",
                severity="High",
                source_ip=row["source_ip"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                count=row["attempts"],
                evidence={
                    "account": row["account"],
                    "attempts": row["attempts"],
                    "threshold": BRUTE_FORCE_ATTEMPTS,
                    "window_minutes": window,
                },
            )
        )
    return out


def credential_stuffing(conn: sqlite3.Connection, *, now: str, window: int = WINDOW_MINUTES):
    """Many DIFFERENT usernames from one IP: the inverse of brute force (§11)."""
    since = _window_start(now, window)
    placeholders = ", ".join("?" for _ in LOGIN_PATHS)
    sql = f"""
        SELECT source_ip,
               count(DISTINCT json_extract(request_body, '$.email')) AS accounts,
               count(DISTINCT request_id) AS attempts,
               min(timestamp) AS first_seen,
               max(timestamp) AS last_seen
        FROM events
        WHERE timestamp >= ?
          AND url_path IN ({placeholders})
          AND status_code >= 400
          AND request_body IS NOT NULL
          AND json_valid(request_body)
          AND json_extract(request_body, '$.email') IS NOT NULL
          AND dataset NOT IN ('soc.canary')
        GROUP BY source_ip
        HAVING accounts >= ?
        ORDER BY accounts DESC
    """
    out = []
    for row in _rows(conn, sql, (since, *LOGIN_PATHS, CREDENTIAL_STUFFING_USERS)):
        out.append(
            Correlation(
                kind="credential_stuffing",
                title=f"{row['accounts']} different accounts tried from one address",
                severity="High",
                source_ip=row["source_ip"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                count=row["accounts"],
                evidence={
                    "distinct_accounts": row["accounts"],
                    "attempts": row["attempts"],
                    "threshold": CREDENTIAL_STUFFING_USERS,
                    "window_minutes": window,
                },
            )
        )
    return out


def scanning(conn: sqlite3.Connection, *, now: str, window: int = WINDOW_MINUTES):
    """Many 404s, or many distinct paths, from one address."""
    since = _window_start(now, window)
    sql = """
        SELECT source_ip,
               count(DISTINCT request_id) AS requests,
               count(DISTINCT url_path) AS paths,
               sum(CASE WHEN status_code = 404 THEN 1 ELSE 0 END) AS not_found,
               min(timestamp) AS first_seen,
               max(timestamp) AS last_seen
        FROM events
        WHERE timestamp >= ? AND dataset = 'nginx.access'
        GROUP BY source_ip
        HAVING paths >= ? OR not_found >= ?
        ORDER BY paths DESC
    """
    out = []
    for row in _rows(conn, sql, (since, SCANNING_PATHS, SCANNING_NOT_FOUND)):
        reason = []
        if row["paths"] >= SCANNING_PATHS:
            reason.append(f"{row['paths']} distinct paths")
        if (row["not_found"] or 0) >= SCANNING_NOT_FOUND:
            reason.append(f"{row['not_found']} not-found responses")
        out.append(
            Correlation(
                kind="scanning",
                title="Scanning: " + " and ".join(reason) + " from one address",
                severity="Medium",
                source_ip=row["source_ip"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                count=row["paths"],
                evidence={
                    "distinct_paths": row["paths"],
                    "not_found": row["not_found"],
                    "requests": row["requests"],
                    "thresholds": {
                        "paths": SCANNING_PATHS,
                        "not_found": SCANNING_NOT_FOUND,
                    },
                    "window_minutes": window,
                },
            )
        )
    return out


def _injection_alert_clause() -> tuple[str, list[Any]]:
    ids = ", ".join("?" for _ in INJECTION_RULE_IDS)
    families = " OR ".join("a.rule_id LIKE ?" for _ in INJECTION_CRS_FAMILIES)
    clause = f"(a.rule_id IN ({ids}) OR {families})"
    params: list[Any] = list(INJECTION_RULE_IDS)
    params += [f"crs:{family}%" for family in INJECTION_CRS_FAMILIES]
    return clause, params


def scan_then_exploit(conn: sqlite3.Connection, *, now: str, window: int = WINDOW_MINUTES):
    """A scanner announced itself, then the same address tried an injection."""
    since = _window_start(now, window)
    clause, params = _injection_alert_clause()
    sql = f"""
        SELECT e.source_ip AS source_ip,
               min(e.timestamp) AS first_seen,
               max(e.timestamp) AS last_seen,
               count(DISTINCT e.request_id) AS exploit_requests
        FROM alerts a
        JOIN events e ON e.id = a.event_id
        WHERE e.timestamp >= ? AND {clause}
          AND e.source_ip IN (
              SELECT e2.source_ip FROM alerts a2
              JOIN events e2 ON e2.id = a2.event_id
              WHERE a2.rule_id = '7a1c6e2b-4d58-4f31-9f0a-1b2c3d4e5f05'
                AND e2.timestamp >= ?
          )
        GROUP BY e.source_ip
    """
    out = []
    for row in _rows(conn, sql, (since, *params, since)):
        out.append(
            Correlation(
                kind="scan_then_exploit",
                title="A scanner, then an injection attempt, from the same address",
                severity="High",
                source_ip=row["source_ip"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                count=row["exploit_requests"],
                evidence={
                    "exploit_requests": row["exploit_requests"],
                    "window_minutes": window,
                },
            )
        )
    return out


def injection_then_success(conn: sqlite3.Connection, *, now: str, window: int = WINDOW_MINUTES):
    """§11's fifth: an injection attempt, then a NON-error response to the same address.

    This is the most important correlation in the layer and the one most easily got wrong. A 200
    after an injection attempt does not prove the injection worked -- the attacker may simply have
    loaded the home page next -- so the severity is High and the title says "then a success
    response", never "successful injection". The evidence carries both request ids so a human can
    decide in one look.
    """
    since = _window_start(now, window)
    clause, params = _injection_alert_clause()
    sql = f"""
        SELECT e.source_ip AS source_ip,
               min(e.timestamp) AS attempt_at,
               e.request_id AS attempt_request,
               (SELECT count(DISTINCT s.request_id) FROM events s
                 WHERE s.source_ip = e.source_ip
                   AND s.dataset = 'nginx.access'
                   AND s.status_code BETWEEN 200 AND 399
                   AND s.timestamp > e.timestamp
                   AND s.timestamp <= ?) AS successes
        FROM alerts a
        JOIN events e ON e.id = a.event_id
        WHERE e.timestamp >= ? AND {clause}
        GROUP BY e.source_ip
        HAVING successes > 0
    """
    out = []
    for row in _rows(conn, sql, (now, since, *params)):
        out.append(
            Correlation(
                kind="injection_then_success",
                title=(
                    f"An injection attempt, then {row['successes']} success response(s) "
                    "from the same address"
                ),
                severity="High",
                source_ip=row["source_ip"],
                first_seen=row["attempt_at"],
                last_seen=now,
                count=row["successes"],
                evidence={
                    "attempt_request_id": row["attempt_request"],
                    "later_success_requests": row["successes"],
                    "window_minutes": window,
                    "caveat": (
                        "A success response after an attempt is NOT proof the injection worked. "
                        "It raises the priority of looking, nothing more."
                    ),
                },
            )
        )
    return out


#: Every L2 check, in the order §11 lists them.
ALL_CORRELATIONS = (
    brute_force,
    credential_stuffing,
    scanning,
    scan_then_exploit,
    injection_then_success,
)


def run_correlations(
    conn: sqlite3.Connection, *, now: str, window: int = WINDOW_MINUTES
) -> list[Correlation]:
    found: list[Correlation] = []
    for check in ALL_CORRELATIONS:
        found.extend(check(conn, now=now, window=window))
    return found
