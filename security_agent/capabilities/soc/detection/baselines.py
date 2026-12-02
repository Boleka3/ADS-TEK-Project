"""L3 baselines: what normal looks like, per endpoint (BUILD-SPEC §11).

§11 is specific and the specificity is the point: baselines are learned **per endpoint**, over
``baseline_window_days: 7``, and **only from labelled-benign generator traffic on staging**.

Why "only from labelled-benign" is not a detail: if a baseline is learned from whatever happened
to arrive, then an attacker who scans for an hour teaches the system that scanning is normal. The
baseline would widen to cover the attack and the detector would go quiet exactly when it mattered.
So this module will not learn from a source it cannot prove is benign, and says so rather than
falling back to "everything we have".

**Where the label comes from.** The Locust generator writes every request id it caused to
``staging/answers/benign.jsonl``, and the SOC **never reads that file** (§8) -- it is the truth key
used afterwards for scoring. So the label cannot come from there either. What identifies generator
traffic inside `soc.db` is its **ingest source and its client address**: the generator runs in its
own container on the `edge` network, so its `source.ip` is the container's, distinct from the
host's. That is a property of the lab layout (§8), it is recorded here, and
:func:`benign_source_ips` is the one place it is decided.

**An unlearned baseline is not a quiet one.** Until a baseline has enough traffic it reports
``status="insufficient"`` and nothing is compared against it. A detector that silently treats "no
baseline" as "within baseline" would pass every test and catch nothing.
"""

from __future__ import annotations

import sqlite3
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

from security_agent.core import store

SCHEMA_NAME = "soc_baselines"
SCHEMA_VERSION = 1

SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS baselines (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        url_path       TEXT    NOT NULL,
        method         TEXT    NOT NULL,
        learned_from   TEXT    NOT NULL,
        window_days    INTEGER NOT NULL,
        requests       INTEGER NOT NULL,
        distinct_ips   INTEGER NOT NULL,
        status_mix     TEXT    NOT NULL,
        median_per_hour REAL   NOT NULL,
        p95_per_hour   REAL    NOT NULL,
        max_per_hour   REAL    NOT NULL,
        status         TEXT    NOT NULL,
        learned_at     TEXT    NOT NULL,
        UNIQUE (url_path, method)
    )
    """,
    "CREATE INDEX IF NOT EXISTS baselines_path ON baselines (url_path)",
)

#: §11: `baseline_window_days: 7`.
WINDOW_DAYS = 7

#: A baseline needs this many benign requests before it is used for anything. Below it, the
#: baseline exists but is marked `insufficient` and never compared against.
MIN_REQUESTS = 30

#: ...and this many distinct hours, so one busy minute cannot become "normal for the week".
MIN_HOURS = 2

#: How far above the learned p95 an hour has to be before it is called unusual. 3x is deliberately
#: blunt for v1: §22's false-positive bar governs the whole system, and a tight multiplier here
#: spends that budget on volume noise instead of on attacks.
DEVIATION_MULTIPLE = 3.0


@dataclass(frozen=True)
class Baseline:
    url_path: str
    method: str
    requests: int
    distinct_ips: int
    status_mix: dict[str, int]
    median_per_hour: float
    p95_per_hour: float
    max_per_hour: float
    status: str
    learned_from: str
    window_days: int = WINDOW_DAYS

    @property
    def usable(self) -> bool:
        return self.status == "learned"

    @property
    def why_unusable(self) -> str | None:
        if self.usable:
            return None
        return (
            f"{self.requests} benign requests over the window is below the minimum of "
            f"{MIN_REQUESTS}, so nothing is compared against this baseline. It is not a "
            f"statement that {self.method} {self.url_path} is quiet."
        )


@dataclass(frozen=True)
class Deviation:
    url_path: str
    method: str
    observed_per_hour: float
    baseline_p95: float
    multiple: float
    severity: str = "Low"

    @property
    def title(self) -> str:
        return (
            f"{self.method} {self.url_path}: {self.observed_per_hour:.0f} requests in an hour "
            f"against a benign p95 of {self.baseline_p95:.0f} ({self.multiple:.1f}x)"
        )


def _window_start(now: str, days: int) -> str:
    moment = datetime.strptime(now[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    return (moment - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def benign_source_ips(conn: sqlite3.Connection) -> list[str]:
    """The addresses whose traffic we can prove is the generator's (§8).

    The generator runs in its own container on the `edge` network; the pentest code and a browser
    reach the WAF from the host, which Docker presents as the gateway address. So generator
    traffic is "the client addresses that are NOT the gateway", and the gateway is identified by
    being the address the host's own probe traffic arrives from.

    This returns an empty list when it cannot tell them apart, and callers must treat that as
    "cannot learn a baseline" -- never as "learn from everything".
    """
    rows = conn.execute(
        """
        SELECT source_ip, count(DISTINCT request_id) AS n
        FROM events
        WHERE dataset = 'nginx.access' AND source_ip IS NOT NULL
        GROUP BY source_ip ORDER BY n DESC
        """
    ).fetchall()
    if len(rows) < 2:
        # Only one client address has ever been seen, so generator traffic cannot be told from
        # host traffic. Refuse rather than guess.
        return []

    # The Docker gateway is the host's address: x.x.x.1 on the bridge network. Everything else on
    # the lab networks is a container, which in this lab means the generator.
    return [row["source_ip"] for row in rows if not str(row["source_ip"]).endswith(".1")]


def learn(
    conn: sqlite3.Connection,
    *,
    now: str,
    window_days: int = WINDOW_DAYS,
    benign_ips: Sequence[str] | None = None,
) -> list[Baseline]:
    """Learn a per-endpoint baseline from labelled-benign traffic only."""
    ips = list(benign_ips) if benign_ips is not None else benign_source_ips(conn)
    if not ips:
        return []

    since = _window_start(now, window_days)
    placeholders = ", ".join("?" for _ in ips)
    rows = conn.execute(
        f"""
        SELECT url_path, method,
               substr(timestamp, 1, 13) AS hour,
               count(DISTINCT request_id) AS n,
               count(DISTINCT source_ip) AS ips,
               group_concat(status_code) AS statuses
        FROM events
        WHERE dataset = 'nginx.access'
          AND timestamp >= ?
          AND source_ip IN ({placeholders})
        GROUP BY url_path, method, hour
        """,
        (since, *ips),
    ).fetchall()

    per_endpoint: dict[tuple[str, str], list[sqlite3.Row]] = {}
    for row in rows:
        per_endpoint.setdefault((row["url_path"], row["method"]), []).append(row)

    learned: list[Baseline] = []
    for (path, method), hours in sorted(per_endpoint.items()):
        counts = [int(h["n"]) for h in hours]
        total = sum(counts)
        status_mix: dict[str, int] = {}
        for hour in hours:
            for code in (hour["statuses"] or "").split(","):
                if code:
                    status_mix[code] = status_mix.get(code, 0) + 1

        enough = total >= MIN_REQUESTS and len(counts) >= MIN_HOURS
        ordered = sorted(counts)
        p95 = (
            ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
            if ordered
            else 0.0
        )
        learned.append(
            Baseline(
                url_path=path,
                method=method,
                requests=total,
                distinct_ips=max(int(h["ips"]) for h in hours),
                status_mix=status_mix,
                median_per_hour=float(statistics.median(counts)) if counts else 0.0,
                p95_per_hour=float(p95),
                max_per_hour=float(max(counts)) if counts else 0.0,
                status="learned" if enough else "insufficient",
                learned_from=f"generator traffic from {', '.join(sorted(ips))}",
                window_days=window_days,
            )
        )
    return learned


def save(conn: sqlite3.Connection, baselines: Iterable[Baseline], *, at: str) -> int:
    import json

    store.apply_schema(conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)
    written = 0
    with store.transaction(conn):
        for baseline in baselines:
            conn.execute(
                "INSERT INTO baselines (url_path, method, learned_from, window_days, requests, "
                "distinct_ips, status_mix, median_per_hour, p95_per_hour, max_per_hour, status, "
                "learned_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (url_path, method) DO UPDATE SET "
                "  learned_from=excluded.learned_from, window_days=excluded.window_days, "
                "  requests=excluded.requests, distinct_ips=excluded.distinct_ips, "
                "  status_mix=excluded.status_mix, median_per_hour=excluded.median_per_hour, "
                "  p95_per_hour=excluded.p95_per_hour, max_per_hour=excluded.max_per_hour, "
                "  status=excluded.status, learned_at=excluded.learned_at",
                (
                    baseline.url_path,
                    baseline.method,
                    baseline.learned_from,
                    baseline.window_days,
                    baseline.requests,
                    baseline.distinct_ips,
                    json.dumps(baseline.status_mix, sort_keys=True),
                    baseline.median_per_hour,
                    baseline.p95_per_hour,
                    baseline.max_per_hour,
                    baseline.status,
                    at,
                ),
            )
            written += 1
    return written


def load(conn: sqlite3.Connection) -> dict[tuple[str, str], Baseline]:
    import json

    try:
        rows = conn.execute("SELECT * FROM baselines").fetchall()
    except sqlite3.Error:
        return {}
    out: dict[tuple[str, str], Baseline] = {}
    for row in rows:
        out[(row["url_path"], row["method"])] = Baseline(
            url_path=row["url_path"],
            method=row["method"],
            requests=row["requests"],
            distinct_ips=row["distinct_ips"],
            status_mix=json.loads(row["status_mix"]),
            median_per_hour=row["median_per_hour"],
            p95_per_hour=row["p95_per_hour"],
            max_per_hour=row["max_per_hour"],
            status=row["status"],
            learned_from=row["learned_from"],
            window_days=row["window_days"],
        )
    return out


def deviations(
    conn: sqlite3.Connection,
    *,
    now: str,
    exclude_ips: Sequence[str] = (),
) -> tuple[list[Deviation], list[str]]:
    """Endpoints busier than their benign baseline in the last hour.

    Returns the deviations **and** the list of endpoints that could not be checked because their
    baseline is insufficient. The second list is not a footnote: it is the coverage gap, and the
    caller is expected to report it.
    """
    known = load(conn)
    if not known:
        return [], ["no baselines have been learned at all"]

    moment = datetime.strptime(now[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    since = (moment - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    clause = ""
    params: list[Any] = [since]
    if exclude_ips:
        clause = f" AND source_ip NOT IN ({', '.join('?' for _ in exclude_ips)})"
        params.extend(exclude_ips)

    rows = conn.execute(
        "SELECT url_path, method, count(DISTINCT request_id) AS n FROM events "
        f"WHERE dataset = 'nginx.access' AND timestamp >= ?{clause} "
        "GROUP BY url_path, method",
        params,
    ).fetchall()

    found: list[Deviation] = []
    uncheckable: list[str] = []
    for row in rows:
        key = (row["url_path"], row["method"])
        baseline = known.get(key)
        if baseline is None:
            uncheckable.append(f"{row['method']} {row['url_path']}: no baseline")
            continue
        if not baseline.usable:
            uncheckable.append(f"{row['method']} {row['url_path']}: {baseline.why_unusable}")
            continue
        threshold = max(baseline.p95_per_hour * DEVIATION_MULTIPLE, float(MIN_HOURS))
        if row["n"] > threshold:
            found.append(
                Deviation(
                    url_path=row["url_path"],
                    method=row["method"],
                    observed_per_hour=float(row["n"]),
                    baseline_p95=baseline.p95_per_hour,
                    multiple=(
                        row["n"] / baseline.p95_per_hour if baseline.p95_per_hour else float("inf")
                    ),
                )
            )
    return found, uncheckable
