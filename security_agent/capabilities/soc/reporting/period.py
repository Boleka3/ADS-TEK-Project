"""Period reports: everything in a time window, in three tiers (BUILD-SPEC §24 P3, §28).

`incident.py` answers *"what happened in case 41?"*. This answers *"what happened in the last 24
hours?"* — which is the question somebody actually asks when they sit down, and the one the agent
could not answer until now. The tiers are `core/reporting/tiers.py`'s, unchanged, so a period
report reads like a case report and merges with the pentest capability's at Combine:

- **summary** — counts, the busiest sources, what is waiting on a person.
- **engineer** — the same plus per-case detail, bounded (see ``MAX_CASES_DETAILED``).
- **remediation** — fix now / fix next / fix later, from what the window actually contains.

**Freshness is part of the report, not a footnote.** A report is only current to the last ingest
run. Ask for "the last hour" while the loop is stopped and an honest answer is *"nothing was
ingested in that hour; here is when the pipeline last ran"* — not an empty report that reads like a
quiet hour. So every tier opens with :func:`freshness`, and a window that extends before the first
ingest run, or that contains no ingest run at all, says so in "Not covered".

**Windows are closed, not open-ended.** `last 24 hours` means `[now - 24h, now]` measured on the
EVENT timestamp, not ingest time — an attack is fast and ingest can lag, so an ingest-time window
would file the attacker's steps under the moment we happened to read them (the same choice
`incident.py` makes for timelines, for the same reason).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Sequence

from security_agent.capabilities.soc.reporting.incident import _coverage_gaps
from security_agent.core.reporting.tiers import (
    Citation,
    Claim,
    Report,
    Section,
    bucket_by_severity,
    remediation_sections,
    severity_table,
    utc_now,
)

#: The windows the dashboard offers, in the order it offers them. Keyed by the token the CLI and
#: the form both use, so there is ONE list and the UI cannot drift from what the code accepts.
WINDOWS: dict[str, tuple[str, timedelta]] = {
    "1h": ("last hour", timedelta(hours=1)),
    "12h": ("last 12 hours", timedelta(hours=12)),
    "24h": ("last 24 hours", timedelta(hours=24)),
    "72h": ("last 72 hours", timedelta(hours=72)),
    "week": ("last week", timedelta(days=7)),
    "month": ("last month", timedelta(days=30)),
}

#: "last month" at engineer detail over a busy store would be a document nobody reads, built from
#: a query nobody waits for. The cap is stated in the report rather than silently truncating.
MAX_CASES_DETAILED = 25

#: How many rows a "busiest sources" or "rules fired" table shows.
TOP_N = 10


def window_bounds(window: str, *, now: str) -> tuple[datetime, datetime]:
    """``(start, end)`` in UTC for a window token. Raises ``KeyError`` for an unknown token."""
    if window not in WINDOWS:
        raise KeyError(
            f"unknown window {window!r}; expected one of {', '.join(WINDOWS)}"
        )
    end = _parse(now) or datetime.now(timezone.utc)
    return end - WINDOWS[window][1], end


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _ago(then: datetime | None, *, end: datetime) -> str:
    if then is None:
        return "never"
    seconds = max(0, int((end - then).total_seconds()))
    if seconds < 90:
        return f"{seconds}s ago"
    if seconds < 5400:
        return f"{seconds // 60}m ago"
    if seconds < 172800:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


# --- what the window contains ------------------------------------------------------------------


@dataclass
class Freshness:
    """How current the picture is. Computed before anything else, because every other number in
    the report is only as true as this."""

    last_event_at: datetime | None
    last_run_at: datetime | None
    runs_in_window: int
    events_in_window: int
    malformed_in_window: int
    first_run_ever: datetime | None

    def render(self, *, end: datetime) -> list[str]:
        return [
            f"- **Last event ingested:** {_iso(self.last_event_at) if self.last_event_at else 'never'}"
            f" ({_ago(self.last_event_at, end=end)})",
            f"- **Last ingest run:** {_iso(self.last_run_at) if self.last_run_at else 'never'}"
            f" ({_ago(self.last_run_at, end=end)})",
            f"- **Ingest runs inside this window:** {self.runs_in_window}",
            f"- **Events stored inside this window:** {self.events_in_window}"
            + (f" · {self.malformed_in_window} line(s) rejected as malformed"
               if self.malformed_in_window else ""),
            "",
        ]


@dataclass
class Window:
    """Everything the report needs, read once."""

    token: str
    label: str
    start: datetime
    end: datetime
    freshness: Freshness
    cases: list[dict[str, Any]]
    alerts_by_severity: dict[str, int]
    rules_fired: list[tuple[str, int, str]]
    top_sources: list[tuple[str, int, int]]
    total_requests: int
    suppressed: int

    @property
    def scope(self) -> str:
        return f"{self.label} ({_iso(self.start)} to {_iso(self.end)})"


def collect(
    conn: sqlite3.Connection, *, window: str, now: str | None = None
) -> Window:
    """Read the window's figures. One place, so the three tiers cannot disagree with each other."""
    at = now or utc_now()
    start, end = window_bounds(window, now=at)
    lo, hi = _iso(start), _iso(end)

    freshness = Freshness(
        last_event_at=_parse(_scalar(conn, "SELECT max(last_event_at) FROM ingest_state")),
        last_run_at=_parse(_scalar(conn, "SELECT max(last_run_at) FROM ingest_state")),
        first_run_ever=_parse(_scalar(conn, "SELECT min(first_run_at) FROM ingest_state")),
        runs_in_window=_count(
            conn, "SELECT count(*) FROM ingest_runs WHERE started_at BETWEEN ? AND ?", (lo, hi)
        ),
        events_in_window=_count(
            conn,
            "SELECT count(*) FROM events WHERE timestamp BETWEEN ? AND ? "
            "AND dataset NOT IN ('soc.canary')",
            (lo, hi),
        ),
        malformed_in_window=_count(
            conn,
            "SELECT coalesce(sum(malformed), 0) FROM ingest_runs WHERE started_at BETWEEN ? AND ?",
            (lo, hi),
        ),
    )

    # A case counts as "in the window" when it was ACTIVE in it: either opened inside it or still
    # receiving alerts inside it. A case opened last week and attacked again an hour ago belongs in
    # the last-hour report -- filtering on opened_at alone would hide exactly the long-running
    # intrusion a reader most needs to see.
    cases = [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM cases WHERE (opened_at BETWEEN ? AND ?) "
            "OR (last_alert_at BETWEEN ? AND ?) ORDER BY priority, last_alert_at DESC",
            (lo, hi, lo, hi),
        ).fetchall()
    ]

    alerts_by_severity: dict[str, int] = {}
    for row in conn.execute(
        "SELECT severity, count(*) AS n FROM alerts WHERE detected_at BETWEEN ? AND ? "
        "GROUP BY severity",
        (lo, hi),
    ).fetchall():
        alerts_by_severity[str(row["severity"])] = int(row["n"])

    rules_fired = [
        (str(row["rule_title"]), int(row["n"]), str(row["severity"]))
        for row in conn.execute(
            "SELECT rule_title, severity, count(*) AS n FROM alerts "
            "WHERE detected_at BETWEEN ? AND ? GROUP BY rule_title, severity "
            "ORDER BY n DESC LIMIT ?",
            (lo, hi, TOP_N),
        ).fetchall()
    ]

    top_sources = [
        (str(row["source_ip"]), int(row["alerts"]), int(row["rules"]))
        for row in conn.execute(
            "SELECT source_ip, count(*) AS alerts, count(DISTINCT rule_id) AS rules "
            "FROM alerts WHERE detected_at BETWEEN ? AND ? AND source_ip IS NOT NULL "
            "GROUP BY source_ip ORDER BY alerts DESC LIMIT ?",
            (lo, hi, TOP_N),
        ).fetchall()
    ]

    return Window(
        token=window,
        label=WINDOWS[window][0],
        start=start,
        end=end,
        freshness=freshness,
        cases=cases,
        alerts_by_severity=alerts_by_severity,
        rules_fired=rules_fired,
        top_sources=top_sources,
        total_requests=freshness.events_in_window,
        suppressed=_count(
            conn,
            "SELECT count(*) FROM suppressions WHERE suppressed_at BETWEEN ? AND ?",
            (lo, hi),
        ),
    )


def _scalar(conn: sqlite3.Connection, sql: str) -> str | None:
    try:
        row = conn.execute(sql).fetchone()
    except sqlite3.Error:
        return None
    return None if row is None else (row[0] if row[0] is not None else None)


def _count(conn: sqlite3.Connection, sql: str, params: Sequence[Any] = ()) -> int:
    try:
        row = conn.execute(sql, tuple(params)).fetchone()
    except sqlite3.Error:
        return 0
    return int(row[0] or 0) if row else 0


# --- what the window does NOT cover ------------------------------------------------------------


def not_covered(window: Window, conn: sqlite3.Connection) -> list[str]:
    """The window's own gaps, then the standing ones.

    The window-specific entries are the point of this function: a reader asking for a month cannot
    tell from an empty report whether the month was quiet or whether the agent was switched off for
    most of it, and that difference is the whole value of the artefact.
    """
    gaps: list[str] = []
    f = window.freshness

    if f.runs_in_window == 0:
        gaps.append(
            f"**No ingest run happened inside this window.** Nothing was read from any log "
            f"between {_iso(window.start)} and {_iso(window.end)}, so every count below is 0 "
            f"because the pipeline was not running, NOT because the window was quiet. The last "
            f"run was {_iso(f.last_run_at) if f.last_run_at else 'never'}."
        )
    elif f.last_event_at and f.last_event_at < window.start:
        gaps.append(
            f"The most recent event in the whole store is {_iso(f.last_event_at)}, which is "
            f"BEFORE this window begins. The window contains no traffic because none was "
            f"ingested in it."
        )

    if f.first_run_ever and f.first_run_ever > window.start:
        gaps.append(
            f"This window starts at {_iso(window.start)} but the agent's first ingest run was "
            f"{_iso(f.first_run_ever)}. Everything before that was never observed by this agent, "
            f"so the earlier part of the window is a blind spot, not a quiet period."
        )

    if f.malformed_in_window:
        gaps.append(
            f"{f.malformed_in_window} log line(s) in this window were rejected as malformed and "
            "are counted but not parsed, so their content is not evidence here."
        )

    if window.suppressed:
        gaps.append(
            f"{window.suppressed} alert(s) in this window were suppressed by the allow-list; they "
            "are stored with their reason and are NOT counted in the figures above."
        )

    capped = max(0, len(window.cases) - MAX_CASES_DETAILED)
    if capped:
        gaps.append(
            f"{capped} further case(s) active in this window are not detailed individually "
            f"(detail is capped at {MAX_CASES_DETAILED}); they are included in every count."
        )

    gaps.extend(_coverage_gaps(conn))
    return gaps


def _header(window: Window) -> Section:
    return Section(
        title="How current this is",
        body=["Every figure below is only as current as the last ingest run.", ""]
        + window.freshness.render(end=window.end),
    )


def _case_line(case: Mapping[str, Any]) -> str:
    marker = " **(honeytoken)**" if case.get("is_honeytoken") else ""
    overflow = (
        f" (+{case['suppressed_overflow']} capped)" if case.get("suppressed_overflow") else ""
    )
    return (
        f"case {case['case_id']}{marker} — `{case['source_ip']}` → {case['destination']} · "
        f"{case['severity']} · {case['status']} · {case['evidence_state']} · "
        f"{case['alert_count']}{overflow} alert(s), last {case['last_alert_at']}"
    )


# --- the three tiers ---------------------------------------------------------------------------


def summary_report(conn: sqlite3.Connection, *, window: str, now: str | None = None) -> Report:
    """The brief view: what came in, who was loudest, what is waiting on a person."""
    w = collect(conn, window=window, now=now)
    report = Report(
        tier="summary",
        title=f"SOC period report — {w.label}",
        generated_at=utc_now(),
        scope=w.scope,
        not_covered=not_covered(w, conn),
    )
    report.sections.append(_header(w))

    total_alerts = sum(w.alerts_by_severity.values())
    waiting = [c for c in w.cases if c["status"] in ("new", "needs_human", "triaging")]
    report.sections.append(
        Section(
            title="What came in",
            body=[
                f"**{w.total_requests}** request(s) stored, **{total_alerts}** alert(s), "
                f"**{len(w.cases)}** case(s) active in this window "
                f"({len(waiting)} waiting on a person).",
                "",
            ]
            + severity_table(w.alerts_by_severity),
            claims=[
                Claim(
                    text=(
                        "No alert was raised in this window. That is a count of what the rules "
                        "matched, not a finding about the traffic"
                    ),
                    is_absence=True,
                )
            ]
            if not total_alerts
            else [],
        )
    )

    if w.top_sources:
        report.sections.append(
            Section(
                title="Busiest sources",
                body=["| source | alerts | distinct rules |", "| --- | --- | --- |"]
                + [f"| `{ip}` | {n} | {rules} |" for ip, n, rules in w.top_sources]
                + [
                    "",
                    "The source address is written by whoever sent the request.",
                    "",
                ],
            )
        )

    if w.rules_fired:
        report.sections.append(
            Section(
                title="Detections raised",
                body=["| rule | severity | count |", "| --- | --- | --- |"]
                + [f"| {title} | {sev} | {n} |" for title, n, sev in w.rules_fired]
                + [""],
            )
        )

    report.sections.append(
        Section(
            title="Waiting on a person",
            body=[
                "Nothing in this report was carried out. These are the cases a person still has "
                "to decide on.",
                "",
            ]
            + ([f"- {_case_line(c)}" for c in waiting[:MAX_CASES_DETAILED]] or
               ["No case in this window is waiting on a person."])
            + [""],
        )
    )
    return report


def engineer_report(conn: sqlite3.Connection, *, window: str, now: str | None = None) -> Report:
    """The full view: the summary's figures plus per-case detail, bounded and cited."""
    w = collect(conn, window=window, now=now)
    report = Report(
        tier="engineer",
        title=f"SOC period report (engineer) — {w.label}",
        generated_at=utc_now(),
        scope=w.scope,
        not_covered=not_covered(w, conn),
    )
    report.sections.append(_header(w))

    total_alerts = sum(w.alerts_by_severity.values())
    report.sections.append(
        Section(
            title="Totals",
            body=[
                f"- Requests stored: **{w.total_requests}**",
                f"- Alerts: **{total_alerts}**",
                f"- Cases active: **{len(w.cases)}**",
                f"- Alerts suppressed by the allow-list: **{w.suppressed}**",
                f"- Ingest runs: **{w.freshness.runs_in_window}**",
                "",
            ]
            + severity_table(w.alerts_by_severity),
        )
    )

    if w.rules_fired:
        report.sections.append(
            Section(
                title="Rules that fired",
                body=["| rule | severity | count |", "| --- | --- | --- |"]
                + [f"| {title} | {sev} | {n} |" for title, n, sev in w.rules_fired]
                + [""],
            )
        )

    detail = Section(
        title=f"Cases in detail (up to {MAX_CASES_DETAILED})",
        body=["Each case cites its own id; follow it with "
              "`security-agent report --case N` for the full timeline and evidence.", ""],
    )
    for case in w.cases[:MAX_CASES_DETAILED]:
        detail.claims.append(
            Claim(
                text=_case_line(case),
                citations=(Citation(kind="case", ref=str(case["case_id"])),),
            )
        )
    if not w.cases:
        detail.claims.append(
            Claim(
                text="No case was active in this window",
                is_absence=True,
            )
        )
    report.sections.append(detail)

    if w.top_sources:
        report.sections.append(
            Section(
                title="Sources",
                body=["| source | alerts | distinct rules |", "| --- | --- | --- |"]
                + [f"| `{ip}` | {n} | {rules} |" for ip, n, rules in w.top_sources]
                + ["", "The source address is attacker-written.", ""],
            )
        )
    return report


def remediation_report(conn: sqlite3.Connection, *, window: str, now: str | None = None) -> Report:
    """Prioritised proposals from what this window contains. Nothing is carried out."""
    w = collect(conn, window=window, now=now)
    report = Report(
        tier="remediation",
        title=f"SOC period report (remediation) — {w.label}",
        generated_at=utc_now(),
        scope=w.scope,
        not_covered=not_covered(w, conn),
    )
    report.sections.append(_header(w))

    items: list[tuple[str, str]] = []
    for case in w.cases:
        if case.get("is_honeytoken"):
            items.append(
                (
                    "Critical",
                    f"Case {case['case_id']}: a honeytoken was touched by `{case['source_ip']}`. "
                    "The token sits in one known place nothing legitimate reaches, so decide on "
                    "this one first.",
                )
            )
        elif case["status"] in ("new", "needs_human", "triaging"):
            items.append(
                (
                    str(case["severity"]),
                    f"Case {case['case_id']}: `{case['source_ip']}` → {case['destination']}, "
                    f"{case['alert_count']} alert(s), still {case['status']}. Review and record a "
                    "decision.",
                )
            )

    for title, count, severity in w.rules_fired:
        if count >= 50:
            items.append(
                (
                    severity,
                    f"`{title}` fired {count} time(s) in this window. Either the traffic is "
                    "sustained or the rule is noisy here — worth deciding which, because a noisy "
                    "rule costs attention on every future report.",
                )
            )

    if not items:
        items.append(
            (
                "Informational",
                "Nothing in this window needs an action. This reflects what was logged and "
                "matched, and the gaps listed under 'Not covered' still apply.",
            )
        )

    report.sections.extend(remediation_sections(bucket_by_severity(items)))
    return report


#: tier name -> builder, so the CLI and the dashboard share one table.
BUILDERS: dict[str, Callable[..., Report]] = {
    "summary": summary_report,
    "engineer": engineer_report,
    "remediation": remediation_report,
}


def build(
    conn: sqlite3.Connection, *, tier: str, window: str, now: str | None = None
) -> Report:
    """One report. Raises ``KeyError`` for an unknown tier or window."""
    if tier not in BUILDERS:
        raise KeyError(f"unknown tier {tier!r}; expected one of {', '.join(BUILDERS)}")
    return BUILDERS[tier](conn, window=window, now=now)
