"""Incident reports for a case: timeline, scoping, the three tiers, postmortem (§24 P3).

Everything here is built from the database and cites it. Nothing is written from the model's
summary of the database, because a report is the one artefact that outlives the session — if it
says something the rows do not, nobody will ever find out from the report.

**Timelines are built from the EVENT timestamp, not ingest time.** Both are stored (§10), and the
choice matters: an attack is fast and ingest can lag, so an ingest-time timeline would show the
attacker's steps in the order we happened to read them. The ingest lag is reported alongside, so a
reader can see how fresh the picture is.

**Scoping answers "what else did they touch?"** — which is a different question from "what
alerted". An attacker's reconnaissance mostly does not alert, so scoping deliberately includes
every request from the same source, alerting or not, and says how many of each.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Sequence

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


@dataclass
class TimelineEntry:
    at: str
    event_id: int
    request_id: str | None
    what: str
    alerting: bool
    citation: Citation

    def render(self) -> str:
        mark = "!" if self.alerting else " "
        return f"  {mark} {self.at}  {self.what}  [{self.citation.render()}]"


@dataclass
class Scope:
    source_ip: str
    first_seen: str
    last_seen: str
    total_requests: int
    alerting_requests: int
    distinct_paths: int
    paths_touched: list[tuple[str, int]] = field(default_factory=list)
    status_mix: dict[str, int] = field(default_factory=dict)

    @property
    def quiet_requests(self) -> int:
        """Requests from the same source that raised no alert. Usually most of them."""
        return self.total_requests - self.alerting_requests


def _case_row(conn: sqlite3.Connection, case_id: int) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if row is None:
        raise ValueError(f"no case {case_id}")
    return dict(row)


def timeline(conn: sqlite3.Connection, case_id: int, *, limit: int = 200) -> list[TimelineEntry]:
    """Every event from the case's source, in EVENT-time order, alerting ones marked.

    Not just the alerting events: the first request an attacker sends is almost never the one that
    alerts, and a timeline that starts at the alert starts in the middle.
    """
    case = _case_row(conn, case_id)
    rows = conn.execute(
        """
        SELECT e.id, e.timestamp, e.request_id, e.method, e.url_path, e.url_query,
               e.status_code, e.dataset,
               (SELECT count(*) FROM alerts a WHERE a.event_id = e.id) AS alert_count
        FROM events e
        WHERE e.source_ip = ? AND e.dataset = 'nginx.access'
          AND e.dataset NOT IN ('soc.canary')
        ORDER BY e.timestamp, e.id
        LIMIT ?
        """,
        (case["source_ip"], limit),
    ).fetchall()

    out: list[TimelineEntry] = []
    for row in rows:
        target = row["url_path"] or "/"
        if row["url_query"]:
            target += f"?{str(row['url_query'])[:60]}"
        out.append(
            TimelineEntry(
                at=row["timestamp"],
                event_id=int(row["id"]),
                request_id=row["request_id"],
                what=f"{row['method']} {target} -> {row['status_code']}",
                alerting=bool(row["alert_count"]),
                citation=Citation("event", str(row["id"])),
            )
        )
    return out


def scope(conn: sqlite3.Connection, case_id: int) -> Scope:
    """What else the same source touched, alerting or not."""
    case = _case_row(conn, case_id)
    ip = case["source_ip"]

    totals = conn.execute(
        """
        SELECT count(DISTINCT request_id) AS requests,
               count(DISTINCT url_path) AS paths,
               min(timestamp) AS first_seen,
               max(timestamp) AS last_seen
        FROM events WHERE source_ip = ? AND dataset = 'nginx.access'
        """,
        (ip,),
    ).fetchone()

    alerting = conn.execute(
        "SELECT count(DISTINCT request_id) AS n FROM alerts WHERE source_ip = ?", (ip,)
    ).fetchone()

    paths = [
        (row["url_path"] or "/", int(row["n"]))
        for row in conn.execute(
            "SELECT url_path, count(DISTINCT request_id) AS n FROM events "
            "WHERE source_ip = ? AND dataset = 'nginx.access' "
            "GROUP BY url_path ORDER BY n DESC LIMIT 15",
            (ip,),
        ).fetchall()
    ]

    statuses = {
        str(row["status_code"]): int(row["n"])
        for row in conn.execute(
            "SELECT status_code, count(DISTINCT request_id) AS n FROM events "
            "WHERE source_ip = ? AND dataset = 'nginx.access' GROUP BY status_code",
            (ip,),
        ).fetchall()
    }

    return Scope(
        source_ip=ip,
        first_seen=totals["first_seen"] or "unknown",
        last_seen=totals["last_seen"] or "unknown",
        total_requests=int(totals["requests"] or 0),
        alerting_requests=int((alerting["n"] if alerting else 0) or 0),
        distinct_paths=int(totals["paths"] or 0),
        paths_touched=paths,
        status_mix=statuses,
    )


def ingest_lag(conn: sqlite3.Connection, case_id: int) -> str:
    """How far behind the event time the ingest time was, for the case's own events.

    Printed with every timeline: a reader needs to know whether they are looking at a live picture
    or at one that was already minutes old when it was built.
    """
    case = _case_row(conn, case_id)
    row = conn.execute(
        """
        SELECT max(julianday(replace(substr(ingest_time,1,19),'T',' '))
                 - julianday(replace(substr(timestamp,1,19),'T',' '))) * 86400.0 AS worst
        FROM events WHERE source_ip = ? AND dataset = 'nginx.access'
        """,
        (case["source_ip"],),
    ).fetchone()
    worst = row["worst"] if row and row["worst"] is not None else None
    if worst is None:
        return "unknown (no events to compare)"
    return f"up to {worst:.0f}s between a request happening and the agent reading it"


def _coverage_gaps(conn: sqlite3.Connection) -> list[str]:
    """What the agent could not see. Goes in every report's "Not covered" section."""
    gaps: list[str] = []
    try:
        rows = conn.execute(
            "SELECT url_path, method, requests FROM baselines WHERE status != 'learned' LIMIT 8"
        ).fetchall()
        for row in rows:
            gaps.append(
                f"`{row['method']} {row['url_path']}` has no usable benign baseline "
                f"({row['requests']} benign requests seen), so nothing was compared against it"
            )
    except sqlite3.Error:
        gaps.append("no baselines have been learned at all, so L3 compared nothing")

    try:
        silent = conn.execute(
            "SELECT source FROM ingest_state WHERE last_event_at IS NULL"
        ).fetchall()
        for row in silent:
            gaps.append(f"source `{row['source']}` has never produced an event")
    except sqlite3.Error:
        pass

    try:
        suppressed = conn.execute(
            "SELECT count(*) AS n, count(DISTINCT matched_key) AS keys FROM suppressions"
        ).fetchone()
        if suppressed and suppressed["n"]:
            gaps.append(
                f"{suppressed['n']} alert(s) were suppressed by {suppressed['keys']} allow-list "
                "entr(y/ies); they are stored with the reason and are NOT included above"
            )
    except sqlite3.Error:
        pass

    gaps.append(
        "Only traffic through the staging WAF is visible. Anything that reached the application "
        "another way was never logged and cannot appear in this report."
    )
    gaps.append(
        "A payload inside a secret-named field (a password) is redacted before storage (B9), so "
        "its text is not recoverable here — only the rule id that matched it."
    )
    return gaps


def _alerts_of(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in conn.execute(
            "SELECT a.* FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
            "WHERE ca.case_id = ? ORDER BY a.id",
            (case_id,),
        ).fetchall()
    ]


def _verdict_of(conn: sqlite3.Connection, case_id: int) -> dict[str, Any] | None:
    """The latest recorded verdict, or None.

    None covers both "no verdict yet" and "there is no ledger table", and the report says "no
    verdict has been recorded" either way -- which is true in both cases. What it must not do is
    raise: a report that cannot be produced because a table is absent is the least useful possible
    outcome, and the absence is already reported under "Not covered".
    """
    try:
        row = conn.execute(
            "SELECT result, details FROM ledger WHERE action = 'verdict' AND input = ? "
            "ORDER BY seq DESC LIMIT 1",
            (f"case {case_id}",),
        ).fetchone()
    except sqlite3.Error:
        return None
    if row is None:
        return None
    try:
        return {"result": row["result"], **json.loads(row["details"] or "{}")}
    except ValueError:
        return {"result": row["result"]}


# --- the three tiers ---------------------------------------------------------------------------


def engineer_report(conn: sqlite3.Connection, case_id: int) -> Report:
    """Full detail: every alert, the whole timeline, the verdict and what it cited."""
    case = _case_row(conn, case_id)
    alerts = _alerts_of(conn, case_id)
    entries = timeline(conn, case_id)
    found = scope(conn, case_id)
    verdict = _verdict_of(conn, case_id)

    report = Report(
        tier="engineer",
        title=f"Case {case_id} — technical detail",
        generated_at=utc_now(),
        scope=f"source {case['source_ip']} against {case['destination']}",
        not_covered=_coverage_gaps(conn),
    )

    overview = Section(
        title="Overview",
        body=[
            f"- **Status:** {case['status']} · **Evidence state:** {case['evidence_state']}",
            f"- **Severity:** {case['severity']} · **Priority:** {case['priority']}",
            f"- **Opened:** {case['opened_at']} · **Last alert:** {case['last_alert_at']}",
            f"- **Alerts:** {case['alert_count']}"
            + (f" (+{case['suppressed_overflow']} beyond the flood cap, counted)"
               if case["suppressed_overflow"] else ""),
            f"- **Ingest lag:** {ingest_lag(conn, case_id)}",
            "",
        ],
    )
    report.sections.append(overview)

    alert_section = Section(title="Alerts, with the rule that raised each")
    if alerts:
        alert_section.body = [
            "| severity | rule | version | source | at |",
            "| --- | --- | --- | --- | --- |",
        ] + [
            f"| {a['severity']} | {a['rule_title']} | `{a['rule_version']}` | {a['source']} "
            f"| {a['detected_at']} |"
            for a in alerts[:40]
        ] + [""]
        for a in alerts[:10]:
            alert_section.claims.append(
                Claim(
                    text=f"{a['rule_title']} matched",
                    citations=(Citation("event", str(a["event_id"])),),
                )
            )
    else:
        alert_section.claims.append(
            Claim(text="This case holds no alerts", is_absence=True)
        )
    report.sections.append(alert_section)

    timeline_section = Section(
        title="Timeline",
        body=[
            "Event-time order, not ingest order. `!` marks a request that raised an alert; the "
            "rest are from the same source and raised none.",
            "",
            "```text",
        ]
        + [e.render() for e in entries[:80]]
        + (["  … truncated" ] if len(entries) > 80 else [])
        + ["```", ""],
    )
    report.sections.append(timeline_section)

    scope_section = Section(
        title="Scope",
        body=[
            f"- **{found.total_requests}** requests from `{found.source_ip}`, of which "
            f"**{found.alerting_requests}** alerted and **{found.quiet_requests}** did not",
            f"- **{found.distinct_paths}** distinct paths, first seen {found.first_seen}, "
            f"last {found.last_seen}",
            f"- status mix: {found.status_mix}",
            "",
            "Most of an attacker's traffic does not alert. The quiet requests are listed because "
            "reconnaissance lives there.",
            "",
            "| path | requests |",
            "| --- | --- |",
        ]
        + [f"| `{path}` | {n} |" for path, n in found.paths_touched]
        + [""],
    )
    report.sections.append(scope_section)

    if verdict:
        verdict_section = Section(
            title="Verdict",
            body=[
                f"- **{verdict.get('verdict', 'none')}** — {verdict.get('result', '')}",
                f"- searches run: {verdict.get('searches_run', '?')}, of which "
                f"{verdict.get('searches_empty', '?')} returned nothing",
                f"- cited events: {verdict.get('cited_event_ids', [])}",
                "",
            ],
        )
        if verdict.get("rejections"):
            verdict_section.body.append(
                "The following were rejected before the verdict stood: "
                + "; ".join(str(r) for r in verdict["rejections"][:3])
            )
            verdict_section.body.append("")
        report.sections.append(verdict_section)
    else:
        report.sections.append(
            Section(
                title="Verdict",
                claims=[Claim(text="No verdict has been recorded for this case", is_absence=True)],
            )
        )

    return report


def summary_report(conn: sqlite3.Connection, case_id: int) -> Report:
    """The executive view: counts, what it means, what is still unknown."""
    case = _case_row(conn, case_id)
    alerts = _alerts_of(conn, case_id)
    found = scope(conn, case_id)
    verdict = _verdict_of(conn, case_id)

    counts: dict[str, int] = {}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1

    report = Report(
        tier="summary",
        title=f"Case {case_id} — summary",
        generated_at=utc_now(),
        scope=f"source {case['source_ip']} against {case['destination']}",
        not_covered=_coverage_gaps(conn),
    )

    rule_titles = sorted({a["rule_title"] for a in alerts})
    report.sections.append(
        Section(
            title="What happened",
            body=[
                f"One source (`{case['source_ip']}`) produced **{case['alert_count']}** alerts "
                f"across **{found.total_requests}** requests between {found.first_seen} and "
                f"{found.last_seen}.",
                "",
                "Detections raised:",
                "",
            ]
            + [f"- {title}" for title in rule_titles[:10]]
            + [""]
            + severity_table(counts),
        )
    )

    state = {
        "observed": "seen in the logs, nothing corroborated yet",
        "lead": "a lead — tried and not confirmed",
        "corroborated": "two independent sources agree",
        "verified": "reproduced",
    }.get(case["evidence_state"], case["evidence_state"])

    report.sections.append(
        Section(
            title="How well it is known",
            body=[
                f"Evidence state: **{case['evidence_state']}** — {state}.",
                "",
                f"Verdict: **{(verdict or {}).get('verdict', 'none recorded')}**. "
                + (
                    "A verdict of `needs_human` means the agent would not decide, not that the "
                    "case is unimportant."
                    if (verdict or {}).get("verdict") == "needs_human"
                    else ""
                ),
                "",
            ],
        )
    )

    return report


def remediation_report(conn: sqlite3.Connection, case_id: int) -> Report:
    """Prioritised proposals: fix now / fix next / fix later. Nothing is carried out."""
    case = _case_row(conn, case_id)
    alerts = _alerts_of(conn, case_id)
    verdict = _verdict_of(conn, case_id)

    # De-duplicated by the PROPOSAL, not by the rule. Five CRS SQL-injection rules
    # (942100, 942190, 942360, …) are five detections and one thing to do about them, and a
    # remediation list that repeats the same sentence five times gets skimmed.
    proposals: list[tuple[str, str]] = []
    seen_text: dict[str, str] = {}
    for a in alerts:
        text = _proposal_for(a["rule_title"], case)
        if text is None:
            continue
        if text in seen_text:
            # Keep the worst severity any contributing rule had.
            if _worse(a["severity"], seen_text[text]) == a["severity"]:
                seen_text[text] = a["severity"]
            continue
        seen_text[text] = a["severity"]
    proposals.extend((severity, text) for text, severity in seen_text.items())

    for action in (verdict or {}).get("recommended_actions") or []:
        if isinstance(action, dict) and action.get("action"):
            proposals.append((case["severity"], f"{action['action']} — {action.get('why', '')}"))

    report = Report(
        tier="remediation",
        title=f"Case {case_id} — proposed actions",
        generated_at=utc_now(),
        scope=f"source {case['source_ip']} against {case['destination']}",
        not_covered=_coverage_gaps(conn)
        + [
            "Nothing here has been carried out. The agent never blocks, bans or fixes anything; "
            "each item is a proposal a person approves and performs."
        ],
    )
    report.sections.extend(remediation_sections(bucket_by_severity(proposals)))
    return report


_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _worse(a: str, b: str) -> str:
    return a if _SEVERITY_ORDER.get(a, 9) <= _SEVERITY_ORDER.get(b, 9) else b


def _proposal_for(rule_title: str, case: dict[str, Any]) -> str | None:
    """A concrete proposal per detection, or None when the detection asks for no action.

    Returning None matters for the scoring and correlation rules: CRS 949110 ("inbound anomaly
    score exceeded") is a SUMMARY of the rules that already appear above it, so proposing an
    application change for it would add an item that duplicates several others and names nothing.
    """
    lowered = rule_title.lower()
    if "anomaly score" in lowered or "correlation" in lowered:
        return None
    if "numeric ip address" in lowered:
        # Fires on every request that reaches this lab as 127.0.0.1:8088 (see crs.py).
        return None

    # A CRS alert's title carries the FAMILY wording from `crs.RULE_FAMILIES`, not our own rule
    # names: "local file inclusion", not "traversal"; "remote command execution", not "command
    # injection". Without this, thirteen CRS rules each produced a generic
    # "review the detection X" line and the remediation list said nothing useful.
    for words, equivalent in (
        (("local file inclusion", "remote file inclusion"), "traversal"),
        (("remote command execution", "php injection"), "command injection"),
        (("cross-site scripting",), "xss"),
        (("sql injection", "sql data leakage"), "sql injection"),
        (("scanner detection",), "scanner"),
        (("web shell",), "web shell"),
        (("session fixation", "java attack", "generic application attack"), "generic"),
        (("protocol enforcement", "protocol attack", "method enforcement"), "protocol"),
        (("multipart attack",), "generic"),
        (("data leakage",), "leakage"),
    ):
        if any(word in lowered for word in words):
            lowered = equivalent
            break

    if lowered == "protocol":
        return (
            "Low on its own: the request broke an HTTP expectation rather than attacking "
            "anything. Worth keeping as context for the same source, not worth an application "
            "change by itself"
        )
    if lowered == "generic":
        return (
            "Review the targeted endpoint's input handling; the rule family is broad, so confirm "
            "what specifically matched before proposing a change"
        )
    if lowered == "leakage":
        return (
            "Check what the response actually returned — a data-leakage rule matched the RESPONSE, "
            "so this is about what left the application, not what entered it"
        )
    if "honeytoken" in lowered:
        return (
            "Treat this source as hostile for the rest of the investigation and decide on "
            "containment. A honeytoken sits in one known place nothing legitimate reaches, so "
            "there is no benign explanation to look for"
        )
    if "sql injection" in lowered:
        return (
            "Review the parameter handling on the targeted endpoint and propose a verification "
            "task (§19) so the pentest capability can confirm whether it is exploitable"
        )
    if "scripting" in lowered or "xss" in lowered:
        return "Check output encoding on the targeted endpoint, then verify with a §19 task"
    if "traversal" in lowered:
        return "Confirm the file parameter is resolved against an allow-list, not a path join"
    if "command injection" in lowered:
        return (
            "Check whether the parameter reaches a shell, and whether the host has outbound "
            "network access — a fetch payload against a host with no egress cannot have worked"
        )
    if "scanner" in lowered:
        return (
            "Low on its own. Decide whether to rate-limit the source; it is the anchor for the "
            "scan-then-exploit correlation, so keep it visible rather than filtering it out"
        )
    if "prompt-injection" in lowered or "prompt injection" in lowered:
        return (
            "No action on the application. Someone is writing instructions aimed at an AI "
            "analyst, which is intent worth recording; the harness treats log text as data and "
            "the injection test set proves it"
        )
    return f"Review the detection '{rule_title}' and decide whether it needs an application change"


def postmortem(conn: sqlite3.Connection, case_id: int) -> Report:
    """A blameless postmortem skeleton, filled with what the database knows.

    It is a skeleton on purpose: the parts that matter — what we would do differently, what we
    were lucky about — are a person's to write, and a postmortem the agent wrote by itself would
    be a summary pretending to be a reflection. Every factual section is filled; every judgement
    section is left with the question in it.
    """
    case = _case_row(conn, case_id)
    found = scope(conn, case_id)
    entries = timeline(conn, case_id)
    first_alerting = next((e for e in entries if e.alerting), None)

    report = Report(
        tier="engineer",
        title=f"Case {case_id} — postmortem (blameless)",
        generated_at=utc_now(),
        scope=f"source {case['source_ip']} against {case['destination']}",
        not_covered=_coverage_gaps(conn)
        + [
            "The judgement sections below are deliberately unanswered. A postmortem the agent "
            "wrote by itself would be a summary pretending to be a reflection."
        ],
    )

    report.sections.append(
        Section(
            title="What happened (facts, from the database)",
            body=[
                f"- First request from this source: **{found.first_seen}**",
                f"- First request that raised an alert: "
                f"**{first_alerting.at if first_alerting else 'none did'}**",
                f"- Last request: **{found.last_seen}**",
                f"- Requests: **{found.total_requests}**, of which **{found.alerting_requests}** "
                f"alerted",
                f"- Detection lag: {_detection_lag(found, first_alerting)}",
                f"- Ingest lag: {ingest_lag(conn, case_id)}",
                "",
            ],
        )
    )

    report.sections.append(
        Section(
            title="What the agent did",
            body=[
                f"- Opened case {case_id}, severity {case['severity']}, "
                f"evidence state {case['evidence_state']}",
                f"- Status now: {case['status']}",
                "- Carried out no action of any kind: every output is a proposal (§13)",
                "",
            ],
        )
    )

    for question in (
        "What did we get right, and would it work again on a different attack?",
        "What did we miss, and was it a gap in the rules, the logs, or the thresholds?",
        "What were we lucky about? (name it, or the next case relies on the same luck)",
        "Which coverage gap in the section below would have mattered most if this had been real?",
        "What should change — a rule, a threshold, a log field, a playbook step?",
    ):
        report.sections.append(Section(title=question, body=["_(for a person to answer)_", ""]))

    return report


def _detection_lag(found: Scope, first_alerting: TimelineEntry | None) -> str:
    if first_alerting is None:
        return "no request from this source raised an alert"
    try:
        start = datetime.strptime(found.first_seen[:19], "%Y-%m-%dT%H:%M:%S")
        hit = datetime.strptime(first_alerting.at[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return "could not be computed from the stored timestamps"
    seconds = (hit - start).total_seconds()
    if seconds <= 0:
        return "the first request from this source alerted immediately"
    return f"{seconds:.0f}s between the source's first request and the first alert"


#: tier name -> builder, mirroring `reporting.py`'s `write_all_reports`.
BUILDERS = {
    "engineer": engineer_report,
    "summary": summary_report,
    "remediation": remediation_report,
}


def write_all(conn: sqlite3.Connection, case_id: int, out_dir) -> list[str]:
    """All three tiers plus the postmortem, as markdown files."""
    from pathlib import Path

    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for tier, builder in BUILDERS.items():
        path = directory / f"case-{case_id}-{tier}.md"
        path.write_text(builder(conn, case_id).render(), encoding="utf-8")
        written.append(str(path))
    path = directory / f"case-{case_id}-postmortem.md"
    path.write_text(postmortem(conn, case_id).render(), encoding="utf-8")
    written.append(str(path))
    return written
