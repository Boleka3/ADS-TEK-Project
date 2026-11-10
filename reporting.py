"""Report generation for the local Juice Shop pentest agent.

This module turns one ``agent-results.json`` payload into three human-readable
reports, each carrying severity and risk (CVSS v3.1 + DREAD when available):

1. report-engineer.md          - detailed, remediation-focused, one entry per
                                  (deduplicated) finding, for security engineers.
2. report-summary.md           - concise executive view plus a severity graph that
                                  highlights the Critical/High findings.
3. report-remediation-plan.md  - a prioritized fix plan: what to do now vs. later,
                                  and the single fixes that close many findings at
                                  once.

Scores are never invented: CVSS is shown only when a valid v3.1 vector was
supplied by the tool, and DREAD only when an analyst rated the finding.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from scoring import enrich_scoring

# Canonical severity order (most to least severe). Scanner labels are normalized
# into these buckets so ZAP ("High") and nuclei ("critical"/"info") line up.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unclassified"]
_SEVERITY_ALIASES = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "informational": "info",
    "information": "info",
    "info": "info",
    "unknown": "unclassified",
    "none": "info",
    "": "unclassified",
}
# Risk bands used in the plain-language risk column.
_RISK_LABEL = {
    "critical": "Critical risk",
    "high": "High risk",
    "medium": "Medium risk",
    "low": "Low risk",
    "info": "Informational",
    "unclassified": "Unclassified",
}
# Findings in these buckets are the ones the summary graph and the "fix now"
# section focus on.
PRIORITY_SEVERITIES = ("critical", "high")

# Keywords that mark a finding as fixable by a single, broad configuration change
# (one move that typically clears many scanner alerts on an app like Juice Shop).
# Ordered most-specific first: the first matching theme wins, so e.g. a "CSP
# Header Not Set" alert is grouped under CSP rather than the generic headers theme.
_HIGH_LEVERAGE_THEMES: list[tuple[str, str]] = [
    ("Content Security Policy", ("content security policy", "csp")),
    ("Cookie security attributes", ("cookie", "httponly", "samesite", "secure flag")),
    ("CORS configuration", ("cors", "cross-origin resource sharing",
                            "access-control-allow-origin")),
    ("TLS / transport security", ("tls", "ssl", "certificate", "cleartext")),
    ("Security response headers", ("header", "x-frame", "x-content-type", "hsts",
                                   "strict-transport", "x-xss", "referrer-policy",
                                   "permissions-policy")),
]


def normalize_severity(value: Any) -> str:
    """Map any tool's severity string into a canonical bucket."""
    text = str(value or "").strip().lower()
    return _SEVERITY_ALIASES.get(text, text if text in SEVERITY_ORDER else "unclassified")


def _result_items(result: Any) -> list[dict[str, Any]]:
    if isinstance(result, list):
        return [item for item in result if isinstance(item, dict)]
    if isinstance(result, dict):
        return [result]
    return []


def extract_records(payload: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Pull findings/observations/tool_outputs/errors out of a results payload."""
    findings: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    tool_outputs: list[dict[str, Any]] = []
    errors: list[str] = []
    for step in payload.get("steps", []):
        if step.get("error"):
            errors.append(f"{step.get('tool') or step.get('category')}: {step['error']}")
        for item in _result_items(step.get("result")):
            enrich_scoring(item)
            kind = item.get("kind")
            if kind == "finding":
                findings.append(item)
            elif kind == "observation":
                observations.append(item)
            elif kind == "tool_output":
                tool_outputs.append(item)
    return {
        "findings": findings,
        "observations": observations,
        "tool_outputs": tool_outputs,
        "errors": errors,
    }


def aggregate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse duplicate findings into one entry with an occurrence count.

    Scanners such as ZAP report the same issue once per affected URL, which floods
    the raw results. We group by (tool, name, severity, parameter) and keep the
    affected URLs as a bounded sample so the report stays readable without hiding
    scope.
    """
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for finding in findings:
        severity = normalize_severity(finding.get("severity"))
        key = (
            str(finding.get("tool") or "unknown"),
            str(finding.get("name") or "Unnamed finding"),
            severity,
            str(finding.get("parameter") or ""),
        )
        group = groups.get(key)
        if group is None:
            group = {
                **finding,
                "severity_normalized": severity,
                "occurrences": 0,
                "affected_urls": [],
            }
            groups[key] = group
        group["occurrences"] += 1
        url = finding.get("url")
        if url and url not in group["affected_urls"]:
            group["affected_urls"].append(url)
        # Prefer a finding that carries a CVSS score / richer remediation text.
        if finding.get("cvss_score") is not None and group.get("cvss_score") is None:
            group["cvss_score"] = finding.get("cvss_score")
            group["cvss_vector"] = finding.get("cvss_vector")
        if finding.get("remediation") and not group.get("remediation"):
            group["remediation"] = finding.get("remediation")

    aggregated = list(groups.values())
    aggregated.sort(key=lambda item: (
        SEVERITY_ORDER.index(item["severity_normalized"])
        if item["severity_normalized"] in SEVERITY_ORDER else len(SEVERITY_ORDER),
        -item["occurrences"],
        str(item.get("name") or ""),
    ))
    return aggregated


def severity_counts(aggregated: list[dict[str, Any]]) -> Counter[str]:
    """Count distinct (deduplicated) findings per severity bucket."""
    counts: Counter[str] = Counter()
    for item in aggregated:
        counts[item.get("severity_normalized", "unclassified")] += 1
    return counts


def _risk_line(item: dict[str, Any]) -> str:
    severity = item.get("severity_normalized", "unclassified")
    cvss = item.get("cvss_score")
    dread = item.get("dread_score")
    parts = [_RISK_LABEL.get(severity, "Unclassified")]
    parts.append(f"CVSS v3.1: {cvss if cvss is not None else 'Not supplied'}")
    parts.append(f"DREAD: {dread if dread is not None else 'Not assessed'}")
    return " | ".join(parts)


def find_high_leverage_fixes(aggregated: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group findings whose remediation is a single broad configuration change."""
    themed: dict[str, dict[str, Any]] = {}
    for item in aggregated:
        haystack = " ".join(str(item.get(field) or "") for field in ("name", "remediation", "root_cause")).lower()
        for theme, keywords in _HIGH_LEVERAGE_THEMES:
            if any(keyword in haystack for keyword in keywords):
                bucket = themed.setdefault(theme, {"theme": theme, "findings": [], "occurrences": 0})
                bucket["findings"].append(item)
                bucket["occurrences"] += item.get("occurrences", 1)
                break
    # Only surface a theme that actually consolidates more than one finding.
    leverage = [bucket for bucket in themed.values() if len(bucket["findings"]) > 1]
    leverage.sort(key=lambda bucket: -len(bucket["findings"]))
    return leverage


# --------------------------------------------------------------------------
# Shared header
# --------------------------------------------------------------------------

def _common_header(payload: dict[str, Any]) -> list[str]:
    return [
        f"- **Target:** `{payload.get('target')}`",
        f"- **Model:** `{payload.get('model')}`",
        f"- **Scope:** {payload.get('scope', 'localhost only')}",
        f"- **Started (UTC):** {payload.get('started_at')}",
        f"- **Updated (UTC):** {payload.get('updated_at')}",
        "",
    ]


# --------------------------------------------------------------------------
# 1. Engineer report (detailed)
# --------------------------------------------------------------------------

def _finding_sort_key(item: dict[str, Any]) -> tuple[int, str, str]:
    sev = normalize_severity(item.get("severity"))
    rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return (rank, str(item.get("name") or ""), str(item.get("url") or ""))


def build_engineer_report(payload: dict[str, Any]) -> str:
    records = extract_records(payload)
    findings = sorted(records["findings"], key=_finding_sort_key)
    aggregated = aggregate_findings(records["findings"])
    counts = severity_counts(aggregated)          # distinct-type counts (for the index)
    raw_counts: Counter[str] = Counter(normalize_severity(f.get("severity")) for f in findings)
    steps = payload.get("steps", [])

    lines = ["# Penetration Test Report — Engineering Detail", ""]
    lines += _common_header(payload)
    lines += [
        "> For security engineers. **Every** finding is listed individually below with",
        "> its severity/risk, evidence, root cause and remediation. Scanner alerts are",
        "> leads until a human reproduces them; only findings marked `human_reproduced`",
        "> were confirmed. Note: CVSS is shown only when the scanner supplies a v3.1",
        "> vector (ZAP/Nikto do not), so most entries carry the scanner's severity rating.",
        "",
        "## Summary", "",
        f"- **Actions executed:** {len(steps)}",
        f"- **Total findings:** {len(findings)}",
        f"- **Distinct finding types:** {len(aggregated)}",
        f"- **Human-verified findings:** {sum(1 for f in findings if f.get('verified'))}",
        f"- **Reconnaissance observations:** {len(records['observations'])}",
        f"- **Execution errors:** {len(records['errors'])}",
        "",
        "### Findings by severity (all findings)", "",
    ]
    if findings:
        for severity in SEVERITY_ORDER:
            if raw_counts.get(severity):
                lines.append(f"- **{severity.title()}:** {raw_counts[severity]}")
    else:
        lines += [
            "- No structured vulnerability findings were returned.",
            "- This is not proof the target is secure; check tool coverage, logs, and routes.",
        ]

    # Quick index: one row per distinct finding type, so a reader can see the shape
    # of the result before scrolling through every individual entry.
    if aggregated:
        lines += ["", "### Finding types (index)", "",
                  "| Severity | Finding type | Tool | Count |",
                  "|----------|--------------|------|-------|"]
        for item in aggregated:
            lines.append(
                f"| {item['severity_normalized'].title()} "
                f"| {str(item.get('name') or 'Unnamed').replace('|', '/')} "
                f"| {item.get('tool')} "
                f"| {item.get('occurrences', 1)} |"
            )

    lines += ["", "## Findings (every individual finding)", ""]
    if not findings:
        lines.append("No structured vulnerability findings were detected in this run.")
    for index, item in enumerate(findings, 1):
        sev = normalize_severity(item.get("severity"))
        view = dict(item)
        view["severity_normalized"] = sev
        lines += [
            f"### {index}. {item.get('name') or 'Unnamed finding'}",
            f"- **Risk:** {_risk_line(view)}",
            f"- **Severity (scanner):** {item.get('severity') or 'Unclassified'}",
            f"- **Finding ID:** `{item.get('finding_id') or item.get('observed_memory_id') or 'Unavailable'}`",
            f"- **Tool:** {item.get('tool')}",
            f"- **URL:** `{item.get('url') or 'Not supplied'}`",
            f"- **Method / parameter:** {item.get('method') or 'Not supplied'} / {item.get('parameter') or 'Not supplied'}",
            f"- **Confidence:** {item.get('confidence')}",
            f"- **CVSS vector:** {item.get('cvss_vector') or 'Not supplied by scanner'}",
            f"- **DREAD ratings:** {item.get('dread_ratings') or 'Not assessed'}",
            f"- **Verification:** {item.get('verification_status') or ('human_reproduced' if item.get('verified') else 'scanner_detected; manual validation required')}",
            f"- **Evidence:** {str(item.get('evidence') or 'Not supplied')[:1500]}",
            f"- **Root cause:** {str(item.get('root_cause') or 'Not supplied')[:1000]}",
            f"- **Remediation:** {str(item.get('remediation') or 'Review vendor guidance and validate manually.')[:1000]}",
            f"- **Reference:** {item.get('reference') or 'Not supplied'}",
            "",
        ]

    lines += ["## Execution history", ""]
    for step in steps:
        status = "ERROR" if step.get("error") else "completed"
        lines.append(f"- **Step {step.get('step')}: {step.get('category')} / {step.get('tool')}** — {status}")
    if records["errors"]:
        lines += ["", "### Errors", ""] + [f"- {error}" for error in records["errors"]]
    lines += [
        "", "## Notes", "",
        "- CVSS is calculated only from a supplied valid CVSS v3.1 vector; DREAD only from five analyst ratings.",
        "- To promote a reviewed finding after manual reproduction: `python agent.py --promote-finding <FINDING_ID>`.",
        "- Full structured output is retained in `agent-results.json`.",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# 2. Summary report (concise + graph)
# --------------------------------------------------------------------------

def _mermaid_severity_pie(counts: Counter[str]) -> list[str]:
    present = [(sev, counts[sev]) for sev in SEVERITY_ORDER if counts.get(sev)]
    if not present:
        return ["_No findings to chart._"]
    lines = ["```mermaid", "pie showData title Findings by severity"]
    for severity, count in present:
        lines.append(f'    "{severity.title()}" : {count}')
    lines.append("```")
    return lines


def build_summary_report(payload: dict[str, Any]) -> str:
    records = extract_records(payload)
    aggregated = aggregate_findings(records["findings"])
    counts = severity_counts(aggregated)
    priority = [item for item in aggregated if item.get("severity_normalized") in PRIORITY_SEVERITIES]

    lines = ["# Penetration Test Report — Executive Summary", ""]
    lines += _common_header(payload)
    lines += [
        "> A concise view for stakeholders. The graph and the table below focus on",
        "> the Critical and High findings that drive risk.",
        "",
        "## Risk at a glance", "",
        f"- **Critical:** {counts.get('critical', 0)}",
        f"- **High:** {counts.get('high', 0)}",
        f"- **Medium:** {counts.get('medium', 0)}",
        f"- **Low:** {counts.get('low', 0)}",
        f"- **Informational:** {counts.get('info', 0)}",
        f"- **Total distinct findings:** {len(aggregated)}",
        "",
        "## Severity graph", "",
    ]
    lines += _mermaid_severity_pie(counts)
    lines += ["", "## Critical & High findings", ""]
    if not priority:
        lines.append("No Critical or High findings were recorded in this run.")
    else:
        lines += ["| # | Severity | Finding | Tool | CVSS | Occurrences |",
                  "|---|----------|---------|------|------|-------------|"]
        for index, item in enumerate(priority, 1):
            cvss = item.get("cvss_score")
            lines.append(
                f"| {index} | {item['severity_normalized'].title()} "
                f"| {str(item.get('name') or 'Unnamed').replace('|', '/')} "
                f"| {item.get('tool')} "
                f"| {cvss if cvss is not None else 'N/S'} "
                f"| {item.get('occurrences', 1)} |"
            )
    lines += [
        "", "## What this means", "",
        f"- {len(priority)} finding(s) are Critical/High and should be triaged first.",
        "- See `report-remediation-plan.md` for the prioritized fix order.",
        "- See `report-engineer.md` for full technical detail and evidence.",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# 3. Remediation plan (reasoning / prioritization)
# --------------------------------------------------------------------------

def build_remediation_report(payload: dict[str, Any]) -> str:
    records = extract_records(payload)
    aggregated = aggregate_findings(records["findings"])
    leverage = find_high_leverage_fixes(aggregated)

    fix_now = [item for item in aggregated if item.get("severity_normalized") in ("critical", "high")]
    fix_next = [item for item in aggregated if item.get("severity_normalized") == "medium"]
    fix_later = [item for item in aggregated if item.get("severity_normalized") in ("low", "info", "unclassified")]

    lines = ["# Penetration Test Report — Remediation Plan", ""]
    lines += _common_header(payload)
    lines += [
        "> How to fix, in what order, and why. Priority follows risk: Critical/High",
        "> first, then Medium, then Low/Informational. Where one change closes many",
        "> findings, it is called out as a high-leverage fix to do early.",
        "",
        "## High-leverage fixes (one change closes many findings)", "",
    ]
    if not leverage:
        lines.append("_No single-change cluster was detected; address findings individually below._")
    else:
        for bucket in leverage:
            names = sorted({str(finding.get("name") or "Unnamed") for finding in bucket["findings"]})
            lines += [
                f"### {bucket['theme']}",
                f"- **Closes:** {len(bucket['findings'])} distinct finding(s), {bucket['occurrences']} raw hit(s).",
                f"- **Covers:** {', '.join(names[:6])}" + (" …" if len(names) > 6 else ""),
                "- **Why early:** a single configuration change (applied once at the app/server layer) "
                "removes this whole cluster at a cost far lower than fixing each item separately.",
                "",
            ]

    def _tier(title: str, why: str, items: list[dict[str, Any]]) -> list[str]:
        block = [f"## {title}", "", f"_{why}_", ""]
        if not items:
            block.append("- Nothing in this tier.")
            block.append("")
            return block
        block += ["| Severity | Finding | Risk (CVSS / DREAD) | Occurrences | Remediation |",
                  "|----------|---------|---------------------|-------------|-------------|"]
        for item in items:
            cvss = item.get("cvss_score")
            dread = item.get("dread_score")
            remediation = str(item.get("remediation") or "Validate manually and apply vendor guidance.")
            block.append(
                f"| {item['severity_normalized'].title()} "
                f"| {str(item.get('name') or 'Unnamed').replace('|', '/')} "
                f"| {cvss if cvss is not None else 'N/S'} / {dread if dread is not None else 'N/A'} "
                f"| {item.get('occurrences', 1)} "
                f"| {remediation[:160].replace(chr(10), ' ').replace('|', '/')} |"
            )
        block.append("")
        return block

    lines += _tier("Fix now — Critical & High",
                   "Exploitable or high-impact. Start here; do the high-leverage fixes above first.",
                   fix_now)
    lines += _tier("Fix next — Medium",
                   "Meaningful risk but lower urgency; schedule into the next cycle.",
                   fix_next)
    lines += _tier("Fix later — Low & Informational",
                   "Hardening and hygiene; batch these once higher tiers are closed.",
                   fix_later)

    lines += [
        "## Suggested sequence", "",
        "1. Apply the high-leverage configuration fixes above (fastest risk reduction).",
        "2. Remediate remaining Critical/High findings and re-test each one.",
        "3. Clear the Medium tier in the next development cycle.",
        "4. Batch Low/Informational hardening items.",
        "5. Re-run the agent and regenerate reports (`python agent.py --report-only`) to confirm closure.",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

REPORTS = {
    "report-engineer.md": build_engineer_report,
    "report-summary.md": build_summary_report,
    "report-remediation-plan.md": build_remediation_report,
}


def write_all_reports(payload: dict[str, Any], output_dir) -> list[str]:
    """Write all three reports into output_dir; return the paths written."""
    from pathlib import Path

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for filename, builder in REPORTS.items():
        path = directory / filename
        path.write_text(builder(payload), encoding="utf-8")
        written.append(str(path))
    return written
