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

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from scoring import calculate_cvss31, enrich_scoring

PROJECT_DIR = Path(__file__).resolve().parent
# Human CVSS assessments persist across runs (they judge a weakness *type*, not
# one scan), so this lives at the project root rather than in the per-run output/
# folder, and is version-controlled like the rest of the analyst's work.
CVSS_OVERRIDES_FILE = PROJECT_DIR / "cvss_assessments.json"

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


# --------------------------------------------------------------------------
# CVSS realism: two tiers, never fabricated.
#
# 1. Human-assessed (rigorous): an analyst ran `agent.py --assess-cvss`, chose
#    the 8 base metrics for a specific finding TYPE, and it is stored here.
#    This always wins — it is the only tier describing this exact weakness.
# 2. Baseline reference (generic): a small table of widely-cited vectors for
#    common, low-impact hygiene findings (missing headers, timestamp leaks,
#    etc.). Applied ONLY to findings already rated Low/Info by the scanner,
#    and always labeled as generic, never presented as an instance assessment.
# Critical/High/Medium findings with no scanner vector get NO automatic score;
# the report flags them as needing human assessment instead.
# --------------------------------------------------------------------------

# (keyword-match-on-name, vector, one-line justification). First match wins.
BASELINE_CVSS_RULES: list[tuple[tuple[str, ...], str, str]] = [
    (("user agent fuzzer",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
     "Scanner differential-response probe; not itself a vulnerability (no measurable impact)."),
    (("modern web application",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
     "Informational note that the app is a JS SPA; not a vulnerability (no measurable impact)."),
    # AC:H (not AC:L) on these: each one is defense-in-depth that only matters
    # when chained with another issue (e.g. HttpOnly only matters if XSS exists
    # elsewhere), which keeps the computed score inside CVSS's own Low band
    # instead of silently drifting into "Medium" for what the scanner calls Low.
    (("timestamp disclosure",), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
     "Minor information disclosure (server/internal timestamp); low confidentiality impact only."),
    (("x-content-type-options",), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
     "Missing MIME-sniffing protection; matters only in a browser MIME-confusion scenario."),
    (("cookie without httponly", "httponly flag"), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
     "Session cookie readable by script only if XSS exists elsewhere; low confidentiality impact."),
    (("cookie without samesite", "samesite attribute"), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
     "Weaker CSRF defense-in-depth; low integrity impact."),
    (("server leaks", "x-powered-by", "version disclosure"), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
     "Server/framework version disclosure aids attacker reconnaissance; low confidentiality impact."),
    (("directory listing",), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
     "Exposes file/directory names; low confidentiality impact."),
]
BASELINE_NOTE = (
    "Baseline reference CVSS for this generic weakness class — NOT an instance-specific "
    "assessment. Run `python agent.py --assess-cvss` for a real, defensible per-finding score."
)


# CVSS v3.1's own severity bands put "Low" at 0.1-3.9. If a baseline vector's
# computed score lands above that, it would contradict the scanner's Low/Info
# rating right next to it in the report, so we refuse to apply it and leave the
# finding unscored (shown as "Not supplied") rather than publish a self-
# contradictory number.
_BASELINE_SCORE_CEILING = 3.9


def _baseline_cvss_for(name: str) -> tuple[str, float, str] | None:
    lowered = str(name or "").lower()
    for keywords, vector, justification in BASELINE_CVSS_RULES:
        if any(keyword in lowered for keyword in keywords):
            try:
                score = calculate_cvss31(vector)
            except ValueError:
                return None
            if score > _BASELINE_SCORE_CEILING:
                return None
            return vector, score, justification
    return None


def load_cvss_overrides() -> dict[str, dict[str, Any]]:
    """Load human-assessed, type-level CVSS vectors keyed by 'tool|name'."""
    if not CVSS_OVERRIDES_FILE.is_file():
        return {}
    try:
        return json.loads(CVSS_OVERRIDES_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_cvss_override(tool: str, name: str, vector: str, note: str = "") -> float:
    """Persist a human-assessed CVSS vector for a finding type; return its score."""
    score = calculate_cvss31(vector)  # raises ValueError if the vector is invalid
    overrides = load_cvss_overrides()
    key = f"{tool}|{name}"
    overrides[key] = {
        "vector": vector,
        "score": score,
        "note": note or "Human-assessed for this specific finding type.",
    }
    CVSS_OVERRIDES_FILE.write_text(json.dumps(overrides, indent=2, sort_keys=True), encoding="utf-8")
    return score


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


def enrich_findings_with_cvss(
    payload: dict[str, Any], cvss_overrides: dict[str, dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Attach a CVSS score to each raw finding, in place, using the same 3-tier
    precedence as the reports: (1) a vector the scanner itself supplied, (2) a
    human-assessed override from cvss_assessments.json (keyed tool|name), (3) a
    baseline vector for Low/Info only.

    The Findings page reads the raw results, which carry CVSS only when the
    scanner supplied one — so a human assessment made AFTER the scan never showed
    there. Applying this at read time (never written back to disk) makes the
    dashboard match the report: the assessed number appears the moment it exists,
    and Low/Info findings show their baseline instead of "not supplied".
    """
    overrides = cvss_overrides if cvss_overrides is not None else load_cvss_overrides()
    for step in payload.get("steps", []):
        for item in _result_items(step.get("result")):
            if item.get("kind") != "finding":
                continue
            if item.get("cvss_score") is not None:
                item.setdefault("cvss_source", "scanner")
                continue
            key = f"{item.get('tool')}|{item.get('name')}"
            override = overrides.get(key)
            if override is not None:
                item["cvss_score"] = override.get("score")
                item["cvss_vector"] = override.get("vector")
                item["cvss_source"] = "human_assessed"
                item["cvss_note"] = override.get("note") or "Human-assessed for this finding type."
            elif normalize_severity(item.get("severity")) in ("low", "info"):
                baseline = _baseline_cvss_for(item.get("name"))
                if baseline is not None:
                    vector, score, justification = baseline
                    item["cvss_score"] = score
                    item["cvss_vector"] = vector
                    item["cvss_source"] = "baseline_reference"
                    item["cvss_note"] = f"{BASELINE_NOTE} ({justification})"
    return payload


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


def aggregate_findings(
    findings: list[dict[str, Any]], cvss_overrides: dict[str, dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Collapse duplicate findings into one entry with an occurrence count.

    Scanners such as ZAP report the same issue once per affected URL, which floods
    the raw results. We group by (tool, name, severity, parameter) and keep the
    affected URLs as a bounded sample so the report stays readable without hiding
    scope.

    CVSS precedence per group: (1) a vector the scanner itself supplied, (2) a
    human-assessed override from `cvss_assessments.json` (rigorous, type-level),
    (3) a generic baseline vector, but ONLY for Low/Info findings and always
    labeled as a baseline, never an instance assessment. Medium/High/Critical
    findings with no scanner vector get no score and are flagged in the report.
    """
    overrides = cvss_overrides if cvss_overrides is not None else load_cvss_overrides()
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
                "items": [],  # every raw finding in this group, for per-occurrence detail
            }
            groups[key] = group
        group["occurrences"] += 1
        group["items"].append(finding)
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
    for group in aggregated:
        group["cvss_source"] = "scanner" if group.get("cvss_score") is not None else None
        group["cvss_note"] = None
        if group["cvss_source"] is None:
            override_key = f"{group.get('tool')}|{group.get('name')}"
            override = overrides.get(override_key)
            if override is not None:
                group["cvss_score"] = override.get("score")
                group["cvss_vector"] = override.get("vector")
                group["cvss_source"] = "human_assessed"
                group["cvss_note"] = override.get("note") or "Human-assessed for this finding type."
            elif group["severity_normalized"] in ("low", "info"):
                baseline = _baseline_cvss_for(group.get("name"))
                if baseline is not None:
                    vector, score, justification = baseline
                    group["cvss_score"] = score
                    group["cvss_vector"] = vector
                    group["cvss_source"] = "baseline_reference"
                    group["cvss_note"] = f"{BASELINE_NOTE} ({justification})"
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


_CVSS_SOURCE_LABEL = {
    "scanner": "scanner-supplied",
    "human_assessed": "human-assessed",
    "baseline_reference": "baseline reference, not instance-specific",
}
# Only Critical/High findings are required to carry a real CVSS score; an
# unscored one of these is flagged. Medium/Low/Info can stay unscored (Low/Info
# still get a free baseline score automatically; Medium gets neither, by choice).
_NEEDS_ASSESSMENT_SEVERITIES = ("critical", "high")


def _risk_line(item: dict[str, Any]) -> str:
    severity = item.get("severity_normalized", "unclassified")
    cvss = item.get("cvss_score")
    dread = item.get("dread_score")
    source = item.get("cvss_source")
    parts = [_RISK_LABEL.get(severity, "Unclassified")]
    if cvss is not None:
        label = _CVSS_SOURCE_LABEL.get(source, "")
        parts.append(f"CVSS v3.1: {cvss}" + (f" ({label})" if label else ""))
    elif severity in _NEEDS_ASSESSMENT_SEVERITIES:
        parts.append("CVSS v3.1: ⚠ NOT ASSESSED — run `agent.py --assess-cvss`")
    else:
        parts.append("CVSS v3.1: Not supplied")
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

def _zap_status_note(payload: dict[str, Any]) -> str | None:
    """Return the ZAP scan completion note (complete vs partial), if ZAP ran.

    run_zap emits one 'ZAP scan status' record per run. Surfacing it tells the
    reader that a smaller ZAP count is a *partial* scan that hit its time budget,
    not a quiet failure — the thing that made run-to-run counts look random.
    """
    for step in payload.get("steps", []):
        for item in _result_items(step.get("result")):
            if item.get("tool") == "zap" and item.get("name") == "ZAP scan status":
                note = str(item.get("evidence") or "").strip()
                if note:
                    return note
    return None


def _common_header(payload: dict[str, Any]) -> list[str]:
    lines = [
        f"- **Target:** `{payload.get('target')}`",
        f"- **Model:** `{payload.get('model')}`",
        f"- **Scope:** {payload.get('scope', 'localhost only')}",
        f"- **Started (UTC):** {payload.get('started_at')}",
        f"- **Updated (UTC):** {payload.get('updated_at')}",
    ]
    zap_note = _zap_status_note(payload)
    if zap_note:
        lines.append(f"- **ZAP scan:** {zap_note}")
    lines.append("")
    return lines


# --------------------------------------------------------------------------
# 1. Engineer report (detailed)
# --------------------------------------------------------------------------

def build_engineer_report(payload: dict[str, Any]) -> str:
    """Build the engineer report, grouped by finding type with jump-to anchors.

    Every individual occurrence is still listed in full (no data is dropped), but
    nested under its finding type so shared fields (root cause, remediation) are
    written once instead of once per occurrence, and a reader can jump straight
    to one type from the index table instead of scrolling past every other type.
    """
    records = extract_records(payload)
    findings = records["findings"]
    aggregated = aggregate_findings(findings)
    counts = severity_counts(aggregated)
    raw_counts: Counter[str] = Counter(normalize_severity(f.get("severity")) for f in findings)
    steps = payload.get("steps", [])

    # Stable per-type anchor; used by both the index table and the section heading.
    anchors = {id(group): f"finding-type-{index}" for index, group in enumerate(aggregated, 1)}

    lines = ["# Penetration Test Report — Engineering Detail", ""]
    lines += _common_header(payload)
    lines += [
        "> For security engineers. Findings are grouped by type — click a finding type",
        "> in the index to jump straight to it. **Every individual occurrence is listed in",
        "> full** underneath its type (URL, evidence, confidence, finding ID). Scanner alerts",
        "> are leads until a human reproduces them; only findings marked `human_reproduced`",
        "> were confirmed. Note: CVSS is shown only when the scanner supplies a v3.1 vector",
        "> (ZAP/Nikto do not), so most entries carry the scanner's severity rating instead.",
        "",
        "### How to read this report", "",
        "- **Severity (scanner)** is the tool's own rating — a *lead* to investigate, not a confirmed exploit.",
        "- **Verification** is `human_reproduced` only after an analyst reproduced the issue by hand; everything else is `scanner_detected` and still needs manual validation.",
        "- **CVSS v3.1** appears only when a real vector exists (scanner-supplied or human-assessed). A High/Critical finding with no vector shows `⚠ NOT ASSESSED`, never a guessed number.",
        "- **Occurrences** is how many distinct URLs returned the same finding type; each is listed in full below its type.",
        "",
        "## Summary", "",
        f"- **Actions executed:** {len(steps)}",
        f"- **Total findings:** {len(findings)}",
        f"- **Distinct finding types:** {len(aggregated)}",
        f"- **Human-verified findings:** {sum(1 for f in findings if f.get('verified'))}",
        f"- **Reconnaissance observations:** {len(records['observations'])}",
        f"- **Execution errors:** {len(records['errors'])}",
        "",
        "### Findings by severity (all occurrences)", "",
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

    # Index: one row per distinct finding type, linking to its section below.
    # An explicit anchor (rather than relying on auto-slugged headings, which
    # differ between Markdown renderers) keeps "back to index" links reliable.
    lines += ["", '<a id="finding-types-index"></a>', "## Finding types (index — click to jump)", ""]
    if not aggregated:
        lines.append("No structured vulnerability findings were detected in this run.")
    else:
        lines += ["| Severity | Finding type | Tool | Occurrences |",
                  "|----------|--------------|------|-------------|"]
        for item in aggregated:
            anchor = anchors[id(item)]
            name = str(item.get("name") or "Unnamed").replace("|", "/")
            lines.append(
                f"| {item['severity_normalized'].title()} "
                f"| [{name}](#{anchor}) "
                f"| {item.get('tool')} "
                f"| {item.get('occurrences', 1)} |"
            )

    lines += ["", "## Findings by type", ""]
    for type_index, item in enumerate(aggregated, 1):
        anchor = anchors[id(item)]
        occurrences = item.get("items", [])
        lines += [
            f'<a id="{anchor}"></a>',
            f"### {type_index}. {item.get('name') or 'Unnamed finding'}",
            f"- **Risk:** {_risk_line(item)}",
            f"- **Severity (scanner):** {item.get('severity') or 'Unclassified'}",
            f"- **Tool:** {item.get('tool')}",
            f"- **Occurrences:** {item.get('occurrences', 1)}",
            f"- **CVSS vector:** {item.get('cvss_vector') or 'Not supplied'}"
            + (f"  _(source: {_CVSS_SOURCE_LABEL.get(item.get('cvss_source'), item.get('cvss_source'))})_"
               if item.get("cvss_vector") else ""),
        ]
        if item.get("cvss_note"):
            lines.append(f"- **CVSS note:** {item['cvss_note']}")
        # Write the shared evidence ONCE, then collapse the occurrences into a
        # compact table instead of repeating a full detail block per occurrence.
        # A scanner that reports the same issue on 20 URLs used to produce 20
        # near-identical blocks (URL + method + confidence + 800 chars of evidence
        # each), which drowned the report. No data is lost: every occurrence's URL,
        # parameter, verification state and finding ID stays here (the ID is what
        # you promote), and the complete raw detail is still in agent-results.json.
        sample = occurrences[0] if occurrences else {}
        verified_n = sum(
            1 for o in occurrences
            if o.get("verified") or o.get("verification_status") == "human_reproduced"
        )
        lines += [
            f"- **DREAD ratings:** {item.get('dread_ratings') or 'Not assessed'}",
            f"- **Root cause:** {str(item.get('root_cause') or 'Not supplied')[:1200]}",
            f"- **Remediation:** {str(item.get('remediation') or 'Review vendor guidance and validate manually.')[:1200]}",
            f"- **Reference:** {item.get('reference') or 'Not supplied'}",
            f"- **Verification:** {verified_n} of {len(occurrences)} occurrence(s) human-reproduced; "
            "the rest are scanner-detected and still need manual validation.",
            f"- **Representative evidence:** {str(sample.get('evidence') or 'Not supplied')[:800]}",
            "",
            f"#### Affected locations ({len(occurrences)})", "",
            "| # | URL | Method / param | Verified | Finding ID |",
            "|---|-----|----------------|----------|------------|",
        ]
        occurrence_cap = 25  # keep the table readable; the rest live in agent-results.json
        for occurrence_index, occurrence in enumerate(occurrences[:occurrence_cap], 1):
            is_verified = bool(
                occurrence.get("verified")
                or occurrence.get("verification_status") == "human_reproduced"
            )
            url = str(occurrence.get("url") or "Not supplied").replace("|", "%7C")
            lines.append(
                f"| {type_index}.{occurrence_index} "
                f"| `{url}` "
                f"| {occurrence.get('method') or '—'} / {occurrence.get('parameter') or '—'} "
                f"| {'yes' if is_verified else 'no'} "
                f"| `{occurrence.get('finding_id') or occurrence.get('observed_memory_id') or 'Unavailable'}` |"
            )
        if len(occurrences) > occurrence_cap:
            lines.append(
                f"| … | _+{len(occurrences) - occurrence_cap} more occurrence(s) — "
                "see agent-results.json_ |  |  |  |"
            )
        lines += ["", "[↑ Back to index](#finding-types-index)", "", "---", ""]

    # Tool runs that produced no positive detection (e.g. an sqlmap/dalfox/commix
    # pass that found nothing, or Nikto's free-text output) are not vulnerability
    # findings, but the raw output is still worth keeping visible in the human
    # report rather than only in agent-results.json.
    lines += ["## Additional scanner output (no positive finding)", ""]
    if records["tool_outputs"]:
        for item in records["tool_outputs"]:
            lines += [
                f"### {item.get('tool')} — {item.get('name')}",
                "```text",
                str(item.get("raw_output") or item.get("evidence") or "No output captured")[:4000],
                "```",
                "",
            ]
    else:
        lines.append("No additional unparsed scanner output in this run.")

    lines += ["", "## Execution history", ""]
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


def _ascii_severity_bar(counts: Counter[str]) -> list[str]:
    """A monospace bar chart of the severity split.

    Rendered in a fenced code block so it reads correctly everywhere the report
    is viewed — the web console, a plain-text pager, and GitHub — not only where
    a Mermaid pie happens to render. The two together cover every viewer.
    """
    present = [(sev, counts[sev]) for sev in SEVERITY_ORDER if counts.get(sev)]
    if not present:
        return ["```text", "No findings to chart.", "```"]
    max_count = max(count for _, count in present)
    lines = ["```text"]
    for severity, count in present:
        filled = max(1, round((count / max_count) * 28))
        lines.append(f"{severity.title():<13} | {'#' * filled} {count}")
    lines.append("```")
    return lines


def _bottom_line(counts: Counter[str]) -> str:
    """One plain-language sentence a non-technical reader can act on."""
    critical = counts.get("critical", 0)
    high = counts.get("high", 0)
    medium = counts.get("medium", 0)
    total = sum(counts.values())
    if critical:
        return (f"**Bottom line:** {critical} Critical and {high} High finding(s) need "
                "immediate attention — triage these before anything else.")
    if high:
        return (f"**Bottom line:** no Critical findings, but {high} High finding(s) "
                "should be triaged first.")
    if medium:
        return (f"**Bottom line:** no Critical or High findings; {medium} Medium "
                "finding(s) to schedule into the next cycle.")
    if total:
        return ("**Bottom line:** only Low/Informational findings — routine hardening, "
                "no urgent risk surfaced.")
    return ("**Bottom line:** no structured findings were recorded. This is not proof "
            "the target is secure — check tool coverage and the run log before concluding.")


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
        _bottom_line(counts),
        "",
        f"- **Critical:** {counts.get('critical', 0)}",
        f"- **High:** {counts.get('high', 0)}",
        f"- **Medium:** {counts.get('medium', 0)}",
        f"- **Low:** {counts.get('low', 0)}",
        f"- **Informational:** {counts.get('info', 0)}",
        f"- **Total distinct findings:** {len(aggregated)}",
        "",
        "## Severity graph", "",
    ]
    lines += _ascii_severity_bar(counts)
    lines += ["", "_(The same data as a pie chart, for viewers that render it:)_", ""]
    lines += _mermaid_severity_pie(counts)
    lines += ["", "## Critical & High findings", ""]
    if not priority:
        lines.append("No Critical or High findings were recorded in this run.")
    else:
        lines += ["| # | Severity | Finding | Tool | CVSS | Occurrences |",
                  "|---|----------|---------|------|------|-------------|"]
        for index, item in enumerate(priority, 1):
            cvss = item.get("cvss_score")
            cvss_cell = cvss if cvss is not None else "⚠ not assessed"
            lines.append(
                f"| {index} | {item['severity_normalized'].title()} "
                f"| {str(item.get('name') or 'Unnamed').replace('|', '/')} "
                f"| {item.get('tool')} "
                f"| {cvss_cell} "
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
            needs_assessment = cvss is None and item["severity_normalized"] in _NEEDS_ASSESSMENT_SEVERITIES
            cvss_cell = cvss if cvss is not None else ("⚠ not assessed" if needs_assessment else "N/S")
            remediation = str(item.get("remediation") or "Validate manually and apply vendor guidance.")
            block.append(
                f"| {item['severity_normalized'].title()} "
                f"| {str(item.get('name') or 'Unnamed').replace('|', '/')} "
                f"| {cvss_cell} / {dread if dread is not None else 'N/A'} "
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
