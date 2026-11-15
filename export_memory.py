"""Export the agent's ChromaDB memory (all stored findings) to readable files.

Usage (from the project directory, with the venv active or via ./venv/bin/python):
    python export_memory.py

Writes two files next to this script:
    memory_findings.csv   - every stored finding, one row each (open in Excel/Numbers)
    memory_findings.html  - the same, grouped by type, as a browsable table

Reads only; it never changes the database.
"""
from __future__ import annotations

import csv
import html
from collections import Counter
from pathlib import Path

import memory

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational", "Info", "Unclassified", "unknown"]
COLUMNS = ["tier", "severity", "tool", "vulnerability_name", "url", "parameter",
           "cvss_score", "confidence", "verification_status", "source_run",
           "recorded_at", "finding_id"]


def _sev_rank(sev: str) -> int:
    s = (sev or "").strip().lower()
    order = ["critical", "high", "medium", "low", "informational", "info", "unclassified", "unknown"]
    return order.index(s) if s in order else len(order)


def _collect(collection, tier: str) -> list[dict]:
    got = collection.get(include=["metadatas"])
    ids = got.get("ids") or []
    metas = got.get("metadatas") or []
    rows = []
    for fid, meta in zip(ids, metas):
        meta = meta or {}
        rows.append({
            "tier": tier,
            "severity": meta.get("severity") or "Unclassified",
            "tool": meta.get("tool") or "",
            "vulnerability_name": meta.get("vulnerability_name") or "",
            "url": meta.get("url") or "",
            "parameter": meta.get("parameter") or "",
            "cvss_score": meta.get("cvss_score") if meta.get("cvss_score") is not None else "",
            "confidence": meta.get("confidence") or "",
            "verification_status": meta.get("verification_status") or "",
            "source_run": meta.get("source_run") or "unknown",
            "recorded_at": meta.get("recorded_at") or "",
            "finding_id": fid,
        })
    return rows


def _write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)


def _group(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for r in rows:
        key = (r["severity"], r["tool"], r["vulnerability_name"])
        g = groups.setdefault(key, {"severity": r["severity"], "tool": r["tool"],
                                    "name": r["vulnerability_name"], "count": 0, "cvss": r["cvss_score"]})
        g["count"] += 1
    return sorted(groups.values(), key=lambda g: (_sev_rank(g["severity"]), -g["count"]))


def _section_html(title: str, note: str, rows: list[dict]) -> str:
    grouped = _group(rows)
    sev_counts = Counter(r["severity"] for r in rows)
    chips = " ".join(f'<span class="chip">{html.escape(s)}: {c}</span>'
                     for s, c in sorted(sev_counts.items(), key=lambda kv: _sev_rank(kv[0]))) or "<i>none</i>"
    trs = "\n".join(
        f'<tr class="sev-{_sev_rank(g["severity"])}"><td>{html.escape(g["severity"])}</td>'
        f'<td>{html.escape(g["name"] or "(unnamed)")}</td><td>{html.escape(g["tool"])}</td>'
        f'<td style="text-align:right">{g["count"]}</td><td>{html.escape(str(g["cvss"]))}</td></tr>'
        for g in grouped
    ) or '<tr><td colspan="5"><i>No findings in this tier.</i></td></tr>'
    return (f'<h2>{html.escape(title)} '
            f'<span class="sub">&mdash; {len(rows)} findings, {len(grouped)} distinct types</span></h2>'
            f'<p class="note">{html.escape(note)}</p><div>{chips}</div>'
            '<table><thead><tr><th>Severity</th><th>Finding</th><th>Tool</th>'
            '<th style="text-align:right">Count</th><th>CVSS</th></tr></thead>'
            f'<tbody>{trs}</tbody></table>')


def main() -> None:
    here = Path(__file__).resolve().parent
    observed = _collect(memory.observed_collection, "observed")
    verified = _collect(memory.verified_collection, "verified")
    for tier in (observed, verified):
        tier.sort(key=lambda r: (_sev_rank(r["severity"]), r["tool"], r["vulnerability_name"]))

    # Two separate CSVs — one per tier — so the two are never mixed in one sheet.
    obs_csv = here / "memory_observed.csv"
    ver_csv = here / "memory_verified.csv"
    _write_csv(obs_csv, observed)
    _write_csv(ver_csv, verified)

    # One browsable HTML with the two tiers as separate sections.
    html_doc = f"""<!doctype html><html><head><meta charset="utf-8">
<title>Agent memory - findings</title>
<style>
 body{{font-family:system-ui,sans-serif;margin:24px;color:#181b17;background:#f1f3ee}}
 h1{{font-size:21px}} h2{{font-size:17px;margin-top:30px;border-top:2px solid #c4c9ba;padding-top:14px}}
 h2 .sub{{font-weight:400;color:#545f57;font-size:13px}}
 .note{{color:#545f57;font-size:13px;margin:4px 0}}
 .chip{{display:inline-block;background:#fff;border:1px solid #c4c9ba;border-radius:5px;padding:3px 8px;margin:2px;font-size:12px;font-family:ui-monospace,monospace}}
 table{{border-collapse:collapse;width:100%;margin-top:12px;font-size:13px;background:#fff}}
 th,td{{border-bottom:1px solid #ddd;padding:7px 9px;text-align:left}}
 th{{background:#e7e9e1}}
 .sev-0 td:first-child{{color:#b03529;font-weight:600}} .sev-1 td:first-child{{color:#bb6016;font-weight:600}}
 .sev-2 td:first-child{{color:#8c7114}} .sev-3 td:first-child{{color:#3f6080}}
</style></head><body>
<h1>Agent memory &mdash; stored findings</h1>
{_section_html("Verified findings", "Human-reproduced and confirmed. Full list: memory_verified.csv", verified)}
{_section_html("Observed findings", "Scanner-detected, not yet human-verified. Full list: memory_observed.csv", observed)}
</body></html>"""
    html_path = here / "memory_findings.html"
    html_path.write_text(html_doc, encoding="utf-8")

    print(f"Observed: {len(observed)} findings  ->  {obs_csv.name}")
    print(f"Verified: {len(verified)} findings  ->  {ver_csv.name}")
    print(f"Browsable (both tiers): {html_path.name}")


if __name__ == "__main__":
    main()
