#!/usr/bin/env python3
"""Measure detection on the CSIC 2010 dataset, through the LIVE staging WAF (BUILD-SPEC §21, §22).

    .venv/bin/python scripts/measure_csic.py --limit 1000 --seed 1234

Why replay through the WAF rather than parse the CSV offline: §22's P1 row wants a plain-CRS
baseline, and a CRS hit only exists when Coraza actually inspects the request. So each CSIC request
is reconstructed and fired at the detection WAF on :8088 exactly as `attack.sh` fires its attacks;
Coraza records the match, nginx logs the request with its `$request_id`, and this scorer joins the
two by that id — the same path live traffic takes.

What this measures, and what the spec says it may and may not gate on (§21, line 866):
- **False positives** on the labelled-NORMAL rows = the "labelled-normal test file". **Gate-eligible**
  (bar: <= 100 per 10,000 benign requests).
- **Recall on the ANOMALOUS rows**: **reported, not gated**. The spec is explicit that "the
  anomalous set mixes real attacks with harmless odd requests, so it is NOT a recall yardstick".
  The gated recall set is a hand-labelled set of *clear* attacks that Boleka reviews — this script
  does not invent it.
- Per-class is not available: CSIC labels only Normal/Anomalous, so recall is reported whole, with
  the CRS-vs-Sigma split §22 asks for.

TUNING vs HELD-OUT (§21: "no labeling with the rules being tested"). A bar scored on the same rows
that motivated a change proves nothing, so a run names its half:

    --exclude-answers staging/answers/csic-tuning.jsonl

excludes every CSV row `idx` that the named earlier run already used. The seed-1234 1,000-row run
is the TUNING set: it is what exposed the CRS 920250 charset false positives and what the fix was
judged on. The gate number must come from a run that excludes it. `--normal` / `--anomalous` size
the two sides independently, because the false-positive bar needs a large benign side while the
(reported, not gated) anomalous side does not.

HOW BIG THE BENIGN SIDE MUST BE. The bar is 100 per 10,000 = 1%. §22 is a locked measurement, so
the verdict printed below is **§22's bar applied literally — the observed rate** — and this script
does not quietly substitute a stricter test (CLAUDE.md: never redefine a bar, in either direction).

Alongside it, the script prints an exact one-sided 95% Clopper-Pearson UPPER bound and says whether
the SAMPLE supports that verdict, because they are different questions. 0 of 500 meets the bar and
is also consistent with a true rate near 60 per 10,000; 2 of 500 still meets the bar on the observed
rate (40) while its bound is 126, over it. 10,000 rows clear the bound even at 5 false positives.
That is why the held-out side was run at 10,000 rather than 500. Whether §22 *should* require the
bound is a real question and Boleka's to answer (§22: "a bar cleared easily is raised by Boleka").

Isolation (so a 61k replay never pollutes the agent's real state):
- It ingests ONLY the log bytes its own replay produced (captured by byte offset) into a SEPARATE
  database (`--db`, default under the scratch dir). `data/soc.db` is never opened.
- The shared staging logs do gain these lines. The agent's live loop is not running during a run;
  before the next live or P3 run, reset the lab (`staging/reset.sh` / `attack.sh --fresh`), which
  the purple-team runbook already does.

The scorer is not the SOC (§8): it runs after the fact and feeds nothing back into detection.
Licence: CSIC 2010's commercial terms are unresolved (STATUS); this is a local measurement only.
"""

from __future__ import annotations

import argparse
import csv
import http.client
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from security_agent.capabilities.soc.detection.engine import DetectionEngine  # noqa: E402
from security_agent.capabilities.soc.event_store import EventStore  # noqa: E402
from security_agent.capabilities.soc.ingest import Ingestor  # noqa: E402
from security_agent.core import store  # noqa: E402
from security_agent.core.ledger import Ledger  # noqa: E402
from security_agent.core.measure import (  # noqa: E402
    FP_PER_10K_BAR,
    fp_verdict,
    sample_supports_bar,
)

CSIC_CSV = PROJECT_ROOT / "data" / "datasets" / "CSIC2010_data_set" / "csic_database.csv"
ACCESS_LOG = PROJECT_ROOT / "staging" / "logs" / "nginx" / "access.log"
AUDIT_LOG = PROJECT_ROOT / "staging" / "logs" / "coraza" / "audit.log"
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"
ANSWERS = PROJECT_ROOT / "staging" / "answers" / "csic.jsonl"

HOST_HEADER = "127.0.0.1:8088"  # chosen, not CSIC's localhost:8080; $host feeds §12 correlation


def csic_rows() -> list[dict]:
    """CSIC rows as dicts. Column 0 (unnamed) holds the Normal/Anomalous label."""
    with CSIC_CSV.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        out = []
        for i, row in enumerate(reader):
            if not row or len(row) < len(header):
                continue
            out.append({
                "idx": i,
                "label": row[0],                 # Normal / Anomalous
                "method": (row[1] or "GET").strip().upper(),
                "user_agent": row[2],
                "cookie": row[10],
                "content_type": row[11],
                "body": row[14] or "",
                "url": row[16],
            })
    return out


def target_of(url: str) -> str:
    """CSIC's URL column is absolute and ends in ' HTTP/1.1'. Keep path+query only, verbatim."""
    u = url.strip()
    if u.upper().endswith(" HTTP/1.1"):
        u = u[: -len(" HTTP/1.1")].strip()
    for scheme in ("http://", "https://"):
        if u.lower().startswith(scheme):
            u = u[len(scheme):]
            slash = u.find("/")
            u = u[slash:] if slash >= 0 else "/"
            break
    return u or "/"


def fire_request(req: dict) -> str | None:
    """Send one request raw and return its X-Request-ID, or None on failure."""
    target = target_of(req["url"])
    body = req["body"].encode("utf-8", "replace") if req["body"] else None
    conn = http.client.HTTPConnection("127.0.0.1", 8088, timeout=10)
    try:
        conn.putrequest(req["method"], target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", HOST_HEADER)
        if req["user_agent"]:
            conn.putheader("User-Agent", req["user_agent"])
        if req["cookie"]:
            conn.putheader("Cookie", req["cookie"])
        if body is not None:
            conn.putheader("Content-Type", req["content_type"] or "application/x-www-form-urlencoded")
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(message_body=body)
        resp = conn.getresponse()
        rid = resp.getheader("X-Request-ID")
        resp.read()
        return rid
    except Exception:  # noqa: BLE001 - a malformed CSIC line that the socket rejects is counted, not fatal
        return None
    finally:
        conn.close()


def stable_size(path: Path) -> int:
    """Read the file size twice; if it changed, the WAF is still flushing — wait and retry."""
    last = -1
    for _ in range(10):
        size = path.stat().st_size
        if size == last:
            return size
        last = size
        time.sleep(0.2)
    return last


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=1000, help="total requests (split normal/anomalous)")
    ap.add_argument("--normal", type=int, default=0,
                    help="labelled-normal rows to replay (overrides --limit/2); the FP bar needs "
                         "a LARGE benign side -- see the module docstring")
    ap.add_argument("--anomalous", type=int, default=0,
                    help="labelled-anomalous rows to replay (overrides --limit/2)")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--exclude-answers", action="append", default=[],
                    help="a previous run's answers file whose CSV row idx values must NOT be "
                         "reused; repeatable. This is what makes a run HELD-OUT (§21)")
    ap.add_argument("--out", default="", help=f"answers file to write (default {ANSWERS})")
    ap.add_argument("--db", default="", help="measurement DB (default: a scratch temp file)")
    args = ap.parse_args()

    if not CSIC_CSV.is_file():
        print(f"no CSIC dataset at {CSIC_CSV}", file=sys.stderr)
        return 1
    try:
        http.client.HTTPConnection("127.0.0.1", 8088, timeout=3).request("GET", "/")
    except OSError:
        print("the staging WAF on 127.0.0.1:8088 is not answering; start it (scripts/start.sh)",
              file=sys.stderr)
        return 1

    # --- the held-out mechanism: drop every row an earlier named run already used --------------
    excluded: set[int] = set()
    for path in args.exclude_answers:
        p = Path(path)
        if not p.is_file():
            print(f"--exclude-answers {p} does not exist; refusing to claim a held-out run",
                  file=sys.stderr)
            return 1
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    excluded.add(int(json.loads(line)["idx"]))
                except (ValueError, KeyError, TypeError):
                    continue

    rows = csic_rows()
    normal = [r for r in rows if r["label"] == "Normal" and r["idx"] not in excluded]
    anomalous = [r for r in rows if r["label"] == "Anomalous" and r["idx"] not in excluded]
    rng = random.Random(args.seed)
    rng.shuffle(normal)
    rng.shuffle(anomalous)
    n_normal = args.normal if args.normal else max(1, args.limit // 2)
    n_anom = args.anomalous if args.anomalous else max(1, args.limit // 2)
    sample = normal[:n_normal] + anomalous[:n_anom]
    rng.shuffle(sample)
    print(f"CSIC: {len(normal)} normal, {len(anomalous)} anomalous available after exclusions; "
          f"sampling {min(n_normal, len(normal))} + {min(n_anom, len(anomalous))} (seed {args.seed})")
    if excluded:
        print(f"HELD-OUT: {len(excluded)} CSV rows excluded, from "
              f"{', '.join(args.exclude_answers)} — none of them is scored below")
    else:
        print("NOT held-out: no --exclude-answers given, so this run may overlap earlier ones")

    a0 = stable_size(ACCESS_LOG)
    k0 = stable_size(AUDIT_LOG)

    labels: list[dict] = []
    fired = failed = 0
    for req in sample:
        rid = fire_request(req)
        if rid is None:
            failed += 1
            continue
        fired += 1
        labels.append({
            "idx": req["idx"],
            "label": "benign" if req["label"] == "Normal" else "anomalous",
            "request_id": rid,
            "method": req["method"],
        })
    print(f"replayed {fired} requests ({failed} could not be sent), Host: {HOST_HEADER}")

    answers = Path(args.out) if args.out else ANSWERS
    answers.parent.mkdir(parents=True, exist_ok=True)
    with answers.open("w", encoding="utf-8") as fh:
        for row in labels:
            fh.write(json.dumps(row) + "\n")

    # Capture ONLY the bytes our replay appended, and ingest those into a SEPARATE db.
    a1 = stable_size(ACCESS_LOG)
    k1 = stable_size(AUDIT_LOG)
    scratch = Path(args.db) if args.db else PROJECT_ROOT / "data" / "csic_measure.db"
    tmp_access = scratch.with_suffix(".access.log")
    tmp_audit = scratch.with_suffix(".audit.log")
    with ACCESS_LOG.open("rb") as fh:
        fh.seek(a0); tmp_access.write_bytes(fh.read(a1 - a0))
    with AUDIT_LOG.open("rb") as fh:
        fh.seek(k0); tmp_audit.write_bytes(fh.read(k1 - k0))
    if scratch.exists():
        scratch.unlink()

    conn = store.connect(scratch)
    events = EventStore(conn); events.ensure_schema()
    ledger = Ledger(conn, head_path=scratch.with_suffix(".head")); ledger.ensure_schema()
    ingestor = Ingestor(conn, events=events, ledger=ledger, sources=[
        {"type": "nginx_access", "path": str(tmp_access)},
        {"type": "coraza_audit", "path": str(tmp_audit)},
    ])
    ingestor.ensure_schema()
    ingestor.run_once()
    engine = DetectionEngine(conn, ledger, rules_dir=RULES_DIR, clock=_utc_now)
    engine.ensure_schema()
    engine.run_once(full=True)

    ingested = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM events WHERE request_id IS NOT NULL")}
    alerting = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM alerts WHERE request_id IS NOT NULL")}
    crs = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM alerts WHERE source='crs' AND request_id IS NOT NULL")}
    sigma = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM alerts WHERE source='sigma' AND request_id IS NOT NULL")}

    anom = [x for x in labels if x["label"] == "anomalous" and x["request_id"] in ingested]
    norm = [x for x in labels if x["label"] == "benign" and x["request_id"] in ingested]
    anom_hit = [x for x in anom if x["request_id"] in alerting]
    norm_fp = [x for x in norm if x["request_id"] in alerting]
    not_ingested = sum(1 for x in labels if x["request_id"] not in ingested)

    def pct(a, b):
        return (a / b * 100) if b else 0.0

    print()
    print("CSIC 2010 detection — through the live WAF (BUILD-SPEC §21/§22)")
    print("=" * 74)
    print(f"  requests scored (ingested) : {len(anom) + len(norm)} "
          f"({not_ingested} fired but not ingested — a log/parse gap, excluded)")
    print()
    print("FALSE POSITIVES on the labelled-NORMAL rows  [GATE-ELIGIBLE: the normal test file]")
    print(f"  normal requests scored     : {len(norm)}")
    print(f"  alerted on (false positive): {len(norm_fp)}")
    if norm:
        verdict, rate, upper = fp_verdict(len(norm_fp), len(norm))
        supported = sample_supports_bar(len(norm_fp), len(norm))
        print(f"  rate                       : {rate:.0f} per 10,000   (bar: <= {FP_PER_10K_BAR})")
        print(f"  -> §22's bar, as written   : {verdict}")
        print(f"  95% upper bound            : {upper:.0f} per 10,000")
        print(f"  -> does this SAMPLE support that verdict? {'YES' if supported else 'NO'}")
        if verdict == "MET" and not supported:
            print(f"     The bar is met as §22 defines it (observed rate), but {len(norm)} rows are")
            print(f"     too few to demonstrate a rate under {FP_PER_10K_BAR}. Replay more rows")
            print("     (--normal) before treating this as settled. §22 is not redefined here.")
        if norm_fp:
            rules: dict[str, int] = {}
            placeholders = ", ".join("?" for _ in norm_fp)
            for row in conn.execute(
                f"SELECT rule_id, count(*) n FROM alerts WHERE request_id IN ({placeholders}) "
                "GROUP BY rule_id ORDER BY n DESC",
                [x["request_id"] for x in norm_fp],
            ):
                rules[row[0]] = row[1]
            print("  which rules fired on benign traffic (never summarised away):")
            for rule_id, n in rules.items():
                print(f"     {rule_id:16} {n}")
    print()
    print("RECALL on the ANOMALOUS rows  [REPORTED, NOT GATED — §21: anomalous mixes attacks with")
    print("                               harmless odd requests, so it is not a recall yardstick]")
    print(f"  anomalous requests scored  : {len(anom)}")
    print(f"  detected (any rule)        : {len(anom_hit)}  ({pct(len(anom_hit), len(anom)):.0f}%)")
    print(f"  of those, CRS would catch  : {sum(1 for x in anom if x['request_id'] in crs)}")
    print(f"  our Sigma rules catch      : {sum(1 for x in anom if x['request_id'] in sigma)}")
    print()
    print("LIMITS OF THIS RUN (stated, not hidden)")
    print("  - One source IP and a 404 backend (Juice Shop, not CSIC's app), so only per-request L1")
    print("    (CRS + Sigma on request content) is meaningful. L2 correlation / case numbers are not.")
    print("  - The GATED recall set is hand-labelled clear attacks that Boleka reviews; not this.")
    print("  - CSIC licence commercial terms unresolved: local measurement only.")
    print(f"  - data/soc.db was not touched; measurement DB: {scratch}")
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
