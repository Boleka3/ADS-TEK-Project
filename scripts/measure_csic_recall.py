#!/usr/bin/env python3
"""Measure recall on the proposed CSIC clear-attack set (BUILD-SPEC §21, §22 P1).

    .venv/bin/python scripts/measure_csic_recall.py --half tuning

WHICH HALF, AND WHY THAT MATTERS MORE THAN THE NUMBER
-----------------------------------------------------
`scripts/propose_csic_recall_set.py` deals the candidates into a **tuning** and a **held-out** half
by attack template (§21: "split by attack template so the same attack is never in both"). This
script will replay either, but the two are not interchangeable:

- ``--half tuning`` is **safe to run now**. That is what a tuning half is *for*: looking at it,
  learning from it, and if necessary changing rules because of it.
- ``--half heldout`` is the **gate number**, and it should be run **once**, after Boleka has signed
  off on the labels (§21 gives him the review) and after any rule work the tuning half prompts.
  Running it early and then adjusting anything turns it into a second tuning set, and the P1 recall
  bar would be measured on data the rules had effectively seen.

So this script refuses `--half heldout` unless `--i-have-boleka-signoff` is passed. That flag is a
speed bump with a name you cannot type by accident, not a security control.

**No labels are changed by what this prints.** The criteria in `propose_csic_recall_set.py` were
written from payload syntax with no detector in the loop; if a number here is disappointing, the
honest responses are to write a detection rule or to report the miss — not to narrow the criteria
until the set agrees with the detector.

It replays through the **live WAF**, like `measure_csic.py`, because a CRS hit only exists when
Coraza inspects the request, and it reuses that script's replay path so the fidelity rules live in
one place. Isolation is the same: only the log bytes this run produced, ingested into a SEPARATE
database. `data/soc.db` is never opened.

**A replay appends to the shared staging logs.** Pass `--reset-logs-after` (the default) so the
staging logs are truncated when the run finishes; otherwise the next `security-agent ingest` — or
any suite that calls it, such as `ci.sh` — will pull this traffic into the live store. That is not
hypothetical: it happened on 2026-12-04 and put 99 CSIC requests into `soc.db`.

THREE FIGURES, ALL PRE-REGISTERED (added 2026-12-05, BEFORE the held-out run)
----------------------------------------------------------------------------
A single recall percentage can be made to say what you want by choosing a denominator after the
fact, so this script fixes all three denominators in code before the gate run happens:

1. **The whole signed-off set.** Every scored row, all three classes.
2. **The §21-named classes only** (``sqli``, ``xss``). §21 names SQLi and XSS; the criteria Boleka
   signed off on 2026-12-05 also select ``ssi_command_injection``, which §21 does not name and
   which he did not rule on. SSI was detected 100% on the *tuning* half, but that is not evidence
   about the held-out half. If these two figures straddle the 95% bar, that is a **stop and ask**,
   not a choice of the kinder number.
3. **Conservative**, counting rows that could not be sent or were not ingested as misses rather
   than dropping them from the denominator. `scored` silently shrinks otherwise, and a shrinking
   denominator flatters recall.

The ``candidates.jsonl`` sha256 is printed with the result so the scored set is pinned to the sheet
Boleka signed off on, and cannot be quietly regenerated afterwards.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from measure_csic import (  # noqa: E402  (the replay path lives there, deliberately)
    ACCESS_LOG,
    AUDIT_LOG,
    HOST_HEADER,
    RULES_DIR,
    csic_rows,
    fire_request,
    stable_size,
)
from security_agent.capabilities.soc.detection.engine import DetectionEngine  # noqa: E402
from security_agent.capabilities.soc.event_store import EventStore  # noqa: E402
from security_agent.capabilities.soc.ingest import Ingestor  # noqa: E402
from security_agent.core import store  # noqa: E402
from security_agent.core.ledger import Ledger  # noqa: E402

CANDIDATES = PROJECT_ROOT / "data" / "evidence" / "csic-recall-proposal" / "candidates.jsonl"
RECALL_BAR = 0.95

# §21 names these two classes for the CSIC clear-attack set. `ssi_command_injection` is also
# selected by the signed-off criteria but is NOT named in §21, so it is reported both ways.
SPEC_NAMED_CLASSES = ("sqli", "xss")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--half", choices=["tuning", "heldout"], default="tuning")
    ap.add_argument("--candidates", default=str(CANDIDATES))
    ap.add_argument("--db", default="data/csic_recall.db")
    ap.add_argument("--limit", type=int, default=0, help="replay at most this many rows (0 = all)")
    ap.add_argument("--i-have-boleka-signoff", action="store_true",
                    help="required for --half heldout: the labels have been reviewed (§21)")
    ap.add_argument("--reset-logs-after", dest="reset", action="store_true", default=True)
    ap.add_argument("--no-reset-logs-after", dest="reset", action="store_false")
    args = ap.parse_args()

    if args.half == "heldout" and not args.i_have_boleka_signoff:
        print("REFUSING to score the held-out half.", file=sys.stderr)
        print("§21 gives the label review to Boleka, and §22's recall bar is measured on the "
              "held-out half ONCE, after that review and after any rule work the tuning half "
              "prompts. Run --half tuning now; come back with --i-have-boleka-signoff.",
              file=sys.stderr)
        return 2

    if args.half == "heldout" and args.limit:
        print("REFUSING --limit on the held-out half: a partial look is still a look, and it "
              "would make the remainder no longer held out. Smoke-test with --half tuning.",
              file=sys.stderr)
        return 2

    cand_path = Path(args.candidates)
    if not cand_path.is_file():
        print(f"no candidates at {cand_path}; run scripts/propose_csic_recall_set.py first",
              file=sys.stderr)
        return 1
    cand_bytes = cand_path.read_bytes()
    cand_sha = hashlib.sha256(cand_bytes).hexdigest()
    candidates = [json.loads(l) for l in cand_bytes.decode("utf-8").splitlines() if l.strip()]
    chosen = [c for c in candidates if c["half"] == args.half]
    if args.limit:
        chosen = chosen[: args.limit]
    if not chosen:
        print(f"no candidates in the {args.half} half", file=sys.stderr)
        return 1

    by_idx = {r["idx"]: r for r in csic_rows()}
    missing = [c["idx"] for c in chosen if c["idx"] not in by_idx]
    if missing:
        print(f"{len(missing)} candidate rows are not in the CSV; the proposal is stale",
              file=sys.stderr)
        return 1

    try:
        import http.client
        http.client.HTTPConnection("127.0.0.1", 8088, timeout=3).request("GET", "/")
    except OSError:
        print("the staging WAF on 127.0.0.1:8088 is not answering; start it "
              "(./scripts/start.sh --staging-only)", file=sys.stderr)
        return 1

    print(f"CSIC clear-attack recall — {args.half.upper()} half (BUILD-SPEC §21, §22)")
    print(f"  candidates in this half : {len(chosen)} rows from "
          f"{len({c['template'] for c in chosen})} attack templates")
    print(f"  replaying through       : {HOST_HEADER} (live WAF, so CRS is real)")
    print(f"  candidates.jsonl sha256 : {cand_sha}")
    if args.half == "tuning":
        print("  NOTE: this is the TUNING half. It is NOT the P1 gate number.")

    a0, k0 = stable_size(ACCESS_LOG), stable_size(AUDIT_LOG)
    fired: list[dict] = []
    failed = 0
    for c in chosen:
        row = by_idx[c["idx"]]
        rid = fire_request(row)
        if rid is None:
            failed += 1
            continue
        fired.append({**c, "request_id": rid})
    print(f"  replayed                : {len(fired)} ({failed} could not be sent)")

    a1, k1 = stable_size(ACCESS_LOG), stable_size(AUDIT_LOG)
    scratch = Path(args.db)
    scratch.parent.mkdir(parents=True, exist_ok=True)
    tmp_access, tmp_audit = scratch.with_suffix(".access.log"), scratch.with_suffix(".audit.log")
    with ACCESS_LOG.open("rb") as fh:
        fh.seek(a0); tmp_access.write_bytes(fh.read(a1 - a0))
    with AUDIT_LOG.open("rb") as fh:
        fh.seek(k0); tmp_audit.write_bytes(fh.read(k1 - k0))
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(scratch) + suffix)
        if p.exists():
            p.unlink()

    conn = store.connect(scratch)
    events = EventStore(conn); events.ensure_schema()
    ledger = Ledger(conn, head_path=scratch.with_suffix(".head")); ledger.ensure_schema()
    ingestor = Ingestor(conn, events=events, ledger=ledger, sources=[
        {"type": "nginx_access", "path": str(tmp_access)},
        {"type": "coraza_audit", "path": str(tmp_audit)},
    ])
    ingestor.ensure_schema(); ingestor.run_once()
    engine = DetectionEngine(conn, ledger, rules_dir=RULES_DIR, clock=_utc_now)
    engine.ensure_schema(); engine.run_once(full=True)

    ingested = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM events WHERE request_id IS NOT NULL")}
    alerting = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM alerts WHERE request_id IS NOT NULL")}
    crs = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM alerts WHERE source='crs' AND request_id IS NOT NULL")}
    sigma = {r[0] for r in conn.execute(
        "SELECT DISTINCT request_id FROM alerts WHERE source='sigma' AND request_id IS NOT NULL")}

    scored = [f for f in fired if f["request_id"] in ingested]
    not_ingested = len(fired) - len(scored)
    detected = [f for f in scored if f["request_id"] in alerting]
    missed = [f for f in scored if f["request_id"] not in alerting]
    recall = len(detected) / len(scored) if scored else 0.0

    def _verdict(hit: int, n: int) -> str:
        if not n:
            return "NO DATA"
        return "MEETS" if hit / n >= RECALL_BAR else "BELOW"

    named = [f for f in scored if f["class"] in SPEC_NAMED_CLASSES]
    named_hit = sum(1 for f in named if f["request_id"] in alerting)
    # Conservative: rows that could not be sent, or were sent but never ingested, count as misses.
    conservative_n = len(chosen)
    conservative_hit = len(detected)

    print()
    print("RECALL on clear attacks — the three denominators fixed in code before this run")
    print(f"  candidates in this half : {len(chosen)}")
    print(f"  could not be sent       : {failed}")
    print(f"  sent but not ingested   : {not_ingested}"
          + ("   (a log/parse gap)" if not_ingested else ""))
    print(f"  scored                  : {len(scored)}")
    print(f"  detected                : {len(detected)}")
    print(f"  missed                  : {len(missed)}")
    print()
    print(f"  {'figure':<38}{'detected':>10}{'of':>8}{'recall':>9}{'verdict':>10}")
    print(f"  {'1. whole signed-off set':<38}{len(detected):>10}{len(scored):>8}"
          f"{recall:>8.1%}{_verdict(len(detected), len(scored)):>10}")
    print(f"  {'2. §21-named only (sqli+xss)':<38}{named_hit:>10}{len(named):>8}"
          f"{(named_hit / len(named) if named else 0):>8.1%}"
          f"{_verdict(named_hit, len(named)):>10}")
    print(f"  {'3. conservative (failures=misses)':<38}{conservative_hit:>10}{conservative_n:>8}"
          f"{conservative_hit / conservative_n:>8.1%}"
          f"{_verdict(conservative_hit, conservative_n):>10}")
    print(f"  bar: >= {RECALL_BAR:.0%} (BUILD-SPEC §22, P1). Figure 2 exists because §21 names SQLi")
    print("  and XSS; ssi_command_injection is in the signed-off criteria but not in §21.")

    verdict = "MEETS" if recall >= RECALL_BAR else "BELOW"
    if args.half == "tuning":
        print(f"  -> {verdict} the bar on the TUNING half. NOT the gate number (§21): the gate is")
        print("     the held-out half, scored once after Boleka reviews the labels.")
    else:
        straddle = sorted({_verdict(len(detected), len(scored)), _verdict(named_hit, len(named)),
                           _verdict(conservative_hit, conservative_n)})
        if len(straddle) > 1:
            print("  -> STOP AND ASK: the three pre-registered figures do not agree "
                  f"({', '.join(straddle)}).")
            print("     §22 reserves redefining a bar to Boleka. Report all three; pick none.")
        else:
            print(f"  -> {verdict} §22's P1 recall bar on the held-out CSIC half, on all three "
                  "figures")

    print()
    print("PER CLASS, with the plain-CRS comparison §22 asks for")
    per: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "hit": 0, "crs": 0, "sigma": 0})
    for f in scored:
        row = per[f["class"]]
        row["n"] += 1
        row["hit"] += f["request_id"] in alerting
        row["crs"] += f["request_id"] in crs
        row["sigma"] += f["request_id"] in sigma
    print(f"  {'class':<24}{'n':>6}{'detected':>10}{'recall':>9}{'CRS':>6}{'Sigma':>7}")
    for cls in sorted(per):
        r = per[cls]
        print(f"  {cls:<24}{r['n']:>6}{r['hit']:>10}{r['hit'] / r['n']:>8.0%}"
              f"{r['crs']:>6}{r['sigma']:>7}")
    print("  CRS = a plain WAF would also have flagged it · Sigma = our own rules flagged it")

    if missed:
        print()
        print("MISSES, named and grouped by attack template (never summarised away)")
        groups: dict[str, list[dict]] = defaultdict(list)
        for m in missed:
            groups[m["template"]].append(m)
        for template, rows_ in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:25]:
            sample = rows_[0]
            print(f"  [{len(rows_):>4} rows] {sample['class']}/{sample['criterion']}")
            print(f"              field={sample['field']}  payload={sample['payload'][:96]!r}")
        if len(groups) > 25:
            print(f"  ... and {len(groups) - 25} further templates")
        print(f"  {len(groups)} distinct templates account for all {len(missed)} misses.")
        print("  Each one is a GAP: it asks for a rule for the TECHNIQUE, not for the payload.")

    out = scratch.with_suffix(".results.jsonl")
    with out.open("w", encoding="utf-8") as fh:
        for f in scored:
            fh.write(json.dumps({**f, "detected": f["request_id"] in alerting}) + "\n")
    print()
    print(f"  per-row results -> {out}")
    print(f"  measurement DB  -> {scratch}   (data/soc.db was not opened)")
    conn.close()

    if args.reset:
        print()
        print("Resetting the staging logs, so this replay cannot leak into data/soc.db via a")
        print("later `security-agent ingest` (which is how 99 CSIC rows got in on 2026-12-04).")
        result = subprocess.run(
            [str(PROJECT_ROOT / "staging" / "reset.sh"), "--logs"],
            capture_output=True, text=True, timeout=300,
        )
        print("  staging/reset.sh --logs:", "ok" if result.returncode == 0 else
              f"FAILED rc={result.returncode}\n{result.stderr[-500:]}")
    else:
        print()
        print("WARNING: --no-reset-logs-after. The staging logs now hold this replay; reset them")
        print("         (./staging/reset.sh --logs) before any live run or ingest.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
