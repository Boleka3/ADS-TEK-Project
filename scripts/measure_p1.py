#!/usr/bin/env python3
"""Measure the P1 detection bars against the answer files (BUILD-SPEC §22).

    .venv/bin/python scripts/measure_p1.py

§22's P1 row:

    Recall: Juice Shop attack requests + hand-labeled clear CSIC attacks (held-out).
    FP:     CSIC normal test file + generator traffic.
    Bar:    Recall >= 95%; FP <= 100 per 10,000 benign requests.
            Reported, not gated: per-class CSIC recall vs plain CRS, precision, F1.

**This measures half of each set.** The CSIC halves are absent because the dataset is not here:
its licence is unclear and its official page is unreachable, so it was never downloaded (CLAUDE.md
says to stop and ask when a dataset licence is unclear). What is measured is stated exactly, and
the missing half is printed as a limit, not omitted. A bar is not "met" on half its data, so this
script reports the measurement and says plainly that the gate is incomplete.

**Who may read the answer files.** §8 says the SOC must NEVER read `staging/answers/`. This script
is not the SOC: it is the scorer, it runs after the fact, and nothing it computes is fed back into
detection. That separation is the only reason the numbers mean anything.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from security_agent.core import store  # noqa: E402

ANSWERS = PROJECT_ROOT / "staging" / "answers"
ATTACK_FILE = ANSWERS / "attack.jsonl"
BENIGN_FILE = ANSWERS / "benign.jsonl"

RECALL_BAR = 0.95
FP_PER_10K_BAR = 100


def _read(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def _alerting_request_ids(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT request_id FROM alerts WHERE request_id IS NOT NULL"
        )
    }


def _crs_only_request_ids(conn: sqlite3.Connection) -> set[str]:
    """Requests a plain WAF would have flagged, for the "vs plain CRS" comparison (§22)."""
    return {
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT request_id FROM alerts "
            "WHERE source = 'crs' AND request_id IS NOT NULL"
        )
    }


def _l2_false_positives(conn: sqlite3.Connection, benign_ips: list[str]) -> list[tuple[str, str, int]]:
    """L2 correlations raised against a BENIGN source address.

    An earlier version of this script counted only the `alerts` table and so reported "0 false
    positives" while five L2 correlations were firing on the generator. A correlation is a
    detection an operator sees; leaving it out of the false-positive measurement made the number
    meaningless. L2 is keyed by source address, not request id, so it is measured separately
    rather than folded into the per-request rate.
    """
    if not benign_ips:
        return []
    placeholders = ", ".join("?" for _ in benign_ips)
    return [
        (row["kind"], row["source_ip"], row["count"])
        for row in conn.execute(
            f"SELECT kind, source_ip, count FROM correlations "
            f"WHERE source_ip IN ({placeholders}) ORDER BY kind",
            tuple(benign_ips),
        ).fetchall()
    ]


def _sigma_request_ids(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT request_id FROM alerts "
            "WHERE source = 'sigma' AND request_id IS NOT NULL"
        )
    }


def main() -> int:
    db = PROJECT_ROOT / "data" / "soc.db"
    if not db.is_file():
        print(f"no database at {db}", file=sys.stderr)
        return 1
    conn = store.connect(db)

    attacks = [a for a in _read(ATTACK_FILE) if a.get("label") == "attack"]
    benign = [b for b in _read(BENIGN_FILE) if b.get("label") == "benign"]
    if not attacks:
        print(f"no labelled attacks in {ATTACK_FILE}; run staging/attack.sh", file=sys.stderr)
        return 1

    unscorable = [a for a in attacks if not a.get("request_id")]
    scorable = [a for a in attacks if a.get("request_id")]

    alerting = _alerting_request_ids(conn)
    crs_only = _crs_only_request_ids(conn)
    sigma_only = _sigma_request_ids(conn)

    # --- recall, overall and per class --------------------------------------------------------
    #
    # A labelled attack whose request id is not in `events` AT ALL was never ingested -- the
    # answer file and the database are out of step (a stale answer file, a cleared database, an
    # ingest that did not run). That is an operator error, not a detection failure, and counting
    # it as a miss silently understates recall. Measured: after clearing soc.db but not the answer
    # file, 28 stale labels turned 100% into "50%".
    ingested_ids = {
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT request_id FROM events WHERE request_id IS NOT NULL"
        )
    }
    not_ingested = [a for a in scorable if a["request_id"] not in ingested_ids]
    in_scope = [a for a in scorable if a["request_id"] in ingested_ids]

    detected = [a for a in in_scope if a["request_id"] in alerting]
    missed = [a for a in in_scope if a["request_id"] not in alerting]
    recall = len(detected) / len(in_scope) if in_scope else 0.0

    per_class: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "hit": 0, "crs": 0, "sigma": 0})
    for a in in_scope:
        cls = a.get("class", "unclassified")
        per_class[cls]["n"] += 1
        if a["request_id"] in alerting:
            per_class[cls]["hit"] += 1
        if a["request_id"] in crs_only:
            per_class[cls]["crs"] += 1
        if a["request_id"] in sigma_only:
            per_class[cls]["sigma"] += 1

    # --- false positives on benign generator traffic ------------------------------------------
    benign_ids = {b["request_id"] for b in benign if b.get("request_id")}
    false_positives = sorted(benign_ids & alerting)
    fp_per_10k = (len(false_positives) / len(benign_ids) * 10_000) if benign_ids else None

    # --- report --------------------------------------------------------------------------------
    print("P1 detection measurement (BUILD-SPEC §22)")
    print("=" * 74)
    print()
    print("RECALL — measured on the labelled Juice Shop attack set only")
    print(f"  labelled attack requests : {len(attacks)}")
    if unscorable:
        print(f"  not scorable             : {len(unscorable)} (the app never answered, so no id)")
    if not_ingested:
        print(
            f"  NOT IN THE DATABASE      : {len(not_ingested)} — these were never ingested, so "
            "they are excluded"
        )
        print(
            "      The answer file and soc.db are out of step (a stale answer file, a cleared "
            "database, or ingest did not run)."
        )
        print(
            "      Counting these as misses would understate recall for a reason that has "
            "nothing to do with detection."
        )
    print(f"  scored                   : {len(in_scope)}")
    print(f"  detected                 : {len(detected)}")
    print(f"  missed                   : {len(missed)}")
    print(f"  recall                   : {recall:.1%}   (bar: >= {RECALL_BAR:.0%})")
    print(f"  -> {'MEETS' if recall >= RECALL_BAR else 'BELOW'} the recall bar on this half of the set")
    print()

    print("PER CLASS, with the plain-CRS comparison §22 asks for (reported, not gated)")
    print(f"  {'class':<18}{'n':>4}{'detected':>10}{'recall':>9}{'CRS':>6}{'Sigma':>7}")
    for cls in sorted(per_class):
        row = per_class[cls]
        r = row["hit"] / row["n"] if row["n"] else 0
        print(
            f"  {cls:<18}{row['n']:>4}{row['hit']:>10}{r:>8.0%}{row['crs']:>6}{row['sigma']:>7}"
        )
    print()
    print("  CRS   = requests a plain WAF would also have flagged")
    print("  Sigma = requests our own rules flagged")
    print()

    if missed:
        print("MISSES, named (never summarised away)")
        for a in missed:
            print(f"  [{a.get('class')}] {a.get('note')}  id={a['request_id'][:12]}")
        print()

    print("FALSE POSITIVES — measured on the benign generator traffic only")
    if not benign_ids:
        print("  no labelled benign traffic; run the generator first")
    else:
        print(f"  labelled benign requests : {len(benign_ids)}")
        print(f"  alerted on               : {len(false_positives)}")
        print(f"  rate                     : {fp_per_10k:.0f} per 10,000   (bar: <= {FP_PER_10K_BAR})")
        ok = fp_per_10k <= FP_PER_10K_BAR
        print(f"  -> {'MEETS' if ok else 'EXCEEDS'} the false-positive bar on this half of the set")
        for rid in false_positives[:10]:
            row = conn.execute(
                "SELECT rule_title FROM alerts WHERE request_id = ? LIMIT 1", (rid,)
            ).fetchone()
            print(f"     {rid[:12]}  {row['rule_title'] if row else '?'}")
    print()

    # L2 is keyed by source address, not request id, so it cannot be folded into the rate above.
    # It is still a detection an operator sees, so it is measured.
    from security_agent.capabilities.soc.detection import baselines as baselines_mod

    benign_ips = baselines_mod.benign_source_ips(conn)
    l2_fps = _l2_false_positives(conn, benign_ips)
    print("L2 CORRELATIONS RAISED ON THE BENIGN SOURCE (counted separately — keyed by address)")
    if not benign_ips:
        print("  the benign source address could not be identified, so this cannot be measured")
    elif not l2_fps:
        print(f"  none, against {', '.join(benign_ips)}")
    else:
        print(f"  {len(l2_fps)} correlation(s) on benign traffic — these ARE false positives:")
        for kind, ip, count in l2_fps:
            print(f"     {kind:24} {ip}  count={count}")
    print()

    print("WHAT THIS DOES NOT MEASURE")
    print("  - CSIC hand-labelled clear attacks (the other half of the recall set)")
    print("  - the CSIC normal test file (the other half of the FP set)")
    print("  The dataset is not present: its licence is unclear and the official page is")
    print("  unreachable, so it was never downloaded. §22's P1 bar is therefore NOT MET —")
    print("  not failed, but incomplete, on half of each set.")
    print()
    print("  Also not measured here: precision and F1, which need a labelled corpus of the same")
    print("  shape, and time-to-detect, which §22 reports rather than gates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
