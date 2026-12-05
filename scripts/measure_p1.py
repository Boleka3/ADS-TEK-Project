#!/usr/bin/env python3
"""Measure the P1 detection bars against the answer files (BUILD-SPEC §22).

    .venv/bin/python scripts/measure_p1.py

§22's P1 row:

    Recall: Juice Shop attack requests + hand-labeled clear CSIC attacks (held-out).
    FP:     CSIC normal test file + generator traffic.
    Bar:    Recall >= 95%; FP <= 100 per 10,000 benign requests.
            Reported, not gated: per-class CSIC recall vs plain CRS, precision, F1.

**This measures the Juice Shop half.** CSIC 2010 is now present under `data/datasets/` and is
measured separately by `scripts/measure_csic.py`, which replays it through the live WAF (a CRS hit
only exists when Coraza inspects the request).

Where the two halves stand, as of 2026-12-04:

- **False positives — both populations now pass.** §22's FP set is "CSIC normal test file +
  generator traffic". Generator traffic: see below. CSIC normal: 0 of 10,000 **held-out** rows,
  95% upper bound 3 per 10,000 against a bar of 100, after the CRS 920250 charset fix
  (`staging/coraza/config.d/900950-utf8-validation.conf`).
- **Recall — still half a set.** Juice Shop is measured here. The CSIC half needs the hand-labelled
  **clear-attack** subset that §21 assigns to Boleka to review, and it does not exist yet. CSIC's
  *anomalous* label cannot substitute for it: §21 says so outright, and the measurement showed why.

A bar is not "met" on half its data, so **the P1 gate is still incomplete** — on recall now, not on
false positives. CSIC's licence commercial terms are unresolved, so CSIC is local measurement only.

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
from security_agent.core.measure import (  # noqa: E402
    FP_PER_10K_BAR,
    fp_verdict,
    sample_supports_bar,
)

ANSWERS = PROJECT_ROOT / "staging" / "answers"
ATTACK_FILE = ANSWERS / "attack.jsonl"
BENIGN_FILE = ANSWERS / "benign.jsonl"

RECALL_BAR = 0.95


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
    #
    # Scored over the benign requests that were actually INGESTED, not over every label in the
    # answer file -- the same discipline the recall half above already applies, and for a sharper
    # reason. A benign id that is not in `events` cannot alert, so counting it in the denominator
    # makes the rate look BETTER the more traffic is missing: truncate the logs without re-running
    # the generator and this prints "0 of 4,506 = 0 per 10,000, bar met" while nothing was measured
    # at all. A bar that passes by absence of data is worse than no bar.
    labelled_benign_ids = {b["request_id"] for b in benign if b.get("request_id")}
    benign_ids = labelled_benign_ids & ingested_ids
    benign_not_ingested = labelled_benign_ids - ingested_ids
    false_positives = sorted(benign_ids & alerting)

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
        print(f"  NOT MEASURED: {len(labelled_benign_ids)} benign requests are labelled but NONE of")
        print("  them is in the database, so there is nothing to score. This is not '0 false")
        print("  positives' — it is an unmeasured bar. Re-run the generator")
        print("  (docker compose --profile traffic up) and ingest before trusting any FP number.")
    else:
        print(f"  labelled benign requests : {len(labelled_benign_ids)}")
        if benign_not_ingested:
            print(f"  NOT IN THE DATABASE      : {len(benign_not_ingested)} — never ingested, so they")
            print("      are excluded from the denominator rather than counted as clean. Including")
            print("      them would make the rate look better the more data was missing.")
        print(f"  scored                   : {len(benign_ids)}")
        print(f"  alerted on               : {len(false_positives)}")
        verdict, fp_per_10k, fp_upper = fp_verdict(len(false_positives), len(benign_ids))
        supported = sample_supports_bar(len(false_positives), len(benign_ids))
        print(f"  rate                     : {fp_per_10k:.0f} per 10,000   (bar: <= {FP_PER_10K_BAR})")
        print(f"  -> §22's bar, as written : {verdict} on this half of the set")
        print(f"  95% upper bound          : {fp_upper:.0f} per 10,000")
        print(f"  -> does this SAMPLE support that verdict? {'YES' if supported else 'NO'}")
        if verdict == "MET" and not supported:
            print(f"     Met as §22 defines it (observed rate), but {len(benign_ids)} benign "
                  "requests are too few to demonstrate it. Run the generator for longer")
            print("     (docker compose --profile traffic up) and re-ingest. §22 is not redefined "
                  "here — whether the bar should require the bound is Boleka's call.")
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

    print("THE CSIC HALF — measured separately by scripts/measure_csic.py (through the live WAF)")
    print("  >> The figures below are RECORDED, not re-measured by this script. They were produced")
    print("     on 2026-12-04 by scripts/measure_csic.py; re-run it to confirm them. <<")
    print("  FALSE POSITIVES (gate-eligible) — now MET, on held-out rows:")
    print("     held-out: 0 of 10,000 labelled-normal = 0 per 10,000, 95% upper bound 3")
    print("     (bar <= 100; the bound, not the point estimate, is what 10,000 rows can show)")
    print("     tuning:   0 of 500, down from 67 of 500 = 1,340 per 10,000 before the fix")
    print("     The cause was CRS 920250 'UTF8 Encoding Abuse' firing on Spanish latin-1 text")
    print("     (%E1 %E9 %F1 %F3). Fixed with CRS's own documented opt-out, rule 900950, in")
    print("     staging/coraza/config.d/ — not a rule we invented, and no free parameters.")
    print("  ANOMALOUS RECALL (reported, NOT gated — §21): 29% held-out, 26% tuning, all via CRS.")
    print("     Down from 48%, and the drop is the same charset bug: 109 of the 239 earlier")
    print("     'detections' carried NO attack-family rule at all, only 920250, on payloads like")
    print("     nombreA=Jam%F3n+Ib%E9rico. They were detections of Spanish words, not of attacks.")
    print("  GATED RECALL HALF (hand-labelled CLEAR attacks, §21) — MET as of 2026-12-05:")
    print("     held-out: 1,811 of 1,812 = 99.9% (bar >= 95%), 206 attack templates, none shared")
    print("     with the tuning half. §21-named classes only (sqli+xss): 1,559 of 1,560 = 99.9%.")
    print("     Conservative (not-sent and not-ingested counted as misses): identical, both were 0.")
    print("     All three denominators were fixed in code BEFORE the run (PHASE-P1-REPORT §12).")
    print("     Produced by scripts/measure_csic_recall.py; output kept verbatim at")
    print("     data/evidence/csic-recall-heldout/run-2026-12-05.txt")
    print("     The 1 miss: \"'OR'a='a\" in a password field, masked to *** by B9 before storage,")
    print("     so no detector can see it. Architectural, not a detection gap (§13.2).")
    print("     Value over plain CRS, queried: 63 of 766 SQLi were CRS-invisible and we caught")
    print("     them, all 63 by web_sqli_boolean_tautology.yml. On XSS and SSI that gap is ZERO.")
    print("  >> So every §22 P1 bar now has a real number and all of them pass. P1 is NOT")
    print("     'passed' until Boleka signs off — CLAUDE.md reserves that call to him. <<")
    print()
    print("  Also not measured here: precision and F1, which need a labelled corpus of the same")
    print("  shape, and time-to-detect, which §22 reports rather than gates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
