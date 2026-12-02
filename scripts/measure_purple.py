#!/usr/bin/env python3
"""Score a purple-team run by request id (BUILD-SPEC §22 P3, §19, B8).

    .venv/bin/python scripts/measure_purple.py
    .venv/bin/python scripts/measure_purple.py --steps staging/answers/steps.jsonl

Reads the recording proxy's answer file, scores each request against what the SOC detected, and
prints §22's P3 bar. Run `security-agent ingest && security-agent detect` first, or the scoring
measures a database that has not seen the traffic yet.

Three separations §19 requires, kept here rather than collapsed into one number:

- an alert on **benign generator** traffic is a false positive, counted apart from the rate;
- **WAF blocks** are reported apart from SOC detections, because a block is not a detection;
- a step the scoring could not **label** is excluded, not counted as a miss.

Every miss is named and turned into a gap that asks for a rule for the *technique*, not for the
payload — writing a rule that matches the payload that beat you is how a rule set comes to score
100% on the run it was written from and nothing else.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from security_agent.capabilities.soc.hunting.purple_scoring import (  # noqa: E402
    gaps_from_misses,
    load_steps,
    score,
)
from security_agent.core import store  # noqa: E402

DEFAULT_STEPS = PROJECT_ROOT / "staging" / "answers" / "steps.jsonl"
BENIGN = PROJECT_ROOT / "staging" / "answers" / "benign.jsonl"


def _benign_ids(path: Path) -> list[str]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("label") == "benign" and row.get("request_id"):
            out.append(row["request_id"])
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--steps", type=Path, default=DEFAULT_STEPS)
    parser.add_argument("--gaps", type=Path, default=None, help="write the gaps as JSON")
    args = parser.parse_args()

    db = PROJECT_ROOT / "data" / "soc.db"
    if not db.is_file():
        print(f"no database at {db}", file=sys.stderr)
        return 1

    steps = load_steps(args.steps)
    if not steps:
        print(
            f"no steps in {args.steps}. Run the recording proxy and send the attack traffic "
            "through it first (staging/recording_proxy.py).",
            file=sys.stderr,
        )
        return 1

    conn = store.connect(db)
    result = score(conn, steps, benign_request_ids=_benign_ids(BENIGN))
    print(result.render())

    exact = result.exact_matches
    print()
    print("HOW THE STEPS WERE LABELLED")
    print(f"  exact (the proxy recorded the id) : {exact} of {len(result.scorable)}")
    print(f"  fallback (endpoint + time window) : {len(result.scorable) - exact}")
    if len(result.scorable) and exact == len(result.scorable):
        print(
            "  Every step had an exact id, so the B8 fallback was not needed. That is the "
            "argument for the proxy: measured separately, the fallback reached confidence 0.05 on "
            "this traffic, because a scanner sends many requests to one endpoint inside the window."
        )
    for scored in result.scorable:
        if scored.match != "exact":
            print(f"    step {scored.step.step}: {scored.note[:100]}")

    gaps = gaps_from_misses(result)
    if gaps:
        print()
        print(f"GAPS ({len(gaps)}), each asking for a rule for the technique")
        for gap in gaps:
            print(f"  {gap['technique']:<20} {gap['endpoint']}")
            print(f"    {gap['why_it_matters'][:110]}")
        if args.gaps:
            args.gaps.write_text(json.dumps(gaps, indent=2), encoding="utf-8")
            print(f"\n  written to {args.gaps}")

    print()
    if not result.scorable:
        print("Nothing was scorable, so this run measures nothing.")
        return 1
    return 0 if result.meets_bar else 1


if __name__ == "__main__":
    raise SystemExit(main())
