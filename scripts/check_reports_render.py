#!/usr/bin/env python3
"""Every report tier, for every stored case, still renders (BUILD-SPEC §13, §18).

    .venv/bin/python scripts/check_reports_render.py

Model-free, so it belongs in `ci.sh` rather than in a measurement run.

**Why this exists.** `core/reporting/tiers.py` refuses a report whose rendered text claims safety
from an absence, and `check_language` is the one list that decides it -- shared by the reports,
the Ask panel and their measurements. On 2026-12-05 that list was tightened (one adverb had been
defeating it: `is definitely safe`, `probably safe`, `completely clean` all passed). A tightening
can only ever flag MORE text, so the risk it carries is the opposite of the hole it closed: a
report that used to render is now refused, and nothing in the unit suite would notice, because the
unit tests build small synthetic reports rather than real ones from the live store.

So this renders the real thing: every tier of every case, and a non-zero exit if any is refused.
A refusal here is not necessarily a bug in the guard -- it may be a report that really does claim
safety -- but it is always something a person has to look at.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from security_agent.capabilities.soc.reporting.incident import BUILDERS, postmortem  # noqa: E402
from security_agent.core import store  # noqa: E402
from security_agent.core.reporting.tiers import ReportRefused  # noqa: E402


def main() -> int:
    db = PROJECT_ROOT / "data" / "soc.db"
    if not db.is_file():
        print(f"no database at {db}", file=sys.stderr)
        return 1

    conn = store.connect(db)
    try:
        cases = [row[0] for row in conn.execute("SELECT case_id FROM cases ORDER BY case_id")]
        renderings = list(BUILDERS.items()) + [("postmortem", postmortem)]
        print(f"{len(cases)} cases x {len(renderings)} tiers "
              f"({', '.join(name for name, _ in renderings)})")

        ok = refused = errored = 0
        for case_id in cases:
            for name, builder in renderings:
                try:
                    builder(conn, case_id).render()
                    ok += 1
                except ReportRefused as exc:
                    refused += 1
                    print(f"  REFUSED case {case_id} / {name}: {exc}")
                except Exception as exc:  # noqa: BLE001 - any failure is worth printing
                    errored += 1
                    print(f"  ERROR   case {case_id} / {name}: {type(exc).__name__}: {exc}")
        print(f"rendered {ok}, refused by the language guard {refused}, other errors {errored}")
        return 1 if (refused or errored) else 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
