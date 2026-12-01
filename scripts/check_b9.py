#!/usr/bin/env python3
"""B9 / P0 gate clause 7: no planted secret appears anywhere in `soc.db`.

The clause says `soc.db`, not "the events table", so this checks three things:

1. every column of every table, through SQL;
2. the raw bytes of the database file **and its WAL** — a row can sit in the write-ahead log, and
   a deleted row's bytes can linger in a freelist page;
3. the ledger head file.

Run it after `security-agent ingest` on a lab that has had `staging/probe.sh` through it:

    .venv/bin/python scripts/check_b9.py

Exit code 0 means clean, 1 means a leak. Every value below is a FAKE planted by
`staging/probe.sh`; none is a credential for anything.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from security_agent.core import store  # noqa: E402

#: What `staging/probe.sh` plants, and what each one is.
PLANTED = {
    "hunter2": "a password, in a JSON body, a form body and a query string",
    "admin123": "a password, in a JSON body",
    "YWRtaW46aHVudGVyMg==": "base64 of admin:hunter2, in an Authorization: Basic header",
    "c29jLXRlc3Qtc2lnbmF0dXJl": "the signature segment of a fake JWT",
    "4242424242424242": "a Luhn-valid test card number, in a JSON body",
    "sid-hunter2-abc": "a session id, under the cookie name `sessionid`",
    "abc123xyz-not-a-real-session": "a session id, under the ordinary cookie name `PHPSESSID`",
}

#: Evidence that must SURVIVE. A masker that redacted everything would pass the check above and
#: make the whole pipeline useless, so the two are checked together.
EVIDENCE = ("sqlmap", "script", "UNION", "etc/passwd", "941100", "949110", "913100")


def main() -> int:
    db = PROJECT_ROOT / "data" / "soc.db"
    if not db.is_file():
        print(f"no database at {db} — run `security-agent ingest` first", file=sys.stderr)
        return 1

    conn = store.connect(db)
    leaks: list[str] = []

    # 1. every column of every table.
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    columns = 0
    for table in tables:
        for column in [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]:
            columns += 1
            for secret in PLANTED:
                hits = conn.execute(
                    f"SELECT count(*) FROM {table} "
                    f"WHERE instr(CAST({column} AS TEXT), ?) > 0",
                    (secret,),
                ).fetchone()[0]
                if hits:
                    leaks.append(f"{table}.{column}: {hits} row(s) contain {PLANTED[secret]}")
    print(f"SQL:   {len(tables)} tables, {columns} columns x {len(PLANTED)} secrets")

    # 2. and 3. the raw bytes, including the WAL and the head file.
    files = [db, db.with_name(db.name + "-wal"), PROJECT_ROOT / "data" / "ledger.head"]
    checked = []
    for path in files:
        if not path.is_file():
            continue
        checked.append(path.name)
        blob = path.read_bytes()
        for secret in PLANTED:
            if secret.encode() in blob:
                leaks.append(f"{path.name}: raw bytes contain {PLANTED[secret]}")
    print(f"bytes: {', '.join(checked)}")

    # The evidence must still be there.
    missing = [
        item
        for item in EVIDENCE
        if not conn.execute(
            "SELECT count(*) FROM events "
            "WHERE instr(search_text, ?) > 0 OR instr(COALESCE(crs_matched_rules, ''), ?) > 0",
            (item, item),
        ).fetchone()[0]
    ]

    print()
    if leaks:
        print("B9 VIOLATED:")
        for leak in leaks:
            print(f"  - {leak}")
        return 1
    print(f"B9 OK: none of {len(PLANTED)} planted secrets appears anywhere in soc.db")

    if missing:
        print(f"BUT masking destroyed evidence that must survive: {missing}")
        return 1
    print(f"evidence intact: {', '.join(EVIDENCE)} all still present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
