#!/usr/bin/env bash
# Back up the SOC's state, and prove the backup restores (BUILD-SPEC §24 P4).
#
# §24 P4 asks for "backups of soc.db, data/ledger.head, the rules repo", and its gate asks that
# "backups restore". A backup nobody has restored is a hope, so `--verify` does the restore into a
# throwaway directory and runs `verify-ledger` against the copy. That is the only way to know the
# snapshot is internally consistent.
#
#   ./scripts/backup.sh                 # write a snapshot under ./backups/
#   ./scripts/backup.sh --verify        # write one, restore it, and verify the ledger in the copy
#   ./scripts/backup.sh --to /some/dir  # somewhere else
#
# Local-first (CLAUDE.md): nothing is uploaded anywhere. Where the snapshot goes afterwards is
# Boleka's decision, and an off-machine copy of soc.db carries whatever the lab logged, so it is
# not a decision this script should make.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

PYTHON="${PYTHON:-$repo_root/.venv/bin/python}"
dest_root="$repo_root/backups"
verify=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --verify) verify=true; shift ;;
        --to) dest_root="$2"; shift 2 ;;
        -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
dest="$dest_root/$stamp"
mkdir -p "$dest"
# The snapshot holds everything the lab logged, masked but still sensitive.
chmod 700 "$dest_root" "$dest"

echo "snapshot -> $dest"

# --- 1. soc.db, through SQLite rather than cp ---------------------------------------------------
#
# A plain `cp` of a WAL database can copy a torn state: recent commits live in soc.db-wal, and a
# copy without it loses them while a copy of both may be mid-checkpoint. SQLite's own backup API
# takes a consistent snapshot of a live database, which is what this does.
if [[ -f data/soc.db ]]; then
    "$PYTHON" - "$dest/soc.db" <<'PY'
import sqlite3, sys
destination = sys.argv[1]
source = sqlite3.connect("file:data/soc.db?mode=ro", uri=True)
target = sqlite3.connect(destination)
with target:
    source.backup(target)
target.close()
source.close()
print(f"    soc.db -> {destination}")
PY
    chmod 600 "$dest/soc.db"
else
    echo "    no data/soc.db to back up"
fi

# --- 2. the ledger head ------------------------------------------------------------------------
#
# It lives OUTSIDE the database on purpose (§9): it is what detects a database that was replaced
# wholesale. So it has to travel with the snapshot, and it has to be copied AFTER the database, or
# a head written between the two would be ahead of the rows it describes.
if [[ -f data/ledger.head ]]; then
    cp data/ledger.head "$dest/ledger.head"
    chmod 600 "$dest/ledger.head"
    echo "    ledger.head -> $dest/ledger.head  ($(cat data/ledger.head))"
else
    echo "    no data/ledger.head to back up"
fi

# --- 3. the rules ------------------------------------------------------------------------------
# The rules are in git, but a snapshot that cannot explain its own alerts is not much use: an
# alert carries a rule hash, and resolving that hash needs the rule text as it was.
if [[ -d rules ]]; then
    tar -czf "$dest/rules.tar.gz" rules
    chmod 600 "$dest/rules.tar.gz"
    echo "    rules -> $dest/rules.tar.gz"
fi

# --- 4. what was running, so the snapshot can be read later ------------------------------------
{
    echo "taken_at: $stamp"
    echo "git_head: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "git_dirty: $(if [[ -n "$(git status --porcelain 2>/dev/null)" ]]; then echo yes; else echo no; fi)"
    echo "python: $("$PYTHON" -c 'import sys; print(sys.version.split()[0])')"
    if [[ -f data/soc.db ]]; then
        "$PYTHON" - <<'PY'
import sqlite3
conn = sqlite3.connect("file:data/soc.db?mode=ro", uri=True)
for table in ("events", "alerts", "cases", "ledger", "facts", "memory_facts"):
    try:
        n = conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        print(f"{table}: {n}")
    except sqlite3.Error:
        print(f"{table}: absent")
PY
    fi
} > "$dest/manifest.txt"
chmod 600 "$dest/manifest.txt"
echo "    manifest -> $dest/manifest.txt"

if [[ "$verify" != true ]]; then
    echo
    echo "written. Run with --verify to prove it restores (§24 P4's gate asks for that)."
    exit 0
fi

# --- 5. restore it and verify ------------------------------------------------------------------
echo
echo "restoring into a throwaway copy and verifying..."
restore="$(mktemp -d)"
trap 'rm -rf "$restore"' EXIT

mkdir -p "$restore/data" "$restore/config"
[[ -f "$dest/soc.db" ]] && cp "$dest/soc.db" "$restore/data/soc.db"
[[ -f "$dest/ledger.head" ]] && cp "$dest/ledger.head" "$restore/data/ledger.head"
printf 'store:\n  path: ./data/soc.db\n  journal_mode: wal\n  busy_timeout_ms: 5000\nledger:\n  head_hash_file: ./data/ledger.head\n' \
    > "$restore/config/default.yaml"

failures=0

if [[ -f "$restore/data/soc.db" ]]; then
    if "$repo_root/.venv/bin/security-agent" verify-ledger --config-dir "$restore/config"; then
        echo "    PASS  the restored ledger verifies against its own head file"
    else
        echo "    FAIL  the restored ledger does NOT verify" >&2
        failures=$((failures+1))
    fi

    counts="$("$PYTHON" - "$restore/data/soc.db" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
for table in ("events", "alerts", "cases", "ledger"):
    try:
        print(f"{table}={conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0]}")
    except sqlite3.Error:
        print(f"{table}=absent")
PY
)"
    echo "    restored: $(echo "$counts" | tr '\n' ' ')"

    # The restored copy must match the live one, or the snapshot was torn.
    for table in events alerts ledger; do
        live="$("$PYTHON" -c "
import sqlite3
try:
    print(sqlite3.connect('file:data/soc.db?mode=ro', uri=True).execute('SELECT count(*) FROM $table').fetchone()[0])
except Exception: print('absent')")"
        copy="$(echo "$counts" | grep "^$table=" | cut -d= -f2)"
        if [[ "$live" == "$copy" ]]; then
            echo "    PASS  $table: $copy rows, same as the live database"
        else
            echo "    FAIL  $table: $copy rows in the copy, $live live — the snapshot is torn" >&2
            failures=$((failures+1))
        fi
    done
else
    echo "    (no database in the snapshot, so nothing to restore)"
fi

if [[ -f "$dest/rules.tar.gz" ]]; then
    if tar -tzf "$dest/rules.tar.gz" | grep -q 'rules/sigma/.*\.yml'; then
        echo "    PASS  the rules archive contains the Sigma rules"
    else
        echo "    FAIL  the rules archive has no rules in it" >&2
        failures=$((failures+1))
    fi
fi

echo
if [[ "$failures" -eq 0 ]]; then
    echo "backup verified: it restores, and the restored ledger verifies against its own head."
    exit 0
fi
echo "backup verification FAILED in $failures check(s)." >&2
exit 1
