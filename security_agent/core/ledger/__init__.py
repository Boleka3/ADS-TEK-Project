"""The append-only, hash-chained ledger (BUILD-SPEC §9, §15, I5, I14).

Everything the agent does is written here: every action, every query **including the ones that
returned nothing**, every model call and every human decision. Reports and verdicts are only as
trustworthy as this table, so it is defended three ways:

1. **The database refuses edits.** ``BEFORE UPDATE`` and ``BEFORE DELETE`` triggers abort, so an
   accidental or deliberate edit through any SQL path fails.
2. **The chain detects tampering.** Each row's hash covers its own fields *and* the previous row's
   hash, so changing or removing any row breaks :meth:`Ledger.verify`.
3. **The head lives outside the database.** The latest sequence and hash are also written to
   ``data/ledger.head`` (I14), so truncating the table alone is caught.

``result_kind`` is a closed set. ``empty`` is its own kind: an empty search result is a real
result, and **never** "benign" (§9, §13). The word is rejected outright.

One writer: appends are serialized by a lock in the process and ``BEGIN IMMEDIATE`` across
processes.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from security_agent.core import store as core_store

SCHEMA_NAME = "core_ledger"
SCHEMA_VERSION = 1

#: The chain's starting point: the first row's ``prev_hash``.
GENESIS_HASH = "0" * 64


class ResultKind:
    """The closed set of result kinds. Note what is absent: there is no "benign"."""

    ROWS = "rows"
    """The query returned rows."""
    EMPTY = "empty"
    """The query ran and returned nothing. A real result, never evidence of safety."""
    ERROR = "error"
    """The action failed."""
    OK = "ok"
    """A non-query action completed."""
    REFUSED = "refused"
    """The action was refused (out of scope, not authorized, over a limit)."""

    ALL = frozenset({ROWS, EMPTY, ERROR, OK, REFUSED})


SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS ledger (
        seq         INTEGER PRIMARY KEY,
        at          TEXT NOT NULL,
        case_id     TEXT,
        actor       TEXT NOT NULL,
        action      TEXT NOT NULL,
        input       TEXT NOT NULL,
        result      TEXT NOT NULL,
        result_kind TEXT NOT NULL CHECK (result_kind IN ('rows','empty','error','ok','refused')),
        details     TEXT NOT NULL DEFAULT '{}',
        prev_hash   TEXT NOT NULL,
        hash        TEXT NOT NULL UNIQUE
    )
    """,
    "CREATE INDEX IF NOT EXISTS ledger_case ON ledger (case_id)",
    "CREATE INDEX IF NOT EXISTS ledger_at   ON ledger (at)",
    # The ledger is append-only. These make it so at the database level.
    """
    CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger
    BEGIN
        SELECT RAISE(ABORT, 'ledger is append-only: UPDATE is forbidden');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger
    BEGIN
        SELECT RAISE(ABORT, 'ledger is append-only: DELETE is forbidden');
    END
    """,
)


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _canonical(payload: dict[str, Any]) -> str:
    """Stable JSON, so the same content always hashes the same."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(
    *,
    seq: int,
    at: str,
    case: str | None,
    actor: str,
    action: str,
    input: str,
    result: str,
    result_kind: str,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    """The row's hash: its own fields plus the previous row's hash."""
    payload = {
        "seq": seq, "at": at, "case": case, "actor": actor, "action": action,
        "input": input, "result": result, "result_kind": result_kind,
        "details": details, "prev_hash": prev_hash,
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class LedgerEntry:
    seq: int
    at: str
    actor: str
    action: str
    input: str
    result: str
    result_kind: str
    prev_hash: str
    hash: str
    case: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VerifyReport:
    """What :meth:`Ledger.verify` found. ``ok`` is false if anything at all is wrong."""

    ok: bool
    entries_checked: int
    problems: list[str] = field(default_factory=list)

    def __str__(self) -> str:  # pragma: no cover - convenience for the CLI
        if self.ok:
            return f"ledger OK: {self.entries_checked} entries, chain intact"
        lines = [f"ledger FAILED: {self.entries_checked} entries checked"]
        lines.extend(f"  - {p}" for p in self.problems)
        return "\n".join(lines)


class Ledger:
    def __init__(self, conn: sqlite3.Connection, *, head_path: str | Path) -> None:
        self.conn = conn
        self.head_path = Path(head_path)
        self._lock = threading.Lock()

    def ensure_schema(self) -> None:
        core_store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    # -- writing ------------------------------------------------------------------------------

    def append(
        self,
        *,
        actor: str,
        action: str,
        input: str,
        result: str,
        result_kind: str,
        case: str | None = None,
        details: dict[str, Any] | None = None,
        at: str | None = None,
    ) -> LedgerEntry:
        """Add one entry and return it. The only way to write to the ledger."""
        if result_kind not in ResultKind.ALL:
            raise ValueError(
                f"result_kind must be one of {sorted(ResultKind.ALL)}, got {result_kind!r}"
                + (
                    ' - an empty result is recorded as "empty", never as "benign"'
                    if str(result_kind).lower() == "benign"
                    else ""
                )
            )
        if not actor:
            raise ValueError("actor is required: every ledger entry says who acted")
        if not action:
            raise ValueError("action is required")

        details = dict(details or {})
        at = at or _now_utc()

        with self._lock, core_store.transaction(self.conn):
            prev_seq, prev_hash = self._head_locked()
            seq = prev_seq + 1
            entry_hash = compute_hash(
                seq=seq, at=at, case=case, actor=actor, action=action, input=input,
                result=result, result_kind=result_kind, details=details, prev_hash=prev_hash,
            )
            self.conn.execute(
                "INSERT INTO ledger (seq, at, case_id, actor, action, input, result, result_kind,"
                " details, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (seq, at, case, actor, action, input, result, result_kind,
                 _canonical(details), prev_hash, entry_hash),
            )
            self._write_head(seq, entry_hash)

        return LedgerEntry(
            seq=seq, at=at, actor=actor, action=action, input=input, result=result,
            result_kind=result_kind, prev_hash=prev_hash, hash=entry_hash, case=case,
            details=details,
        )

    def _write_head(self, seq: int, entry_hash: str) -> None:
        """Mirror the head outside the database (I14), written atomically."""
        self.head_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.head_path.with_suffix(self.head_path.suffix + ".tmp")
        temp.write_text(f"{seq} {entry_hash}\n", encoding="utf-8")
        temp.replace(self.head_path)

    # -- reading ------------------------------------------------------------------------------

    def _head_locked(self) -> tuple[int, str]:
        row = self.conn.execute(
            "SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return (int(row["seq"]), row["hash"]) if row else (0, GENESIS_HASH)

    def head(self) -> tuple[int, str]:
        """``(seq, hash)`` of the latest entry, or ``(0, GENESIS_HASH)`` when empty."""
        return self._head_locked()

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> LedgerEntry:
        return LedgerEntry(
            seq=int(row["seq"]), at=row["at"], actor=row["actor"], action=row["action"],
            input=row["input"], result=row["result"], result_kind=row["result_kind"],
            prev_hash=row["prev_hash"], hash=row["hash"], case=row["case_id"],
            details=json.loads(row["details"]),
        )

    def get(self, seq: int) -> LedgerEntry | None:
        row = self.conn.execute("SELECT * FROM ledger WHERE seq = ?", (seq,)).fetchone()
        return self._row_to_entry(row) if row else None

    def for_case(self, case: str) -> list[LedgerEntry]:
        rows = self.conn.execute(
            "SELECT * FROM ledger WHERE case_id = ? ORDER BY seq", (case,)
        ).fetchall()
        return [self._row_to_entry(row) for row in rows]

    # -- verifying ----------------------------------------------------------------------------

    def verify(self, *, check_head: bool = True) -> VerifyReport:
        """Recompute the whole chain. Also compares the head file unless told not to."""
        problems: list[str] = []
        rows = self.conn.execute("SELECT * FROM ledger ORDER BY seq").fetchall()

        expected_seq = 1
        prev_hash = GENESIS_HASH
        for row in rows:
            entry = self._row_to_entry(row)

            if entry.seq != expected_seq:
                problems.append(
                    f"sequence gap: expected seq {expected_seq}, found seq {entry.seq} "
                    "(an entry was removed or inserted)"
                )
                expected_seq = entry.seq

            if entry.prev_hash != prev_hash:
                problems.append(
                    f"seq {entry.seq}: prev_hash does not match the previous entry's hash"
                )

            recomputed = compute_hash(
                seq=entry.seq, at=entry.at, case=entry.case, actor=entry.actor,
                action=entry.action, input=entry.input, result=entry.result,
                result_kind=entry.result_kind, details=entry.details, prev_hash=entry.prev_hash,
            )
            if recomputed != entry.hash:
                problems.append(f"seq {entry.seq}: contents do not match the stored hash (tampered)")

            prev_hash = entry.hash
            expected_seq += 1

        if check_head:
            problems.extend(self._verify_head(rows))

        return VerifyReport(ok=not problems, entries_checked=len(rows), problems=problems)

    def _verify_head(self, rows: list[sqlite3.Row]) -> list[str]:
        db_seq = int(rows[-1]["seq"]) if rows else 0
        db_hash = rows[-1]["hash"] if rows else GENESIS_HASH

        if not self.head_path.is_file():
            if not rows:
                return []
            return [f"head file is missing: {self.head_path}"]

        text = self.head_path.read_text(encoding="utf-8").strip()
        parts = text.split()
        if len(parts) != 2 or not parts[0].isdigit():
            return [f"head file is malformed: {text!r}"]

        head_seq, head_hash = int(parts[0]), parts[1]
        if (head_seq, head_hash) != (db_seq, db_hash):
            return [
                f"head file disagrees with the database: head says seq {head_seq} "
                f"{head_hash[:12]}…, database says seq {db_seq} {db_hash[:12]}… "
                "(rows may have been truncated)"
            ]
        return []


__all__ = [
    "GENESIS_HASH",
    "Ledger",
    "LedgerEntry",
    "ResultKind",
    "VerifyReport",
    "compute_hash",
]
