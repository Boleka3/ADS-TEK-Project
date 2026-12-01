"""The shared SQLite connection for ``data/soc.db`` (BUILD-SPEC §9, §20, I5).

One file holds events, alerts, cases, the ledger, tasks and Tier-2 facts, so several writers share
it. That makes **WAL mode** and a **busy timeout** requirements, not tuning.

Also registers ``REGEXP``, which SQLite does not provide and which §11's Sigma keyword and regex
rules need.

Each module owns its own DDL and applies it through :func:`apply_schema`; this module knows nothing
about tables.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator

#: Only these are accepted, because the value is interpolated into a PRAGMA (which cannot be
#: parameterized). "wal" is the real one; "memory" and "off" exist for fast tests.
_JOURNAL_MODES = frozenset({"delete", "truncate", "persist", "memory", "wal", "off"})

_SCHEMA_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS schema_version (
    name    TEXT PRIMARY KEY,
    version INTEGER NOT NULL
)
"""


def _regexp(pattern: str | None, value: str | None) -> bool | None:
    """SQLite calls this as ``value REGEXP pattern``, so the pattern arrives first."""
    if value is None or pattern is None:
        return None
    return re.search(pattern, value) is not None


def connect(
    path: str | Path,
    *,
    journal_mode: str = "wal",
    busy_timeout_ms: int = 5000,
) -> sqlite3.Connection:
    """Open ``path`` with the settings §9 requires. Creates parent directories."""
    mode = journal_mode.strip().lower()
    if mode not in _JOURNAL_MODES:
        raise ValueError(
            f"unsupported journal_mode {journal_mode!r}; expected one of {sorted(_JOURNAL_MODES)}"
        )

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(
        path,
        timeout=busy_timeout_ms / 1000,
        isolation_level=None,  # explicit transactions; see transaction()
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA journal_mode = {mode}")
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = FULL")  # the ledger must survive a crash
    conn.create_function("REGEXP", 2, _regexp, deterministic=True)
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a block in one transaction: commit on success, roll back on any exception."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def apply_schema(
    conn: sqlite3.Connection,
    statements: Iterable[str],
    *,
    name: str | None = None,
    version: int | None = None,
) -> None:
    """Run ``statements`` (each must be idempotent, e.g. ``CREATE TABLE IF NOT EXISTS``).

    Passing ``name`` and ``version`` records the applied version in ``schema_version``.
    """
    with transaction(conn):
        conn.execute(_SCHEMA_TABLE_DDL)
        for statement in statements:
            conn.execute(statement)
        if name is not None and version is not None:
            conn.execute(
                "INSERT INTO schema_version (name, version) VALUES (?, ?) "
                "ON CONFLICT(name) DO UPDATE SET version = excluded.version",
                (name, version),
            )


def schema_version(conn: sqlite3.Connection, name: str) -> int:
    """The recorded schema version for ``name``, or 0 if it has never been applied."""
    conn.execute(_SCHEMA_TABLE_DDL)
    row = conn.execute("SELECT version FROM schema_version WHERE name = ?", (name,)).fetchone()
    return int(row["version"]) if row else 0
