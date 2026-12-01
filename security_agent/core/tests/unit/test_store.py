"""The shared SQLite connection (BUILD-SPEC §9, §20, I5, P0).

One file, ``data/soc.db``, holds events, alerts, cases, ledger, tasks and Tier-2 facts, so several
writers share it: WAL mode and a busy timeout are not optional.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from security_agent.core import store

pytestmark = pytest.mark.unit


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "soc.db"


def test_connect_creates_the_file_and_its_parent_directory(tmp_path: Path) -> None:
    path = tmp_path / "data" / "nested" / "soc.db"
    with store.connect(path) as conn:
        conn.execute("SELECT 1")
    assert path.is_file()


def test_wal_mode_is_enabled(db_path: Path) -> None:
    with store.connect(db_path) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_busy_timeout_is_set(db_path: Path) -> None:
    with store.connect(db_path, busy_timeout_ms=5000) as conn:
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_foreign_keys_are_enforced(db_path: Path) -> None:
    with store.connect(db_path) as conn:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_rows_come_back_as_mappings(db_path: Path) -> None:
    with store.connect(db_path) as conn:
        row = conn.execute("SELECT 1 AS one, 'x' AS letter").fetchone()
        assert row["one"] == 1 and row["letter"] == "x"


def test_journal_mode_is_configurable_for_tests(db_path: Path) -> None:
    with store.connect(db_path, journal_mode="memory") as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "memory"


def test_an_unknown_journal_mode_is_refused(db_path: Path) -> None:
    with pytest.raises(ValueError, match="journal_mode"):
        store.connect(db_path, journal_mode="'; DROP TABLE events --")


def test_regexp_is_registered_because_sqlite_has_none(db_path: Path) -> None:
    """§11: Sigma keyword and regex rules need a REGEXP implementation."""
    with store.connect(db_path) as conn:
        assert conn.execute("SELECT 'abc123' REGEXP '[0-9]+'").fetchone()[0] == 1
        assert conn.execute("SELECT 'abc' REGEXP '[0-9]+'").fetchone()[0] == 0
        assert conn.execute("SELECT 'ABC' REGEXP '(?i)abc'").fetchone()[0] == 1


def test_regexp_on_null_is_null_not_an_error(db_path: Path) -> None:
    with store.connect(db_path) as conn:
        assert conn.execute("SELECT NULL REGEXP '[0-9]+'").fetchone()[0] is None


def test_an_invalid_regex_raises_rather_than_matching_everything(db_path: Path) -> None:
    with store.connect(db_path) as conn:
        with pytest.raises(sqlite3.Error):
            conn.execute("SELECT 'abc' REGEXP '([unclosed'").fetchone()


# --- schema application -----------------------------------------------------------------------


def test_apply_schema_is_idempotent(db_path: Path) -> None:
    ddl = ["CREATE TABLE IF NOT EXISTS t (a INTEGER)"]
    with store.connect(db_path) as conn:
        store.apply_schema(conn, ddl)
        store.apply_schema(conn, ddl)
        conn.execute("INSERT INTO t (a) VALUES (1)")
        assert conn.execute("SELECT count(*) FROM t").fetchone()[0] == 1


def test_schema_version_is_recorded(db_path: Path) -> None:
    with store.connect(db_path) as conn:
        store.apply_schema(conn, ["CREATE TABLE IF NOT EXISTS t (a INTEGER)"], name="demo", version=3)
        assert store.schema_version(conn, "demo") == 3
        assert store.schema_version(conn, "absent") == 0


def test_transaction_commits_on_success_and_rolls_back_on_error(db_path: Path) -> None:
    with store.connect(db_path) as conn:
        store.apply_schema(conn, ["CREATE TABLE t (a INTEGER)"])
        with store.transaction(conn):
            conn.execute("INSERT INTO t (a) VALUES (1)")
        assert conn.execute("SELECT count(*) FROM t").fetchone()[0] == 1

        with pytest.raises(RuntimeError):
            with store.transaction(conn):
                conn.execute("INSERT INTO t (a) VALUES (2)")
                raise RuntimeError("boom")
        assert conn.execute("SELECT count(*) FROM t").fetchone()[0] == 1
