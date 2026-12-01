"""The append-only, hash-chained ledger (BUILD-SPEC §9, §15, I5, I14, P0 gate).

Three things must hold, because every claim this agent makes rests on them:

1. Editing or deleting a ledger row is **refused** by the database itself.
2. If someone tampers with it anyway, ``verify`` **breaks**.
3. An empty query result is its own kind of result and is **never** recorded as "benign".
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from security_agent.core import ledger as ledger_mod
from security_agent.core import store as core_store
from security_agent.core.ledger import GENESIS_HASH, Ledger, ResultKind

pytestmark = pytest.mark.unit


@pytest.fixture()
def led(tmp_path: Path) -> Ledger:
    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    instance = Ledger(conn, head_path=tmp_path / "ledger.head")
    instance.ensure_schema()
    return instance


def _append_query(led: Ledger, **overrides: object) -> ledger_mod.LedgerEntry:
    kwargs: dict[str, object] = {
        "actor": "soc/investigator",
        "action": "query",
        "case": "case-5577",
        "input": "auth events for 203.0.113.44, 11:30-12:30",
        "result": "0 rows",
        "result_kind": ResultKind.EMPTY,
    }
    kwargs.update(overrides)
    return led.append(**kwargs)  # type: ignore[arg-type]


# --- the chain ---------------------------------------------------------------------------------


def test_the_first_entry_is_seq_1_and_chains_from_genesis(led: Ledger) -> None:
    entry = _append_query(led)
    assert entry.seq == 1
    assert entry.prev_hash == GENESIS_HASH
    assert GENESIS_HASH == "0" * 64


def test_each_entry_chains_to_the_previous_hash(led: Ledger) -> None:
    entries = [_append_query(led, input=f"q{i}") for i in range(5)]
    assert [e.seq for e in entries] == [1, 2, 3, 4, 5]
    for previous, current in zip(entries, entries[1:]):
        assert current.prev_hash == previous.hash


def test_hashes_are_64_hex_characters_and_unique(led: Ledger) -> None:
    hashes = {_append_query(led, input=f"q{i}").hash for i in range(10)}
    assert len(hashes) == 10
    assert all(len(h) == 64 and all(c in "0123456789abcdef" for c in h) for h in hashes)


def test_the_same_content_at_the_same_position_hashes_the_same(tmp_path: Path) -> None:
    def first_hash(folder: str) -> str:
        base = tmp_path / folder
        base.mkdir()
        conn = core_store.connect(base / "soc.db", journal_mode="memory")
        instance = Ledger(conn, head_path=base / "ledger.head")
        instance.ensure_schema()
        return instance.append(
            actor="a", action="query", input="i", result="r",
            result_kind=ResultKind.ROWS, at="2026-11-24T12:00:00Z",
        ).hash

    assert first_hash("one") == first_hash("two")


@pytest.mark.parametrize(
    "field,value",
    [("actor", "someone-else"), ("action", "write"), ("input", "other"), ("result", "1 row"),
     ("case", "case-9999"), ("at", "2026-11-24T12:00:01Z")],
)
def test_changing_any_field_changes_the_hash(led: Ledger, field: str, value: str) -> None:
    baseline = led.append(
        actor="a", action="query", case="case-1", input="i", result="r",
        result_kind=ResultKind.ROWS, at="2026-11-24T12:00:00Z",
    )
    kwargs: dict[str, object] = {
        "actor": "a", "action": "query", "case": "case-1", "input": "i", "result": "r",
        "result_kind": ResultKind.ROWS, "at": "2026-11-24T12:00:00Z",
    }
    kwargs[field] = value
    # A second ledger at the same position, so only the field differs.
    other_dir = Path(led.head_path).parent / field
    other_dir.mkdir()
    conn = core_store.connect(other_dir / "soc.db", journal_mode="memory")
    other = Ledger(conn, head_path=other_dir / "ledger.head")
    other.ensure_schema()
    assert other.append(**kwargs).hash != baseline.hash  # type: ignore[arg-type]


# --- the database refuses edits (P0 gate) -----------------------------------------------------


def test_updating_a_ledger_row_is_refused(led: Ledger) -> None:
    _append_query(led)
    with pytest.raises(sqlite3.IntegrityError, match="(?i)append-only|forbidden"):
        led.conn.execute("UPDATE ledger SET result = 'tampered' WHERE seq = 1")


def test_deleting_a_ledger_row_is_refused(led: Ledger) -> None:
    _append_query(led)
    with pytest.raises(sqlite3.IntegrityError, match="(?i)append-only|forbidden"):
        led.conn.execute("DELETE FROM ledger WHERE seq = 1")


def test_the_refusal_covers_every_row_not_just_the_last(led: Ledger) -> None:
    for i in range(3):
        _append_query(led, input=f"q{i}")
    for seq in (1, 2, 3):
        with pytest.raises(sqlite3.IntegrityError):
            led.conn.execute("UPDATE ledger SET actor = 'x' WHERE seq = ?", (seq,))


def test_the_rows_are_intact_after_a_refused_edit(led: Ledger) -> None:
    original = _append_query(led)
    with pytest.raises(sqlite3.IntegrityError):
        led.conn.execute("UPDATE ledger SET result = 'tampered' WHERE seq = 1")
    assert led.get(1) == original
    assert led.verify().ok


# --- verify (P0 gate) --------------------------------------------------------------------------


def test_verify_passes_on_a_clean_chain(led: Ledger) -> None:
    for i in range(20):
        _append_query(led, input=f"q{i}")
    report = led.verify()
    assert report.ok
    assert report.entries_checked == 20
    assert report.problems == []


def test_verify_passes_on_an_empty_ledger(led: Ledger) -> None:
    report = led.verify()
    assert report.ok and report.entries_checked == 0


def test_tampering_with_a_row_breaks_verify(led: Ledger) -> None:
    """Simulates someone with database access who removed the guard triggers first."""
    for i in range(5):
        _append_query(led, input=f"q{i}")
    led.conn.execute("DROP TRIGGER ledger_no_update")
    led.conn.execute("UPDATE ledger SET result = 'benign, nothing to see' WHERE seq = 3")

    report = led.verify()
    assert not report.ok
    assert any("seq 3" in p for p in report.problems)


def test_deleting_a_row_breaks_verify(led: Ledger) -> None:
    for i in range(5):
        _append_query(led, input=f"q{i}")
    led.conn.execute("DROP TRIGGER ledger_no_delete")
    led.conn.execute("DELETE FROM ledger WHERE seq = 3")

    report = led.verify()
    assert not report.ok
    assert any("seq" in p for p in report.problems)


def test_rewriting_a_stored_hash_breaks_verify(led: Ledger) -> None:
    _append_query(led)
    _append_query(led, input="q2")
    led.conn.execute("DROP TRIGGER ledger_no_update")
    led.conn.execute("UPDATE ledger SET hash = ? WHERE seq = 1", ("f" * 64,))
    assert not led.verify().ok


# --- the head file outside the database (I14) -------------------------------------------------


def test_the_head_file_holds_the_latest_hash(led: Ledger) -> None:
    entry = _append_query(led)
    assert Path(led.head_path).read_text(encoding="utf-8").strip().endswith(entry.hash)


def test_the_head_file_is_updated_on_every_append(led: Ledger) -> None:
    for i in range(3):
        entry = _append_query(led, input=f"q{i}")
        assert entry.hash in Path(led.head_path).read_text(encoding="utf-8")


def test_the_head_file_records_the_sequence_too(led: Ledger) -> None:
    _append_query(led)
    entry = _append_query(led, input="q2")
    text = Path(led.head_path).read_text(encoding="utf-8")
    assert str(entry.seq) in text


def test_a_head_file_that_disagrees_with_the_database_breaks_verify(led: Ledger) -> None:
    """Truncating the table and the head file together must still be caught."""
    _append_query(led)
    Path(led.head_path).write_text("1 " + "e" * 64 + "\n", encoding="utf-8")
    report = led.verify()
    assert not report.ok
    assert any("head" in p.lower() for p in report.problems)


def test_a_missing_head_file_is_reported_not_silently_accepted(led: Ledger) -> None:
    _append_query(led)
    Path(led.head_path).unlink()
    report = led.verify()
    assert not report.ok
    assert any("head" in p.lower() for p in report.problems)


def test_verify_can_skip_the_head_check_for_a_fresh_copy(led: Ledger) -> None:
    _append_query(led)
    Path(led.head_path).unlink()
    assert led.verify(check_head=False).ok


# --- result kinds: "empty" is its own kind (§9) ------------------------------------------------


def test_an_empty_result_is_recorded_as_its_own_kind(led: Ledger) -> None:
    entry = _append_query(led, result="0 rows", result_kind=ResultKind.EMPTY)
    assert led.get(entry.seq).result_kind == "empty"  # type: ignore[union-attr]


def test_benign_is_not_a_result_kind(led: Ledger) -> None:
    """§9: an empty result is NEVER recorded as "benign"."""
    with pytest.raises(ValueError, match="(?i)result_kind"):
        _append_query(led, result_kind="benign")


@pytest.mark.parametrize("kind", ["rows", "empty", "error", "ok", "refused"])
def test_the_allowed_result_kinds(led: Ledger, kind: str) -> None:
    assert _append_query(led, result_kind=kind).result_kind == kind


def test_every_query_is_recorded_including_the_empty_ones(led: Ledger) -> None:
    _append_query(led, input="q1", result="3 rows", result_kind=ResultKind.ROWS)
    _append_query(led, input="q2", result="0 rows", result_kind=ResultKind.EMPTY)
    _append_query(led, input="q3", result="0 rows", result_kind=ResultKind.EMPTY)
    kinds = [e.result_kind for e in led.for_case("case-5577")]
    assert kinds == ["rows", "empty", "empty"]


# --- details, for the §15 model-call fields ----------------------------------------------------


def test_structured_details_round_trip(led: Ledger) -> None:
    details = {
        "model": "qwen3:8b",
        "model_digest": "sha256:500a1f067a9f",
        "temperature": 0,
        "num_ctx": 32768,
        "prompt_template_version": "investigator-v1",
        "prompt_sha256": "a" * 64,
        "tokens": {"prompt": 1200, "completion": 300},
        "truncated": False,
    }
    entry = led.append(
        actor="soc/judge", action="model_call", case="case-5577",
        input="prompt", result="verdict", result_kind=ResultKind.OK, details=details,
    )
    assert led.get(entry.seq).details == details  # type: ignore[union-attr]


def test_details_are_part_of_the_hash(led: Ledger) -> None:
    entry = led.append(
        actor="a", action="model_call", input="i", result="r",
        result_kind=ResultKind.OK, details={"tokens": 10}, at="2026-11-24T12:00:00Z",
    )
    led.conn.execute("DROP TRIGGER ledger_no_update")
    led.conn.execute("UPDATE ledger SET details = ? WHERE seq = ?", ('{"tokens": 99}', entry.seq))
    assert not led.verify().ok


def test_details_default_to_empty(led: Ledger) -> None:
    assert _append_query(led).details == {}


# --- reading -----------------------------------------------------------------------------------


def test_entries_can_be_read_back_for_one_case(led: Ledger) -> None:
    _append_query(led, case="case-1", input="a")
    _append_query(led, case="case-2", input="b")
    _append_query(led, case="case-1", input="c")
    assert [e.input for e in led.for_case("case-1")] == ["a", "c"]


def test_a_case_with_no_entries_returns_an_empty_list(led: Ledger) -> None:
    assert led.for_case("case-absent") == []


def test_entries_without_a_case_are_allowed(led: Ledger) -> None:
    """Operational actions (ingest, heartbeat, retention) belong to no case."""
    entry = led.append(
        actor="soc/ingest", action="heartbeat", input="staging-nginx",
        result="alive", result_kind=ResultKind.OK,
    )
    assert entry.case is None
    assert led.get(entry.seq).case is None  # type: ignore[union-attr]


def test_head_returns_the_latest_sequence_and_hash(led: Ledger) -> None:
    assert led.head() == (0, GENESIS_HASH)
    entry = _append_query(led)
    assert led.head() == (entry.seq, entry.hash)


def test_the_timestamp_is_utc_text(led: Ledger) -> None:
    entry = _append_query(led)
    assert entry.at.endswith("Z")
    assert len(entry.at) >= len("2026-11-24T12:00:00Z")


def test_appending_requires_an_actor_and_an_action(led: Ledger) -> None:
    for bad in [{"actor": ""}, {"action": ""}]:
        with pytest.raises(ValueError):
            _append_query(led, **bad)
