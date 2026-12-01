"""Rotation-aware log tailing (BUILD-SPEC §10, P0).

A live log is appended to, rotated and sometimes truncated while we read it. Getting this wrong
either loses events silently or re-reads them, and "silently" is the part that matters: a coverage
gap must be visible, not invisible.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from security_agent.capabilities.soc.tailer import FileTailer, TailState

pytestmark = pytest.mark.unit


@pytest.fixture()
def log(tmp_path: Path) -> Path:
    path = tmp_path / "access.log"
    path.write_text("", encoding="utf-8")
    return path


def read_all(tailer: FileTailer) -> list[str]:
    return [line for line, _ in tailer.read_new()]


# --- plain appending ---------------------------------------------------------------------------


def test_reads_nothing_from_an_empty_file(log: Path) -> None:
    assert read_all(FileTailer(log)) == []


def test_reads_the_lines_present(log: Path) -> None:
    log.write_text("one\ntwo\nthree\n", encoding="utf-8")
    assert read_all(FileTailer(log)) == ["one", "two", "three"]


def test_each_line_comes_with_its_byte_offset(log: Path) -> None:
    log.write_text("aa\nbbbb\n", encoding="utf-8")
    assert list(FileTailer(log).read_new()) == [("aa", 0), ("bbbb", 3)]


def test_a_second_read_returns_only_new_lines(log: Path) -> None:
    log.write_text("one\ntwo\n", encoding="utf-8")
    tailer = FileTailer(log)
    assert read_all(tailer) == ["one", "two"]
    assert read_all(tailer) == []

    with log.open("a", encoding="utf-8") as handle:
        handle.write("three\n")
    assert read_all(tailer) == ["three"]


def test_the_offset_advances_past_what_was_read(log: Path) -> None:
    log.write_text("one\ntwo\n", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)
    assert tailer.state.offset == len("one\ntwo\n")


# --- a partial last line ----------------------------------------------------------------------


def test_a_line_without_a_newline_is_not_consumed_until_it_is_complete(log: Path) -> None:
    """The writer may be mid-line. Half a log line must never become an event."""
    log.write_text("complete\npart", encoding="utf-8")
    tailer = FileTailer(log)
    assert read_all(tailer) == ["complete"]

    with log.open("a", encoding="utf-8") as handle:
        handle.write("ial\n")
    assert read_all(tailer) == ["partial"]


def test_a_file_with_no_newline_at_all_yields_nothing_yet(log: Path) -> None:
    log.write_text("no newline yet", encoding="utf-8")
    assert read_all(FileTailer(log)) == []


def test_the_offset_stays_at_the_last_complete_line(log: Path) -> None:
    log.write_text("one\npart", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)
    assert tailer.state.offset == len("one\n")


# --- rotation ----------------------------------------------------------------------------------


def test_rotation_is_detected_and_the_new_file_is_read_from_the_start(log: Path) -> None:
    log.write_text("old-one\nold-two\n", encoding="utf-8")
    tailer = FileTailer(log)
    assert read_all(tailer) == ["old-one", "old-two"]

    # logrotate: move the old file aside, create a new one at the same path.
    log.rename(log.with_suffix(".log.1"))
    log.write_text("new-one\n", encoding="utf-8")

    assert read_all(tailer) == ["new-one"]
    assert tailer.state.offset == len("new-one\n")


def test_rotation_is_reported_so_a_gap_can_be_noticed(log: Path) -> None:
    log.write_text("old\n", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)
    log.rename(log.with_suffix(".log.1"))
    log.write_text("new\n", encoding="utf-8")

    list(tailer.read_new())
    assert tailer.last_rotation_detected is True


def test_truncation_in_place_is_treated_as_rotation(log: Path) -> None:
    """``: > access.log`` keeps the inode but resets the size."""
    log.write_text("a-long-first-line\nand-another\n", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)

    log.write_text("short\n", encoding="utf-8")
    assert read_all(tailer) == ["short"]


def test_a_file_that_grows_normally_is_not_mistaken_for_rotation(log: Path) -> None:
    log.write_text("one\n", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)
    with log.open("a", encoding="utf-8") as handle:
        handle.write("two\n")
    read_all(tailer)
    assert tailer.last_rotation_detected is False


# --- a missing or unreadable file --------------------------------------------------------------


def test_a_missing_file_yields_nothing_and_is_not_an_error(tmp_path: Path) -> None:
    tailer = FileTailer(tmp_path / "never-created.log")
    assert read_all(tailer) == []
    assert tailer.exists is False


def test_a_file_that_appears_later_is_picked_up(tmp_path: Path) -> None:
    path = tmp_path / "late.log"
    tailer = FileTailer(path)
    assert read_all(tailer) == []
    path.write_text("first\n", encoding="utf-8")
    assert read_all(tailer) == ["first"]


def test_a_file_that_disappears_does_not_lose_the_offset(log: Path) -> None:
    log.write_text("one\n", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)
    offset_before = tailer.state.offset
    log.unlink()
    assert read_all(tailer) == []
    assert tailer.state.offset == offset_before


# --- resuming across restarts -----------------------------------------------------------------


def test_state_can_be_restored_so_a_restart_does_not_re_read(log: Path) -> None:
    log.write_text("one\ntwo\n", encoding="utf-8")
    first = FileTailer(log)
    read_all(first)
    saved = first.state

    second = FileTailer(log, state=saved)
    assert read_all(second) == []

    with log.open("a", encoding="utf-8") as handle:
        handle.write("three\n")
    assert read_all(second) == ["three"]


def test_a_restored_state_from_a_different_inode_restarts_the_file(log: Path) -> None:
    log.write_text("one\n", encoding="utf-8")
    stale = TailState(offset=999, inode=123456789, size=999)
    tailer = FileTailer(log, state=stale)
    assert read_all(tailer) == ["one"]


def test_state_round_trips_through_a_mapping(log: Path) -> None:
    log.write_text("one\n", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)
    restored = TailState.from_dict(tailer.state.to_dict())
    assert restored == tailer.state


# --- encoding ----------------------------------------------------------------------------------


def test_invalid_utf8_bytes_do_not_stop_ingest(log: Path) -> None:
    """A log line can carry arbitrary attacker bytes. Losing the file over one is not acceptable."""
    log.write_bytes(b"good\n\xff\xfe broken\ngood-again\n")
    lines = read_all(FileTailer(log))
    assert lines[0] == "good"
    assert lines[-1] == "good-again"
    assert len(lines) == 3


def test_offsets_are_byte_offsets_not_character_offsets(log: Path) -> None:
    log.write_text("héllo\nnext\n", encoding="utf-8")
    pairs = list(FileTailer(log).read_new())
    assert pairs[1][1] == len("héllo\n".encode("utf-8"))


def test_crlf_line_endings_are_handled(log: Path) -> None:
    log.write_bytes(b"one\r\ntwo\r\n")
    assert read_all(FileTailer(log)) == ["one", "two"]


# --- limits ------------------------------------------------------------------------------------


def test_a_read_can_be_capped_so_one_source_cannot_starve_the_others(log: Path) -> None:
    log.write_text("".join(f"line{i}\n" for i in range(100)), encoding="utf-8")
    tailer = FileTailer(log, max_lines_per_read=10)
    assert len(read_all(tailer)) == 10
    assert len(read_all(tailer)) == 10


def test_the_offset_is_correct_after_a_capped_read(log: Path) -> None:
    log.write_text("aaa\nbbb\nccc\n", encoding="utf-8")
    tailer = FileTailer(log, max_lines_per_read=2)
    read_all(tailer)
    assert tailer.state.offset == len("aaa\nbbb\n")
    assert read_all(tailer) == ["ccc"]


# --- reading to end of file, and over-long lines (regression) ---------------------------------


def test_more_data_than_one_chunk_is_read_in_a_single_pass(log: Path, monkeypatch) -> None:
    """Regression: one chunk was read per pass, so a busy log fell permanently behind."""
    import security_agent.capabilities.soc.tailer as tailer_mod

    monkeypatch.setattr(tailer_mod, "READ_CHUNK_BYTES", 64)
    log.write_text("".join(f"line{i:04d}\n" for i in range(500)), encoding="utf-8")
    lines = read_all(FileTailer(log))
    assert len(lines) == 500
    assert lines[0] == "line0000" and lines[-1] == "line0499"


def test_an_over_long_line_is_skipped_and_counted_not_waited_for(log: Path, monkeypatch) -> None:
    """Regression: a line longer than the read chunk stalled the source for ever — the offset
    never advanced. A request body is attacker-controlled, so that was a denial of service."""
    import security_agent.capabilities.soc.tailer as tailer_mod

    monkeypatch.setattr(tailer_mod, "READ_CHUNK_BYTES", 64)
    monkeypatch.setattr(tailer_mod, "MAX_LINE_BYTES", 128)
    log.write_text("X" * 500 + "\n" + "normal\n", encoding="utf-8")

    tailer = FileTailer(log)
    lines = read_all(tailer)
    assert lines == ["normal"]
    assert tailer.oversized_skipped == 1
    assert tailer.state.offset == log.stat().st_size, "the offset must have moved past both lines"
    assert read_all(tailer) == []


def test_normal_lines_before_and_after_an_over_long_one_survive(log: Path, monkeypatch) -> None:
    import security_agent.capabilities.soc.tailer as tailer_mod

    monkeypatch.setattr(tailer_mod, "READ_CHUNK_BYTES", 64)
    monkeypatch.setattr(tailer_mod, "MAX_LINE_BYTES", 128)
    log.write_text("before\n" + "X" * 500 + "\nafter\n", encoding="utf-8")
    tailer = FileTailer(log)
    assert read_all(tailer) == ["before", "after"]
    assert tailer.oversized_skipped == 1


def test_the_oversized_counter_resets_each_pass(log: Path, monkeypatch) -> None:
    import security_agent.capabilities.soc.tailer as tailer_mod

    monkeypatch.setattr(tailer_mod, "READ_CHUNK_BYTES", 64)
    monkeypatch.setattr(tailer_mod, "MAX_LINE_BYTES", 128)
    log.write_text("X" * 500 + "\n", encoding="utf-8")
    tailer = FileTailer(log)
    read_all(tailer)
    assert tailer.oversized_skipped == 1
    read_all(tailer)
    assert tailer.oversized_skipped == 0
