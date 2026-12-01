"""Retention (BUILD-SPEC §9, §20, I13, P0).

Three rules that are easy to get subtly wrong:

- purge by **ingest** time, not by the event's own timestamp — otherwise back-filled data vanishes
  the moment it arrives, and a log line with a forged future date never expires;
- **keep cited** events, because a case's evidence must outlive the retention window;
- **exempt datasets**, because CSIC and friends are reference material, not traffic.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.retention import Retention
from security_agent.core import store as core_store
from security_agent.core.ledger import Ledger

pytestmark = pytest.mark.unit

NOW = "2026-12-01T12:00:00Z"


def make_event(offset: int, *, ingest_time: str, timestamp: str = "2026-11-01T00:00:00Z",
               source: str = "staging-nginx", dataset: str = "nginx.access") -> Event:
    return Event.model_validate(
        {
            "@timestamp": timestamp,
            "event.original_time": timestamp,
            "event.dataset": dataset,
            "source.ip": "172.18.0.5",
            "raw.line": f"line {offset}",
            "raw.sha256": f"{offset:064x}",
            "raw.masked": False,
            "ingest.source": source,
            "ingest.offset": offset,
            "ingest.time": ingest_time,
        }
    )


@pytest.fixture()
def rig(tmp_path: Path):
    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    retention = Retention(
        conn, events=events, ledger=ledger, days=30, clock=lambda: NOW
    )
    retention.ensure_schema()
    return retention, events, ledger


# --- the window ---------------------------------------------------------------------------------


def test_an_event_older_than_the_window_is_purged(rig) -> None:
    retention, events, _ = rig
    events.insert(make_event(1, ingest_time="2026-10-01T00:00:00Z"))  # 61 days old
    result = retention.purge()
    assert result.deleted == 1
    assert events.count() == 0


def test_an_event_inside_the_window_is_kept(rig) -> None:
    retention, events, _ = rig
    events.insert(make_event(1, ingest_time="2026-11-25T00:00:00Z"))  # 6 days old
    assert retention.purge().deleted == 0
    assert events.count() == 1


def test_the_cutoff_is_reported(rig) -> None:
    retention, _, _ = rig
    assert retention.purge().cutoff == "2026-11-01T12:00:00.000000Z"


def test_an_event_exactly_on_the_cutoff_is_kept(rig) -> None:
    retention, events, _ = rig
    events.insert(make_event(1, ingest_time="2026-11-01T12:00:00Z"))
    assert retention.purge().deleted == 0


def test_the_window_length_is_configurable(rig, tmp_path: Path) -> None:
    retention, events, ledger = rig
    events.insert(make_event(1, ingest_time="2026-11-25T00:00:00Z"))
    short = Retention(retention.conn, events=events, ledger=ledger, days=3, clock=lambda: NOW)
    short.ensure_schema()
    assert short.purge().deleted == 1


# --- purge by INGEST time, not the event's own timestamp (I13) ---------------------------------


def test_back_filled_data_is_not_purged_the_moment_it_arrives(rig) -> None:
    """Old event time, just ingested: keep it. Purging by @timestamp would delete it instantly."""
    retention, events, _ = rig
    events.insert(
        make_event(1, timestamp="2020-01-01T00:00:00Z", ingest_time="2026-11-30T00:00:00Z")
    )
    assert retention.purge().deleted == 0
    assert events.count() == 1


def test_a_forged_future_timestamp_does_not_keep_an_event_forever(rig) -> None:
    """A log line's own time is attacker-influenced; the ingest time is ours."""
    retention, events, _ = rig
    events.insert(
        make_event(1, timestamp="2099-01-01T00:00:00Z", ingest_time="2026-10-01T00:00:00Z")
    )
    assert retention.purge().deleted == 1


# --- keep cited (§9) ----------------------------------------------------------------------------


def test_a_cited_event_outlives_the_window(rig) -> None:
    retention, events, _ = rig
    event_id = events.insert(make_event(1, ingest_time="2026-01-01T00:00:00Z"))
    assert event_id is not None
    retention.cite(event_id, cited_by="case-5577")

    result = retention.purge()
    assert result.deleted == 0
    assert result.kept_cited == 1
    assert events.count() == 1


def test_an_uncited_event_beside_a_cited_one_is_still_purged(rig) -> None:
    retention, events, _ = rig
    cited = events.insert(make_event(1, ingest_time="2026-01-01T00:00:00Z"))
    events.insert(make_event(2, ingest_time="2026-01-01T00:00:00Z"))
    assert cited is not None
    retention.cite(cited, cited_by="case-5577")

    result = retention.purge()
    assert (result.deleted, result.kept_cited) == (1, 1)
    assert events.get(cited) is not None


def test_citing_the_same_event_twice_is_not_an_error(rig) -> None:
    retention, events, _ = rig
    event_id = events.insert(make_event(1, ingest_time="2026-01-01T00:00:00Z"))
    assert event_id is not None
    retention.cite(event_id, cited_by="case-1")
    retention.cite(event_id, cited_by="case-2")
    assert retention.purge().kept_cited == 1
    assert retention.citations(event_id) == ["case-1", "case-2"]


def test_citing_an_unknown_event_is_refused(rig) -> None:
    retention, _, _ = rig
    with pytest.raises(ValueError, match="ev-999"):
        retention.cite("ev-999", cited_by="case-1")


def test_keep_cited_can_be_turned_off(rig, tmp_path: Path) -> None:
    retention, events, ledger = rig
    event_id = events.insert(make_event(1, ingest_time="2026-01-01T00:00:00Z"))
    assert event_id is not None
    retention.cite(event_id, cited_by="case-1")

    without = Retention(
        retention.conn, events=events, ledger=ledger, days=30, keep_cited=False, clock=lambda: NOW
    )
    without.ensure_schema()
    assert without.purge().deleted == 1


# --- exempt datasets (§20) ----------------------------------------------------------------------


def test_dataset_events_are_exempt(rig) -> None:
    retention, events, _ = rig
    events.insert(
        make_event(1, ingest_time="2020-01-01T00:00:00Z", source="dataset:csic2010",
                   dataset="csic.http")
    )
    result = retention.purge()
    assert (result.deleted, result.kept_exempt) == (0, 1)
    assert events.count() == 1


def test_staging_events_are_not_exempt(rig) -> None:
    retention, events, _ = rig
    events.insert(make_event(1, ingest_time="2020-01-01T00:00:00Z", source="staging-nginx"))
    assert retention.purge().deleted == 1


def test_the_exempt_list_is_configurable(rig) -> None:
    retention, events, ledger = rig
    events.insert(
        make_event(1, ingest_time="2020-01-01T00:00:00Z", source="dataset:csic2010")
    )
    without = Retention(
        retention.conn, events=events, ledger=ledger, days=30, exempt=(), clock=lambda: NOW
    )
    without.ensure_schema()
    assert without.purge().deleted == 1


def test_an_unknown_exempt_category_is_refused_at_construction(rig) -> None:
    retention, events, ledger = rig
    with pytest.raises(ValueError, match="(?i)unknown exempt category"):
        Retention(retention.conn, events=events, ledger=ledger, exempt=("everything",))


def test_the_known_exempt_categories_are_documented(rig) -> None:
    assert "datasets" in Retention.EXEMPT_CATEGORIES


# --- the ledger ---------------------------------------------------------------------------------


def _entries(ledger: Ledger, action: str):
    seq, out = 1, []
    while (entry := ledger.get(seq)) is not None:
        if entry.action == action:
            out.append(entry)
        seq += 1
    return out


def test_a_purge_that_deleted_nothing_is_recorded_as_empty(rig) -> None:
    retention, _, ledger = rig
    retention.purge()
    entry = _entries(ledger, "retention_purge")[0]
    assert entry.result_kind == "empty"


def test_a_purge_that_deleted_rows_is_recorded_with_the_counts(rig) -> None:
    retention, events, ledger = rig
    for i in range(3):
        events.insert(make_event(i, ingest_time="2026-01-01T00:00:00Z"))
    cited = events.insert(make_event(99, ingest_time="2026-01-01T00:00:00Z"))
    assert cited is not None
    retention.cite(cited, cited_by="case-1")

    retention.purge()
    entry = _entries(ledger, "retention_purge")[0]
    assert entry.result_kind == "rows"
    assert entry.details["deleted"] == 3
    assert entry.details["kept_cited"] == 1
    assert entry.details["cutoff"] == "2026-11-01T12:00:00.000000Z"


def test_a_citation_is_recorded_in_the_ledger(rig) -> None:
    retention, events, ledger = rig
    event_id = events.insert(make_event(1, ingest_time=NOW))
    assert event_id is not None
    retention.cite(event_id, cited_by="case-5577")
    entry = _entries(ledger, "cite_event")[0]
    assert entry.case == "case-5577"
    assert event_id in entry.input


def test_the_ledger_itself_is_never_purged(rig) -> None:
    """§9: the ledger is never edited or deleted, whatever the retention window says."""
    retention, events, ledger = rig
    events.insert(make_event(1, ingest_time="2020-01-01T00:00:00Z"))
    before = ledger.head()[0]
    retention.purge()
    assert ledger.head()[0] > before
    assert ledger.verify().ok


def test_purging_does_not_break_the_ledger_chain(rig) -> None:
    retention, events, ledger = rig
    for i in range(5):
        events.insert(make_event(i, ingest_time="2020-01-01T00:00:00Z"))
    retention.purge()
    assert ledger.verify().ok
