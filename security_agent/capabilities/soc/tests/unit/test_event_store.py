"""The event store: idempotent ingest and the metrics join (BUILD-SPEC §9, §10, §12, I5, I14).

The P0 gate requires a dataset ingested **twice** to produce **zero** duplicates, and an access
line plus its audit entry for the same request to count as **one** request.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.core import store as core_store

pytestmark = pytest.mark.unit


def make_event(**overrides: object) -> Event:
    data = {
        "@timestamp": "2026-11-24T12:02:31Z",
        "event.original_time": "24/Nov/2026:12:02:31 +0000",
        "event.dataset": "nginx.access",
        "source.ip": "172.18.0.5",
        "destination.domain": "staging-juice-shop",
        "http.request.method": "POST",
        "url.path": "/rest/user/login",
        "http.response.status_code": 401,
        "http.request.id": "req-1",
        "raw.line": '172.18.0.5 "POST /rest/user/login" 401',
        "raw.sha256": "a" * 64,
        "raw.masked": False,
        "ingest.source": "staging-nginx",
        "ingest.offset": 100,
        "ingest.time": "2026-11-24T12:02:35Z",
    }
    data.update(overrides)  # type: ignore[arg-type]
    return Event.model_validate(data)


@pytest.fixture()
def events(tmp_path: Path) -> EventStore:
    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    es = EventStore(conn)
    es.ensure_schema()
    return es


# --- identity ---------------------------------------------------------------------------------


def test_the_store_assigns_sequential_event_ids(events: EventStore) -> None:
    first = events.insert(make_event(**{"ingest.offset": 1}))
    second = events.insert(make_event(**{"ingest.offset": 2}))
    assert first == "ev-1"
    assert second == "ev-2"


def test_a_stored_event_reads_back_with_every_field(events: EventStore) -> None:
    event_id = events.insert(make_event())
    loaded = events.get(event_id)
    assert loaded is not None
    assert loaded.event_id == event_id
    assert loaded.source_ip == "172.18.0.5"
    assert loaded.status_code == 401
    assert loaded.url_path == "/rest/user/login"
    assert loaded.raw_sha256 == "a" * 64
    assert loaded.ingest_offset == 100


def test_get_an_unknown_id_returns_none(events: EventStore) -> None:
    assert events.get("ev-999") is None


def test_crs_matched_rules_survive_the_round_trip(events: EventStore) -> None:
    event_id = events.insert(make_event(**{"crs.matched_rules": ["942100", "932160"]}))
    loaded = events.get(event_id)
    assert loaded is not None and loaded.crs_matched_rules == ["942100", "932160"]


# --- idempotent ingest (the P0 gate) ----------------------------------------------------------


def test_the_same_line_ingested_twice_creates_one_row(events: EventStore) -> None:
    event = make_event()
    first = events.insert(event)
    second = events.insert(event)
    assert first == "ev-1"
    assert second is None, "a duplicate must report itself, not insert"
    assert events.count() == 1


def test_ingesting_a_whole_batch_twice_creates_zero_duplicates(events: EventStore) -> None:
    batch = [make_event(**{"ingest.offset": i, "raw.sha256": f"{i:064x}"}) for i in range(50)]
    first = events.insert_many(batch)
    second = events.insert_many(batch)
    assert (first.inserted, first.duplicates) == (50, 0)
    assert (second.inserted, second.duplicates) == (0, 50)
    assert events.count() == 50


def test_the_unique_key_is_source_offset_and_sha256(events: EventStore) -> None:
    base = make_event()
    events.insert(base)
    # Same offset, different content (a rotated file reusing offsets) -> a new row.
    assert events.insert(make_event(**{"raw.sha256": "b" * 64})) is not None
    # Same content, different offset (a repeated line) -> a new row.
    assert events.insert(make_event(**{"ingest.offset": 200})) is not None
    # Same content and offset, different source -> a new row.
    assert events.insert(make_event(**{"ingest.source": "other"})) is not None
    assert events.count() == 4


def test_identical_content_at_the_same_offset_and_source_is_one_row(events: EventStore) -> None:
    for _ in range(5):
        events.insert(make_event())
    assert events.count() == 1


# --- the metrics join (I14) -------------------------------------------------------------------


def test_an_access_line_and_its_audit_entry_count_as_one_request(events: EventStore) -> None:
    events.insert(make_event(**{
        "event.dataset": "nginx.access", "ingest.source": "staging-nginx",
        "ingest.offset": 1, "raw.sha256": "1" * 64, "http.request.id": "req-A",
    }))
    events.insert(make_event(**{
        "event.dataset": "coraza.audit", "ingest.source": "staging-coraza",
        "ingest.offset": 1, "raw.sha256": "2" * 64, "http.request.id": "req-A",
    }))
    assert events.count() == 2, "both events are stored"
    assert events.count_requests() == 1, "but they are one request"


def test_requests_without_an_id_each_count_once(events: EventStore) -> None:
    for i in range(3):
        events.insert(make_event(**{
            "ingest.offset": i, "raw.sha256": f"{i:064x}", "http.request.id": None,
        }))
    assert events.count_requests() == 3


def test_mixed_counted_and_uncounted_requests(events: EventStore) -> None:
    events.insert(make_event(**{"ingest.offset": 1, "raw.sha256": "1" * 64, "http.request.id": "x"}))
    events.insert(make_event(**{"ingest.offset": 2, "raw.sha256": "2" * 64, "http.request.id": "x"}))
    events.insert(make_event(**{"ingest.offset": 3, "raw.sha256": "3" * 64, "http.request.id": None}))
    assert events.count_requests() == 2


# --- the search column (§11) ------------------------------------------------------------------


def test_search_text_holds_raw_and_decoded_text(events: EventStore) -> None:
    """Rules run against both raw and decoded text, so both are searchable."""
    events.insert(make_event(**{
        "url.query": "q=%3Cscript%3E",
        "event.decoded": "q=<script>",
        "raw.line": 'GET /search?q=%3Cscript%3E',
    }))
    assert events.search_count("%3Cscript%3E") == 1
    assert events.search_count("<script>") == 1
    assert events.search_count("nothing-here") == 0


def test_search_text_includes_the_masked_body_and_user_agent(events: EventStore) -> None:
    events.insert(make_event(**{
        "http.request.body": '{"email":"\' OR 1=1--","password":"***"}',
        "user_agent.original": "sqlmap/1.8",
    }))
    assert events.search_count("OR 1=1") == 1
    assert events.search_count("sqlmap") == 1


def test_search_text_never_contains_a_secret(events: EventStore) -> None:
    """Only masked text is stored, so the search column cannot leak one either."""
    events.insert(make_event(**{"http.request.body": '{"password":"***"}', "raw.masked": True}))
    assert events.search_count("***") == 1


# --- query helpers the Query drawer needs (§13) -----------------------------------------------


def test_events_can_be_fetched_by_source_ip(events: EventStore) -> None:
    events.insert(make_event(**{"ingest.offset": 1, "raw.sha256": "1" * 64, "source.ip": "10.0.0.1"}))
    events.insert(make_event(**{"ingest.offset": 2, "raw.sha256": "2" * 64, "source.ip": "10.0.0.2"}))
    found = events.by_source_ip("10.0.0.1")
    assert [e.source_ip for e in found] == ["10.0.0.1"]


def test_source_ip_lookup_is_exact_never_a_prefix(events: EventStore) -> None:
    """§11: 10.0.5.21 must never match 10.0.5.20."""
    events.insert(make_event(**{"source.ip": "10.0.5.2"}))
    assert events.by_source_ip("10.0.5.20") == []
    assert events.by_source_ip("10.0.5.2") != []


def test_events_can_be_fetched_by_time_window(events: EventStore) -> None:
    for i, ts in enumerate(["2026-11-24T11:00:00Z", "2026-11-24T12:00:00Z", "2026-11-24T13:00:00Z"]):
        events.insert(make_event(**{"@timestamp": ts, "ingest.offset": i, "raw.sha256": f"{i:064x}"}))
    found = events.in_window("2026-11-24T11:30:00Z", "2026-11-24T12:30:00Z")
    assert [e.timestamp for e in found] == ["2026-11-24T12:00:00.000000Z"]


def test_events_can_be_fetched_by_request_id(events: EventStore) -> None:
    events.insert(make_event(**{"http.request.id": "req-Z", "ingest.offset": 1, "raw.sha256": "1" * 64}))
    events.insert(make_event(**{"http.request.id": "req-Z", "ingest.offset": 2, "raw.sha256": "2" * 64}))
    assert len(events.by_request_id("req-Z")) == 2


def test_a_query_with_no_matches_returns_an_empty_list_not_an_error(events: EventStore) -> None:
    """An empty result is a real result: §13 forbids reading it as "benign"."""
    assert events.by_source_ip("203.0.113.44") == []
    assert events.in_window("2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z") == []
    assert events.by_request_id("absent") == []


# --- schema ------------------------------------------------------------------------------------


def test_ensure_schema_is_idempotent(events: EventStore) -> None:
    events.insert(make_event())
    events.ensure_schema()
    events.ensure_schema()
    assert events.count() == 1


def test_the_schema_version_is_recorded(events: EventStore) -> None:
    assert core_store.schema_version(events.conn, "soc_events") >= 1
