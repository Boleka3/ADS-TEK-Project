"""The ingest runner: counting, heartbeat, canary, silence (BUILD-SPEC §10, §9, P0).

The honesty rules live here. A malformed line is **counted with its reason**, never guessed at.
A run with no data records a heartbeat and a canary, so "nothing came in" is visible as a coverage
gap rather than reported as "0 incidents".
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.ingest import Ingestor
from security_agent.core import store as core_store
from security_agent.core.ledger import Ledger

pytestmark = pytest.mark.unit

NGINX_LINE = json.dumps(
    {
        "time": "2026-11-24T12:02:31+00:00",
        "request_id": "rid-1",
        "remote_addr": "172.18.0.5",
        "host": "staging-juice-shop",
        "method": "POST",
        "uri": "/rest/user/login",
        "query": "",
        "status": 401,
        "bytes_sent": 123,
        "referer": "",
        "user_agent": "Mozilla/5.0",
    }
)


def nginx_line(**overrides: object) -> str:
    data = json.loads(NGINX_LINE)
    data.update(overrides)  # type: ignore[arg-type]
    return json.dumps(data)


class FakeClock:
    def __init__(self, start: str = "2026-11-24T12:05:00Z") -> None:
        self.now = start

    def __call__(self) -> str:
        return self.now


@pytest.fixture()
def rig(tmp_path: Path):
    access = tmp_path / "logs" / "nginx" / "access.log"
    access.parent.mkdir(parents=True)
    access.write_text("", encoding="utf-8")

    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    clock = FakeClock()
    ingestor = Ingestor(
        conn,
        events=events,
        ledger=ledger,
        sources=[{"type": "nginx_access", "path": str(access), "name": "staging-nginx"}],
        clock=clock,
    )
    ingestor.ensure_schema()
    return ingestor, events, ledger, access, clock


# --- the happy path ----------------------------------------------------------------------------


def test_a_line_becomes_a_stored_event(rig) -> None:
    ingestor, events, _, access, _ = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")

    results = ingestor.run_once()
    assert results["staging-nginx"].inserted == 1
    assert events.count() == 1
    stored = events.get("ev-1")
    assert stored is not None and stored.url_path == "/rest/user/login"


def test_the_ingest_source_name_is_recorded_on_the_event(rig) -> None:
    ingestor, events, _, access, _ = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()
    stored = events.get("ev-1")
    assert stored is not None and stored.ingest_source == "staging-nginx"


def test_running_twice_ingests_nothing_new(rig) -> None:
    ingestor, events, _, access, _ = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    first = ingestor.run_once()
    second = ingestor.run_once()
    assert first["staging-nginx"].inserted == 1
    assert second["staging-nginx"].inserted == 0
    assert events.count() == 1


def test_the_same_file_re_ingested_from_scratch_creates_zero_duplicates(rig) -> None:
    """The P0 gate: ingest the same data twice, get zero duplicates."""
    ingestor, events, _, access, _ = rig
    access.write_text("".join(nginx_line(request_id=f"r{i}") + "\n" for i in range(20)),
                      encoding="utf-8")
    ingestor.run_once()
    assert events.count() == 20

    ingestor.reset_positions()  # as if re-reading the file from the beginning
    result = ingestor.run_once()["staging-nginx"]
    assert result.inserted == 0
    assert result.duplicates == 20
    assert events.count() == 20


def test_appended_lines_are_picked_up_on_the_next_run(rig) -> None:
    ingestor, events, _, access, _ = rig
    access.write_text(nginx_line(request_id="a") + "\n", encoding="utf-8")
    ingestor.run_once()
    with access.open("a", encoding="utf-8") as handle:
        handle.write(nginx_line(request_id="b") + "\n")
    assert ingestor.run_once()["staging-nginx"].inserted == 1
    assert events.count() == 2


def test_positions_survive_a_new_ingestor(rig, tmp_path: Path) -> None:
    ingestor, events, ledger, access, clock = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()

    fresh = Ingestor(
        ingestor.conn, events=events, ledger=ledger,
        sources=[{"type": "nginx_access", "path": str(access), "name": "staging-nginx"}],
        clock=clock,
    )
    fresh.ensure_schema()
    assert fresh.run_once()["staging-nginx"].inserted == 0


# --- malformed lines are counted, with reasons (§10) ------------------------------------------


def test_a_malformed_line_is_counted_and_not_stored(rig) -> None:
    ingestor, events, _, access, _ = rig
    access.write_text("this is not a log line\n", encoding="utf-8")

    result = ingestor.run_once()["staging-nginx"]
    assert result.malformed == 1
    assert result.inserted == 0
    assert events.count() == 0


def test_a_malformed_line_keeps_its_reason_and_offset(rig) -> None:
    ingestor, _, _, access, _ = rig
    access.write_text("garbage\n", encoding="utf-8")
    result = ingestor.run_once()["staging-nginx"]
    assert len(result.errors) == 1
    offset, reason = result.errors[0]
    assert offset == 0
    assert reason and "combined" in reason.lower()


def test_good_lines_around_a_bad_one_are_still_ingested(rig) -> None:
    ingestor, events, _, access, _ = rig
    access.write_text(
        nginx_line(request_id="a") + "\ngarbage\n" + nginx_line(request_id="b") + "\n",
        encoding="utf-8",
    )
    result = ingestor.run_once()["staging-nginx"]
    assert (result.inserted, result.malformed) == (2, 1)
    assert events.count() == 2


def test_the_malformed_count_is_cumulative_per_source(rig) -> None:
    ingestor, _, _, access, _ = rig
    access.write_text("bad\n", encoding="utf-8")
    ingestor.run_once()
    with access.open("a", encoding="utf-8") as handle:
        handle.write("also bad\n")
    ingestor.run_once()
    assert ingestor.source_stats("staging-nginx")["malformed_total"] == 2


def test_only_a_sample_of_reasons_is_kept_so_a_broken_source_cannot_flood_memory(rig) -> None:
    ingestor, _, _, access, _ = rig
    access.write_text("bad\n" * 500, encoding="utf-8")
    result = ingestor.run_once()["staging-nginx"]
    assert result.malformed == 500
    assert len(result.errors) <= Ingestor.MAX_ERROR_SAMPLES


# --- heartbeat and canary (§10) ----------------------------------------------------------------


def test_every_run_writes_a_canary_event(rig) -> None:
    ingestor, events, _, _, clock = rig
    ingestor.run_once()
    canaries = [e for e in events.in_window("2000-01-01T00:00:00Z", "2100-01-01T00:00:00Z",
                                            include_synthetic=True)
                if e.dataset == Ingestor.CANARY_DATASET]
    assert len(canaries) == 1


def test_the_canary_is_marked_synthetic_so_it_is_never_real_traffic(rig) -> None:
    ingestor, events, _, _, _ = rig
    ingestor.run_once()
    canary = [e for e in events.in_window("2000-01-01T00:00:00Z", "2100-01-01T00:00:00Z",
                                          include_synthetic=True)
              if e.dataset == Ingestor.CANARY_DATASET][0]
    assert "synthetic" in canary.raw_line.lower()
    assert canary.source_ip is None


def test_each_run_writes_a_distinct_canary(rig) -> None:
    ingestor, events, _, _, clock = rig
    ingestor.run_once()
    clock.now = "2026-11-24T12:06:00Z"
    ingestor.run_once()
    canaries = [e for e in events.in_window("2000-01-01T00:00:00Z", "2100-01-01T00:00:00Z",
                                            include_synthetic=True)
                if e.dataset == Ingestor.CANARY_DATASET]
    assert len(canaries) == 2


def test_the_canary_is_not_counted_as_traffic(rig) -> None:
    """A canary counted as a request would inflate every metric and make a silent source look
    busy, so reads hide synthetic events by default."""
    ingestor, events, _, _, _ = rig
    ingestor.run_once()
    assert events.count() == 0
    assert events.count_requests() == 0
    assert events.count(include_synthetic=True) == 1


def test_real_traffic_is_counted_and_the_canary_is_not(rig) -> None:
    ingestor, events, _, access, _ = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()
    assert events.count() == 1
    assert events.count_requests() == 1
    assert events.count(include_synthetic=True) == 2


def test_two_runs_in_the_same_clock_second_each_get_a_canary(rig) -> None:
    """Regression: the canary payload used to depend only on the time, so a second run inside the
    same second hashed alike and the idempotent-ingest key silently dropped its canary."""
    ingestor, events, _, _, clock = rig
    ingestor.run_once()
    ingestor.run_once()  # same clock value
    canaries = [
        e
        for e in events.in_window(
            "2000-01-01T00:00:00Z", "2100-01-01T00:00:00Z", include_synthetic=True
        )
        if e.dataset == Ingestor.CANARY_DATASET
    ]
    assert len(canaries) == 2


def test_every_run_is_logged_so_a_coverage_gap_can_be_stated(rig) -> None:
    ingestor, _, _, access, clock = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()
    clock.now = "2026-11-24T12:06:00Z"
    ingestor.run_once()

    runs = ingestor.runs()
    assert len(runs) == 2
    assert [r["started_at"] for r in runs] == ["2026-11-24T12:06:00Z", "2026-11-24T12:05:00Z"]
    assert runs[-1]["events_inserted"] == 1
    assert runs[0]["events_inserted"] == 0


def test_a_run_with_no_data_still_records_a_heartbeat(rig) -> None:
    ingestor, _, _, _, clock = rig
    ingestor.run_once()
    stats = ingestor.source_stats("staging-nginx")
    assert stats["last_run_at"] == clock.now
    assert stats["events_total"] == 0


def test_the_heartbeat_tracks_the_last_event_separately_from_the_last_run(rig) -> None:
    ingestor, _, _, access, clock = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()
    first = ingestor.source_stats("staging-nginx")
    assert first["last_event_at"] == "2026-11-24T12:05:00Z"

    clock.now = "2026-11-24T13:00:00Z"
    ingestor.run_once()  # no new data
    second = ingestor.source_stats("staging-nginx")
    assert second["last_run_at"] == "2026-11-24T13:00:00Z"
    assert second["last_event_at"] == "2026-11-24T12:05:00Z", "unchanged: no event arrived"


# --- "source silent" (§10, §25 scenario 5) -----------------------------------------------------


def test_a_source_with_recent_events_is_not_silent(rig) -> None:
    ingestor, _, _, access, clock = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()
    assert ingestor.silent_sources(threshold_seconds=3600) == []


def test_a_source_that_stops_sending_is_reported_silent(rig) -> None:
    ingestor, _, _, access, clock = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()

    clock.now = "2026-11-24T15:00:00Z"  # ~3 hours later, nothing new
    ingestor.run_once()
    silent = ingestor.silent_sources(threshold_seconds=3600)
    assert [s.source for s in silent] == ["staging-nginx"]
    assert silent[0].silent_since == "2026-11-24T12:05:00Z"


def test_a_source_that_never_sent_anything_is_silent_from_its_first_run(rig) -> None:
    ingestor, _, _, _, clock = rig
    ingestor.run_once()
    clock.now = "2026-11-24T18:00:00Z"
    ingestor.run_once()
    assert [s.source for s in ingestor.silent_sources(threshold_seconds=3600)] == ["staging-nginx"]


def test_silence_is_an_operations_alert_not_an_all_clear(rig) -> None:
    """§10: a gap is reported as a coverage gap, never as "0 incidents"."""
    ingestor, _, ledger, _, clock = rig
    ingestor.run_once()
    clock.now = "2026-11-24T18:00:00Z"
    ingestor.run_once()
    ingestor.report_silence(threshold_seconds=3600)

    entries = [e for e in _all_entries(ledger) if e.action == "source_silent"]
    assert len(entries) == 1
    assert entries[0].result_kind == "empty"
    assert "coverage gap" in entries[0].result.lower()
    assert "0 incidents" not in entries[0].result


# --- the ledger records every run, empty ones included (§9) -----------------------------------


def _all_entries(ledger: Ledger):
    seq = 1
    out = []
    while (entry := ledger.get(seq)) is not None:
        out.append(entry)
        seq += 1
    return out


def test_a_run_that_ingested_nothing_is_recorded_as_empty_not_benign(rig) -> None:
    ingestor, _, ledger, _, _ = rig
    ingestor.run_once()
    ingest_entries = [e for e in _all_entries(ledger) if e.action == "ingest"]
    assert len(ingest_entries) == 1
    assert ingest_entries[0].result_kind == "empty"


def test_a_run_that_ingested_rows_is_recorded_as_rows(rig) -> None:
    ingestor, _, ledger, access, _ = rig
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    ingestor.run_once()
    entry = [e for e in _all_entries(ledger) if e.action == "ingest"][0]
    assert entry.result_kind == "rows"
    assert entry.details["inserted"] == 1


def test_malformed_lines_appear_in_the_ledger_with_their_count(rig) -> None:
    ingestor, _, ledger, access, _ = rig
    access.write_text("bad\nalso bad\n", encoding="utf-8")
    ingestor.run_once()
    entry = [e for e in _all_entries(ledger) if e.action == "ingest"][0]
    assert entry.details["malformed"] == 2
    assert entry.details["errors"]


def test_a_rotation_is_recorded_in_the_ledger(rig) -> None:
    ingestor, _, ledger, access, _ = rig
    access.write_text(nginx_line(request_id="a") + "\n", encoding="utf-8")
    ingestor.run_once()
    access.rename(access.with_suffix(".log.1"))
    access.write_text(nginx_line(request_id="b") + "\n", encoding="utf-8")
    ingestor.run_once()

    rotations = [e for e in _all_entries(ledger) if e.action == "log_rotated"]
    assert len(rotations) == 1


def test_the_ledger_chain_stays_intact_across_runs(rig) -> None:
    ingestor, _, ledger, access, _ = rig
    for i in range(5):
        with access.open("a", encoding="utf-8") as handle:
            handle.write(nginx_line(request_id=f"r{i}") + "\n")
        ingestor.run_once()
    assert ledger.verify().ok


# --- a missing log file is a coverage gap, not a crash ----------------------------------------


def test_a_missing_log_file_is_reported_not_fatal(tmp_path: Path) -> None:
    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    ingestor = Ingestor(
        conn, events=events, ledger=ledger,
        sources=[{"type": "nginx_access", "path": str(tmp_path / "absent.log"),
                  "name": "staging-nginx"}],
        clock=FakeClock(),
    )
    ingestor.ensure_schema()

    result = ingestor.run_once()["staging-nginx"]
    assert result.exists is False
    assert result.inserted == 0
    assert [e for e in _all_entries(ledger) if e.action == "source_missing"]


def test_an_unknown_source_type_is_refused_at_construction(tmp_path: Path) -> None:
    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    with pytest.raises(KeyError, match="nginx_access"):
        Ingestor(
            conn, events=events, ledger=ledger,
            sources=[{"type": "mystery_waf", "path": "/dev/null"}],
            clock=FakeClock(),
        )


# --- adapter options come from config (so a generic adapter is reachable) -----------------------


def test_adapter_options_from_config_reach_the_adapter(tmp_path: Path) -> None:
    """`ingest.sources[].options` is what makes `json_lines` usable: without it the adapter is
    registered but nothing can tell it a client's key names, which is the dead-config defect
    (`handoff.allowed_targets` read by nothing) in a new place.

    This ingests a line whose keys match NO default, so it can only parse if the configured
    `field_map` actually arrived.
    """
    log = tmp_path / "vendor.log"
    log.write_text(
        json.dumps(
            {
                "ts": "2026-12-06T08:59:00+00:00",
                "cli": "203.0.113.9",
                "verb": "GET",
                "tgt": "/rest/products/search",
                "qs": "id=1' UNION SELECT 1--",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    ingestor = Ingestor(
        conn,
        events=events,
        ledger=ledger,
        sources=[
            {
                "type": "json_lines",
                "path": str(log),
                "name": "client-waf",
                "options": {
                    "strict": True,
                    "dataset": "client.waf",
                    "field_map": {
                        "ts": "@timestamp",
                        "cli": "source.ip",
                        "verb": "http.request.method",
                        "tgt": "url.path",
                        "qs": "url.query",
                    },
                },
            }
        ],
        clock=FakeClock(),
    )
    ingestor.ensure_schema()
    results = ingestor.run_once()

    assert results["client-waf"].inserted == 1, results["client-waf"].errors
    assert results["client-waf"].malformed == 0
    row = conn.execute(
        "SELECT source_ip, url_path, dataset FROM events WHERE dataset = 'client.waf'"
    ).fetchone()
    assert row["source_ip"] == "203.0.113.9"
    assert row["url_path"] == "/rest/products/search"


def test_a_malformed_options_block_fails_at_startup(tmp_path: Path) -> None:
    """Loud at construction, not halfway through a run (§10's "fails at startup" rule)."""
    log = tmp_path / "vendor.log"
    log.write_text("", encoding="utf-8")
    conn = core_store.connect(tmp_path / "soc.db", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    with pytest.raises(TypeError, match="must be a mapping"):
        Ingestor(
            conn,
            events=events,
            ledger=ledger,
            sources=[{"type": "json_lines", "path": str(log), "options": ["nope"]}],
            clock=FakeClock(),
        )
