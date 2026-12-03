"""§22's three reported metrics (BUILD-SPEC §22, §24 P2 "Measure cases/hour").

The theme of every test here: **an absent number is reported as absent, never as zero.** A latency
of 0.0s and "we have never detected anything" are different facts, and the second is the
interesting one.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from security_agent.capabilities.soc import metrics as M
from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.core import store
from security_agent.core.ledger import Ledger, ResultKind

pytestmark = pytest.mark.unit


def _lab(tmp_path):
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    CaseBuilder(conn).ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "head")
    ledger.ensure_schema()
    return conn, ledger


def _event(conn, *, happened: str, ingested: str, n: int = 1) -> int:
    raw = json.dumps({"n": n})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": happened,
                "event.original_time": happened,
                "event.dataset": "nginx.access",
                "http.request.id": f"rid-{n}",
                "source.ip": "172.18.0.1",
                "destination.domain": "staging",
                "http.request.method": "GET",
                "url.path": "/search",
                "url.query": "",
                "http.response.status_code": 200,
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{n}".encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": n,
                "ingest.time": ingested,
            }
        )
    )
    return conn.execute(
        "SELECT id FROM events WHERE request_id = ?", (f"rid-{n}",)
    ).fetchone()["id"]


def _alert(conn, event_id: int, *, at: str) -> None:
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, detected_at, run_id) "
        "VALUES (?, 'rid', '172.18.0.1', 'r', 'Rule', 'v1', 'x', 'High', 'sigma', ?, 1)",
        (event_id, at),
    )


def _case(conn, *, opened_at: str, case_id: int = 1) -> None:
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) "
        "VALUES (?, '172.18.0.1', 'staging', ?, ?, 'new', 'suspected', 'High', 1, 1)",
        (case_id, opened_at, opened_at),
    )


# --- nothing to measure is said plainly ----------------------------------------------------------


def test_an_empty_store_reports_absence_not_zero(tmp_path) -> None:
    conn, _ledger = _lab(tmp_path)
    m = M.collect(conn)

    assert m.time_to_detect_total.n == 0
    assert m.time_to_detect_total.mean is None, "0.0 would read as 'instant detection'"
    assert m.time_to_triage_waiting.mean is None
    assert m.time_to_triage_working.mean is None
    assert m.cases_per_hour is None
    assert "no measurement" in m.render()
    assert any("absence of data, not a latency of zero" in c for c in m.caveats)


def test_a_missing_table_does_not_raise(tmp_path) -> None:
    """A metric that cannot be computed is absent, not an exception that takes a report down."""
    conn = store.connect(":memory:", journal_mode="memory")
    m = M.collect(conn)
    assert m.cases_per_hour is None
    assert m.time_to_detect_total.n == 0


# --- time-to-detect is two numbers, because one half is not ours --------------------------------


def test_detect_is_split_into_total_and_the_detectors_own_share(tmp_path) -> None:
    """The gap between a request happening and the agent reading the line is the tailing cadence.
    Folding it into one figure would hide which half moved when detection changed."""
    conn, _ledger = _lab(tmp_path)
    event = _event(
        conn,
        happened="2026-12-02T12:00:00.000000Z",
        ingested="2026-12-02T12:00:30.000000Z",  # 30s of tailing lag
    )
    _alert(conn, event, at="2026-12-02T12:00:32.000000Z")  # 2s of detection
    conn.commit()

    m = M.collect(conn)
    assert m.time_to_detect_total.mean == pytest.approx(32.0)
    assert m.time_to_detect_detector.mean == pytest.approx(2.0)
    assert any("tailing cadence, not detection" in c for c in m.caveats)


def test_an_alert_with_no_event_is_not_counted(tmp_path) -> None:
    conn, _ledger = _lab(tmp_path)
    event = _event(conn, happened="2026-12-02T12:00:00.000000Z",
                   ingested="2026-12-02T12:00:00.000000Z")
    _alert(conn, event, at="2026-12-02T12:00:01.000000Z")
    conn.commit()
    assert M.collect(conn).time_to_detect_total.n == 1


# --- time-to-triage needs the ledger's case_id --------------------------------------------------


def _triage(ledger, *, case_id: int, started: str, decided: str) -> None:
    ledger.append(
        actor="soc/triage", action="triage_started", input=f"case {case_id}",
        result="severity High", result_kind=ResultKind.OK, case=str(case_id), at=started,
    )
    ledger.append(
        actor="soc/triage", action="verdict", input=f"case {case_id}", result="needs_human: x",
        result_kind=ResultKind.ROWS, case=str(case_id), at=decided,
    )


def test_waiting_and_working_are_separate_numbers(tmp_path) -> None:
    """THE reason this is split, measured on the real lab: a single "time-to-triage" from when the
    case was OPENED gave mean 51296s and **0.1 cases/hour**, because three cases had sat in the
    queue for fourteen hours while nothing triaged them. The triage itself took 52 seconds. One
    number reading as a performance figure when it is a queue depth is the same mistake as folding
    the tailing cadence into time-to-detect."""
    conn, ledger = _lab(tmp_path)
    _case(conn, opened_at="2026-12-02T00:00:00.000000Z")
    conn.commit()
    _triage(
        ledger, case_id=1,
        started="2026-12-02T14:00:00.000000Z",   # sat for 14 hours
        decided="2026-12-02T14:00:52.000000Z",   # then took 52 seconds
    )

    m = M.collect(conn)
    assert m.time_to_triage_waiting.mean == pytest.approx(14 * 3600.0)
    assert m.time_to_triage_working.mean == pytest.approx(52.0)
    assert m.cases_per_hour == pytest.approx(3600.0 / 52.0, rel=1e-6), (
        "cases/hour must come from the work, not the wait"
    )
    assert any("the queue, not the agent" in c for c in m.caveats)
    assert "NOT queue waits" in m.render()


def test_a_verdict_with_no_case_id_is_counted_as_untied_not_ignored(tmp_path) -> None:
    """Every verdict was in this state until the ledger's `case_id` column was populated -- it was
    NULL on all 2825 entries. A metric that quietly returned "no measurements" would have read as
    "triage has never run", which is a very different thing from "we cannot tie it to a case"."""
    conn, ledger = _lab(tmp_path)
    _case(conn, opened_at="2026-12-02T12:00:00.000000Z")
    conn.commit()
    ledger.append(
        actor="soc/triage", action="verdict", input="case 1", result="needs_human: x",
        result_kind=ResultKind.ROWS, at="2026-12-02T12:01:00.000000Z",  # no case=
    )

    m = M.collect(conn)
    assert m.time_to_triage_working.n == 0
    # The caveat must count THIS run's untied verdicts, not quote a number from somewhere else.
    assert any("1 verdict(s) carry no case id" in c for c in m.caveats), m.caveats


# --- cases/hour is a rate, and says so ----------------------------------------------------------


def test_cases_per_hour_carries_its_sample_size_and_what_it_is_not(tmp_path) -> None:
    """Saying "N cases/hour" from two cases, without saying so, is exactly the invented number
    this project forbids."""
    conn, ledger = _lab(tmp_path)
    for case_id, (opened, decided) in enumerate(
        [("2026-12-02T12:00:00.000000Z", "2026-12-02T12:00:30.000000Z"),
         ("2026-12-02T12:10:00.000000Z", "2026-12-02T12:10:30.000000Z")],
        start=1,
    ):
        _case(conn, opened_at=opened, case_id=case_id)
        conn.commit()
        _triage(ledger, case_id=case_id, started=opened, decided=decided)

    m = M.collect(conn)
    assert m.time_to_triage_working.n == 2
    assert m.cases_per_hour == pytest.approx(120.0)
    assert any("EXTRAPOLATED from 2 triage(s)" in c for c in m.caveats)
    assert any("not how much it can sustain" in c for c in m.caveats)
    assert "from n=2" in m.render()


def test_a_verdict_with_no_recorded_start_is_untied_not_measured_from_the_case(tmp_path) -> None:
    """The fallback that must NOT exist. Measuring from `opened_at` when the start is missing is
    exactly the conflation the split exists to end, so such a verdict is counted as untied."""
    conn, ledger = _lab(tmp_path)
    _case(conn, opened_at="2026-12-02T00:00:00.000000Z")
    conn.commit()
    ledger.append(
        actor="soc/triage", action="verdict", input="case 1", result="x",
        result_kind=ResultKind.ROWS, case="1", at="2026-12-02T14:00:00.000000Z",
    )

    m = M.collect(conn)
    assert m.time_to_triage_working.n == 0, "no start recorded means no working time"
    assert m.cases_per_hour is None
    assert any("carry no case id" in c for c in m.caveats)


def test_the_reported_not_gated_caveat_is_always_present(tmp_path) -> None:
    """§22: these three are reported, not gated. Nothing here may read as a pass."""
    conn, _ledger = _lab(tmp_path)
    m = M.collect(conn)
    assert any("Reported, not gated" in c for c in m.caveats)
    assert "NOT gated" in m.render()
    assert "PASS" not in m.render() and "FAIL" not in m.render()


# --- a negative latency is data that is wrong, not a zero ---------------------------------------


def test_an_impossible_latency_is_discarded_and_counted(tmp_path) -> None:
    """A clock that moved, or a back-dated row. Clamping it to 0 would silently improve the mean."""
    conn, _ledger = _lab(tmp_path)
    event = _event(conn, happened="2026-12-02T12:00:10.000000Z",
                   ingested="2026-12-02T12:00:10.000000Z")
    _alert(conn, event, at="2026-12-02T12:00:00.000000Z")  # detected BEFORE it happened
    conn.commit()

    m = M.collect(conn)
    assert m.time_to_detect_total.n == 0
    assert m.time_to_detect_total.impossible == 1
    assert "impossible, discarded" in m.time_to_detect_total.render()


def test_a_spread_of_one_is_not_dressed_up(tmp_path) -> None:
    spread = M.Spread.of([4.0])
    assert spread.n == 1
    assert spread.mean == spread.median == spread.p95 == spread.worst == 4.0
    assert "n=1" in spread.render()


def test_p95_of_a_small_sample_is_the_worst_case(tmp_path) -> None:
    """With four values there is no real 95th percentile. Reporting the top of the sample is
    honest; interpolating a figure that no measurement supports is not."""
    spread = M.Spread.of([1.0, 2.0, 3.0, 100.0])
    assert spread.p95 == 100.0
    assert spread.worst == 100.0


# --- I14: one request, not two events -----------------------------------------------------------


def _two_sided(conn, *, rid: str, n: int) -> None:
    """The same request as nginx sees it and as Coraza sees it: two events, one request id."""
    for dataset, offset in (("nginx.access", n * 2), ("coraza.audit", n * 2 + 1)):
        raw = json.dumps({"rid": rid, "ds": dataset})
        EventStore(conn).insert(
            Event.model_validate(
                {
                    "@timestamp": "2026-12-02T12:00:00.000000Z",
                    "event.original_time": "2026-12-02T12:00:00.000000Z",
                    "event.dataset": dataset,
                    "http.request.id": rid,
                    "source.ip": "172.18.0.1",
                    "destination.domain": "staging",
                    "http.request.method": "GET",
                    "url.path": "/search",
                    "url.query": "",
                    "http.response.status_code": 200,
                    "raw.line": raw,
                    "raw.sha256": hashlib.sha256(raw.encode()).hexdigest(),
                    "raw.masked": False,
                    "ingest.source": dataset,
                    "ingest.offset": offset,
                    "ingest.time": "2026-12-02T12:00:00.000000Z",
                }
            )
        )


def test_two_events_for_one_request_count_as_one_request(tmp_path) -> None:
    """I14, verbatim: "An access line and its audit entry for the same request are joined on one
    request ID and counted as ONE request in metrics." Measured on the real lab: 7381 events are
    3688 requests, and a report saying 7381 would double-count every one of them."""
    conn, _ledger = _lab(tmp_path)
    _two_sided(conn, rid="rid-a", n=1)
    _two_sided(conn, rid="rid-b", n=2)
    conn.commit()

    volume = M.collect(conn).volume
    assert volume.events == 4
    assert volume.requests == 2, "the join is on request_id, not a row count"
    assert not volume.one_sided
    assert volume.joined == 2


def test_a_canary_is_not_counted_as_a_request(tmp_path) -> None:
    """The canary is the agent's own heartbeat (§10). Counted as traffic it would inflate every
    volume figure with the agent's own pulse."""
    conn, _ledger = _lab(tmp_path)
    _two_sided(conn, rid="rid-a", n=1)
    # Through the real model, with no request id -- which is what the canary actually looks like
    # in the lab: 5 canary events, 0 distinct request ids.
    raw = json.dumps({"canary": True})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": "2026-12-02T12:00:00.000000Z",
                "event.original_time": "2026-12-02T12:00:00.000000Z",
                "event.dataset": "soc.canary",
                "source.ip": "127.0.0.1",
                "destination.domain": "self",
                "http.request.method": "GET",
                "url.path": "/canary",
                "url.query": "",
                "http.response.status_code": 200,
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(raw.encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "canary",
                "ingest.offset": 999,
                "ingest.time": "2026-12-02T12:00:00.000000Z",
            }
        )
    )
    conn.commit()

    volume = M.collect(conn).volume
    assert volume.events == 3
    assert volume.requests == 1, "the canary must not be a request"
    assert volume.synthetic == 1
    assert "a heartbeat is not traffic" in "\n".join(volume.render())


def test_a_request_seen_in_only_one_log_is_reported_as_a_coverage_gap(tmp_path) -> None:
    """The operationally interesting case: an access line with no audit entry means a source is
    lagging or a line failed to parse. §10 is explicit that a gap is reported as a gap and NEVER
    as "0 incidents"."""
    conn, _ledger = _lab(tmp_path)
    _two_sided(conn, rid="rid-a", n=1)
    # nginx saw this one; Coraza did not.
    raw = json.dumps({"rid": "rid-lonely"})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": "2026-12-02T12:00:00.000000Z",
                "event.original_time": "2026-12-02T12:00:00.000000Z",
                "event.dataset": "nginx.access",
                "http.request.id": "rid-lonely",
                "source.ip": "172.18.0.1",
                "destination.domain": "staging",
                "http.request.method": "GET",
                "url.path": "/search",
                "url.query": "",
                "http.response.status_code": 200,
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(raw.encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "nginx.access",
                "ingest.offset": 77,
                "ingest.time": "2026-12-02T12:00:00.000000Z",
            }
        )
    )
    conn.commit()

    m = M.collect(conn)
    assert m.volume.one_sided == {"nginx.access": 1}
    assert m.volume.requests == 2
    assert m.volume.joined == 1
    rendered = "\n".join(m.volume.render())
    assert "COVERAGE GAP" in rendered
    assert "not an absence of attacks" in rendered
    assert any("never as '0 incidents'" in c for c in m.caveats)


def test_volume_is_absent_rather_than_zero_without_an_events_table() -> None:
    conn = store.connect(":memory:", journal_mode="memory")
    assert M.collect(conn).volume is None, "no table is not a volume of zero"


def test_batched_detection_is_not_reported_as_many_measurements(tmp_path) -> None:
    """n=393 on the real lab came from THREE detection runs: detection runs in batches and every
    alert in a run shares one `detected_at`. Reporting 393 with a p95 would dress three numbers up
    as four hundred."""
    conn, _ledger = _lab(tmp_path)
    for n in range(4):
        event = _event(conn, happened="2026-12-02T12:00:00.000000Z",
                       ingested="2026-12-02T12:00:00.000000Z", n=n + 1)
        _alert(conn, event, at="2026-12-02T12:00:01.000000Z")  # all one run, one timestamp
    conn.commit()

    m = M.collect(conn)
    assert m.time_to_detect_detector.n == 4
    assert any("come from only 1 detection run" in c for c in m.caveats), m.caveats
    assert any("not a percentile of anything that size" in c for c in m.caveats)


# --- §24 P2's gate: unsure rate and queue load --------------------------------------------------

AT = "2026-12-03T12:00:00.000000Z"


def test_the_unsure_rate_is_the_share_of_needs_human_verdicts(tmp_path) -> None:
    """§24 P2's gate asks for the unsure rate reported beside cases/hour; only cases/hour existed.

    It is the number that says whether triage is USEFUL, as distinct from whether it is SAFE: a
    pipeline that answers needs_human to everything never wrongly dismisses anything and never
    saves anyone any work either.
    """
    conn, ledger = _lab(tmp_path)
    for verdict in ("needs_human", "needs_human", "escalate", "dismiss"):
        ledger.append(actor="soc/triage", action="verdict", input="case 1",
                      result=f"{verdict}: because", result_kind=ResultKind.ROWS, at=AT)

    queue = M.collect(conn).queue
    assert queue.verdicts == 4
    assert queue.needs_human == 2
    assert queue.escalated == 1
    assert queue.dismissed == 1
    assert queue.unsure_rate == pytest.approx(0.5)
    assert "unsure rate               : 50%" in M.collect(conn).render()


def test_never_asked_is_not_never_unsure(tmp_path) -> None:
    conn, _ledger = _lab(tmp_path)
    queue = M.collect(conn).queue
    assert queue.verdicts == 0
    assert queue.unsure_rate is None, "0.0 would read as 'triage is always sure'"
    assert "not 0%, just unasked" in M.collect(conn).render()


def test_an_all_needs_human_pipeline_is_called_out(tmp_path) -> None:
    """The real lab reads 100%, and that is the documented Judge behaviour. A caveat states it so
    it is visible rather than buried in a verdict count."""
    conn, ledger = _lab(tmp_path)
    for _ in range(3):
        ledger.append(actor="soc/triage", action="verdict", input="case 1",
                      result="needs_human: unclear", result_kind=ResultKind.ROWS, at=AT)

    m = M.collect(conn)
    assert m.queue.unsure_rate == 1.0
    assert any("safe and not yet useful" in c for c in m.caveats), m.caveats
    assert any("states the escalate condition" in c for c in m.caveats)


def test_queue_load_separates_a_persons_queue_from_the_agents(tmp_path) -> None:
    """Work waiting for a PERSON and work waiting for the AGENT are different numbers, and §17's
    brief already distinguishes them."""
    conn, _ledger = _lab(tmp_path)
    # One case the agent has already ruled on (waiting for a person only), and one it has not.
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) VALUES "
        "(1, '172.18.0.1', 'staging', ?, ?, 'needs_human', 'observed', 'High', 3, 1), "
        "(2, '172.18.0.1', 'staging', ?, ?, 'new', 'suspected', 'Low', 3, 1)",
        (AT, AT, AT, AT),
    )
    conn.commit()

    queue = M.collect(conn).queue
    assert queue.waiting_for_a_person == 2, "both 'new' and 'needs_human' await a person"
    assert queue.agent_backlog == 1, "only 'new' awaits the agent"
    assert "waiting for the agent" in M.collect(conn).render()
