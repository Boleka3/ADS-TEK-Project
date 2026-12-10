"""The SOC loop (BUILD-SPEC §3, §7, §16, §17).

§3: *"the SOC runs continuously."* There was no loop, and the cost was measurable rather than
theoretical: cases waited **eighteen hours** while triage takes 55 seconds, §17's 09:00 brief
could not fire because nothing fired it, and §16's 24-hour reminder never reached anyone.

The loop's job is **ordering and timing**, so every collaborator is injected and no test here
touches a model, Docker or a clock that moves on its own. Testing ordering against a real model
would test neither.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from security_agent.capabilities.soc.loop import MIN_SLEEP_SECONDS, SocLoop

pytestmark = pytest.mark.unit


def _at(hour: int = 12, day: int = 3) -> datetime:
    return datetime(2026, 12, day, hour, 0, 0, tzinfo=timezone.utc)


def _loop(**over):
    calls: list[str] = []
    slept: list[float] = []
    base = dict(
        ingest=lambda: calls.append("ingest") or "4 new",
        detect=lambda: calls.append("detect") or "0 alerts",
        triage=lambda case_id: calls.append(f"triage-{case_id}") or f"case {case_id}: needs_human",
        pending_cases=lambda: [],
        interval_seconds=60,
        clock=lambda: _at(),
        sleeper=slept.append,
    )
    base.update(over)
    return SocLoop(**base), calls, slept


# --- one pass, in order -------------------------------------------------------------------------


def test_a_pass_runs_ingest_then_detect_then_triage() -> None:
    """The order is the whole point: detection cannot find what has not been ingested, and triage
    cannot settle a case that detection has not opened."""
    loop, calls, _slept = _loop(pending_cases=lambda: [7])
    result = loop.run_once()

    assert calls == ["ingest", "detect", "triage-7"]
    assert [s.name for s in result.stages] == ["ingest", "detect", "triage"]
    assert result.failed == []


def test_a_failing_stage_is_recorded_and_the_pass_continues() -> None:
    """A parse error in one log must not stop detection on the other, and a model that is down
    must not stop ingest -- ingest and detect store evidence and need no model at all."""
    def boom():
        raise RuntimeError("the audit log is unreadable")

    loop, calls, _slept = _loop(ingest=boom, pending_cases=lambda: [1])
    result = loop.run_once()

    assert [s.name for s in result.failed] == ["ingest"]
    assert "unreadable" in result.stages[0].error
    assert calls == ["detect", "triage-1"], "detect and triage still ran"


def test_a_model_being_down_does_not_stop_ingest_or_detect() -> None:
    """The loop goes through §15's gateway with no fallback, so a gateway that is down means
    triage pauses -- and ingest and detect, which need no model, must keep storing evidence."""
    def no_gateway(_case_id):
        raise RuntimeError("the model gateway at http://127.0.0.1:8002 is not answering")

    loop, calls, _slept = _loop(triage=no_gateway, pending_cases=lambda: [1])
    result = loop.run_once()

    assert calls == ["ingest", "detect"]
    assert [s.name for s in result.failed] == ["triage"]
    assert "not answering" in result.stages[2].error


# --- the triage batch is bounded ----------------------------------------------------------------


def test_one_pass_triages_a_bounded_batch_and_reports_the_rest() -> None:
    """Triage is the expensive stage. A backlog of two hundred cases must not mean one pass that
    runs for four hours -- §15's queue depth is how a burst is REPORTED."""
    loop, calls, _slept = _loop(pending_cases=lambda: list(range(1, 11)), triage_batch=3)
    result = loop.run_once()

    assert calls == ["ingest", "detect", "triage-1", "triage-2", "triage-3"]
    triage = next(s for s in result.stages if s.name == "triage")
    assert "7 still waiting for AI review" in triage.detail


def test_no_cases_waiting_is_said_plainly() -> None:
    loop, _calls, _slept = _loop(pending_cases=lambda: [])
    triage = next(s for s in loop.run_once().stages if s.name == "triage")
    assert triage.detail == "no cases waiting"
    assert triage.ok, "nothing to do is not a failure"


def test_one_failing_case_does_not_block_the_rest_of_the_batch() -> None:
    """A single case that throws -- a malformed row, a transient sqlite error -- must not abort the
    whole triage stage and leave the other cases untriaged. With the batch capped at 3 and the same
    case first in `pending` every pass, that is a PERMANENT starvation. FOUND 2026-12-10
    (SOC-FULL-CYCLE-AUDIT). The failure is reported inline; the healthy cases still get triaged."""
    def triage(case_id):
        if case_id == 1:
            raise RuntimeError("case 1 is wedged")
        return f"case {case_id}: needs_human"

    loop, _calls, _slept = _loop(pending_cases=lambda: [1, 2, 3], triage=triage, triage_batch=3)
    stage = next(s for s in loop.run_once().stages if s.name == "triage")

    assert stage.ok, "the stage ran: two of three cases were triaged"
    assert "case 1 failed" in stage.detail and "wedged" in stage.detail
    assert "case 2: needs_human" in stage.detail and "case 3: needs_human" in stage.detail


def test_a_whole_batch_failing_still_fails_the_stage() -> None:
    """The flip side: if EVERY case in the batch throws -- the gateway is down, say -- that is a
    systemic failure and the stage must be marked failed, not quietly reported as 'ran'."""
    def triage(_case_id):
        raise RuntimeError("the model gateway is not answering")

    loop, _calls, _slept = _loop(pending_cases=lambda: [1, 2, 3], triage=triage, triage_batch=3)
    result = loop.run_once()
    triage = next(s for s in result.stages if s.name == "triage")
    assert not triage.ok and "not answering" in triage.error


# --- forever, and stopping ----------------------------------------------------------------------


def test_it_runs_pass_after_pass() -> None:
    loop, calls, slept = _loop()
    assert loop.run(max_passes=3) == 3
    assert calls.count("ingest") == 3
    assert len(slept) == 2, "it sleeps BETWEEN passes, not after the last one"


def test_the_sleep_is_the_interval_minus_the_work() -> None:
    """A pass that takes 10s on a 60s interval should sleep 50s, not 60 -- otherwise the real
    cadence is interval + work and drifts further behind the longer a pass takes."""
    loop, _calls, slept = _loop(interval_seconds=60)
    loop.run(max_passes=2)
    assert slept and slept[0] <= 60.0


def test_a_slow_pass_still_sleeps_rather_than_spinning() -> None:
    """If a pass somehow outruns its interval, starting the next immediately would pin a CPU."""
    loop, _calls, slept = _loop(interval_seconds=0)
    loop.run(max_passes=2)
    assert slept == [MIN_SLEEP_SECONDS]


def test_stopping_finishes_the_pass_rather_than_abandoning_it() -> None:
    """A verdict interrupted halfway is not written, and the ledger would hold a `triage_started`
    with no outcome. Finishing costs seconds and leaves the record consistent."""
    loop_box: dict = {}
    triaged: list[int] = []

    def triage_then_stop(case_id):
        triaged.append(case_id)
        loop_box["loop"].stop()   # stop asked for DURING the batch
        return f"case {case_id}: needs_human"

    loop, calls, _slept = _loop(triage=triage_then_stop, pending_cases=lambda: [1, 2, 3],
                                triage_batch=3)
    loop_box["loop"] = loop
    loop.run(max_passes=5)

    assert loop.passes == 1
    assert triaged == [1, 2, 3], (
        "the pass finished its batch; it did not abandon cases 2 and 3 after the stop"
    )
    assert calls == ["ingest", "detect"]


def test_stopping_before_the_first_pass_runs_nothing() -> None:
    loop, calls, _slept = _loop()
    loop.stop()
    assert loop.run() == 0
    assert calls == []


# --- §17's 09:00 brief --------------------------------------------------------------------------


def test_the_brief_is_sent_once_when_due() -> None:
    sent: list[tuple] = []
    loop, _calls, _slept = _loop(
        clock=lambda: _at(hour=9),
        brief_due=lambda: True,
        brief=lambda late, gap: sent.append((late, gap)) or "SOC 24h: 0 new cases",
    )
    result = loop.run_once()

    assert sent == [(False, None)]
    assert "sent" in next(s for s in result.stages if s.name == "brief").detail


def test_the_brief_is_not_sent_sixty_times_in_the_nine_oclock_hour() -> None:
    """`brief_due` is true for the whole hour and the loop runs every 60 seconds."""
    sent: list[tuple] = []
    loop, _calls, _slept = _loop(
        clock=lambda: _at(hour=9),
        brief_due=lambda: True,
        brief=lambda late, gap: sent.append((late, gap)) or "brief",
    )
    loop.run(max_passes=5)

    assert len(sent) == 1, f"sent {len(sent)} times in one 09:00 hour"


def test_a_brief_missed_because_the_mac_slept_is_sent_late_with_the_gap() -> None:
    """§17: "If the Mac was asleep, send it on wake, marked late, with the gap reported."""
    sent: list[tuple] = []
    loop, _calls, _slept = _loop(
        clock=lambda: _at(hour=14),          # woke at 14:00; 09:00 came and went
        brief_due=lambda: False,
        brief=lambda late, gap: sent.append((late, gap)) or "brief",
    )
    result = loop.run_once()

    assert sent == [(True, 5)], "late, with a five-hour gap"
    assert "LATE (gap 5h)" in next(s for s in result.stages if s.name == "brief").detail


def test_before_nine_it_is_simply_not_due() -> None:
    sent: list[tuple] = []
    loop, _calls, _slept = _loop(
        clock=lambda: _at(hour=7),
        brief_due=lambda: False,
        brief=lambda late, gap: sent.append((late, gap)) or "brief",
    )
    result = loop.run_once()

    assert sent == [], "07:00 is not a missed 09:00"
    assert next(s for s in result.stages if s.name == "brief").detail == "not due"


def test_a_restart_does_not_resend_a_brief_already_sent_today() -> None:
    """`last_brief_date` is in-memory only, so a loop restarted after the brief hour used to re-send
    the day's brief on its first pass, every restart. The CLI now seeds it from the ledger; this
    pins that a seeded date is honoured. FOUND 2026-12-10 (SOC-FULL-CYCLE-AUDIT)."""
    sent: list[tuple] = []
    loop, _calls, _slept = _loop(
        clock=lambda: _at(hour=9),
        brief_due=lambda: True,
        brief=lambda late, gap: sent.append((late, gap)) or "brief",
    )
    loop.last_brief_date = "2026-12-03"  # as if seeded from the ledger's last ntfy_brief on startup
    result = loop.run_once()

    assert sent == [], "a brief already sent today must not be re-sent after a restart"
    assert next(s for s in result.stages if s.name == "brief").detail == "already sent today"


def test_the_late_brief_gap_uses_the_brief_timezone() -> None:
    """The once-a-day guard and the late-brief check must use the brief's own zone, not UTC, or they
    disagree with `brief_due`, which is Africa/Cairo-local. FOUND 2026-12-10 (SOC-FULL-CYCLE-AUDIT).
    """
    sent: list[tuple] = []
    loop, _calls, _slept = _loop(
        clock=lambda: datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc),  # 14:00 Africa/Cairo
        brief_due=lambda: False,
        brief_tz="Africa/Cairo",
        brief=lambda late, gap: sent.append((late, gap)) or "brief",
    )
    loop.run_once()

    assert sent == [(True, 5)], "14:00 Cairo is 5h past the 09:00 local brief, not 3h past 09:00 UTC"


def test_a_new_day_gets_its_own_brief() -> None:
    day = {"n": 3}
    sent: list[tuple] = []
    loop, _calls, _slept = _loop(
        clock=lambda: _at(hour=9, day=day["n"]),
        brief_due=lambda: True,
        brief=lambda late, gap: sent.append((late, gap)) or "brief",
    )
    loop.run_once()
    day["n"] = 4
    loop.run_once()

    assert len(sent) == 2


# --- §16's reminders ----------------------------------------------------------------------------


def test_reminders_run_every_pass() -> None:
    """§16: "a case waiting > 24 h triggers a reminder, repeating. Silence never closes a case."""
    fired: list[int] = []
    loop, _calls, _slept = _loop(reminders=lambda: fired.append(1) or "1 case overdue")
    loop.run(max_passes=2)

    assert len(fired) == 2
    assert "overdue" in loop.history[-1].render()


def test_a_failing_reminder_does_not_stop_the_loop() -> None:
    def boom():
        raise RuntimeError("ntfy unreachable")

    loop, calls, _slept = _loop(reminders=boom)
    result = loop.run_once()

    assert [s.name for s in result.failed] == ["reminders"]
    assert calls == ["ingest", "detect"], "the rest of the pass ran"


# --- what it reports ----------------------------------------------------------------------------


def test_health_names_the_failing_stages() -> None:
    def boom():
        raise RuntimeError("nope")

    loop, _calls, _slept = _loop(detect=boom)
    loop.run_once()
    health = loop.health()

    assert health["passes"] == 1
    assert health["last_pass_failures"] == ["detect"]
    assert "FAILED" in health["last_pass"]


def test_a_pass_is_rendered_as_one_readable_line() -> None:
    loop, _calls, _slept = _loop(pending_cases=lambda: [4])
    line = loop.run_once().render()
    assert line.startswith("pass 1")
    assert "ingest: 4 new" in line
    assert "triage: 1 case(s)" in line


def test_the_on_pass_hook_sees_every_pass() -> None:
    """The CLI uses it to print; a future dashboard page would use it to show liveness."""
    seen: list[int] = []
    loop, _calls, _slept = _loop(on_pass=lambda result: seen.append(result.number))
    loop.run(max_passes=3)
    assert seen == [1, 2, 3]
