"""The SOC loop: the agent running continuously (BUILD-SPEC §3, §7, §10, §16, §17).

§3, verbatim: *"Boleka or a schedule starts each capability; **the SOC runs continuously**."* And
§7's startup order ends `… model gateway -> SOC loop -> dashboard`.

There was no loop. Every step was a manual CLI call, and the consequences were measurable rather
than theoretical: `security-agent metrics` reported cases waiting **eighteen hours** while triage
itself takes 55 seconds, §17's 09:00 brief could not fire because nothing fired it, and §16's
24-hour reminder never reached anyone.

What it does, in order, forever
-------------------------------
One **pass** is: ingest → detect → triage what is waiting. Then it sleeps
`detection.interval_seconds` and does it again. Each stage is independent: a stage that fails is
recorded and the pass continues, because a parse error in one log must not stop detection on the
other, and a model that is down must not stop ingest.

Two things happen on a clock rather than every pass: §17's **09:00 brief** and §16's **24-hour
reminders**. Both are checked once a pass and fire at most once per day / once per case per
window.

What it deliberately does not do
--------------------------------
**It never triages everything in the queue.** `triage_batch` caps a pass, because triage is the
expensive stage and a backlog of two hundred cases must not mean one pass that runs for four
hours — §15's queue depth is how a burst is reported, not something to work off in one go.

**It takes no action on the world.** Recommend-only (§13). The loop detects, triages, remembers,
notifies and reminds. Every action stays a proposal for a person.

**It does not call Ollama directly.** It goes through §15's gateway service, with no fallback: a
loop that quietly bypassed the one queue would be four queues again the moment anything else ran.
If the gateway is down the loop keeps ingesting and detecting — which store evidence and need no
model — and says triage is paused rather than pretending to triage.
"""

from __future__ import annotations

import signal
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

#: How many cases one pass may triage. Triage is the expensive stage; a backlog is reported, not
#: worked off in a single pass that runs for hours.
TRIAGE_BATCH = 3

#: A pass that somehow takes longer than its interval must not start the next one immediately and
#: spin. The loop always sleeps at least this long.
MIN_SLEEP_SECONDS = 1.0


@dataclass
class StageResult:
    """What one stage of one pass did. `error` is a stage that failed, not a stage that found
    nothing -- the distinction this project makes everywhere."""

    name: str
    ok: bool
    detail: str
    error: str | None = None


@dataclass
class PassResult:
    number: int
    at: str
    stages: list[StageResult] = field(default_factory=list)

    @property
    def failed(self) -> list[StageResult]:
        return [s for s in self.stages if not s.ok]

    def render(self) -> str:
        parts = [f"pass {self.number}"]
        for stage in self.stages:
            parts.append(f"{stage.name}: {stage.detail}" if stage.ok
                         else f"{stage.name}: FAILED — {stage.error}")
        return " · ".join(parts)


class SocLoop:
    """§3's continuous SOC. One pass at a time, forever, until asked to stop.

    Every collaborator is injected. That is not ceremony: the loop's job is *ordering and
    timing*, and testing ordering and timing against a real model and a real Docker lab would be
    testing neither.
    """

    def __init__(
        self,
        *,
        ingest: Callable[[], str],
        detect: Callable[[], str],
        triage: Callable[[int], str],
        pending_cases: Callable[[], list[int]],
        brief: Callable[[bool, int | None], str] | None = None,
        reminders: Callable[[], str] | None = None,
        brief_due: Callable[[], bool] | None = None,
        brief_tz: str = "UTC",
        interval_seconds: float = 60.0,
        triage_batch: int = TRIAGE_BATCH,
        clock: Callable[[], datetime] | None = None,
        sleeper: Callable[[float], None] | None = None,
        on_pass: Callable[[PassResult], None] | None = None,
    ) -> None:
        self._ingest = ingest
        self._detect = detect
        self._triage = triage
        self._pending = pending_cases
        self._brief = brief
        self._reminders = reminders
        self._brief_due = brief_due
        self._brief_tz = brief_tz
        self.interval_seconds = float(interval_seconds)
        self.triage_batch = int(triage_batch)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._sleep = sleeper or time.sleep
        self._on_pass = on_pass

        self._stop = threading.Event()
        self.passes = 0
        #: The last date (UTC, as YYYY-MM-DD local to the brief's zone) a brief was sent, so it
        #: fires once a day and not once an hour for the whole 09:00 hour.
        self.last_brief_date: str | None = None
        self.history: list[PassResult] = []

    # -- lifecycle --------------------------------------------------------------------------

    def stop(self) -> None:
        """Ask the loop to finish its pass and exit. Safe from a signal handler."""
        self._stop.set()

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    def install_signal_handlers(self) -> None:
        """Ctrl-C and SIGTERM finish the pass rather than killing it mid-triage.

        A verdict interrupted halfway is not written, and the ledger would hold a `triage_started`
        with no outcome. Finishing the pass costs seconds and leaves the record consistent.
        """
        def handle(signum, _frame):  # pragma: no cover - signal paths
            print(f"\nsignal {signum}: finishing this pass, then stopping.")
            self.stop()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, handle)
            except (ValueError, OSError):  # pragma: no cover - not the main thread
                pass

    # -- one pass ---------------------------------------------------------------------------

    def _stage(self, result: PassResult, name: str, work: Callable[[], str]) -> None:
        """Run one stage. A failure is recorded and the pass continues.

        A parse error in one log must not stop detection on the other, and a model that is down
        must not stop ingest -- ingest and detect store evidence and need no model at all.
        """
        try:
            result.stages.append(StageResult(name=name, ok=True, detail=work()))
        except Exception as exc:  # noqa: BLE001 - one stage must not end the loop
            result.stages.append(
                StageResult(name=name, ok=False, detail="", error=f"{type(exc).__name__}: {exc}")
            )

    def run_once(self) -> PassResult:
        """Ingest, detect, triage a bounded batch, then the clock-driven work."""
        self.passes += 1
        now = self._clock()
        result = PassResult(number=self.passes, at=now.strftime("%Y-%m-%dT%H:%M:%SZ"))

        self._stage(result, "ingest", self._ingest)
        self._stage(result, "detect", self._detect)

        def triage_batch() -> str:
            pending = list(self._pending())
            if not pending:
                return "no cases waiting"
            taken = pending[: self.triage_batch]
            # One bad case must not abort the batch. A single case that raises -- a malformed row, a
            # transient sqlite error -- used to fail the whole triage stage, and because the batch is
            # capped and `pending` is ordered, the same case would fail first every pass: a permanent
            # starvation of everything behind it. Each case is now isolated.
            done: list[str] = []
            errors: list[str] = []
            for case_id in taken:
                try:
                    done.append(self._triage(case_id))
                except Exception as exc:  # noqa: BLE001 - one case must not block the rest
                    errors.append(f"case {case_id} failed: {type(exc).__name__}: {exc}")
            # Every case failing is systemic (the gateway is down): let the stage fail, as before.
            if errors and not done:
                raise RuntimeError("; ".join(errors))
            left = len(pending) - len(taken)
            return (
                f"{len(taken)} case(s): {'; '.join(done + errors)}"
                + (f" · {left} still waiting for AI review" if left else "")
            )

        self._stage(result, "triage", triage_batch)

        if self._reminders is not None:
            self._stage(result, "reminders", self._reminders)

        if self._brief is not None and self._brief_due is not None:
            self._stage(result, "brief", lambda: self._maybe_brief(now))

        self.history.append(result)
        if self._on_pass is not None:
            self._on_pass(result)
        return result

    def _brief_local(self, now: datetime) -> datetime:
        """`now` in the brief's zone. Falls back to `now` unchanged if the tz database is absent --
        the same "be late rather than wrong" fallback `notify.brief_due` makes."""
        if self._brief_tz in ("", "UTC"):
            return now
        try:
            from zoneinfo import ZoneInfo

            return now.astimezone(ZoneInfo(self._brief_tz))
        except Exception:  # noqa: BLE001 - no tz database; UTC is the safe fallback
            return now

    def _maybe_brief(self, now: datetime) -> str:
        """§17's 09:00 brief, at most once a day.

        `brief_due` is true for the whole 09:00 hour, and a 60-second loop would otherwise send it
        sixty times. `last_brief_date` is the guard.

        If the Mac was asleep through 09:00 the hour is missed entirely, and §17 says to send it
        **on wake, marked late, with the gap reported** -- so a day with no brief yet sends one
        late rather than skipping it.

        The day and the late-hour are computed in the BRIEF's own zone (`brief_tz`), not UTC. The
        on-time path delegates to `brief_due`, which is Africa/Cairo-local; if the day boundary and
        the "past 09:00" test here used UTC they would disagree with it -- a missed brief could be
        sent late an hour early or the once-a-day guard could roll over on the wrong midnight.
        """
        now = self._brief_local(now)
        today = now.strftime("%Y-%m-%d")
        if self.last_brief_date == today:
            return "already sent today"

        due = self._brief_due()
        if due:
            self.last_brief_date = today
            return f"sent: {self._brief(False, None)}"

        # Past the hour, on a day with nothing sent: §17's late brief.
        if now.hour > 9 and self.last_brief_date != today:
            gap = now.hour - 9
            self.last_brief_date = today
            return f"sent LATE (gap {gap}h): {self._brief(True, gap)}"

        return "not due"

    # -- forever ----------------------------------------------------------------------------

    def run(self, *, max_passes: int | None = None) -> int:
        """Pass after pass until stopped. Returns the number of passes run.

        `max_passes` is for tests and for `--once`: a loop with no exit is untestable, and a loop
        whose only exit is a signal cannot be checked in CI.
        """
        while not self._stop.is_set():
            if max_passes is not None and self.passes >= max_passes:
                break
            started = time.monotonic()
            self.run_once()
            if self._stop.is_set():
                break
            if max_passes is not None and self.passes >= max_passes:
                break
            elapsed = time.monotonic() - started
            self._sleep(max(MIN_SLEEP_SECONDS, self.interval_seconds - elapsed))
        return self.passes

    def health(self) -> dict[str, Any]:
        last = self.history[-1] if self.history else None
        return {
            "passes": self.passes,
            "interval_seconds": self.interval_seconds,
            "triage_batch": self.triage_batch,
            "stopping": self.stopping,
            "last_pass": last.render() if last else None,
            "last_pass_failures": [s.name for s in last.failed] if last else [],
            "last_brief_date": self.last_brief_date,
        }
