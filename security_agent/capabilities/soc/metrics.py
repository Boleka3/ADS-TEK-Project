"""§22's three reported metrics: time-to-detect, time-to-triage, cases/hour.

    "Time-to-detect, time-to-triage and cases/hour are **reported, not gated**. After the first
     baseline, a bar cleared easily is **raised** by Boleka." — BUILD-SPEC §22

Reported, not gated, so nothing here passes or fails. It exists so a bar *can* be set, and §24 P2
lists "Measure cases/hour" as a build item that had no code behind it.

Three decisions, each of which changes what the numbers mean
------------------------------------------------------------
**Time-to-detect is split in two, because one half is not ours.** An event carries the time the
request happened (`timestamp`) and the time we read it off disk (`ingest_time`). The gap between
those is the tailing cadence, not the detector. So:

- ``total`` = alert − request. What an operator experiences.
- ``detector`` = alert − ingest. The agent's own share, and the only half a change to detection
  can move.

Reporting one number would hide which of the two moved. The spec says "time-to-detect"; a single
figure would be the total, and tuning rules to improve it would be measuring the wrong thing.

**Time-to-triage is measured from the case, not from the request**, because triage cannot begin
before a case exists. It needs a verdict tied to a case, which is what the ledger's `case_id`
column is for -- it was NULL on every entry until this was written, so this metric was not
computable at all.

**Cases/hour is a RATE, not a throughput claim.** It is derived from the mean seconds a triage
actually took, extrapolated: ``3600 / mean_seconds``. It is not a measurement of sustained
throughput -- nothing here has run for an hour, and saying "N cases/hour" from a handful of cases
would be exactly the kind of invented number this project forbids. :attr:`Metrics.caveats` carries
that sentence into every report, and the sample size travels with the number.

An absent number is reported as absent
--------------------------------------
Every field is ``None`` when there is nothing to compute it from, never 0. A zero latency and "we
have never detected anything" are different facts, and the second one is the interesting one.
"""

from __future__ import annotations

import sqlite3
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Sequence


def _parse(value: str | None) -> datetime | None:
    """A stored UTC timestamp, or None. Tolerant of the trailing Z and of missing microseconds."""
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _seconds(start: str | None, end: str | None) -> float | None:
    a, b = _parse(start), _parse(end)
    if a is None or b is None:
        return None
    return (b - a).total_seconds()


@dataclass(frozen=True)
class Spread:
    """A set of latencies, summarised. ``n`` travels with it so a mean of two is never read as a
    mean of two hundred."""

    n: int
    mean: float | None
    median: float | None
    p95: float | None
    worst: float | None
    #: Measurements discarded for being negative — a clock moved, or a row was back-dated. Counted
    #: rather than clamped to 0, because a negative latency means the data is wrong and that is
    #: worth seeing.
    impossible: int = 0

    @classmethod
    def of(cls, values: Sequence[float]) -> "Spread":
        usable = [v for v in values if v >= 0]
        impossible = len(values) - len(usable)
        if not usable:
            return cls(n=0, mean=None, median=None, p95=None, worst=None, impossible=impossible)
        ordered = sorted(usable)
        index = max(0, min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1)))))
        return cls(
            n=len(usable),
            mean=statistics.fmean(usable),
            median=statistics.median(usable),
            p95=ordered[index],
            worst=ordered[-1],
            impossible=impossible,
        )

    def render(self, unit: str = "s") -> str:
        if self.n == 0:
            return "no measurements" + (
                f" ({self.impossible} impossible, discarded)" if self.impossible else ""
            )
        out = (
            f"n={self.n} · mean {self.mean:.2f}{unit} · median {self.median:.2f}{unit} · "
            f"p95 {self.p95:.2f}{unit} · worst {self.worst:.2f}{unit}"
        )
        if self.impossible:
            out += f" · {self.impossible} impossible, discarded"
        return out


@dataclass(frozen=True)
class Volume:
    """I14: *"An access line and its audit entry for the same request are joined on one request ID
    and counted as **one request** in metrics."*

    Reported because §24 P0 lists it as a build item and nothing surfaced it: the join existed in
    a count tool and nowhere an operator would see it. 7381 events is 3688 requests, and a report
    that said "7381" would be double-counting every single one.

    `one_sided` is the operationally interesting number. A request seen by nginx but not by Coraza
    (or the reverse) means a source is lagging or a line failed to parse — a **coverage gap**, and
    §10 is explicit that a gap is reported as a gap and never as "0 incidents".
    """

    events: int
    requests: int
    synthetic: int
    per_dataset: dict[str, int]
    #: Request ids present in one log but not the other, with the count per side.
    one_sided: dict[str, int]

    @property
    def joined(self) -> int:
        return self.requests - sum(self.one_sided.values())

    def render(self) -> list[str]:
        lines = [
            f"  events stored             : {self.events}",
            f"  requests (I14 join)       : {self.requests}"
            + ("" if self.requests == 0 else
               f"  — the {self.events} events above are {self.requests} requests: an access line "
               "and its audit entry are one request, not two"),
        ]
        if self.synthetic:
            lines.append(
                f"  synthetic (canary)        : {self.synthetic}, excluded from requests — a "
                "heartbeat is not traffic"
            )
        for dataset, count in sorted(self.per_dataset.items()):
            lines.append(f"      {dataset:20} {count}")
        if self.one_sided:
            for side, count in sorted(self.one_sided.items()):
                lines.append(
                    f"  COVERAGE GAP              : {count} request(s) seen only in {side}. "
                    "A gap, not an absence of attacks."
                )
        elif self.requests:
            lines.append(
                f"  both sides present        : {self.joined}/{self.requests} — no coverage gap"
            )
        return lines


@dataclass(frozen=True)
class Queue:
    """§24 P2's gate asks for the **unsure rate** and the **queue load** reported beside
    cases/hour. Only cases/hour existed.

    `unsure_rate` is the share of verdicts that came back `needs_human` -- the agent saying it
    could not settle the case. It is the number that tells you whether triage is useful, as
    distinct from whether it is safe: a pipeline that answers `needs_human` to everything never
    wrongly dismisses anything and never saves anyone any work. The Judge's documented refusal to
    escalate means this is expected to read 100%, and reporting it is how that stays visible
    instead of being buried in a verdict count.
    """

    verdicts: int
    needs_human: int
    dismissed: int
    escalated: int
    waiting_for_a_person: int
    oldest_waiting_hours: int | None
    #: Cases the agent has not reached a verdict on. Work queued for the AGENT, which is not the
    #: same as work queued for a person.
    agent_backlog: int

    @property
    def unsure_rate(self) -> float | None:
        """None, not 0.0, when nothing has been triaged: "never unsure" and "never asked" differ."""
        if not self.verdicts:
            return None
        return self.needs_human / self.verdicts

    def render(self) -> list[str]:
        lines = []
        if self.unsure_rate is None:
            lines.append("  unsure rate               : no verdicts yet — not 0%, just unasked")
        else:
            lines.append(
                f"  unsure rate               : {self.unsure_rate:.0%} "
                f"({self.needs_human} of {self.verdicts} verdicts were needs_human)"
            )
            lines.append(
                f"      escalated {self.escalated} · dismissed {self.dismissed}. A pipeline that "
                "answers needs_human to everything is SAFE and not yet USEFUL."
            )
        oldest = (
            f", oldest {self.oldest_waiting_hours}h"
            if self.oldest_waiting_hours is not None
            else ""
        )
        lines.append(
            f"  queue load                : {self.waiting_for_a_person} case(s) waiting for a "
            f"person{oldest} · {self.agent_backlog} waiting for the agent"
        )
        return lines


@dataclass
class Metrics:
    """§22's three, plus I14's request count, with what each is measured over."""

    time_to_detect_total: Spread
    time_to_detect_detector: Spread
    time_to_triage_waiting: Spread
    time_to_triage_working: Spread
    cases_per_hour: float | None
    volume: Volume | None = None
    queue: Queue | None = None
    caveats: list[str] = field(default_factory=list)

    def render(self) -> str:
        lines = [
            "§22 reported metrics (reported, NOT gated)",
            "",
        ]
        if self.volume is not None:
            lines.extend(self.volume.render())
            lines.append("")
        lines += [
            f"  time-to-detect, total     : {self.time_to_detect_total.render()}",
            "      request -> alert. What an operator experiences; includes the tailing cadence.",
            f"  time-to-detect, detector  : {self.time_to_detect_detector.render()}",
            "      ingest -> alert. The agent's own share, and the only half detection can move.",
            f"  time-to-triage, waiting   : {self.time_to_triage_waiting.render()}",
            "      case opened -> triage started. How long it SAT; an operations number.",
            f"  time-to-triage, working   : {self.time_to_triage_working.render()}",
            "      triage started -> verdict. The agent's own speed, and the only input to "
            "cases/hour.",
        ]
        if self.cases_per_hour is None:
            lines.append("  cases/hour                : no measurement")
        else:
            lines.append(
                f"  cases/hour                : {self.cases_per_hour:.1f} "
                f"(from n={self.time_to_triage_working.n} working times, NOT queue waits)"
            )
        if self.queue is not None:
            lines.append("")
            lines.extend(self.queue.render())
        if self.caveats:
            lines.extend(["", "  Read with these:"])
            lines.extend(f"    - {c}" for c in self.caveats)
        return "\n".join(lines)

    def as_dict(self) -> dict:
        def spread(s: Spread) -> dict:
            return {
                "n": s.n, "mean_s": s.mean, "median_s": s.median, "p95_s": s.p95,
                "worst_s": s.worst, "impossible_discarded": s.impossible,
            }

        return {
            "volume": (
                None
                if self.volume is None
                else {
                    "events": self.volume.events,
                    "requests_i14_join": self.volume.requests,
                    "synthetic_excluded": self.volume.synthetic,
                    "per_dataset": dict(self.volume.per_dataset),
                    "one_sided_coverage_gap": dict(self.volume.one_sided),
                }
            ),
            "time_to_detect_total": spread(self.time_to_detect_total),
            "time_to_detect_detector": spread(self.time_to_detect_detector),
            "time_to_triage_waiting": spread(self.time_to_triage_waiting),
            "time_to_triage_working": spread(self.time_to_triage_working),
            "cases_per_hour": self.cases_per_hour,
            "queue": (
                None
                if self.queue is None
                else {
                    "verdicts": self.queue.verdicts,
                    "needs_human": self.queue.needs_human,
                    "escalated": self.queue.escalated,
                    "dismissed": self.queue.dismissed,
                    "unsure_rate": self.queue.unsure_rate,
                    "waiting_for_a_person": self.queue.waiting_for_a_person,
                    "oldest_waiting_hours": self.queue.oldest_waiting_hours,
                    "agent_backlog": self.queue.agent_backlog,
                }
            ),
            "caveats": list(self.caveats),
        }


def _detection_runs(conn: sqlite3.Connection) -> int:
    """How many distinct detection runs the alert latencies come from.

    `n=393` on the lab is not 393 independent measurements: detection runs in batches, every alert
    in a run shares one `detected_at`, and the real figure is **3**. Reporting n=393 with a p95
    would dress three numbers up as four hundred, so the caveat states both.
    """
    try:
        return int(conn.execute("SELECT count(DISTINCT run_id) FROM alerts").fetchone()[0])
    except sqlite3.Error:
        return 0


def _detect_latencies(conn: sqlite3.Connection) -> tuple[list[float], list[float]]:
    """(total, detector) seconds, one pair per alert that can be tied to its event."""
    try:
        rows = conn.execute(
            "SELECT a.detected_at AS detected_at, e.timestamp AS happened, "
            "       e.ingest_time AS ingested "
            "FROM alerts a JOIN events e ON e.id = a.event_id"
        ).fetchall()
    except sqlite3.Error:
        return [], []

    total, detector = [], []
    for row in rows:
        full = _seconds(row["happened"], row["detected_at"])
        own = _seconds(row["ingested"], row["detected_at"])
        if full is not None:
            total.append(full)
        if own is not None:
            detector.append(own)
    return total, detector


def _triage_latencies(
    conn: sqlite3.Connection,
) -> tuple[list[float], list[float], int]:
    """(waiting seconds, working seconds, verdicts that could not be tied to a case).

    **Two numbers, for the same reason time-to-detect is two.** A single "time-to-triage" measured
    from when the case was OPENED is queue waiting time, not the work, and it reads as a
    performance figure. Measured exactly that way on the real lab: mean 51296s and **0.1
    cases/hour**, because three cases had sat in the queue for fourteen hours while nothing
    triaged them. The triage itself took 52 seconds.

    - **waiting** = case opened -> triage started. An operations number: how long a case sat.
    - **working** = triage started -> verdict. The agent's own speed, and the only input to
      cases/hour.

    A verdict with no `case_id` is counted, not dropped: until that column was populated every
    verdict was in that state, and quietly returning "no measurements" would have read as "triage
    has never run".
    """
    try:
        rows = conn.execute(
            "SELECT l.case_id AS case_id, l.at AS at, l.action AS action, "
            "       c.opened_at AS opened_at "
            "FROM ledger l LEFT JOIN cases c ON CAST(c.case_id AS TEXT) = l.case_id "
            "WHERE l.action IN ('verdict', 'triage_started') ORDER BY l.seq"
        ).fetchall()
    except sqlite3.Error:
        return [], [], 0

    started: dict[str, str] = {}
    waiting: list[float] = []
    working: list[float] = []
    untied = 0

    for row in rows:
        case_id = row["case_id"]
        if case_id is None:
            if row["action"] == "verdict":
                untied += 1
            continue
        if row["action"] == "triage_started":
            started[case_id] = row["at"]
            if row["opened_at"] is not None:
                value = _seconds(row["opened_at"], row["at"])
                if value is not None:
                    waiting.append(value)
            continue

        # A verdict. Prefer the recorded start; fall back to nothing rather than to `opened_at`,
        # because that fallback is exactly the conflation this split exists to end.
        begin = started.pop(case_id, None)
        if begin is None:
            untied += 1
            continue
        value = _seconds(begin, row["at"])
        if value is None:
            untied += 1
            continue
        working.append(value)

    return waiting, working, untied


#: Datasets that are the agent's own heartbeat, not visitor traffic. A canary counted as a request
#: would inflate every volume figure with the agent's own pulse.
SYNTHETIC_DATASETS = ("soc.canary",)

#: The two sides of one request (§8). A request id in one but not the other is a coverage gap.
JOINED_DATASETS = ("nginx.access", "coraza.audit")


def _volume(conn: sqlite3.Connection) -> Volume | None:
    try:
        per_dataset = {
            row["dataset"]: int(row["n"])
            for row in conn.execute(
                "SELECT dataset, count(*) AS n FROM events GROUP BY dataset"
            ).fetchall()
        }
        events = sum(per_dataset.values())
        synthetic = sum(per_dataset.get(d, 0) for d in SYNTHETIC_DATASETS)
        placeholders = ",".join("?" for _ in SYNTHETIC_DATASETS)
        requests = conn.execute(
            "SELECT count(DISTINCT request_id) FROM events "
            f"WHERE request_id IS NOT NULL AND dataset NOT IN ({placeholders})",
            SYNTHETIC_DATASETS,
        ).fetchone()[0]

        one_sided: dict[str, int] = {}
        left, right = JOINED_DATASETS
        for side, other in ((left, right), (right, left)):
            missing = conn.execute(
                "SELECT count(*) FROM ("
                "  SELECT request_id FROM events WHERE dataset = ? AND request_id IS NOT NULL"
                "  EXCEPT"
                "  SELECT request_id FROM events WHERE dataset = ?"
                ")",
                (side, other),
            ).fetchone()[0]
            if missing:
                one_sided[side] = int(missing)
    except sqlite3.Error:
        return None

    return Volume(
        events=events,
        requests=int(requests),
        synthetic=synthetic,
        per_dataset=per_dataset,
        one_sided=one_sided,
    )


def _queue(conn: sqlite3.Connection) -> Queue | None:
    """§24 P2's unsure rate and queue load, read from the ledger and the cases."""
    try:
        verdicts = conn.execute(
            "SELECT result FROM ledger WHERE action = 'verdict'"
        ).fetchall()
    except sqlite3.Error:
        return None

    counted = {"needs_human": 0, "dismiss": 0, "escalate": 0, "one_more_round": 0}
    for row in verdicts:
        # The ledger's verdict entry reads "<verdict>: <reason>".
        head = str(row["result"] or "").split(":", 1)[0].strip()
        if head in counted:
            counted[head] += 1
    total = sum(counted.values())

    waiting = _count_or_zero(
        conn, "SELECT count(*) FROM cases WHERE status IN ('new', 'needs_human', 'triaging')"
    )
    backlog = _count_or_zero(conn, "SELECT count(*) FROM cases WHERE status = 'new'")

    oldest = None
    try:
        row = conn.execute(
            "SELECT min(opened_at) AS o FROM cases "
            "WHERE status IN ('new', 'needs_human', 'triaging')"
        ).fetchone()
        if row and row["o"]:
            now = datetime.now(timezone.utc)
            opened = _parse(str(row["o"]))
            if opened is not None:
                oldest = max(0, int((now - opened).total_seconds() // 3600))
    except sqlite3.Error:
        oldest = None

    return Queue(
        verdicts=total,
        needs_human=counted["needs_human"],
        dismissed=counted["dismiss"],
        escalated=counted["escalate"],
        waiting_for_a_person=waiting,
        oldest_waiting_hours=oldest,
        agent_backlog=backlog,
    )


def _count_or_zero(conn: sqlite3.Connection, sql: str) -> int:
    try:
        return int(conn.execute(sql).fetchone()[0] or 0)
    except sqlite3.Error:
        return 0


def collect(conn: sqlite3.Connection, *, extra_caveats: Iterable[str] = ()) -> Metrics:
    """Read the three metrics out of the store. Never raises on a missing table: a metric that
    cannot be computed is reported as absent, which is not the same as zero."""
    total, detector = _detect_latencies(conn)
    waiting, working, untied = _triage_latencies(conn)
    volume = _volume(conn)
    queue = _queue(conn)

    waiting_spread = Spread.of(waiting)
    working_spread = Spread.of(working)
    # From the WORKING time only. Derived from the queue wait it came out as 0.1 cases/hour on a
    # lab whose triage takes under a minute.
    cases_per_hour = (
        3600.0 / working_spread.mean
        if working_spread.mean and working_spread.mean > 0
        else None
    )

    caveats = [
        "Reported, not gated (§22). No bar is set here; a bar is Boleka's to set, and once set a "
        "missed one is investigated before it is ever lowered.",
    ]
    if cases_per_hour is not None:
        caveats.append(
            f"cases/hour is EXTRAPOLATED from {working_spread.n} triage(s) at "
            f"{working_spread.mean:.1f}s of WORK each, not observed over an hour. It says how "
            "fast triage ran, not how much it can sustain."
        )
    if waiting_spread.mean and working_spread.mean and waiting_spread.mean > working_spread.mean:
        caveats.append(
            f"Cases waited {waiting_spread.mean / 60:.0f} minutes on average before triage "
            f"started, against {working_spread.mean:.0f}s of actual work. The waiting is the "
            "queue, not the agent -- nothing is triaging automatically yet."
        )
    if untied:
        caveats.append(
            f"{untied} verdict(s) carry no case id and are excluded from time-to-triage. Every "
            "verdict was in that state until the ledger's case_id column was populated."
        )
    runs = _detection_runs(conn)
    if detector and runs and runs < len(detector):
        caveats.append(
            f"The {len(detector)} detect latencies come from only {runs} detection run(s) -- "
            "detection runs in batches and every alert in a run shares one timestamp. So the "
            f"spread above describes {runs} measurements, not {len(detector)}, and its p95 is not "
            "a percentile of anything that size."
        )
    if total and detector:
        gap = statistics.fmean(total) - statistics.fmean(detector)
        caveats.append(
            f"On average {gap:.1f}s of time-to-detect is the gap between the request happening "
            "and the agent reading the line. That is the tailing cadence, not detection."
        )
    if not total:
        caveats.append(
            "No alert could be tied to its event, so time-to-detect has no measurement at all. "
            "That is an absence of data, not a latency of zero."
        )
    caveats.extend(extra_caveats)

    if queue is not None and queue.unsure_rate == 1.0 and queue.verdicts:
        caveats.append(
            f"EVERY one of the {queue.verdicts} verdicts was `needs_human`. Triage is safe and "
            "not yet useful: it has never wrongly dismissed anything, and it has never saved "
            "anyone any work either. Diagnosed in P2-INJECTION-RESULT.md -- the Judge states the "
            "escalate condition and then picks needs_human."
        )
    if volume is not None and volume.one_sided:
        caveats.append(
            "Some requests appear in only one of the two logs. That is a coverage gap in the "
            "data, and §10 is explicit that a gap is reported as a gap, never as '0 incidents'."
        )

    return Metrics(
        volume=volume,
        queue=queue,
        time_to_detect_total=Spread.of(total),
        time_to_detect_detector=Spread.of(detector),
        time_to_triage_waiting=waiting_spread,
        time_to_triage_working=working_spread,
        cases_per_hour=cases_per_hour,
        caveats=caveats,
    )
