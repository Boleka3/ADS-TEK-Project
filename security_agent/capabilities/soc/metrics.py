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


@dataclass
class Metrics:
    """§22's three, with what each is measured over."""

    time_to_detect_total: Spread
    time_to_detect_detector: Spread
    time_to_triage: Spread
    cases_per_hour: float | None
    caveats: list[str] = field(default_factory=list)

    def render(self) -> str:
        lines = [
            "§22 reported metrics (reported, NOT gated)",
            "",
            f"  time-to-detect, total     : {self.time_to_detect_total.render()}",
            "      request -> alert. What an operator experiences; includes the tailing cadence.",
            f"  time-to-detect, detector  : {self.time_to_detect_detector.render()}",
            "      ingest -> alert. The agent's own share, and the only half detection can move.",
            f"  time-to-triage            : {self.time_to_triage.render()}",
            "      case opened -> verdict in the ledger.",
        ]
        if self.cases_per_hour is None:
            lines.append("  cases/hour                : no measurement")
        else:
            lines.append(
                f"  cases/hour                : {self.cases_per_hour:.1f} "
                f"(from n={self.time_to_triage.n})"
            )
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
            "time_to_detect_total": spread(self.time_to_detect_total),
            "time_to_detect_detector": spread(self.time_to_detect_detector),
            "time_to_triage": spread(self.time_to_triage),
            "cases_per_hour": self.cases_per_hour,
            "caveats": list(self.caveats),
        }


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


def _triage_latencies(conn: sqlite3.Connection) -> tuple[list[float], int]:
    """(seconds per case, verdicts that could not be tied to a case).

    A verdict with no `case_id` is counted, not dropped silently: until the column was populated
    every verdict was in that state, and a metric that quietly returned "no measurements" would
    have looked like "triage has never run".
    """
    try:
        rows = conn.execute(
            "SELECT l.case_id AS case_id, l.at AS at, c.opened_at AS opened_at "
            "FROM ledger l LEFT JOIN cases c ON CAST(c.case_id AS TEXT) = l.case_id "
            "WHERE l.action = 'verdict'"
        ).fetchall()
    except sqlite3.Error:
        return [], 0

    seconds, untied = [], 0
    for row in rows:
        if row["case_id"] is None or row["opened_at"] is None:
            untied += 1
            continue
        value = _seconds(row["opened_at"], row["at"])
        if value is None:
            untied += 1
            continue
        seconds.append(value)
    return seconds, untied


def collect(conn: sqlite3.Connection, *, extra_caveats: Iterable[str] = ()) -> Metrics:
    """Read the three metrics out of the store. Never raises on a missing table: a metric that
    cannot be computed is reported as absent, which is not the same as zero."""
    total, detector = _detect_latencies(conn)
    triage, untied = _triage_latencies(conn)

    triage_spread = Spread.of(triage)
    cases_per_hour = (
        3600.0 / triage_spread.mean
        if triage_spread.mean and triage_spread.mean > 0
        else None
    )

    caveats = [
        "Reported, not gated (§22). No bar is set here; a bar is Boleka's to set, and once set a "
        "missed one is investigated before it is ever lowered.",
    ]
    if cases_per_hour is not None:
        caveats.append(
            f"cases/hour is EXTRAPOLATED from {triage_spread.n} triage(s) at "
            f"{triage_spread.mean:.1f}s each, not observed over an hour. It says how fast triage "
            "ran, not how much it can sustain."
        )
    if untied:
        caveats.append(
            f"{untied} verdict(s) carry no case id and are excluded from time-to-triage. Every "
            "verdict was in that state until the ledger's case_id column was populated."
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

    return Metrics(
        time_to_detect_total=Spread.of(total),
        time_to_detect_detector=Spread.of(detector),
        time_to_triage=triage_spread,
        cases_per_hour=cases_per_hour,
        caveats=caveats,
    )
