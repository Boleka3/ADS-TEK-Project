"""Purple-team scoring by request id (BUILD-SPEC §24 P3, §19, B8).

§24 P3 asks for a **decision**: "decide between a small recording proxy and a stripped step
header; fallback endpoint + time window (B8)". Here it is, with the reasoning, because the choice
determines what the ≥ 80% gate actually measures.

The decision: a **recording proxy**, with the time-window fallback kept
-----------------------------------------------------------------------
**Not a step header.** It would mean the pentest capability adding a header like
``X-Pentest-Step: 7`` to its requests, and that fails on three counts:

1. It needs a change to the pentest code, which is untouchable until Combine (CLAUDE.md). The one
   P3 task that depends on editing it would be the one task that cannot be done.
2. The header travels **in the request**, so it lands in the SOC's own logs. §8 is explicit that
   the benign generator's label goes in the *response* precisely so the SOC never ingests it — a
   step header would hand the SOC the answer key it is being tested against. "Stripped" is meant
   to solve that, but then the strip becomes a thing that can fail silently, and a scoring run
   whose labels leaked is worse than no scoring run.
3. Many of the pentest tools are invoked as separate processes with their own
   HTTP clients. Getting a custom header onto every request they send means configuring each one,
   and any tool that ignored it would produce unlabelled steps that score as misses.

**A recording proxy** sits between the pentest tools and the WAF, sees each request, and writes
``(step, request_id)`` to an answer file — the same shape ``staging/attack.sh`` already uses. It
needs no change to the pentest code, the label never enters the SOC's logs, and a tool that
ignores everything still goes through the proxy because the proxy is its target.

**What the proxy costs, stated plainly:** it is another moving part on the attack path, and if it
drops a request the step is unlabelled. That is why the fallback below is kept rather than
replaced — and why :func:`score` reports unlabelled steps separately instead of counting them as
misses, the same distinction `measure_p1.py` needed.

**The fallback (B8): endpoint + time window**, used only for a step the proxy did not label. It
matches a step to the earliest request in the window with the same method and path, and records a
**confidence** with every match, because a fallback match is a guess with a good reason and must
never be read as an exact one.

This module does the scoring. The proxy itself is not written here: it belongs with the
purple-team run, which needs Boleka's go-ahead, because running the pentest capability opens the
store CLAUDE.md says never to point anything at.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

#: B8's fallback window. Wide enough to survive a slow tool, narrow enough that two different
#: steps against the same endpoint do not collide inside it.
FALLBACK_WINDOW_SECONDS = 20

#: §22's P3 bar.
DETECTION_BAR = 0.80

#: How a step's request id was established. Printed with every score.
MATCH_EXACT = "exact"
"""The proxy recorded the request id. No inference."""
MATCH_FALLBACK = "fallback"
"""Matched on endpoint + time window (B8). A reasoned guess, never an exact match."""
MATCH_NONE = "unlabelled"
"""Neither worked. NOT a miss -- see `score`."""


@dataclass(frozen=True)
class AttackStep:
    """One step of a purple-team run, as the proxy or the tool log recorded it."""

    step: int
    tool: str
    technique: str
    method: str
    path: str
    at: str
    #: Set when the proxy saw the request. Absent means the fallback has to try.
    request_id: str | None = None


@dataclass
class ScoredStep:
    step: AttackStep
    request_id: str | None
    match: str
    detected: bool
    detected_by: tuple[str, ...] = ()
    #: 1.0 for an exact match; lower for a fallback, by how ambiguous the window was.
    confidence: float = 1.0
    note: str = ""

    @property
    def scorable(self) -> bool:
        return self.match != MATCH_NONE


@dataclass
class PurpleScore:
    steps: list[ScoredStep] = field(default_factory=list)
    #: Alerts raised on the benign generator during the run. §19: these are false positives.
    generator_false_positives: list[str] = field(default_factory=list)
    #: §19: SOC detections are reported SEPARATELY from WAF blocks.
    waf_blocked: list[str] = field(default_factory=list)

    @property
    def scorable(self) -> list[ScoredStep]:
        return [s for s in self.steps if s.scorable]

    @property
    def unlabelled(self) -> list[ScoredStep]:
        return [s for s in self.steps if not s.scorable]

    @property
    def detected(self) -> list[ScoredStep]:
        return [s for s in self.scorable if s.detected]

    @property
    def missed(self) -> list[ScoredStep]:
        return [s for s in self.scorable if not s.detected]

    @property
    def rate(self) -> float:
        return len(self.detected) / len(self.scorable) if self.scorable else 0.0

    @property
    def meets_bar(self) -> bool:
        return bool(self.scorable) and self.rate >= DETECTION_BAR

    @property
    def exact_matches(self) -> int:
        return sum(1 for s in self.scorable if s.match == MATCH_EXACT)

    def render(self) -> str:
        lines = [
            "Purple-team scoring by request id (§22 P3, B8)",
            "",
            f"  steps run           : {len(self.steps)}",
            f"  scorable            : {len(self.scorable)} "
            f"({self.exact_matches} exact, {len(self.scorable) - self.exact_matches} fallback)",
        ]
        if self.unlabelled:
            lines.append(
                f"  UNLABELLED          : {len(self.unlabelled)} — neither the proxy nor the "
                "fallback could identify the request. Excluded, NOT counted as misses"
            )
        lines += [
            f"  detected            : {len(self.detected)}",
            f"  missed              : {len(self.missed)}",
            f"  detection rate      : {self.rate:.1%}   (bar: >= {DETECTION_BAR:.0%})",
            f"  -> {'MEETS' if self.meets_bar else 'BELOW'} §22's P3 bar",
            "",
        ]
        if self.missed:
            lines.append("  MISSES, named (every one becomes a gap, then a tested rule):")
            for s in self.missed:
                lines.append(
                    f"    step {s.step.step:>3} {s.step.tool:10} {s.step.technique:22} "
                    f"{s.step.method} {s.step.path}"
                )
            lines.append("")
        if self.generator_false_positives:
            lines.append(
                f"  FALSE POSITIVES     : {len(self.generator_false_positives)} alert(s) on the "
                "benign generator during this run (§19: these are false positives)"
            )
        else:
            lines.append("  false positives     : none on the benign generator during this run")
        lines.append(
            f"  WAF blocks          : {len(self.waf_blocked)} "
            "(reported separately from SOC detections, §19)"
        )
        return "\n".join(lines)


def _parse(ts: str) -> datetime:
    text = ts[:26].replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"cannot parse timestamp {ts!r}")


def load_steps(path: Path) -> list[AttackStep]:
    """Read the proxy's answer file: one JSON object per step."""
    steps: list[AttackStep] = []
    if not path.is_file():
        return steps
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        steps.append(
            AttackStep(
                step=int(row.get("step", len(steps) + 1)),
                tool=str(row.get("tool", "unknown")),
                technique=str(row.get("technique", "unknown")),
                method=str(row.get("method", "GET")),
                path=str(row.get("path", "/")),
                at=str(row.get("at", "")),
                request_id=row.get("request_id") or None,
            )
        )
    return steps


def _fallback_match(
    conn: sqlite3.Connection, step: AttackStep, *, window: int
) -> tuple[str | None, float, str]:
    """B8's fallback: the same endpoint inside a time window, with a recorded confidence.

    The confidence falls as the window gets more crowded: one candidate is a confident match, five
    candidates is a one-in-five guess. A fallback match is never reported as exact.
    """
    if not step.at:
        return None, 0.0, "the step carries no timestamp, so the window cannot be computed"
    try:
        moment = _parse(step.at)
    except ValueError:
        return None, 0.0, f"unparseable step timestamp {step.at!r}"

    low = (moment - timedelta(seconds=window)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    high = (moment + timedelta(seconds=window)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    rows = conn.execute(
        """
        SELECT request_id, timestamp FROM events
        WHERE dataset = 'nginx.access' AND method = ? AND url_path = ?
          AND timestamp BETWEEN ? AND ? AND request_id IS NOT NULL
        ORDER BY timestamp
        """,
        (step.method, step.path, low, high),
    ).fetchall()

    candidates = [r["request_id"] for r in rows]
    if not candidates:
        return None, 0.0, (
            f"no {step.method} {step.path} in the ±{window}s window; the step may never have "
            "reached the WAF"
        )
    confidence = 1.0 / len(candidates)
    note = (
        f"matched on endpoint + time window: {len(candidates)} candidate(s) in ±{window}s, "
        f"so confidence {confidence:.2f}. This is a reasoned guess, not an exact match"
    )
    return candidates[0], confidence, note


def score(
    conn: sqlite3.Connection,
    steps: Sequence[AttackStep],
    *,
    window: int = FALLBACK_WINDOW_SECONDS,
    benign_request_ids: Iterable[str] = (),
) -> PurpleScore:
    """Score a purple-team run by request id.

    `benign_request_ids` comes from the generator's answer file. §19: an alert on generator traffic
    is a **false positive**, and it is counted separately rather than folded into the detection
    rate, because the two numbers answer different questions.
    """
    alerting = {
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT request_id FROM alerts WHERE request_id IS NOT NULL"
        )
    }
    blocked = {
        row[0]
        for row in conn.execute(
            # In DetectionOnly nothing is blocked, so this is 0 on a normal run. It becomes
            # meaningful on the one `blocking`-profile run (decision 1).
            "SELECT DISTINCT request_id FROM events WHERE status_code = 403 "
            "AND dataset = 'nginx.access'"
        )
    }

    result = PurpleScore()
    for step in steps:
        if step.request_id:
            request_id, match, confidence, note = step.request_id, MATCH_EXACT, 1.0, ""
        else:
            request_id, confidence, note = _fallback_match(conn, step, window=window)
            match = MATCH_FALLBACK if request_id else MATCH_NONE

        detected_by: tuple[str, ...] = ()
        if request_id:
            detected_by = tuple(
                row[0]
                for row in conn.execute(
                    "SELECT DISTINCT rule_title FROM alerts WHERE request_id = ?", (request_id,)
                )
            )

        result.steps.append(
            ScoredStep(
                step=step,
                request_id=request_id,
                match=match,
                detected=bool(request_id and request_id in alerting),
                detected_by=detected_by,
                confidence=confidence,
                note=note,
            )
        )

    benign = {b for b in benign_request_ids if b}
    result.generator_false_positives = sorted(benign & alerting)
    result.waf_blocked = sorted(blocked)
    return result


def gaps_from_misses(result: PurpleScore) -> list[dict[str, Any]]:
    """Every miss becomes a named gap (§22 P3: "every miss → a gap → a tested rule").

    Deliberately not a draft rule: turning a missed payload straight into a rule that matches that
    payload is how a rule set comes to score 100% on the run it was written from and nothing else.
    A gap names the technique and the endpoint, and a human writes the rule — with the
    must-match / must-not-match cases `rules/tests/` requires.
    """
    gaps: list[dict[str, Any]] = []
    for scored in result.missed:
        gaps.append(
            {
                "technique": scored.step.technique,
                "endpoint": f"{scored.step.method} {scored.step.path}",
                "tool": scored.step.tool,
                "step": scored.step.step,
                "request_id": scored.request_id,
                "match": scored.match,
                "confidence": scored.confidence,
                "why_it_matters": (
                    f"a {scored.step.technique} against {scored.step.path} went undetected, so "
                    "the rule set has no coverage for it on that endpoint"
                ),
                "next": (
                    "write a rule for the TECHNIQUE, not for this payload, with a must-match and "
                    "a must-not-match case; then score it on the NEXT run (§22 P3)"
                ),
            }
        )
    return gaps
