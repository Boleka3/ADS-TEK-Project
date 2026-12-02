"""Purple-team scoring by request id (BUILD-SPEC §24 P3, §22, B8)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.detection.engine import SCHEMA as DETECTION_SCHEMA
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.hunting.purple_scoring import (
    DETECTION_BAR,
    FALLBACK_WINDOW_SECONDS,
    MATCH_EXACT,
    MATCH_FALLBACK,
    MATCH_NONE,
    AttackStep,
    gaps_from_misses,
    load_steps,
    score,
)
from security_agent.core import store

pytestmark = pytest.mark.unit

_n = [30000]


def _lab():
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DETECTION_SCHEMA, name="soc_detection", version=1)
    return conn


def _event(conn, *, rid: str, at: str, method: str = "GET", path: str = "/search",
           ip: str = "172.18.0.1") -> int:
    _n[0] += 1
    raw = json.dumps({"r": rid})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": at,
                "event.original_time": at,
                "event.dataset": "nginx.access",
                "http.request.id": rid,
                "source.ip": ip,
                "http.request.method": method,
                "url.path": path,
                "http.response.status_code": 200,
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{_n[0]}".encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": _n[0],
                "ingest.time": at,
            }
        )
    )
    return conn.execute("SELECT id FROM events WHERE request_id = ?", (rid,)).fetchone()["id"]


def _alert(conn, event_id: int, rid: str, *, title: str = "SQL injection strings in the URI",
           ip: str = "172.18.0.1") -> None:
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, detected_at, run_id) "
        "VALUES (?, ?, ?, 'r', ?, 'v1', 'x', 'High', 'sigma', '2026-12-02T12:00:00.000000Z', 1)",
        (event_id, rid, ip, title),
    )


def _step(n: int, *, rid: str | None, at: str, path: str = "/search",
          technique: str = "sqli") -> AttackStep:
    return AttackStep(step=n, tool="sqlmap", technique=technique, method="GET", path=path,
                      at=at, request_id=rid)


# --- an exact match is an exact match ------------------------------------------------------------


def test_a_proxy_recorded_id_scores_exactly() -> None:
    conn = _lab()
    event_id = _event(conn, rid="rid-1", at="2026-12-02T12:00:00.000000Z")
    _alert(conn, event_id, "rid-1")
    result = score(conn, [_step(1, rid="rid-1", at="2026-12-02T12:00:00.000000Z")])

    assert result.steps[0].match == MATCH_EXACT
    assert result.steps[0].confidence == 1.0
    assert result.steps[0].detected
    assert result.rate == 1.0
    assert result.meets_bar


def test_an_undetected_step_is_a_miss() -> None:
    conn = _lab()
    _event(conn, rid="rid-1", at="2026-12-02T12:00:00.000000Z")  # no alert
    result = score(conn, [_step(1, rid="rid-1", at="2026-12-02T12:00:00.000000Z")])
    assert not result.steps[0].detected
    assert result.rate == 0.0
    assert not result.meets_bar


# --- the B8 fallback, and its honesty about being a guess ---------------------------------------


def test_the_fallback_matches_on_endpoint_and_window() -> None:
    conn = _lab()
    event_id = _event(conn, rid="rid-1", at="2026-12-02T12:00:05.000000Z")
    _alert(conn, event_id, "rid-1")
    # The step has no id: the proxy missed it.
    result = score(conn, [_step(1, rid=None, at="2026-12-02T12:00:00.000000Z")])

    assert result.steps[0].match == MATCH_FALLBACK
    assert result.steps[0].request_id == "rid-1"
    assert result.steps[0].detected


def test_a_fallback_match_is_never_reported_as_exact() -> None:
    conn = _lab()
    event_id = _event(conn, rid="rid-1", at="2026-12-02T12:00:00.000000Z")
    _alert(conn, event_id, "rid-1")
    scored = score(conn, [_step(1, rid=None, at="2026-12-02T12:00:00.000000Z")]).steps[0]
    assert scored.match != MATCH_EXACT
    assert "reasoned guess, not an exact match" in scored.note


def test_confidence_falls_as_the_window_gets_crowded() -> None:
    """The reason the proxy wins. Measured on real data: a burst of 20 requests to the same
    endpoint in the window gave confidence 0.05 -- which is what a scanner produces."""
    conn = _lab()
    for i in range(5):
        event_id = _event(conn, rid=f"rid-{i}", at=f"2026-12-02T12:00:0{i}.000000Z")
        _alert(conn, event_id, f"rid-{i}")
    scored = score(conn, [_step(1, rid=None, at="2026-12-02T12:00:02.000000Z")]).steps[0]
    assert scored.match == MATCH_FALLBACK
    assert scored.confidence == pytest.approx(0.2), "one of five candidates"
    assert "5 candidate(s)" in scored.note


def test_a_step_outside_the_window_is_unlabelled_not_a_miss() -> None:
    """A step the scoring could not identify is excluded, NOT counted against detection. Counting
    it as a miss would understate the rate for a reason that has nothing to do with detection --
    the same distinction `measure_p1.py` needed."""
    conn = _lab()
    event_id = _event(conn, rid="rid-1", at="2026-12-02T13:00:00.000000Z")
    _alert(conn, event_id, "rid-1")
    result = score(conn, [_step(1, rid=None, at="2026-12-02T12:00:00.000000Z")])

    assert result.steps[0].match == MATCH_NONE
    assert result.unlabelled and not result.scorable
    assert result.missed == [], "an unlabelled step is not a miss"
    assert "UNLABELLED" in result.render()
    assert "NOT counted as misses" in result.render()


def test_a_step_on_a_different_endpoint_does_not_match() -> None:
    conn = _lab()
    event_id = _event(conn, rid="rid-1", at="2026-12-02T12:00:00.000000Z", path="/other")
    _alert(conn, event_id, "rid-1")
    result = score(conn, [_step(1, rid=None, at="2026-12-02T12:00:00.000000Z", path="/search")])
    assert result.steps[0].match == MATCH_NONE


def test_the_window_matches_the_constant() -> None:
    assert FALLBACK_WINDOW_SECONDS == 20
    assert DETECTION_BAR == 0.80


# --- §19's separations ---------------------------------------------------------------------------


def test_an_alert_on_generator_traffic_is_a_false_positive_not_a_detection() -> None:
    """§19: "alerts on generator traffic = false positives". It is counted separately, because
    the two numbers answer different questions."""
    conn = _lab()
    attack_event = _event(conn, rid="atk-1", at="2026-12-02T12:00:00.000000Z")
    _alert(conn, attack_event, "atk-1")
    benign_event = _event(conn, rid="ben-1", at="2026-12-02T12:00:01.000000Z",
                          path="/", ip="172.18.0.3")
    _alert(conn, benign_event, "ben-1", ip="172.18.0.3")

    result = score(
        conn,
        [_step(1, rid="atk-1", at="2026-12-02T12:00:00.000000Z")],
        benign_request_ids=["ben-1"],
    )
    assert result.rate == 1.0, "the benign alert must not count toward detection"
    assert result.generator_false_positives == ["ben-1"]
    assert "FALSE POSITIVES" in result.render()


def test_waf_blocks_are_reported_separately_from_soc_detections() -> None:
    """§19. A WAF block is not a SOC detection, and conflating them would flatter the SOC."""
    conn = _lab()
    event_id = _event(conn, rid="rid-1", at="2026-12-02T12:00:00.000000Z")
    _alert(conn, event_id, "rid-1")
    conn.execute("UPDATE events SET status_code = 403 WHERE request_id = 'rid-1'")

    result = score(conn, [_step(1, rid="rid-1", at="2026-12-02T12:00:00.000000Z")])
    assert result.waf_blocked == ["rid-1"]
    assert "reported separately from SOC detections" in result.render()


# --- misses become gaps, not rules ---------------------------------------------------------------


def test_a_miss_becomes_a_named_gap() -> None:
    conn = _lab()
    _event(conn, rid="rid-1", at="2026-12-02T12:00:00.000000Z")
    result = score(conn, [_step(1, rid="rid-1", at="2026-12-02T12:00:00.000000Z",
                                technique="ssti")])
    gaps = gaps_from_misses(result)
    assert len(gaps) == 1
    assert gaps[0]["technique"] == "ssti"
    assert gaps[0]["endpoint"] == "GET /search"


def test_a_gap_asks_for_a_rule_for_the_technique_not_for_the_payload() -> None:
    """Turning a missed payload straight into a rule that matches that payload is how a rule set
    comes to score 100% on the run it was written from and nothing else."""
    conn = _lab()
    _event(conn, rid="rid-1", at="2026-12-02T12:00:00.000000Z")
    result = score(conn, [_step(1, rid="rid-1", at="2026-12-02T12:00:00.000000Z")])
    gap = gaps_from_misses(result)[0]
    assert "for the TECHNIQUE, not for this payload" in gap["next"]
    assert "must-match and a must-not-match" in gap["next"]
    assert "NEXT run" in gap["next"]


def test_every_miss_is_named_in_the_report() -> None:
    """§22 P3: every miss is listed as a known gap. Never summarised away."""
    conn = _lab()
    for i in range(3):
        _event(conn, rid=f"rid-{i}", at=f"2026-12-02T12:00:0{i}.000000Z", path=f"/p{i}")
    steps = [_step(i, rid=f"rid-{i}", at=f"2026-12-02T12:00:0{i}.000000Z", path=f"/p{i}")
             for i in range(3)]
    text = score(conn, steps).render()
    assert text.count("step ") >= 3
    for i in range(3):
        assert f"/p{i}" in text


# --- the answer file ------------------------------------------------------------------------------


def test_steps_load_from_a_proxy_answer_file(tmp_path: Path) -> None:
    path = tmp_path / "steps.jsonl"
    path.write_text(
        json.dumps({"step": 1, "tool": "sqlmap", "technique": "sqli", "method": "GET",
                    "path": "/search", "at": "2026-12-02T12:00:00.000000Z",
                    "request_id": "rid-1"})
        + "\n"
        + json.dumps({"step": 2, "tool": "xsstrike", "technique": "xss", "method": "GET",
                      "path": "/search", "at": "2026-12-02T12:00:01.000000Z"})
        + "\n",
        encoding="utf-8",
    )
    steps = load_steps(path)
    assert len(steps) == 2
    assert steps[0].request_id == "rid-1"
    assert steps[1].request_id is None, "a step with no id must fall through to the B8 fallback"


def test_a_missing_answer_file_yields_no_steps(tmp_path: Path) -> None:
    assert load_steps(tmp_path / "nope.jsonl") == []
