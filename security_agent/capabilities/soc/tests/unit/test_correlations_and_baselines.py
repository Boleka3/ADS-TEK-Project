"""L2 correlations and L3 baselines (BUILD-SPEC §11)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.detection import baselines as B
from security_agent.capabilities.soc.detection import correlations as C
from security_agent.capabilities.soc.detection.engine import DetectionEngine
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.core import store
from security_agent.core.ledger import Ledger

pytestmark = pytest.mark.unit

PROJECT_ROOT = Path(__file__).resolve().parents[5]
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"

NOW = "2026-12-02T12:00:00.000000Z"


def _store():
    conn = store.connect(":memory:", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    return conn, events


_offset = [0]


def _add(
    events: EventStore,
    *,
    at: str = "2026-12-02T11:59:00.000000Z",
    dataset: str = "nginx.access",
    ip: str = "172.18.0.1",
    method: str = "GET",
    path: str = "/",
    query: str | None = None,
    status: int = 200,
    body: str | None = None,
    agent: str = "curl/8",
    request_id: str | None = None,
    crs_rules: list[str] | None = None,
) -> None:
    _offset[0] += 1
    rid = request_id or f"req-{_offset[0]}"
    raw = json.dumps({"p": path, "q": query, "b": body, "ua": agent})
    events.insert(
        Event.model_validate(
            {
                "@timestamp": at,
                "event.original_time": at,
                "event.dataset": dataset,
                "http.request.id": rid,
                "source.ip": ip,
                "destination.domain": "staging",
                "http.request.method": method,
                "url.path": path,
                "url.query": query,
                "http.response.status_code": status,
                "user_agent.original": agent,
                "http.request.body": body,
                "event.decoded": query,
                "crs.matched_rules": crs_rules or [],
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{_offset[0]}".encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": _offset[0],
                "ingest.time": at,
            }
        )
    )


# --- L2 brute force ----------------------------------------------------------------------------


def test_brute_force_fires_at_the_threshold_and_not_below() -> None:
    conn, events = _store()
    for i in range(C.BRUTE_FORCE_ATTEMPTS - 1):
        _add(
            events,
            method="POST",
            path="/rest/user/login",
            status=401,
            body=json.dumps({"email": "victim@x.op", "password": "***"}),
            request_id=f"bf-{i}",
        )
    assert C.brute_force(conn, now=NOW) == [], "one below the threshold must not fire"

    _add(
        events,
        method="POST",
        path="/rest/user/login",
        status=401,
        body=json.dumps({"email": "victim@x.op", "password": "***"}),
        request_id="bf-last",
    )
    found = C.brute_force(conn, now=NOW)
    assert len(found) == 1
    assert found[0].evidence["account"] == "victim@x.op"
    assert found[0].count == C.BRUTE_FORCE_ATTEMPTS


def test_brute_force_counts_requests_not_rows() -> None:
    """Every request produces TWO events, one per log. Counting rows would double every number and
    make a threshold of 8 fire at 4 real attempts."""
    conn, events = _store()
    for i in range(C.BRUTE_FORCE_ATTEMPTS - 1):
        for dataset in ("nginx.access", "coraza.audit"):
            _add(
                events,
                dataset=dataset,
                method="POST",
                path="/rest/user/login",
                status=401,
                body=json.dumps({"email": "victim@x.op", "password": "***"}),
                request_id=f"dup-{i}",
            )
    assert C.brute_force(conn, now=NOW) == [], (
        "14 rows for 7 requests must not reach a threshold of 8"
    )


def test_a_successful_login_is_not_brute_force() -> None:
    conn, events = _store()
    for i in range(C.BRUTE_FORCE_ATTEMPTS + 3):
        _add(
            events,
            method="POST",
            path="/rest/user/login",
            status=200,
            body=json.dumps({"email": "real@x.op", "password": "***"}),
            request_id=f"ok-{i}",
        )
    assert C.brute_force(conn, now=NOW) == []


# --- L2 credential stuffing --------------------------------------------------------------------


def test_credential_stuffing_counts_distinct_accounts() -> None:
    conn, events = _store()
    for i in range(C.CREDENTIAL_STUFFING_USERS):
        _add(
            events,
            method="POST",
            path="/rest/user/login",
            status=401,
            body=json.dumps({"email": f"user{i}@x.op", "password": "***"}),
            request_id=f"cs-{i}",
        )
    found = C.credential_stuffing(conn, now=NOW)
    assert len(found) == 1
    assert found[0].evidence["distinct_accounts"] == C.CREDENTIAL_STUFFING_USERS


def test_many_attempts_on_one_account_is_not_stuffing() -> None:
    """The two correlations are inverses and must not be confused: one account many times is
    brute force, many accounts is stuffing."""
    conn, events = _store()
    for i in range(20):
        _add(
            events,
            method="POST",
            path="/rest/user/login",
            status=401,
            body=json.dumps({"email": "one@x.op", "password": "***"}),
            request_id=f"one-{i}",
        )
    assert C.credential_stuffing(conn, now=NOW) == []
    assert C.brute_force(conn, now=NOW) != []


# --- L2 scanning and the two-step correlations -------------------------------------------------


def test_scanning_fires_on_many_not_found_responses() -> None:
    conn, events = _store()
    for i in range(C.SCANNING_NOT_FOUND):
        _add(events, path=f"/admin{i}", status=404, request_id=f"sc-{i}")
    found = C.scanning(conn, now=NOW)
    assert len(found) == 1
    assert found[0].evidence["not_found"] >= C.SCANNING_NOT_FOUND


def test_browsing_a_normal_site_is_not_scanning() -> None:
    conn, events = _store()
    for i in range(10):
        _add(events, path=f"/assets/img{i}.png", status=200, request_id=f"ok-{i}")
    assert C.scanning(conn, now=NOW) == []


def test_injection_then_success_carries_its_caveat(tmp_path: Path) -> None:
    """A 200 after an attempt is not proof the injection worked, and the evidence must say so --
    this is the correlation most likely to be over-read by whoever triages it."""
    conn, events = _store()
    _add(events, query="id=1 UNION SELECT NULL", request_id="atk-1")
    _add(events, path="/", status=200, request_id="ok-1", at="2026-12-02T11:59:30.000000Z")

    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    engine = DetectionEngine(conn, ledger, rules_dir=RULES_DIR, clock=lambda: NOW)
    engine.ensure_schema()
    engine.run_once(full=True)

    found = C.injection_then_success(conn, now=NOW)
    assert found, "an injection alert followed by a 200 from the same ip must correlate"
    assert "not proof" in found[0].evidence["caveat"].lower()
    assert "successful injection" not in found[0].title.lower()


def test_every_correlation_in_the_spec_has_an_implementation() -> None:
    """§11 names five; all five must be wired into the runner, not just defined."""
    kinds = {fn.__name__ for fn in C.ALL_CORRELATIONS}
    assert kinds == {
        "brute_force",
        "credential_stuffing",
        "scanning",
        "scan_then_exploit",
        "injection_then_success",
    }


# --- L3 baselines ------------------------------------------------------------------------------


def test_a_baseline_from_too_little_traffic_is_insufficient_not_learned() -> None:
    """A detector that treated "no baseline" as "within baseline" would pass every test and catch
    nothing."""
    conn, events = _store()
    for i in range(5):
        _add(events, ip="172.18.0.3", path="/shop", request_id=f"g-{i}")
    learned = B.learn(conn, now=NOW, benign_ips=["172.18.0.3"])
    assert len(learned) == 1
    assert learned[0].status == "insufficient"
    assert not learned[0].usable
    assert "below the minimum" in learned[0].why_unusable


def test_a_baseline_is_learned_only_from_the_benign_source() -> None:
    """If baselines learned from whatever arrived, an attacker who scans for an hour would teach
    the system that scanning is normal."""
    conn, events = _store()
    for i in range(40):
        _add(events, ip="172.18.0.3", path="/shop", request_id=f"benign-{i}")
    for i in range(200):
        _add(events, ip="172.18.0.1", path="/shop", request_id=f"attacker-{i}")
    learned = B.learn(conn, now=NOW, benign_ips=["172.18.0.3"])
    shop = next(b for b in learned if b.url_path == "/shop")
    assert shop.requests == 40, "the attacker's 200 requests must not widen the baseline"


def test_learning_refuses_when_the_benign_source_cannot_be_identified() -> None:
    conn, events = _store()
    for i in range(50):
        _add(events, ip="172.18.0.1", path="/shop", request_id=f"x-{i}")
    assert B.benign_source_ips(conn) == [], "one client address only: cannot tell them apart"
    assert B.learn(conn, now=NOW) == [], "refuse, never fall back to learning from everything"


def test_an_endpoint_with_no_usable_baseline_is_reported_as_a_gap() -> None:
    conn, events = _store()
    for i in range(3):
        _add(events, ip="172.18.0.3", path="/rare", request_id=f"r-{i}")
    B.save(conn, B.learn(conn, now=NOW, benign_ips=["172.18.0.3"]), at=NOW)
    found, gaps = B.deviations(conn, now=NOW)
    assert found == []
    assert any("/rare" in g for g in gaps), "an uncheckable endpoint is a coverage gap"


def test_the_window_matches_the_spec() -> None:
    assert B.WINDOW_DAYS == 7, "§11: baseline_window_days: 7"
    assert C.WINDOW_MINUTES == 10, "§11: injection then success within 10 minutes"
