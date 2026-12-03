"""The gateway as one process with one queue (BUILD-SPEC §15, §7).

§15: *"One process … owns the priority queue: (1) honeytoken + Critical → (2) human questions →
(3) routine triage → (4) pentest background."* `ModelGateway` ran every per-call rule and was
instantiated **inside each process**, so the queue was per-process and ordered nothing: a triage
run and the Ask panel each had their own, and both went straight to Ollama.

The ordering is the part that matters, and these tests reach neither a server nor a model.
"""

from __future__ import annotations

import json
import threading
import time

import pytest

from security_agent.core.model.gateway import (
    FakeBackend,
    ModelGateway,
    ModelRequest,
    Priority,
    Truncated,
)
from security_agent.core.model.service import (
    BIND_PORT,
    GatewayService,
    PriorityQueue,
    QueueClosed,
    build_app,
    run,
)

pytestmark = pytest.mark.unit


def _request(priority: Priority = Priority.TRIAGE, prompt: str = "hello") -> ModelRequest:
    return ModelRequest(prompt=prompt, purpose="test", priority=priority)


# --- §15's ordering -----------------------------------------------------------------------------


def test_a_lane_is_fifo_within_itself() -> None:
    """A fair order a person can reason about."""
    queue = PriorityQueue()
    for n in range(3):
        queue.put(f"triage-{n}", priority=int(Priority.TRIAGE))

    assert [queue.get() for _ in range(3)] == ["triage-0", "triage-1", "triage-2"]


def test_a_critical_call_jumps_a_queue_of_routine_triage() -> None:
    """The whole of §15's ordering, in one assertion. A honeytoken touch is malicious by design
    and must not wait behind a backlog of routine work."""
    queue = PriorityQueue()
    for n in range(5):
        queue.put(f"triage-{n}", priority=int(Priority.TRIAGE))
    queue.put("honeytoken", priority=int(Priority.CRITICAL))

    assert queue.get() == "honeytoken"


def test_the_four_lanes_come_out_in_the_spec_order() -> None:
    queue = PriorityQueue()
    # Deliberately queued in the WRONG order.
    queue.put("pentest", priority=int(Priority.PENTEST))
    queue.put("triage", priority=int(Priority.TRIAGE))
    queue.put("human", priority=int(Priority.HUMAN))
    queue.put("critical", priority=int(Priority.CRITICAL))

    assert [queue.get() for _ in range(4)] == ["critical", "human", "triage", "pentest"]


def test_the_queue_reports_its_depth_by_lane() -> None:
    """§15: "in a burst nothing is dropped: alerts are stored instantly, AI review falls behind,
    and reports say 'N cases awaiting AI review'." That sentence needs a number."""
    queue = PriorityQueue()
    queue.put("a", priority=int(Priority.CRITICAL))
    queue.put("b", priority=int(Priority.TRIAGE))
    queue.put("c", priority=int(Priority.TRIAGE))

    assert queue.depth == 3
    assert queue.depth_by_lane() == {"critical": 1, "triage": 2}


def test_the_peak_depth_survives_the_queue_draining() -> None:
    """A gauge that only reads "now" says nothing after the fact, and "how far behind did AI
    review fall" is asked afterwards."""
    queue = PriorityQueue()
    for n in range(4):
        queue.put(n, priority=int(Priority.TRIAGE))
    while queue.get(timeout=0.01) is not None:
        pass

    assert queue.depth == 0
    assert queue.peak_depth == 4


def test_a_closed_queue_takes_no_new_work_and_says_so() -> None:
    queue = PriorityQueue()
    queue.close()
    with pytest.raises(QueueClosed):
        queue.put("x", priority=1)


# --- one worker, in front of one gateway --------------------------------------------------------


def test_the_service_calls_through_the_existing_gateway() -> None:
    """It must not reimplement a per-call rule: two truncation checks would drift, and this
    project has already been bitten by one rule with two implementations."""
    gateway = ModelGateway(FakeBackend(['{"ok": true}']))
    service = GatewayService(gateway)
    service.start()
    try:
        response = service.submit(_request(), timeout=5)
    finally:
        service.stop()

    assert response.text == '{"ok": true}'
    assert service.served == 1
    assert service.failed == 0


def test_a_truncated_prompt_raises_what_a_local_gateway_would() -> None:
    """A caller's handling must be identical whether the gateway is local or remote."""
    service = GatewayService(ModelGateway(FakeBackend(["{}"])))
    service.start()
    try:
        with pytest.raises(Truncated):
            service.submit(
                ModelRequest(prompt="x" * 400_000, purpose="test", num_ctx=4096), timeout=5
            )
    finally:
        service.stop()

    assert service.failed == 1, "a refused call is recorded, not silently dropped"


def test_a_failing_call_does_not_kill_the_worker() -> None:
    """One bad call must not take the queue down with it: everything behind it is still waiting."""
    class Angry(FakeBackend):
        def generate(self, request):
            if "boom" in request.prompt:
                raise RuntimeError("the model fell over")
            return super().generate(request)

    service = GatewayService(ModelGateway(Angry(['{"after": true}'])))
    service.start()
    try:
        with pytest.raises(RuntimeError, match="fell over"):
            service.submit(_request(prompt="boom"), timeout=5)
        response = service.submit(_request(prompt="fine"), timeout=5)
    finally:
        service.stop()

    assert response.text == '{"after": true}'
    assert service.served == 1 and service.failed == 1


def test_the_worker_serialises_calls_so_ollama_sees_one_at_a_time() -> None:
    """Two workers would double throughput on a machine that cannot serve two 8 GB model calls at
    once, AND would make the lane order meaningless."""
    overlapping = []
    inside = threading.Lock()
    active = {"n": 0}

    class Slow(FakeBackend):
        def generate(self, request):
            with inside:
                active["n"] += 1
                overlapping.append(active["n"])
            time.sleep(0.05)
            with inside:
                active["n"] -= 1
            return super().generate(request)

    service = GatewayService(ModelGateway(Slow(['{"a": 1}'] * 6)))
    service.start()
    try:
        threads = [
            threading.Thread(target=lambda: service.submit(_request(), timeout=10))
            for _ in range(4)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        service.stop()

    assert max(overlapping) == 1, f"calls overlapped: {overlapping}"


def test_health_says_whether_it_has_ever_worked() -> None:
    """A service that cannot say whether it has served anything is indistinguishable from one
    that is merely idle."""
    service = GatewayService(ModelGateway(FakeBackend(["{}"])))
    service.start()
    try:
        service.submit(_request(), timeout=5)
        health = service.health()
    finally:
        service.stop()

    assert health["served"] == 1
    assert health["worker_running"] is True
    assert health["queue_depth"] == 0
    assert "one process owns the priority queue" in health["note"]


# --- the HTTP surface ---------------------------------------------------------------------------


def _client(service: GatewayService):
    from fastapi.testclient import TestClient

    return TestClient(build_app(service))


def test_the_http_route_queues_and_returns_the_answer() -> None:
    service = GatewayService(ModelGateway(FakeBackend(['{"verdict": "needs_human"}'])))
    service.start()
    try:
        response = _client(service).post(
            "/call", json={"prompt": "hi", "purpose": "test", "priority": 3}
        )
    finally:
        service.stop()

    assert response.status_code == 200
    assert json.loads(response.text)["text"] == '{"verdict": "needs_human"}'


def test_a_truncated_call_is_422_not_500() -> None:
    """The request was understood and is not usable as asked -- the caller has to page the
    evidence, and it must be able to tell that from a service failure."""
    service = GatewayService(ModelGateway(FakeBackend(["{}"])))
    service.start()
    try:
        response = _client(service).post(
            "/call",
            json={"prompt": "x" * 400_000, "purpose": "test", "num_ctx": 4096},
        )
    finally:
        service.stop()

    assert response.status_code == 422
    assert "truncated" in response.text.lower()


def test_an_out_of_range_priority_is_refused() -> None:
    """§15 has four lanes. A fifth would sort somewhere nobody decided."""
    service = GatewayService(ModelGateway(FakeBackend(["{}"])))
    response = _client(service).post(
        "/call", json={"prompt": "hi", "purpose": "test", "priority": 9}
    )
    assert response.status_code == 422


def test_health_is_reachable_without_a_model() -> None:
    service = GatewayService(ModelGateway(FakeBackend([])))
    response = _client(service).get("/health")
    assert response.status_code == 200
    assert "queue_depth" in response.text


# --- loopback only ------------------------------------------------------------------------------


def test_it_refuses_to_bind_anywhere_but_loopback() -> None:
    """It calls Ollama for whoever asks, so it must not be reachable from the network (§7, B10)."""
    with pytest.raises(ValueError, match="loopback only"):
        run(host="0.0.0.0")


def test_the_port_is_the_one_in_the_spec() -> None:
    assert BIND_PORT == 8002


def test_the_request_body_is_a_body_and_not_a_query_parameter() -> None:
    """This bug has now bitten this project TWICE, so it gets a test rather than a comment.

    With `from __future__ import annotations` every annotation is a string, and FastAPI resolves a
    handler's annotations against the MODULE's globals. A Pydantic model defined inside the app
    factory is therefore not found, FastAPI falls back to treating the parameter as a query
    string, and a perfectly good POST returns 422 "field required: query.body". The dashboard hit
    the identical thing with `Request` imported inside its factory.
    """
    import security_agent.core.model.service as service_module

    assert hasattr(service_module, "CallIn"), (
        "CallIn must live at module scope, or FastAPI cannot resolve the annotation"
    )

    service = GatewayService(ModelGateway(FakeBackend(['{"ok": 1}'])))
    service.start()
    try:
        response = _client(service).post(
            "/call", json={"prompt": "hi", "purpose": "test", "priority": 3}
        )
    finally:
        service.stop()

    assert response.status_code == 200, response.text
    assert "query" not in response.text, "a 'query.body' error means the annotation did not resolve"
