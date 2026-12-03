"""The model gateway as **one process** on 127.0.0.1:8002 (BUILD-SPEC §15, §7).

§15, verbatim: *"One process, `security_agent/core/model/` gateway on 127.0.0.1:8002, **owns the
priority queue**: (1) honeytoken + Critical → (2) human questions (review-queue rounds, Ask panel)
→ (3) routine triage → (4) pentest background."*

`ModelGateway` implemented every per-call rule — token counting, the truncation check, the ledger
entry — and it was instantiated **inside each process**. So the priority queue was per-process and
ordered nothing: a triage run and the Ask panel each built their own, and both went straight to
Ollama. The queue's entire purpose is that there is exactly one of it.

What this adds, and what it deliberately does not
-------------------------------------------------
It adds **the one queue and the one worker**. Requests arrive over HTTP, wait in a priority queue,
and a single worker hands them to the existing `ModelGateway` one at a time. So:

- A honeytoken call jumps a queue of routine triage, which is the whole of §15's ordering.
- Ollama sees one call at a time, so a burst cannot make two callers fight for an 8 GB model and
  both time out.
- §15's *"in a burst nothing is dropped: alerts are stored instantly, AI review falls behind"* is
  what a queue with no drop policy does; :func:`depth` is how a report says "N cases awaiting AI
  review" truthfully.

It does **not** reimplement any per-call rule. The service is a queue in front of `ModelGateway`,
not a second gateway — two implementations of the truncation check would drift, and this project
has been bitten by exactly that (one rule, two regexes) already.

Why FIFO within a lane, and why one worker
------------------------------------------
Within a priority lane, first in first out: a fair order a person can reason about. Two workers
would double throughput on a machine that cannot serve two 8 GB model calls at once, and would
make the lane order meaningless — a lane-3 request started early would run beside a lane-1 one
that arrived later.

Loopback only, like everything else here (§16, B10). A service that can reach Ollama on behalf of
whoever asks is one that must not be reachable from outside the Mac.
"""

from __future__ import annotations

import heapq
import itertools
import threading
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from security_agent.core.model.gateway import (
    ModelGateway,
    ModelRequest,
    ModelResponse,
    Priority,
    Truncated,
)

#: §7's port map.
BIND_HOST = "127.0.0.1"
BIND_PORT = 8002

#: How long a caller waits for its turn before giving up. Generous, because a honeytoken call
#: ahead of it may legitimately take a minute on an 8B model, and a caller that gives up early
#: would retry and make the queue longer.
DEFAULT_TIMEOUT_SECONDS = 600


class QueueClosed(RuntimeError):
    """The service is shutting down and will not start new work."""


@dataclass(order=True)
class _Queued:
    """One waiting request. Ordered by (priority, arrival), so a lane is FIFO within itself."""

    priority: int
    sequence: int


class PriorityQueue:
    """§15's queue: one of it, ordered by lane then arrival.

    Separated from the HTTP layer so it can be tested without a server and without a model — the
    ordering is the part that matters and it should not need either.
    """

    def __init__(self) -> None:
        self._heap: list[tuple[int, int, Any]] = []
        self._counter = itertools.count()
        self._lock = threading.Lock()
        self._work = threading.Condition(self._lock)
        self._closed = False
        #: Highest depth seen, so a report can say how far behind AI review fell in a burst even
        #: after the queue drains. A gauge that only reads "now" says nothing after the fact.
        self.peak_depth = 0

    def put(self, item: Any, *, priority: int) -> None:
        with self._work:
            if self._closed:
                raise QueueClosed("the gateway is shutting down and took no new work")
            heapq.heappush(self._heap, (int(priority), next(self._counter), item))
            self.peak_depth = max(self.peak_depth, len(self._heap))
            self._work.notify()

    def get(self, timeout: float | None = None) -> Any | None:
        """The next item by priority, or None when the queue closes or the wait times out."""
        with self._work:
            while not self._heap and not self._closed:
                if not self._work.wait(timeout=timeout):
                    return None
            if not self._heap:
                return None
            return heapq.heappop(self._heap)[2]

    def close(self) -> None:
        with self._work:
            self._closed = True
            self._work.notify_all()

    @property
    def depth(self) -> int:
        with self._lock:
            return len(self._heap)

    def depth_by_lane(self) -> dict[str, int]:
        """§15's lanes by name, for "N cases awaiting AI review"."""
        with self._lock:
            counts: dict[str, int] = {}
            for priority, _sequence, _item in self._heap:
                try:
                    name = Priority(priority).name.lower()
                except ValueError:
                    name = f"priority-{priority}"
                counts[name] = counts.get(name, 0) + 1
            return counts


@dataclass
class _Job:
    request: ModelRequest
    done: threading.Event
    response: ModelResponse | None = None
    error: BaseException | None = None


class GatewayService:
    """One queue, one worker, in front of one `ModelGateway`.

    `gateway_factory` exists because **SQLite connections are thread-bound**. The gateway holds a
    ledger, the ledger holds a connection, and the worker runs in its own thread -- so a gateway
    built on the main thread raises *"SQLite objects created in a thread can only be used in that
    same thread"* on the first call that records anything. A per-process gateway never crossed
    threads, so nothing caught this until the service existed.

    Passing a factory lets the WORKER build its own gateway, and therefore its own connection, in
    the thread that will use it. That respects sqlite's threading model instead of loosening it
    with `check_same_thread=False`, which would make the connection shareable and leave the
    "one serialized writer" rule (§21) resting on a lock rather than on the connection.

    A plain `gateway=` is still accepted, for a fake in a test that records nothing.
    """

    def __init__(
        self,
        gateway: ModelGateway | None = None,
        *,
        gateway_factory: Any | None = None,
    ) -> None:
        if gateway is None and gateway_factory is None:
            raise ValueError("a GatewayService needs either a gateway or a gateway_factory")
        self._gateway_factory = gateway_factory
        self.gateway = gateway
        self.queue = PriorityQueue()
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        #: Calls completed, for /health. A service that cannot say whether it has ever worked is
        #: one you cannot distinguish from a service that is merely idle.
        self.served = 0
        self.failed = 0

    # -- lifecycle --------------------------------------------------------------------------

    def start(self) -> None:
        if self._worker is not None:
            return
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, name="gateway-worker", daemon=True)
        self._worker.start()

    def stop(self, *, timeout: float = 5.0) -> None:
        self._stop.set()
        self.queue.close()
        if self._worker is not None:
            self._worker.join(timeout=timeout)
            self._worker = None

    def _run(self) -> None:
        if self._gateway_factory is not None:
            # In THIS thread, so the connection it opens belongs to the thread that uses it.
            self.gateway = self._gateway_factory()
        while not self._stop.is_set():
            job = self.queue.get(timeout=0.25)
            if job is None:
                continue
            try:
                job.response = self.gateway.call(job.request)
                self.served += 1
            except BaseException as exc:  # noqa: BLE001 - a bad call must not kill the worker
                job.error = exc
                self.failed += 1
            finally:
                job.done.set()

    # -- the one way in ---------------------------------------------------------------------

    def submit(self, request: ModelRequest, *, timeout: float = DEFAULT_TIMEOUT_SECONDS):
        """Queue a call and wait for its turn. Raises what `ModelGateway.call` would raise.

        The wait is the point: a caller that could skip the queue would defeat it.
        """
        job = _Job(request=request, done=threading.Event())
        self.queue.put(job, priority=int(request.priority))
        if not job.done.wait(timeout=timeout):
            raise TimeoutError(
                f"waited {timeout}s for a lane-{int(request.priority)} model call. The queue was "
                f"{self.queue.depth} deep. Nothing was dropped -- it is still queued -- but this "
                "caller gave up."
            )
        if job.error is not None:
            raise job.error
        assert job.response is not None
        return job.response

    def health(self) -> dict[str, Any]:
        backend = getattr(self.gateway, "backend", None) if self.gateway else None
        return {
            "model": getattr(backend, "model", "unknown"),
            "queue_depth": self.queue.depth,
            "queue_by_lane": self.queue.depth_by_lane(),
            "peak_depth": self.queue.peak_depth,
            "served": self.served,
            "failed": self.failed,
            "worker_running": bool(self._worker and self._worker.is_alive()),
            "note": "§15: one process owns the priority queue. Nothing is dropped in a burst; "
                    "AI review falls behind and queue_depth says by how much.",
        }


class CallIn(BaseModel):
    """One queued call, over HTTP.

    Defined at MODULE scope, not inside `build_app`. With `from __future__ import annotations`
    every annotation is a string, and FastAPI resolves a handler's annotations against the
    module's globals -- so a model defined inside the factory is not found, and the body is
    treated as a QUERY parameter. The symptom is a 422 "field required: query.body" on a
    perfectly good request. The dashboard hit the identical bug earlier in this project, with
    `Request` imported inside its factory.
    """

    prompt: str
    purpose: str
    priority: int = Field(default=int(Priority.TRIAGE), ge=1, le=4)
    template_version: str = "v1"
    response_schema: dict[str, Any] | None = None
    seed: int = 0
    temperature: float = 0.0
    num_ctx: int = 32768
    max_output_tokens: int = 1024


def build_app(service: GatewayService) -> Any:
    """The HTTP surface. Three routes and no more: a model gateway is not an API product."""
    app = FastAPI(title="ADS-TEK model gateway", docs_url=None, redoc_url=None)

    @app.get("/health")
    def health() -> Any:
        return JSONResponse(service.health())

    @app.post("/call")
    def call(body: CallIn) -> Any:
        request = ModelRequest(
            prompt=body.prompt,
            purpose=body.purpose,
            priority=Priority(body.priority),
            template_version=body.template_version,
            response_schema=body.response_schema,
            seed=body.seed,
            temperature=body.temperature,
            num_ctx=body.num_ctx,
            max_output_tokens=body.max_output_tokens,
        )
        try:
            response = service.submit(request)
        except Truncated as exc:
            # 422, not 500: the request was understood and is not usable as asked. The caller has
            # to page the evidence, and it needs to be able to tell that from a service failure.
            raise HTTPException(status_code=422, detail=f"truncated: {exc}") from exc
        except TimeoutError as exc:
            raise HTTPException(status_code=504, detail=str(exc)) from exc
        except QueueClosed as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return JSONResponse(
            {
                "text": response.text,
                "model": response.model,
                "model_digest": response.model_digest,
                "prompt_tokens": response.prompt_tokens,
                "output_tokens": response.output_tokens,
                "duration_ms": response.duration_ms,
                "truncated": response.truncated,
                "output_cut": response.output_cut,
            }
        )

    @app.on_event("shutdown")
    def _shutdown() -> None:
        service.stop()

    return app


def run(*, host: str = BIND_HOST, port: int = BIND_PORT, gateway: ModelGateway | None = None,
        service: GatewayService | None = None) -> None:
    """Serve the gateway. Loopback only (§16, B10): it calls Ollama for whoever asks."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError(
            f"the model gateway binds to loopback only; {host!r} would let anything on the "
            "network spend this machine's model time (§7, B10)"
        )

    import uvicorn

    if service is None:
        from security_agent.core.model.gateway import OllamaBackend

        service = (
            GatewayService(gateway)
            if gateway is not None
            else GatewayService(gateway_factory=lambda: ModelGateway(OllamaBackend()))
        )
    service.start()
    print(f"model gateway on http://{host}:{port} (loopback only) — §15's one queue")
    uvicorn.run(build_app(service), host=host, port=port, log_level="warning")
