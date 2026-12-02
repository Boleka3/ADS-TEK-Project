"""The model gateway: the one place the model is reached (BUILD-SPEC §15, B2).

Nothing in this project calls Ollama directly. Everything goes through here, which is what makes
three promises keepable at once:

- **The priority queue** (§15): honeytoken and Critical work first, then human questions, then
  routine triage, then pentest background. In a burst nothing is dropped -- alerts are already
  stored by the time this is involved, so what falls behind is the *review*, and the backlog is
  reported rather than hidden.
- **No silent truncation** (§15, B2): the prompt is measured before the call and Ollama's own
  reported count is checked after it. A call that hit the context limit is marked `truncated` and
  **its output is rejected**, because a verdict formed from half an evidence set is worse than no
  verdict.
- **A replayable record** (§15): model name and digest, temperature, seed, `num_ctx`, prompt
  template version, prompt hash, token counts and the full output, all to the ledger. Model output
  is not bit-for-bit repeatable, so "replay" means re-reading what was recorded -- which only
  works if the record is complete.

Token counting, measured rather than assumed
--------------------------------------------
Ollama 0.40.14 exposes **no tokenize endpoint** (``/api/tokenize`` is 404), so the pre-call count
has to be an estimate. The usual "4 characters per token" heuristic is badly wrong for our
content. Measured against real ``prompt_eval_count`` values from ``qwen3:8b``:

===================  ===========  ==============
content              chars/token
===================  ===========  ==============
English prose        6.11
attack payloads      2.41
JSON event rows      2.06
nginx log lines      **1.65**     the worst case
===================  ===========  ==============

A prompt of log lines at 4 chars/token would be under-counted by 2.4x -- exactly the silent
truncation §15 forbids. So the estimator divides by :data:`CHARS_PER_TOKEN_WORST`, which is below
the worst ratio observed, and the authoritative check still happens after the call.
"""

from __future__ import annotations

import hashlib
import heapq
import itertools
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable, Protocol

#: Chars per token, BELOW the worst ratio measured (1.65 for nginx log lines). Deliberately
#: pessimistic: over-estimating tokens pages evidence unnecessarily, which is recoverable;
#: under-estimating lets Ollama truncate, which silently destroys a verdict.
CHARS_PER_TOKEN_WORST = 1.5

#: Tokens the chat template itself costs, measured: a 1-character prompt reported 17.
TEMPLATE_OVERHEAD_TOKENS = 17

#: Head-room kept free inside `num_ctx` for the model's own answer plus estimator error.
RESERVED_FOR_OUTPUT_TOKENS = 2048


class Priority(IntEnum):
    """§15's queue, in order. Lower runs first."""

    CRITICAL = 1
    """Honeytoken touches and Critical alerts. A honeytoken hit is malicious by design."""
    HUMAN = 2
    """A person is waiting: review-queue rounds and the Ask panel."""
    TRIAGE = 3
    """Routine triage."""
    PENTEST = 4
    """Pentest background work, at Combine."""


class Truncated(RuntimeError):
    """Ollama's reported prompt length says the prompt did not fit. The output is not usable."""


class ModelUnavailable(RuntimeError):
    """The model could not be reached. A coverage gap, not a result."""


def estimate_tokens(text: str) -> int:
    """A deliberately pessimistic token count for `text`."""
    return int(len(text) / CHARS_PER_TOKEN_WORST) + TEMPLATE_OVERHEAD_TOKENS


def fits(text: str, *, num_ctx: int) -> bool:
    return estimate_tokens(text) + RESERVED_FOR_OUTPUT_TOKENS <= num_ctx


@dataclass(frozen=True)
class ModelRequest:
    """One call, with everything the ledger needs to describe it afterwards."""

    prompt: str
    purpose: str
    priority: Priority = Priority.TRIAGE
    template_version: str = "v1"
    #: A JSON schema passed to Ollama's `format` field (I8): the 8B model's output shape is
    #: enforced by the runtime, not requested politely in the prompt.
    response_schema: dict[str, Any] | None = None
    seed: int = 0
    temperature: float = 0.0
    num_ctx: int = 32768
    max_output_tokens: int = 1024

    @property
    def prompt_sha256(self) -> str:
        return hashlib.sha256(self.prompt.encode("utf-8")).hexdigest()

    @property
    def estimated_prompt_tokens(self) -> int:
        return estimate_tokens(self.prompt)


@dataclass(frozen=True)
class ModelResponse:
    """What came back, plus what it cost and whether it can be trusted."""

    text: str
    model: str
    model_digest: str
    prompt_tokens: int
    output_tokens: int
    duration_ms: int
    truncated: bool
    request: ModelRequest

    @property
    def output_cut(self) -> bool:
        """The ANSWER ran out of room, as opposed to the prompt not fitting.

        Both are truncation and both make the output unusable, but they have different fixes --
        page the evidence versus raise `max_output_tokens` -- so they are reported separately.
        Without this, an over-long answer surfaced as "not valid JSON", which misdiagnoses it:
        the JSON was fine, there just was not room to finish it.
        """
        return self.output_tokens >= self.request.max_output_tokens > 0

    @property
    def usable(self) -> bool:
        return not self.truncated and not self.output_cut

    def ledger_details(self) -> dict[str, Any]:
        """Every field §15 requires for a model call."""
        return {
            "model": self.model,
            "model_digest": self.model_digest,
            "temperature": self.request.temperature,
            "seed": self.request.seed,
            "num_ctx": self.request.num_ctx,
            "template_version": self.request.template_version,
            "prompt_sha256": self.request.prompt_sha256,
            "prompt_tokens_estimated": self.request.estimated_prompt_tokens,
            "prompt_tokens_reported": self.prompt_tokens,
            "output_tokens": self.output_tokens,
            "duration_ms": self.duration_ms,
            "truncated": self.truncated,
            "purpose": self.request.purpose,
            "priority": self.request.priority.name,
        }

    def parsed(self) -> Any:
        """The JSON the model was told to produce. Raises on anything else."""
        if self.truncated:
            raise Truncated(
                f"the PROMPT reported {self.prompt_tokens} tokens against num_ctx "
                f"{self.request.num_ctx}: the output is rejected rather than parsed"
            )
        if self.output_cut:
            raise Truncated(
                f"the ANSWER hit max_output_tokens ({self.request.max_output_tokens}) and was cut "
                "mid-JSON. This is not a malformed reply: there was no room to finish it. Raise "
                "max_output_tokens, or ask for a shorter answer."
            )
        return json.loads(self.text)


class ModelBackend(Protocol):
    """What the gateway needs from a model. Tests pass a fake; nothing else changes."""

    def generate(self, request: ModelRequest) -> ModelResponse: ...

    def available(self) -> bool: ...


class OllamaBackend:
    """Ollama over HTTP on 127.0.0.1:11434."""

    def __init__(
        self,
        *,
        host: str = "http://127.0.0.1:11434",
        model: str = "qwen3:8b",
        timeout_seconds: int = 600,
    ) -> None:
        self.host = host.rstrip("/")
        self.model = model
        self.timeout = timeout_seconds
        self._digest: str | None = None

    def available(self) -> bool:
        try:
            with urllib.request.urlopen(f"{self.host}/api/version", timeout=5):
                return True
        except (urllib.error.URLError, OSError):
            return False

    def digest(self) -> str:
        """The model's own digest, so a silently swapped model is visible in the ledger (§15).

        It comes from ``/api/tags``, not ``/api/show``: on Ollama 0.40.14 the show response has no
        digest field at all (verified -- its keys are capabilities, details, license, model_info,
        modelfile, modified_at, parameters, template, template_source, thinking), and reading a
        missing key recorded every call as "unknown", which is exactly the blind spot this field
        exists to close.
        """
        if self._digest is not None:
            return self._digest
        self._digest = "unknown"
        try:
            with urllib.request.urlopen(f"{self.host}/api/tags", timeout=15) as response:
                body = json.load(response)
            for entry in body.get("models") or []:
                if entry.get("name") == self.model or entry.get("model") == self.model:
                    found = entry.get("digest")
                    if found:
                        self._digest = f"sha256:{found}" if ":" not in str(found) else str(found)
                    break
        except Exception:  # noqa: BLE001 - an unknown digest is recorded as unknown, not guessed
            pass
        return self._digest

    def generate(self, request: ModelRequest) -> ModelResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "prompt": request.prompt,
            "stream": False,
            # CLAUDE.md: think: false. Thinking tokens would eat the context we just measured.
            "think": False,
            "options": {
                "temperature": request.temperature,
                "seed": request.seed,
                "num_ctx": request.num_ctx,
                "num_predict": request.max_output_tokens,
            },
        }
        if request.response_schema is not None:
            payload["format"] = request.response_schema

        started = time.monotonic()
        http_request = urllib.request.Request(
            f"{self.host}/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(http_request, timeout=self.timeout) as response:
                body = json.load(response)
        except (urllib.error.URLError, OSError) as exc:
            raise ModelUnavailable(f"{self.host}: {exc}") from exc
        duration_ms = int((time.monotonic() - started) * 1000)

        prompt_tokens = int(body.get("prompt_eval_count") or 0)
        # §15's after-check, and the reason it is not an estimate: Ollama reports what it actually
        # fed the model. If that reaches num_ctx the prompt was cut, whatever we predicted.
        truncated = prompt_tokens >= request.num_ctx

        return ModelResponse(
            text=body.get("response") or "",
            model=self.model,
            model_digest=self.digest(),
            prompt_tokens=prompt_tokens,
            output_tokens=int(body.get("eval_count") or 0),
            duration_ms=duration_ms,
            truncated=truncated,
            request=request,
        )


class FakeBackend:
    """A scripted backend for tests. The model is reached only through the gateway, so this is
    the only thing a test needs to replace (CLAUDE.md)."""

    def __init__(self, replies: list[str] | None = None, *, truncate: bool = False) -> None:
        self.replies = list(replies or [])
        self.truncate = truncate
        self.calls: list[ModelRequest] = []

    def available(self) -> bool:
        return True

    def generate(self, request: ModelRequest) -> ModelResponse:
        self.calls.append(request)
        text = self.replies.pop(0) if self.replies else "{}"
        return ModelResponse(
            text=text,
            model="fake",
            model_digest="sha256:fake",
            prompt_tokens=request.num_ctx if self.truncate else request.estimated_prompt_tokens,
            output_tokens=len(text) // 4,
            duration_ms=1,
            truncated=self.truncate,
            request=request,
        )


@dataclass(order=True)
class _Queued:
    priority: int
    sequence: int
    request: ModelRequest = field(compare=False)


class ModelGateway:
    """The queue, the measurement, and the record.

    Work is submitted and drained rather than called directly, so a burst of Critical alerts
    cannot sit behind a queue of routine triage. `pending()` is what a report means by
    "N cases awaiting AI review" (§15).
    """

    def __init__(
        self,
        backend: ModelBackend,
        *,
        ledger=None,
        clock: Callable[[], str] | None = None,
    ) -> None:
        self.backend = backend
        self.ledger = ledger
        self.clock = clock
        self._queue: list[_Queued] = []
        self._counter = itertools.count()
        self.rejected_truncated = 0

    # -- the queue -----------------------------------------------------------------------------

    def submit(self, request: ModelRequest) -> None:
        heapq.heappush(
            self._queue, _Queued(int(request.priority), next(self._counter), request)
        )

    def pending(self) -> int:
        return len(self._queue)

    def pending_by_priority(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self._queue:
            name = Priority(item.priority).name
            counts[name] = counts.get(name, 0) + 1
        return counts

    def next_request(self) -> ModelRequest | None:
        """Highest priority first; within a priority, the order submitted."""
        if not self._queue:
            return None
        return heapq.heappop(self._queue).request

    def drain(self, limit: int | None = None) -> list[ModelResponse]:
        out: list[ModelResponse] = []
        while (limit is None or len(out) < limit) and self._queue:
            request = self.next_request()
            if request is None:
                break
            try:
                out.append(self.call(request))
            except (Truncated, ModelUnavailable):
                continue
        return out

    # -- one call ------------------------------------------------------------------------------

    def call(self, request: ModelRequest) -> ModelResponse:
        """Measure, call, check, record. Raises rather than returning an unusable answer."""
        if not fits(request.prompt, num_ctx=request.num_ctx):
            raise Truncated(
                f"the prompt is an estimated {request.estimated_prompt_tokens} tokens, which with "
                f"{RESERVED_FOR_OUTPUT_TOKENS} reserved for the answer does not fit in "
                f"num_ctx {request.num_ctx}. Page the evidence instead of letting Ollama cut it."
            )

        response = self.backend.generate(request)
        self._record(response)

        if response.output_cut:
            self.rejected_truncated += 1
            raise Truncated(
                f"the answer hit max_output_tokens ({request.max_output_tokens}) and was cut "
                "mid-JSON; the output is rejected"
            )
        if response.truncated:
            self.rejected_truncated += 1
            raise Truncated(
                f"Ollama reported {response.prompt_tokens} prompt tokens against num_ctx "
                f"{request.num_ctx}: the prompt was cut, so the output is rejected"
            )
        return response

    def _record(self, response: ModelResponse) -> None:
        if self.ledger is None:
            return
        from security_agent.core.ledger import ResultKind

        at = self.clock() if self.clock else None
        kind = ResultKind.ERROR if response.truncated else ResultKind.OK
        result = (
            f"TRUNCATED: {response.prompt_tokens} prompt tokens reached num_ctx "
            f"{response.request.num_ctx}; the output is rejected"
            if response.truncated
            else (
                f"{response.prompt_tokens} prompt + {response.output_tokens} output tokens "
                f"in {response.duration_ms} ms"
            )
        )
        self.ledger.append(
            actor="core/model",
            action="model_call",
            input=f"{response.request.purpose} ({response.request.template_version})",
            result=result,
            result_kind=kind,
            at=at,
            details={**response.ledger_details(), "output": response.text},
        )
