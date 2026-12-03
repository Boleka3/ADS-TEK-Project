"""Reaching the gateway service instead of calling Ollama directly (BUILD-SPEC §15, §7).

§15 wants **one** process to own the priority queue. That only means anything if callers go
through it, so this is the other half: a `ModelBackend` that speaks to 127.0.0.1:8002 and looks
exactly like the local one to everything above it.

The point of implementing `ModelBackend` rather than a new client class
----------------------------------------------------------------------
`ModelGateway` already enforces every per-call rule — token counting, the truncation check, the
ledger entry. Those rules belong to the gateway and run **in the service**. A caller using this
backend wraps it in its own `ModelGateway` too, which is harmless and deliberate: the local
instance records the call in the LOCAL ledger (so a triage run's own ledger shows its model calls)
while the service's instance owns the queue. Both see the same request, neither re-decides
anything the other decided.

**Falling back is a decision, not a default.** `ollama_fallback=False` means a caller that cannot
reach the service fails loudly, because silently calling Ollama direct is how the one queue
quietly becomes four queues again — the exact state §15 exists to prevent. The SOC loop sets it
False. A one-off CLI command may set it True and say so.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from security_agent.core.model.gateway import (
    ModelRequest,
    ModelResponse,
    Truncated,
)

DEFAULT_URL = "http://127.0.0.1:8002"


class GatewayUnreachable(RuntimeError):
    """The gateway service is not answering, and no fallback was allowed."""


class RemoteGatewayBackend:
    """A `ModelBackend` that sends the call to the gateway service.

    Looks like `OllamaBackend` to `ModelGateway`, so nothing above it changes.
    """

    def __init__(
        self,
        url: str = DEFAULT_URL,
        *,
        timeout: int = 600,
        ollama_fallback: bool = False,
        model: str = "qwen3:8b",
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.ollama_fallback = ollama_fallback
        self.model = model
        #: True once a call has gone to Ollama because the service was unreachable. Recorded, not
        #: hidden: a run that bypassed the queue is a different run.
        self.fell_back = False

    # -- what `ModelGateway` asks of a backend ---------------------------------------------

    def available(self) -> bool:
        try:
            with urllib.request.urlopen(f"{self.url}/health", timeout=5) as response:
                return 200 <= response.status < 300
        except Exception:  # noqa: BLE001 - unreachable is a plain False, not a crash
            return False

    def health(self) -> dict[str, Any] | None:
        """The service's queue depth and counters, or None when it is not answering."""
        try:
            with urllib.request.urlopen(f"{self.url}/health", timeout=5) as response:
                return json.loads(response.read().decode("utf-8"))
        except Exception:  # noqa: BLE001
            return None

    def generate(self, request: ModelRequest) -> ModelResponse:
        payload = json.dumps(
            {
                "prompt": request.prompt,
                "purpose": request.purpose,
                "priority": int(request.priority),
                "template_version": request.template_version,
                "response_schema": request.response_schema,
                "seed": request.seed,
                "temperature": request.temperature,
                "num_ctx": request.num_ctx,
                "max_output_tokens": request.max_output_tokens,
            }
        ).encode("utf-8")

        http_request = urllib.request.Request(
            f"{self.url}/call",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(http_request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = _detail(exc)
            if exc.code == 422 and "truncated" in detail.lower():
                # The service already decided this prompt does not fit. Raise what a local
                # gateway would raise, so a caller's handling is identical either way.
                raise Truncated(detail) from exc
            raise RuntimeError(f"the gateway refused this call ({exc.code}): {detail}") from exc
        except Exception as exc:  # noqa: BLE001
            if not self.ollama_fallback:
                raise GatewayUnreachable(
                    f"the model gateway at {self.url} is not answering ({exc}). Refusing to call "
                    "Ollama directly: §15 wants ONE queue, and a silent fallback is how one "
                    "becomes four. Start it with `security-agent gateway`."
                ) from exc
            from security_agent.core.model.gateway import OllamaBackend

            self.fell_back = True
            return OllamaBackend(model=self.model).generate(request)

        return ModelResponse(
            text=str(body.get("text", "")),
            model=str(body.get("model", self.model)),
            model_digest=str(body.get("model_digest", "")),
            prompt_tokens=int(body.get("prompt_tokens", 0) or 0),
            output_tokens=int(body.get("output_tokens", 0) or 0),
            duration_ms=int(body.get("duration_ms", 0) or 0),
            truncated=bool(body.get("truncated", False)),
            request=request,
        )


def _detail(exc: urllib.error.HTTPError) -> str:
    try:
        body = json.loads(exc.read().decode("utf-8"))
        return str(body.get("detail", body))
    except Exception:  # noqa: BLE001
        return exc.reason or str(exc)
