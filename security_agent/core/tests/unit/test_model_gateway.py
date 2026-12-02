"""The model gateway: the queue, the token measurement and the truncation rules (§15, B2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_agent.core import store
from security_agent.core.ledger import Ledger, ResultKind
from security_agent.core.model.gateway import (
    CHARS_PER_TOKEN_WORST,
    RESERVED_FOR_OUTPUT_TOKENS,
    TEMPLATE_OVERHEAD_TOKENS,
    FakeBackend,
    ModelGateway,
    ModelRequest,
    Priority,
    Truncated,
    estimate_tokens,
    fits,
)

pytestmark = pytest.mark.unit

NOW = "2026-12-02T12:00:00.000000Z"

#: Real measurements from `qwen3:8b` via /api/generate's `prompt_eval_count`. The estimator must
#: never come in UNDER these, or Ollama truncates a prompt we thought fitted.
MEASURED = [
    # (content, characters, tokens Ollama actually reported)
    ("nginx log lines", 1160, 704),
    ("JSON event rows", 1166, 565),
    ("attack payloads", 666, 276),
    ("English prose", 1032, 169),
]


# --- the estimator is calibrated, and safe in the direction that matters ----------------------


@pytest.mark.parametrize("name,chars,real_tokens", MEASURED, ids=[m[0] for m in MEASURED])
def test_the_estimator_never_under_counts_measured_content(
    name: str, chars: int, real_tokens: int
) -> None:
    """The usual "4 characters per token" heuristic under-counts nginx log lines by 2.4x. A
    prompt we believe fits and Ollama then cuts is the silent truncation §15 forbids."""
    estimated = estimate_tokens("x" * chars)
    assert estimated >= real_tokens, (
        f"{name}: estimated {estimated} tokens for {chars} chars, but Ollama reported "
        f"{real_tokens}. The estimator must over-count, never under-count."
    )


def test_the_ratio_is_below_the_worst_measured() -> None:
    """Worst observed was 1.65 chars/token on nginx log lines; the constant must sit below it."""
    assert CHARS_PER_TOKEN_WORST < 1.65


def test_the_template_overhead_is_counted() -> None:
    """A 1-character prompt really reported 17 tokens."""
    assert estimate_tokens("") == TEMPLATE_OVERHEAD_TOKENS


def test_room_is_left_for_the_answer() -> None:
    num_ctx = 32768
    budget_chars = int((num_ctx - RESERVED_FOR_OUTPUT_TOKENS) * CHARS_PER_TOKEN_WORST)
    assert fits("x" * (budget_chars - 100), num_ctx=num_ctx)
    assert not fits("x" * (budget_chars + 10_000), num_ctx=num_ctx)


# --- the priority queue (§15) -----------------------------------------------------------------


def test_the_queue_runs_critical_before_everything() -> None:
    gateway = ModelGateway(FakeBackend())
    for priority, purpose in (
        (Priority.PENTEST, "pentest"),
        (Priority.TRIAGE, "triage-1"),
        (Priority.HUMAN, "ask-panel"),
        (Priority.CRITICAL, "honeytoken"),
        (Priority.TRIAGE, "triage-2"),
    ):
        gateway.submit(ModelRequest(prompt="x", purpose=purpose, priority=priority))

    order = []
    while (request := gateway.next_request()) is not None:
        order.append(request.purpose)
    assert order == ["honeytoken", "ask-panel", "triage-1", "triage-2", "pentest"], (
        "§15's order is honeytoken/Critical, then human questions, then routine triage, "
        "then pentest background — and within a priority, the order submitted"
    )


def test_the_backlog_is_reportable() -> None:
    """§15: in a burst nothing is dropped; reports say "N cases awaiting AI review"."""
    gateway = ModelGateway(FakeBackend())
    for _ in range(3):
        gateway.submit(ModelRequest(prompt="x", purpose="t", priority=Priority.TRIAGE))
    gateway.submit(ModelRequest(prompt="x", purpose="h", priority=Priority.CRITICAL))
    assert gateway.pending() == 4
    assert gateway.pending_by_priority() == {"TRIAGE": 3, "CRITICAL": 1}


# --- truncation: before and after the call ----------------------------------------------------


def test_an_over_long_prompt_never_reaches_the_model() -> None:
    backend = FakeBackend()
    gateway = ModelGateway(backend)
    with pytest.raises(Truncated, match="Page the evidence"):
        gateway.call(ModelRequest(prompt="A" * 200_000, purpose="t", num_ctx=32768))
    assert backend.calls == [], "the call must not be made at all"


def test_a_call_ollama_reports_as_full_is_rejected() -> None:
    """§15's after-check: Ollama reports what it really fed the model, whatever we predicted."""
    gateway = ModelGateway(FakeBackend(['{"verdict":"escalate"}'], truncate=True))
    with pytest.raises(Truncated, match="the output is rejected"):
        gateway.call(ModelRequest(prompt="x", purpose="t"))
    assert gateway.rejected_truncated == 1


def test_a_truncated_response_refuses_to_be_parsed() -> None:
    backend = FakeBackend(['{"verdict":"dismiss"}'], truncate=True)
    response = backend.generate(ModelRequest(prompt="x", purpose="t"))
    assert not response.usable
    with pytest.raises(Truncated):
        response.parsed()


def test_draining_skips_a_truncated_call_without_stopping() -> None:
    gateway = ModelGateway(FakeBackend(["{}", "{}"], truncate=True))
    for _ in range(2):
        gateway.submit(ModelRequest(prompt="x", purpose="t"))
    assert gateway.drain() == []
    assert gateway.rejected_truncated == 2
    assert gateway.pending() == 0


# --- the ledger record (§15) -------------------------------------------------------------------


def test_every_field_the_spec_requires_is_recorded(tmp_path: Path) -> None:
    conn = store.connect(":memory:", journal_mode="memory")
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    gateway = ModelGateway(
        FakeBackend(['{"ok":true}']), ledger=ledger, clock=lambda: NOW
    )
    gateway.call(
        ModelRequest(prompt="hello", purpose="triage/judge", template_version="v1", seed=7)
    )

    row = conn.execute(
        "SELECT * FROM ledger WHERE action = 'model_call' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    assert row is not None
    details = json.loads(row["details"])
    for field in (
        "model",
        "model_digest",
        "temperature",
        "seed",
        "num_ctx",
        "template_version",
        "prompt_sha256",
        "prompt_tokens_reported",
        "output_tokens",
        "truncated",
        "output",
    ):
        assert field in details, f"§15 requires {field} on every model call"
    assert details["seed"] == 7
    assert details["output"] == '{"ok":true}', "the full output, so a replay can re-read it"


def test_a_truncated_call_is_recorded_as_an_error(tmp_path: Path) -> None:
    conn = store.connect(":memory:", journal_mode="memory")
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    gateway = ModelGateway(FakeBackend(["{}"], truncate=True), ledger=ledger, clock=lambda: NOW)
    with pytest.raises(Truncated):
        gateway.call(ModelRequest(prompt="x", purpose="t"))
    row = conn.execute(
        "SELECT * FROM ledger WHERE action = 'model_call' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    assert row["result_kind"] == ResultKind.ERROR
    assert "TRUNCATED" in row["result"]


def test_the_prompt_hash_identifies_the_prompt() -> None:
    a = ModelRequest(prompt="one", purpose="t")
    b = ModelRequest(prompt="one", purpose="t")
    c = ModelRequest(prompt="two", purpose="t")
    assert a.prompt_sha256 == b.prompt_sha256
    assert a.prompt_sha256 != c.prompt_sha256


def test_the_defaults_match_claude_md() -> None:
    """qwen3:8b, 32,768 context, temperature 0."""
    request = ModelRequest(prompt="x", purpose="t")
    assert request.num_ctx == 32768
    assert request.temperature == 0.0
    assert request.seed == 0


# --- the answer running out of room is a different failure from the prompt not fitting ---------


def test_an_answer_cut_by_max_output_tokens_says_so() -> None:
    """Found while diagnosing the Judge: an over-long answer surfaced as "not valid JSON", which
    misdiagnoses it -- the JSON was fine, there was just no room to finish it. The two have
    different fixes (page the evidence vs raise max_output_tokens), so they are reported apart."""

    class CutBackend(FakeBackend):
        def generate(self, request):
            response = super().generate(request)
            # eval_count == num_predict is how Ollama reports an answer that filled its budget.
            return type(response)(
                text='{"verdict": "escal',
                model=response.model,
                model_digest=response.model_digest,
                prompt_tokens=response.prompt_tokens,
                output_tokens=request.max_output_tokens,
                duration_ms=1,
                truncated=False,
                request=request,
            )

    gateway = ModelGateway(CutBackend())
    with pytest.raises(Truncated, match="max_output_tokens"):
        gateway.call(ModelRequest(prompt="x", purpose="t", max_output_tokens=64))
    assert gateway.rejected_truncated == 1


def test_a_cut_answer_is_not_usable() -> None:
    request = ModelRequest(prompt="x", purpose="t", max_output_tokens=10)
    from security_agent.core.model.gateway import ModelResponse

    response = ModelResponse(
        text='{"a": "b',
        model="fake",
        model_digest="d",
        prompt_tokens=5,
        output_tokens=10,
        duration_ms=1,
        truncated=False,
        request=request,
    )
    assert response.output_cut
    assert not response.usable
    with pytest.raises(Truncated, match="no room to finish"):
        response.parsed()


def test_a_normal_answer_is_not_mistaken_for_a_cut_one() -> None:
    gateway = ModelGateway(FakeBackend(['{"ok": true}']))
    response = gateway.call(ModelRequest(prompt="x", purpose="t", max_output_tokens=1024))
    assert not response.output_cut
    assert response.parsed() == {"ok": True}
