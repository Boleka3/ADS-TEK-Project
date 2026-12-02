"""The real ReAct loop: think -> call ONE tool -> read the result -> repeat (§13, I9).

The first version of this harness called the Investigator **once** and then ran searches derived
from its ``open_questions``. That looked like a loop in the ledger and was not one: the model never
saw a tool result, so the tool budget (I9) governed nothing and "a demonstrably complete
investigation" -- half of §13's dismissal bar -- could not be assessed at all. Measured on a real
case it produced ``searches run: 0``.

This is the loop. Each turn the model gets the evidence, the numbered menu, and **everything it
has already searched with what came back**, and it either calls one tool or declares itself done.
The budget is enforced by the harness, not requested in the prompt.

Why the transcript is fed back rather than summarised: the point of the loop is that the model
reads results. A summary of "3 searches, 2 empty" lets it claim completeness without ever having
seen a row.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from security_agent.core.harness.react import (
    EvidenceBook,
    ToolCallRecord,
    ToolMenu,
    prompt_for,
    run_tool,
)

#: One loop turn: a thought, then either a tool number or `done`.
STEP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "tool": {"type": ["integer", "null"]},
        "arguments": {"type": "object"},
        "done": {"type": "boolean"},
    },
    "required": ["thought", "done"],
}

#: How much of a tool result the model is shown. Enough to reason over, bounded so one aggregate
#: cannot consume the context the evidence needs.
MAX_RESULT_CHARS = 1200


@dataclass
class LoopTranscript:
    steps: list[dict[str, Any]] = field(default_factory=list)
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    stopped_because: str = ""

    @property
    def searches_run(self) -> int:
        return len(self.tool_calls)

    @property
    def all_empty(self) -> bool:
        return bool(self.tool_calls) and all(
            call.result_kind == "empty" for call in self.tool_calls
        )

    def render(self) -> str:
        """What has been searched so far, and what came back."""
        if not self.steps:
            return "NOTHING SEARCHED YET."
        lines = ["WHAT YOU HAVE ALREADY DONE (do not repeat a search that returned rows)"]
        for index, step in enumerate(self.steps, 1):
            lines.append(f"  step {index}: {step.get('thought', '')[:160]}")
            if step.get("tool_name"):
                lines.append(
                    f"    called {step['tool_name']}({json.dumps(step.get('arguments', {}))})"
                    f" -> {step.get('result_kind')}"
                    + (f", {step.get('rows')} row(s)" if step.get("rows") else "")
                )
                shown = step.get("result_text") or ""
                if shown:
                    lines.append(f"    result: {shown}")
                elif step.get("result_kind") == "empty":
                    lines.append(
                        "    result: NO RESULTS. This is not evidence that anything is safe."
                    )
        return "\n".join(lines)


def run_react_loop(
    *,
    ask: Callable[[str, dict[str, Any]], dict[str, Any] | None],
    book: EvidenceBook,
    menu: ToolMenu,
    task: str,
    budget: int,
) -> LoopTranscript:
    """Drive the loop. ``ask(prompt, schema)`` makes one model call and returns parsed JSON.

    The harness owns the budget and the stop condition, so a model that never says ``done`` stops
    anyway, and a model that asks for tool 7 of 4 gets a recorded error rather than a crash.
    """
    transcript = LoopTranscript()

    for turn in range(budget):
        body = f"""{task}

{book.render()}

{menu.render()}

{transcript.render()}

You have used {turn} of {budget} tool calls.

Decide ONE of:
  - call a tool: set "tool" to its number and "arguments" to its arguments, "done" to false
  - stop: set "done" to true and "tool" to null

Think first, in one sentence, in "thought"."""

        step = ask(prompt_for(body), STEP_SCHEMA)
        if step is None:
            transcript.stopped_because = "the model call failed or was rejected"
            return transcript

        record_step: dict[str, Any] = {"thought": str(step.get("thought", ""))}

        if step.get("done") or step.get("tool") in (None, 0):
            record_step["tool_name"] = None
            transcript.steps.append(record_step)
            transcript.stopped_because = "the model said it was done"
            return transcript

        arguments = step.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        result, record = run_tool(menu, step.get("tool"), arguments)
        transcript.tool_calls.append(record)

        record_step.update(
            {
                "tool_name": record.tool,
                "arguments": record.arguments,
                "result_kind": record.result_kind,
                "rows": record.rows,
                "result_text": _render_result(result),
                "error": record.error,
            }
        )
        transcript.steps.append(record_step)

    transcript.stopped_because = f"the tool budget of {budget} was used up"
    return transcript


def _render_result(result: Any) -> str:
    # An empty collection renders as "" so the caller prints the NO RESULTS warning instead of a
    # bare "[]". `json.dumps([])` is the truthy string "[]", which silently replaced the one line
    # the model most needs to read: that an empty search is not evidence of safety.
    if result is None or (isinstance(result, (list, tuple, dict)) and not result):
        return ""
    try:
        text = json.dumps(result, default=str)
    except (TypeError, ValueError):
        text = str(result)
    if len(text) > MAX_RESULT_CHARS:
        return text[:MAX_RESULT_CHARS] + f"... (truncated, {len(text)} chars total)"
    return text
