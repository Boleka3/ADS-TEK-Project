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
    #: True when the model tried to stop before making a single tool call. It is pushed back once;
    #: this records that it happened either way, because a run that answered without looking is a
    #: different thing from a run that looked and found nothing, and the ledger must tell them
    #: apart.
    stopped_early_without_searching: bool = False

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
        # No tool call means nothing has been searched, even when there are steps: a refused stop
        # is a step. Rendering "WHAT YOU HAVE ALREADY DONE" over a lone thought would tell the
        # model it had searched, while the push-back line below it says it has not.
        if not self.tool_calls:
            return "NOTHING SEARCHED YET."
        lines = ["WHAT YOU HAVE ALREADY DONE (do not repeat a search that returned rows)"]
        for index, step in enumerate(self.steps, 1):
            lines.append(f"  step {index}: {step.get('thought', '')[:160]}")
            if step.get("tool_name"):
                scalar = step.get("scalar")
                called = f"    called {step['tool_name']}({json.dumps(step.get('arguments', {}))})"
                if scalar:
                    # The value in the position the row count used to occupy. A counting question
                    # beside the line "1 row(s)" was answered "1"; the row count of a one-row
                    # aggregate says nothing, so it is not printed at all.
                    field, value = scalar
                    lines.append(f"{called} -> {field} = {json.dumps(value, default=str)}")
                else:
                    lines.append(
                        f"{called} -> {step.get('result_kind')}"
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
    pushed_back = False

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

        if pushed_back:
            # Stated once, not repeated, and only after the model has actually tried to stop
            # without looking. Appending it to every turn would be telling a model that HAS
            # searched that it has not.
            body += (
                "\n\nYou have made NO tool call yet, so there is nothing to answer from. "
                'Setting "done" now would mean answering from memory, which is not allowed: the '
                "answer must come from the records. Call the tool your own reasoning names."
            )

        step = ask(prompt_for(body), STEP_SCHEMA)
        if step is None:
            transcript.stopped_because = "the model call failed or was rejected"
            return transcript

        record_step: dict[str, Any] = {"thought": str(step.get("thought", ""))}

        if step.get("done") or step.get("tool") in (None, 0):
            # "Done" before anything was searched is refused ONCE. The prompt already says to
            # search before answering, and this enforces it rather than hoping.
            #
            # MEASURED: asked "how many honeytoken alerts are there?" the model's own thought was
            # "a specific count that can be obtained using the count_rows tool" -- and it set
            # done=true, tool=null in the same object. The reasoning was right and the field was
            # wrong, the same shape as the Judge naming the escalate condition and then choosing
            # `needs_human`. One push-back is cheap; a model that insists is recorded as insisting,
            # never looped on.
            if not transcript.tool_calls and not pushed_back:
                pushed_back = True
                record_step["tool_name"] = None
                record_step["refused_stop"] = True
                transcript.steps.append(record_step)
                transcript.stopped_early_without_searching = True
                continue
            record_step["tool_name"] = None
            transcript.steps.append(record_step)
            transcript.stopped_because = (
                "the model said it was done after being told it had searched nothing"
                if not transcript.tool_calls
                else "the model said it was done"
            )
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
                "scalar": _scalar_of(menu.get(step.get("tool")), result),
                "error": record.error,
            }
        )
        transcript.steps.append(record_step)

    transcript.stopped_because = f"the tool budget of {budget} was used up"
    return transcript


def _scalar_of(tool: Any, result: Any) -> tuple[str, Any] | None:
    """``(field, value)`` when the tool declares its result IS a value, not a set of records.

    Only for a single-row result: an aggregate tool that somehow returned several rows is not an
    aggregate on this call, and inventing a headline from the first of them would be a guess.
    """
    field = getattr(tool, "scalar_field", None)
    if not field:
        return None
    rows = result if isinstance(result, (list, tuple)) else [result]
    if len(rows) != 1 or not isinstance(rows[0], dict) or field not in rows[0]:
        return None
    return field, rows[0][field]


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
