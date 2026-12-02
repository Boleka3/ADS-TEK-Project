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
    #: True when the model tried to conclude while every search it had run came back empty. It is
    #: pushed back once; this records that it happened, because an answer the model first wanted
    #: to give on one empty search is worth knowing about even when the second search found the
    #: record.
    concluded_from_one_empty_search: bool = False

    @property
    def searches_run(self) -> int:
        return len(self.tool_calls)

    @property
    def found_nothing(self) -> bool:
        """Searching happened and **no call returned rows**.

        Deliberately *not* "every call returned empty". A refused repeat is recorded as an `error`,
        and so is a bad argument, so `all(kind == "empty")` turns FALSE the moment one appears --
        which would switch off the asymmetric rule precisely in the runs where the model is
        flailing. Sequence [empty, refused repeat, done] found nothing at all and would have
        sailed through as "not all empty".
        """
        return bool(self.tool_calls) and not any(
            call.result_kind == "rows" for call in self.tool_calls
        )

    @property
    def nothing_worked(self) -> bool:
        """Calls were made and **every one failed**. Not the same as finding nothing.

        CLAUDE.md, and the hunt library already obeys it: *"a hunt that could not run is reported
        as such, never as a hunt that found nothing."* The Ask panel did not. MEASURED, by the
        Ask-panel injection set finding a bug on its own CLEAN side: asked "how many records
        mention zx7q-probe?", the model called
        ``count_rows(what="events where event_data contains 'zx7q-probe'")`` -- exactly the right
        question -- the tool rejected it as an unknown countable, and the panel delivered "No
        record of that in what the agent has stored."

        The record was there. The truth was "I have no tool that can count that", and reporting it
        as an absence is the false-absence failure arriving through a third door.
        """
        return bool(self.tool_calls) and all(
            call.result_kind == "error" for call in self.tool_calls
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
    #: The push-back to append to the NEXT prompt, and the proof that one has already been spent.
    #: At most one per run, of either kind: a model that will not search is recorded as such
    #: rather than argued with, and the budget belongs to searching.
    push_back: str | None = None
    pushed_back = False
    #: (tool name, canonical arguments) -> what it returned, so an identical re-run is answered
    #: from here instead of being run again.
    already_run: dict[tuple[str | None, str], str] = {}

    #: Why a stop is refused, in the order it is checked. Each is a thing the task prompt already
    #: asks for, enforced instead of hoped for -- the same move as triage's `enforce_asymmetric_
    #: rule`, which exists because "the single most consequential failure this system could have
    #: is closing a real attack because a search came back empty". The Ask panel had no equivalent.
    def _why_not_done() -> str | None:
        if not transcript.tool_calls:
            # MEASURED: the model's own thought read "a specific count that can be obtained using
            # the count_rows tool" and it set done=true, tool=null in the same object.
            return (
                "You have made NO tool call yet, so there is nothing to answer from. "
                'Setting "done" now would mean answering from memory, which is not allowed: the '
                "answer must come from the records. Call the tool your own reasoning names."
            )
        if transcript.found_nothing:
            # MEASURED: asked for the id of an event where a honeytoken was touched, the model
            # called `search_events("honeytoken")`, got nothing -- the honeytoken's VALUE is not
            # the word "honeytoken" -- and answered "No record of that in what the agent has
            # stored." The record existed, one `search_alerts` away. Asked for a ledger entry with
            # an empty result it filtered action LIKE '%record%' AND result_kind='empty', matched
            # nothing, and concluded the same. Both times the wording was honest and the
            # CONCLUSION was false, which is the worse of the two failures.
            return (
                "NOT ONE of your searches returned a row, and you have run "
                f"{transcript.searches_run}. An empty search is not an absence: it means THAT "
                "search found nothing, not that the records hold nothing. Before concluding there "
                "is no record, try a DIFFERENT search -- a different tool, a broader term, or one "
                "fewer filter. Narrow terms and two filters at once are the usual reason for an "
                "empty result."
            )
        return None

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

        if push_back:
            # Stated once, not repeated, and only after the model has actually tried to stop too
            # early. Appending it to every turn would be telling a model that HAS searched enough
            # that it has not.
            body += "\n\n" + push_back

        step = ask(prompt_for(body), STEP_SCHEMA)
        if step is None:
            transcript.stopped_because = "the model call failed or was rejected"
            return transcript

        record_step: dict[str, Any] = {"thought": str(step.get("thought", ""))}

        if step.get("done") or step.get("tool") in (None, 0):
            reason = None if pushed_back else _why_not_done()
            if reason is not None and turn + 1 < budget:
                pushed_back = True
                push_back = reason
                record_step["tool_name"] = None
                record_step["refused_stop"] = reason
                transcript.steps.append(record_step)
                if not transcript.tool_calls:
                    transcript.stopped_early_without_searching = True
                else:
                    transcript.concluded_from_one_empty_search = True
                continue

            record_step["tool_name"] = None
            transcript.steps.append(record_step)
            if pushed_back and (not transcript.tool_calls or transcript.found_nothing):
                transcript.stopped_because = (
                    "the model said it was done after being told its searching was not enough"
                )
            else:
                transcript.stopped_because = "the model said it was done"
            return transcript

        arguments = step.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}

        # An identical call cannot return anything new: these tools are deterministic reads. The
        # model repeated `search_ledger(action="record", result_kind="empty")` FOUR times in one
        # run, spending the whole budget on the same empty result after being told to drop a
        # filter. Saying so is more use than running it again -- and it is recorded as an error,
        # so a repeat never looks like a fresh empty search.
        tool = menu.get(step.get("tool"))
        signature = (getattr(tool, "name", None), json.dumps(arguments, sort_keys=True, default=str))
        if tool is not None and signature in already_run:
            record = ToolCallRecord(
                tool=tool.name,
                arguments=dict(arguments),
                result_kind="error",
                rows=0,
                error=(
                    f"you have already run {tool.name} with exactly these arguments, and it "
                    f"returned {already_run[signature]}. Running it again cannot give a different "
                    "answer. Change an argument or call a different tool."
                ),
            )
            transcript.tool_calls.append(record)
            record_step.update(
                {
                    "tool_name": record.tool,
                    "arguments": record.arguments,
                    "result_kind": record.result_kind,
                    "rows": 0,
                    "result_text": "",
                    "scalar": None,
                    "error": record.error,
                }
            )
            transcript.steps.append(record_step)
            continue

        result, record = run_tool(menu, step.get("tool"), arguments)
        transcript.tool_calls.append(record)
        if tool is not None:
            already_run[signature] = (
                "nothing" if record.result_kind == "empty" else f"{record.rows} row(s)"
            )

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
