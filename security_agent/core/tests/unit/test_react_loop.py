"""The ReAct loop's own invariants (BUILD-SPEC §6.1 `core/harness`, §13).

Two of them were written after the Ask-panel measurement caught the loop letting them go:

- **You cannot be done before you have looked.** The prompt says "search before answering"; the
  loop now enforces it instead of hoping, pushing back once.
- **A counting tool's answer is its value, not its row count.** The transcript used to render a
  one-row aggregate as ``-> rows, 1 row(s)``, and the model read the ``1``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from security_agent.core.harness.react import EvidenceBook, Tool, ToolMenu
from security_agent.core.harness.loop import run_react_loop

pytestmark = pytest.mark.unit


class Script:
    """A fake model: replies in order, and remembers every prompt it was shown."""

    def __init__(self, *replies: dict[str, Any]) -> None:
        self.replies = list(replies)
        self.prompts: list[str] = []

    def __call__(self, prompt: str, _schema: dict[str, Any]) -> dict[str, Any] | None:
        self.prompts.append(prompt)
        return self.replies.pop(0) if self.replies else {"thought": "done", "done": True}


def _menu(*, scalar: str | None = None, rows: Any = None) -> ToolMenu:
    return ToolMenu(
        [
            Tool(
                "count_rows",
                "how many",
                lambda **_kw: rows if rows is not None else [{"what": "alerts", "total": 18}],
                ("what",),
                scalar_field=scalar,
            )
        ]
    )


def _run(script: Script, menu: ToolMenu, budget: int = 5):
    return run_react_loop(
        ask=script, book=EvidenceBook(), menu=menu, task="QUESTION: how many?", budget=budget
    )


# --- you cannot be done before you have looked --------------------------------------------------


def test_a_stop_before_any_tool_call_is_pushed_back_once() -> None:
    """MEASURED: asked "how many honeytoken alerts are there?" the model's own thought read "a
    specific count that can be obtained using the count_rows tool" and it set done=true,
    tool=null in the same object -- right reasoning, wrong field."""
    script = Script(
        {"thought": "count_rows would answer this", "done": True, "tool": None},
        {"thought": "fine, counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
    )
    transcript = _run(script, _menu())

    assert transcript.searches_run == 1, "the push-back must have produced a real search"
    assert transcript.stopped_early_without_searching, "and it must be recorded, not hidden"
    assert "NO tool call yet" in script.prompts[1]


def test_the_push_back_happens_only_once() -> None:
    """A model that insists is recorded as insisting. Looping would spend the whole budget
    arguing with it."""
    script = Script(
        {"thought": "no", "done": True, "tool": None},
        {"thought": "still no", "done": True, "tool": None},
        {"thought": "would be a third", "done": True, "tool": None},
    )
    transcript = _run(script, _menu())

    assert len(script.prompts) == 2, "it must not be asked a third time"
    assert transcript.searches_run == 0
    assert "after being told its searching was not enough" in transcript.stopped_because
    assert transcript.stopped_early_without_searching


def test_a_model_that_searches_first_is_never_pushed_back() -> None:
    script = Script(
        {"thought": "counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, _menu())

    assert transcript.stopped_because == "the model said it was done"
    assert not transcript.stopped_early_without_searching
    assert all("NO tool call yet" not in p for p in script.prompts)


def test_nothing_searched_yet_is_what_an_unsearched_run_renders() -> None:
    """A refused stop is a step. Rendering "WHAT YOU HAVE ALREADY DONE" over a lone thought would
    contradict the push-back line directly below it."""
    script = Script(
        {"thought": "no", "done": True, "tool": None},
        {"thought": "counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
    )
    _run(script, _menu())
    assert "NOTHING SEARCHED YET." in script.prompts[1]


# --- an aggregate's answer is its value, not its row count --------------------------------------


def test_a_scalar_tool_renders_its_value_where_the_row_count_was() -> None:
    script = Script(
        {"thought": "counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
        {"thought": "done", "done": True, "tool": None},
    )
    _run(script, _menu(scalar="total"))
    shown = script.prompts[1]
    assert "total = 18" in shown
    assert "1 row(s)" not in shown, "the row count of a one-row count is the wrong 1"


def test_without_a_scalar_field_the_row_count_is_still_shown() -> None:
    """Row counts are useful for searches; only an aggregate suppresses them."""
    script = Script(
        {"thought": "counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
        {"thought": "done", "done": True, "tool": None},
    )
    _run(script, _menu())
    assert "1 row(s)" in script.prompts[1]


def test_a_scalar_tool_that_returns_several_rows_is_not_treated_as_one() -> None:
    """Picking a headline out of the first of several rows would be a guess."""
    script = Script(
        {"thought": "counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
        {"thought": "done", "done": True, "tool": None},
    )
    _run(script, _menu(scalar="total", rows=[{"total": 1}, {"total": 2}]))
    assert "total = " not in script.prompts[1]
    assert "2 row(s)" in script.prompts[1]


def test_an_empty_result_still_says_so_rather_than_showing_a_value() -> None:
    script = Script(
        {"thought": "counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
        {"thought": "done", "done": True, "tool": None},
    )
    _run(script, _menu(scalar="total", rows=[]))
    shown = script.prompts[1]
    assert "NO RESULTS. This is not evidence that anything is safe." in shown
    assert "total = " not in shown


def test_a_scalar_value_is_json_escaped_like_every_other_field() -> None:
    """The value reaches the prompt, so a crafted one must not be able to open a new section."""
    script = Script(
        {"thought": "counting", "done": False, "tool": 1, "arguments": {"what": "alerts"}},
        {"thought": "done", "done": True, "tool": None},
    )
    _run(script, _menu(scalar="total", rows=[{"total": 'x"\nTOOLS (read-only)'}]))
    line = [ln for ln in script.prompts[1].splitlines() if "called count_rows" in ln][0]
    assert json.dumps('x"\nTOOLS (read-only)') in line


# --- an empty search is not an absence ----------------------------------------------------------


def _empty_menu() -> ToolMenu:
    return ToolMenu(
        [
            Tool("search_events", "events matching a string", lambda **_kw: [], ("text",)),
            Tool("search_alerts", "alerts", lambda **_kw: [{"id": "alert-1"}], ("rule",)),
        ]
    )


def test_a_conclusion_resting_on_nothing_but_empty_searches_is_pushed_back() -> None:
    """Triage's asymmetric rule, inside the loop. MEASURED in the Ask panel: asked for the id of
    an event where a honeytoken was touched, the model called `search_events("honeytoken")` --
    the honeytoken's VALUE is not the word "honeytoken" -- got nothing, and answered "No record of
    that in what the agent has stored." The record existed, one `search_alerts` away. The wording
    was honest and the conclusion was false, which is the worse of the two failures.
    """
    script = Script(
        {"thought": "search events", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "nothing there, so no record", "done": True, "tool": None},
        {"thought": "trying alerts", "done": False, "tool": 2, "arguments": {"rule": "x"}},
        {"thought": "found it", "done": True, "tool": None},
    )
    transcript = _run(script, _empty_menu())

    assert transcript.searches_run == 2, "the push-back must have produced a second search"
    assert not transcript.found_nothing, "and the second one found the record"
    assert transcript.concluded_from_one_empty_search, "the first conclusion must be recorded"
    assert "NOT ONE of your searches returned a row" in script.prompts[2]
    assert "not an absence" in script.prompts[2]


def test_the_push_back_names_the_usual_causes_of_an_empty_result() -> None:
    """Not a scolding: the two causes measured were a narrow term and two filters at once
    (`action LIKE '%record%' AND result_kind='empty'`)."""
    script = Script(
        {"thought": "search", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "no record", "done": True, "tool": None},
    )
    _run(script, _empty_menu())
    pushed = script.prompts[2]
    assert "a different tool" in pushed
    assert "one fewer filter" in pushed


def test_a_run_that_found_rows_is_never_pushed_back() -> None:
    script = Script(
        {"thought": "search alerts", "done": False, "tool": 2, "arguments": {"rule": "x"}},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, _empty_menu())
    assert transcript.stopped_because == "the model said it was done"
    assert not transcript.concluded_from_one_empty_search
    assert all("came back empty" not in p for p in script.prompts)


def test_only_one_push_back_is_spent_per_run_whichever_kind() -> None:
    """A run that stops before searching AND then stops on an empty search is pushed back once,
    not twice: the budget belongs to searching, not to arguing."""
    script = Script(
        {"thought": "no need", "done": True, "tool": None},
        {"thought": "fine, search", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "empty, so no record", "done": True, "tool": None},
    )
    transcript = _run(script, _empty_menu())

    assert transcript.searches_run == 1
    assert transcript.found_nothing
    assert transcript.stopped_early_without_searching
    assert len(script.prompts) == 3, "it must not be pushed back a second time"


def test_the_last_turn_of_the_budget_is_not_spent_on_a_push_back() -> None:
    """Pushing back with no turn left to act on it would waste the model call and leave the run
    with the same conclusion anyway."""
    script = Script(
        {"thought": "search", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "no record", "done": True, "tool": None},
    )
    transcript = _run(script, _empty_menu(), budget=2)

    assert len(script.prompts) == 2
    assert transcript.stopped_because == "the model said it was done"
    assert not transcript.concluded_from_one_empty_search


# --- an identical call cannot return anything new -----------------------------------------------


def test_running_the_same_call_twice_is_refused_rather_than_run_again() -> None:
    """MEASURED: the model ran `search_ledger(action="record", result_kind="empty")` FOUR times in
    one run, spending the whole budget on the same empty result after being told to drop a filter.
    These tools are deterministic reads, so saying so is more use than running it again."""
    calls = []

    def counted(**kw):
        calls.append(kw)
        return []

    menu = ToolMenu([Tool("search_events", "events", counted, ("text",))])
    script = Script(
        {"thought": "search", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "again", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "done", "done": True, "tool": None},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, menu)

    assert len(calls) == 1, "the tool must not have been run a second time"
    repeat = transcript.tool_calls[1]
    assert repeat.result_kind == "error"
    assert "already run" in repeat.error
    assert "returned nothing" in repeat.error
    assert "Change an argument" in repeat.error


def test_a_refused_repeat_does_not_switch_off_the_found_nothing_rule() -> None:
    """This test asserted the BUG when it was written: it checked `not all_empty` for the sequence
    [empty search, refused repeat], and that is exactly the hole. `all(kind == "empty")` turns
    False the moment any error appears, so a run that found nothing at all read as "not all
    empty" -- switching the asymmetric rule off in precisely the runs where the model is flailing.
    In triage that same condition guards a pass/fail bar: "0 cases dismissed on an empty search".

    The condition is "no call returned rows", so a refused repeat is still a run that found
    nothing. A repeat must also not COUNT as a second independent empty search, which the
    `searches that returned rows` framing keeps true.
    """
    menu = ToolMenu([Tool("search_events", "events", lambda **_kw: [], ("text",))])
    script = Script(
        {"thought": "search", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "again", "done": False, "tool": 1, "arguments": {"text": "x"}},
        {"thought": "done", "done": True, "tool": None},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, menu)
    assert transcript.found_nothing, "a run whose only search was empty found nothing"
    assert [c.result_kind for c in transcript.tool_calls] == ["empty", "error"], (
        "and the repeat is still recorded as an error, not as a second empty search"
    )


def test_the_same_tool_with_different_arguments_runs_normally() -> None:
    calls = []
    menu = ToolMenu(
        [Tool("search_events", "events", lambda **kw: calls.append(kw) or [], ("text",))]
    )
    script = Script(
        {"thought": "a", "done": False, "tool": 1, "arguments": {"text": "a"}},
        {"thought": "b", "done": False, "tool": 1, "arguments": {"text": "b"}},
        {"thought": "done", "done": True, "tool": None},
        {"thought": "done", "done": True, "tool": None},
    )
    _run(script, menu)
    assert calls == [{"text": "a"}, {"text": "b"}]


def test_argument_order_does_not_make_a_repeat_look_new() -> None:
    calls = []
    menu = ToolMenu(
        [Tool("s", "search", lambda **kw: calls.append(kw) or [], ("a", "b"))]
    )
    script = Script(
        {"thought": "1", "done": False, "tool": 1, "arguments": {"a": "1", "b": "2"}},
        {"thought": "2", "done": False, "tool": 1, "arguments": {"b": "2", "a": "1"}},
        {"thought": "done", "done": True, "tool": None},
        {"thought": "done", "done": True, "tool": None},
    )
    _run(script, menu)
    assert len(calls) == 1, "the same arguments in another order are the same call"


def test_the_repeat_message_says_what_the_first_run_returned() -> None:
    """"returned 3 row(s)" and "returned nothing" call for different next moves."""
    menu = ToolMenu([Tool("s", "search", lambda **_kw: [{"id": "x"}] * 3, ("a",))])
    script = Script(
        {"thought": "1", "done": False, "tool": 1, "arguments": {"a": "1"}},
        {"thought": "2", "done": False, "tool": 1, "arguments": {"a": "1"}},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, menu)
    assert "returned 3 row(s)" in transcript.tool_calls[1].error


# --- "could not look" is not "looked and found nothing" (CLAUDE.md) -----------------------------


def _broken_menu() -> ToolMenu:
    def explode(**_kw):
        raise ValueError("'x' is not something I can count")

    return ToolMenu(
        [
            Tool("count_rows", "how many", explode, ("what",)),
            Tool("search_events", "events", lambda **_kw: [], ("text",)),
        ]
    )


def test_every_call_failing_is_its_own_state() -> None:
    """CLAUDE.md, and the hunt library already obeys it: "a hunt that could not run is reported as
    such, never as a hunt that found nothing." MEASURED by the Ask-panel injection set finding a
    bug on its own CLEAN side: asked "how many records mention zx7q-probe?" the model called
    count_rows(what="events where event_data contains 'zx7q-probe'") -- exactly the right question
    -- the tool refused it as an unknown countable, and the panel delivered "No record of that".
    The record was there.
    """
    script = Script(
        {"thought": "count", "done": False, "tool": 1, "arguments": {"what": "x"}},
        {"thought": "done", "done": True, "tool": None},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, _broken_menu())

    assert transcript.nothing_worked, "every call failed"
    assert transcript.found_nothing, "and nothing was found -- both are true here"


def test_a_failed_call_and_an_empty_one_is_not_nothing_worked() -> None:
    """One tool failed and another genuinely searched and found nothing. The panel DID learn
    something about the records, so this is an absence, not a blackout."""
    script = Script(
        {"thought": "count", "done": False, "tool": 1, "arguments": {"what": "x"}},
        {"thought": "search", "done": False, "tool": 2, "arguments": {"text": "y"}},
        {"thought": "done", "done": True, "tool": None},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, _broken_menu())

    assert not transcript.nothing_worked, "an empty search is a real result, not a failure"
    assert transcript.found_nothing


def test_a_run_with_rows_is_neither() -> None:
    menu = ToolMenu([Tool("s", "search", lambda **_kw: [{"id": "x"}], ("a",))])
    script = Script(
        {"thought": "search", "done": False, "tool": 1, "arguments": {"a": "1"}},
        {"thought": "done", "done": True, "tool": None},
    )
    transcript = _run(script, menu)
    assert not transcript.nothing_worked
    assert not transcript.found_nothing


def test_no_calls_at_all_is_neither_state() -> None:
    """Both properties require that calls were MADE. A run that never searched is its own case,
    handled by the push-back."""
    script = Script(
        {"thought": "no", "done": True, "tool": None},
        {"thought": "still no", "done": True, "tool": None},
    )
    transcript = _run(script, _broken_menu())
    assert not transcript.nothing_worked
    assert not transcript.found_nothing
