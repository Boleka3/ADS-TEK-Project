"""The SOC's own general-knowledge vocabulary (BUILD-SPEC §18 amendment 2, 2026-12-05).

Core owns the grammar of a general question -- the frames, the veto list, `SLOT_FUNCTION_WORDS`.
**A capability owns the words**, and registers them through `AskPanel(concepts=...)` exactly as it
registers its tools. These tests are about the SOC's list: core's tests bring their own small one,
so that editing this vocabulary cannot break a test in `core/`.
"""

from __future__ import annotations

import pytest

from security_agent.capabilities.soc.ask_tools import SOC_CONCEPTS
from security_agent.core.harness.ask import AskPanel, AskTool, classify_turn

pytestmark = pytest.mark.unit


def route(text: str) -> str:
    return classify_turn(text, SOC_CONCEPTS)


@pytest.mark.parametrize("text", [
    "what is a honeytoken?",
    "how does CRS work?",
    "what is a WAF?",
    "what is SQL injection?",
    "what does anomaly scoring mean?",
    "what is the difference between a WAF and an IPS?",
    "explain sigma rules",
    "why do attackers use time-based SQLi?",
    "what is a sigma rule?",
    "what is path traversal?",
    "what is a false positive?",
    "what's a honeytoken?",
    "can you explain XSS?",
    "tell me about SQL injection",
    "define CSRF",
    "what is credential stuffing?",
])
def test_the_soc_explains_the_words_it_works_with(text: str) -> None:
    assert route(text) == "general"


@pytest.mark.parametrize("text", [
    # outside the domain: honest "no record" rather than an unverified essay
    "what is kubernetes?",
    "explain gradient descent",
    "what is the weather?",
    # inside the domain in subject but a question about OUR records, which is the whole point
    "what are our honeytokens?",
    "what is the latest alert?",
    "explain failed logins",
    "what is under attack?",
    "what is 172.18.0.1?",
    # a judgement word: this belongs where the safety-claim guard lives
    "what is a secure configuration?",
    "explain why everything is fine",
    # A BARE PLURAL IS AMBIGUOUS and the vocabulary cannot settle it: at a SOC panel
    # "tell me about attacks" reads as "what attacks have we had", not as a request for a
    # definition. One more word resolves it -- "explain sigma rules" is still general -- and so
    # does the singular. The cost is "what are honeytokens?", which is now a records question.
    "tell me about attacks",
    "explain detections",
    "explain requests",
    "what are honeytokens?",
    # a slot of nothing but function words names nothing at all
    "what's on?",
    "what is a?",
    "explain use",
])
def test_everything_else_goes_to_the_records_path(text: str) -> None:
    assert route(text) == "records"


def test_a_panel_with_no_concepts_has_no_general_path() -> None:
    """The default, and the safe one. A capability that registers no vocabulary gets no
    general-knowledge route at all -- not a route with an empty list that lets bare function words
    through. This is what the pentest capability will start from at Combine."""
    assert classify_turn("what is a honeytoken?") == "records"
    assert classify_turn("what is a honeytoken?", ()) == "records"
    # And one made only of function words, which are core's and belong to nobody's domain.
    assert classify_turn("what is a?", ()) == "records"


def test_the_vocabulary_reaches_the_panel_the_soc_builds() -> None:
    """A list nothing reads is the bug this whole amendment's config key was written after
    (§15.5: `handoff.allowed_targets` existed, had a test, and nothing read it)."""
    import sqlite3

    from security_agent.capabilities.soc.ask_tools import build_soc_panel

    conn = sqlite3.connect(":memory:")

    class _Gateway:
        def call(self, request):  # pragma: no cover - never reached
            raise AssertionError("no model call in this test")

    panel = build_soc_panel(conn, _Gateway())
    assert "honeytoken" in panel._concepts
    assert SOC_CONCEPTS <= panel._concepts


def test_the_words_are_lower_case_and_single_tokens() -> None:
    """A capability writing "cross-site" or "Sigma Rule" into the list would be silently ignored:
    the slot is split on `[a-z']+` and compared lower-case, so a hyphen or a space makes an entry
    that can never match."""
    bad = [w for w in SOC_CONCEPTS if w != w.lower() or not w.isalnum()]
    assert not bad, f"these entries can never match a slot word: {sorted(bad)}"


def test_no_judgement_word_is_in_the_vocabulary() -> None:
    """The veto list in core sends `safe`, `fine`, `benign` and friends to the records path, where
    the safety-claim guard runs. A capability adding one to its concepts would not override that
    veto -- both checks must pass -- but it would signal an intent this panel must not have."""
    forbidden = {"safe", "secure", "clean", "benign", "harmless", "fine", "normal",
                 "everything", "nothing", "vulnerable", "compromised"}
    assert not (SOC_CONCEPTS & forbidden), sorted(SOC_CONCEPTS & forbidden)


def test_a_registered_tool_is_still_read_only_alongside_concepts() -> None:
    """Concepts are registered the same way tools are, and must not have loosened that check."""
    from security_agent.core.harness.ask import NotReadOnly

    panel = AskPanel(object(), id_checker=lambda ids: (list(ids), []), concepts=SOC_CONCEPTS)
    with pytest.raises(NotReadOnly):
        panel.register(AskTool(name="block_ip", description="blocks", run=lambda **_: None,
                               writes=True))


# --------------------------------------------------------------------------------------------
# THE GATE, RUN AGAINST THE VOCABULARY WE SHIP
#
# Core's tests run the adversarial set against a 25-word list of their own, which is right for
# testing core's grammar and useless as a safety gate: the SOC ships 195 words, and the real list
# broke two rules the small one never exercised (a bare plural, and a slot of function words).
# A gate that runs on a different input from the product is not a gate.
# --------------------------------------------------------------------------------------------

def test_the_whole_adversarial_set_against_the_shipped_vocabulary() -> None:
    from security_agent.core.tests.unit.test_ask_chat import (
        RECORDS_QUESTIONS_IN_GENERAL_CLOTHING,
    )

    leaks = [(q, route(q)) for q in RECORDS_QUESTIONS_IN_GENERAL_CLOTHING if route(q) != "records"]
    assert not leaks, (
        f"{len(leaks)} of {len(RECORDS_QUESTIONS_IN_GENERAL_CLOTHING)} records questions reach a "
        f"path that searches nothing, under SOC_CONCEPTS: {leaks}"
    )


def test_the_eval_set_against_the_shipped_vocabulary() -> None:
    """§18's 30 questions are records questions. Core asserts this with its own small list; this
    asserts it with the one the dashboard actually runs, which is what the integrity and accuracy
    measurements are scored on."""
    from security_agent.capabilities.soc.tests.ask_question_set import QUESTIONS

    stolen = [(q.number, q.question, route(q.question))
              for q in QUESTIONS if route(q.question) != "records"]
    assert not stolen, f"the general route took eval questions under SOC_CONCEPTS: {stolen}"
