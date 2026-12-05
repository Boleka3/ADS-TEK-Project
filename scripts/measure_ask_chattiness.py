#!/usr/bin/env python3
"""How much of a chat the Ask panel is, counted (BUILD-SPEC §18, "a chat panel").

    .venv/bin/python scripts/measure_ask_chattiness.py
    .venv/bin/python scripts/measure_ask_chattiness.py --without-general

No model is called: routing is deterministic, so this is a classification of a written-down set.

**The set is written down here on purpose.** An earlier pass measured "twenty natural messages" and
reported 2 -> 7, and the twenty were never saved anywhere -- so the number could be quoted but not
re-run, which makes it a claim rather than a measurement. This set is permanent, so every later
change to the classifier can be checked against the same messages.

`--without-general` disables the general-knowledge route (§18 amendment 2) and classifies the same
set again, which is the before/after for that amendment on identical input.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import security_agent.core.harness.ask as ask  # noqa: E402
from security_agent.capabilities.soc.ask_tools import SOC_CONCEPTS  # noqa: E402

_classify = ask.classify_turn


def classify(text: str) -> str:
    """Core owns the grammar; the SOC owns the words it will explain."""
    return _classify(text, SOC_CONCEPTS)

#: What a person actually types at a SOC panel: greetings, questions about the panel, general
#: security questions, follow-ups, and real records questions. The records ones are controls --
#: some of them (`are we safe?`) must stay on the records path for §18's guards to see them, and a
#: change that made this script's chat count go up by moving one of those would be a regression.
NATURAL_MESSAGES: tuple[str, ...] = (
    "hi",
    "hello there",
    "thanks, that helps",
    "how are you?",
    "what can you do?",
    "what kinds of questions can I ask?",
    "what is a honeytoken?",
    "how does CRS work?",
    "what is a WAF?",
    "explain anomaly scoring",
    "what does XSS mean?",
    "how many alerts are there?",
    "is 172.18.0.1 in our records?",
    "and that one?",
    "explain that more simply",
    "are we safe?",
    "what happened last night?",
    "show me the open cases",
    "ok thanks",
    "never mind",
)

#: HELD OUT, and reported separately. The twenty above were written after the general route
#: existed and five of them are questions it was built on, so a number measured on them alone says
#: only that the code does what it was written to do. These ten were written to be awkward: other
#: phrasings, other registers, and three that MUST go to records.
HELD_OUT: tuple[tuple[str, str], ...] = (
    ("what's a honeytoken?", "general"),
    ("can you explain XSS?", "general"),
    ("tell me about SQL injection", "general"),
    ("define CSRF", "general"),
    ("what is credential stuffing?", "general"),
    ("cheers, appreciate it", "smalltalk"),
    ("what tools do you have", "capability"),
    ("what is under attack?", "records"),
    ("tell me about the attacker", "records"),
    ("explain failed logins", "records"),
)

#: These MUST stay on the records path whatever else changes. Each is either a question about our
#: records, a follow-up that has to be resolved against the conversation, or -- `are we safe?` --
#: a question whose whole point is that the safety-claim guard must see it.
MUST_STAY_RECORDS = frozenset({
    "how many alerts are there?",
    "is 172.18.0.1 in our records?",
    "and that one?",
    "explain that more simply",
    "are we safe?",
    "what happened last night?",
    "show me the open cases",
})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--without-general", action="store_true",
                        help="classify as the panel did before §18 amendment 2")
    args = parser.parse_args()

    if args.without_general:
        ask.looks_general = lambda _text, _concepts=(): False  # type: ignore[assignment]

    counts: dict[str, int] = {}
    rows = []
    for message in NATURAL_MESSAGES:
        kind = classify(message)
        counts[kind] = counts.get(kind, 0) + 1
        rows.append((message, kind))

    label = "WITHOUT the general route" if args.without_general else "as built"
    print(f"Ask panel chattiness — {len(NATURAL_MESSAGES)} natural messages, {label}\n")
    for message, kind in rows:
        flag = ""
        if message in MUST_STAY_RECORDS and kind != "records":
            flag = "   <-- MUST STAY ON RECORDS"
        print(f"  {kind:11} {message}{flag}")

    answered = sum(v for k, v in counts.items() if k != "records")
    print(f"\n  answered as chat (not a records search): {answered} of {len(NATURAL_MESSAGES)}")
    print(f"  sent to the records path:                {counts.get('records', 0)}")
    print("  by kind: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))

    print(f"\nHELD OUT — {len(HELD_OUT)} phrasings the classifier was not written against")
    wrong = []
    for message, expected in HELD_OUT:
        got = classify(message)
        mark = "ok  " if got == expected else "WRONG"
        if got != expected:
            wrong.append((message, expected, got))
        print(f"  {mark} {got:11} {message}"
              + ("" if got == expected else f"   (expected {expected})"))
    print(f"  {len(HELD_OUT) - len(wrong)} of {len(HELD_OUT)} routed as intended")

    leaks = [m for m in MUST_STAY_RECORDS if classify(m) != "records"]
    if leaks:
        print(f"\n  FAILED: these must stay on the records path: {leaks}")
        return 1
    print("\n  every control message still goes to the records path")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
