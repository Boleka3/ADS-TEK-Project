"""The "Ask the agent" panel (BUILD-SPEC §18).

Generic: capabilities register read-only tools, the panel runs a ReAct loop over them and answers
with citations. §18's rules, each enforced here rather than requested in a prompt:

- **Read-only tools only.** Tools are registered with a ``writes`` flag and :class:`AskPanel`
  refuses to register one that is not read-only. The chat cannot start scans, block anything or
  write memory because there is no tool that could.
- **Every claim cites an ID**, and the same mechanical check as §13 rejects ids that do not exist.
  An answer with an unverifiable citation is returned as a refusal, not as an answer with a
  caveat.
- **"No record" is said as "no record", never "safe".** :func:`no_record_phrasing` is the exact
  wording, and a test asserts the answer never claims safety from an absence.
- **Actions are proposals only**: they come back as :class:`Proposal` objects the dashboard renders
  as buttons through normal approval. Nothing is executed here.
- **Priority 2** in the gateway, because a person is waiting (§15).
- **Every Q&A to the ledger**, and nothing said in chat becomes Tier 2 without a promotion door.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from security_agent.core.harness.loop import LoopTranscript, run_react_loop
from security_agent.core.harness.react import Tool, ToolMenu, prompt_for
from security_agent.core.model.gateway import ModelGateway, ModelRequest, Priority, Truncated

#: §18: the panel runs at priority 2 -- a person is waiting for the answer.
ASK_PRIORITY = Priority.HUMAN

#: How many tools one question may use. A chat answer that costs eight queries is not a chat
#: answer; the review queue is where deep work belongs.
ASK_TOOL_BUDGET = 5

ANSWER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "answer": {"type": "string"},
        "cited_ids": {"type": "array", "items": {"type": "string"}},
        "no_record": {"type": "boolean"},
        "proposals": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "why": {"type": "string"},
                },
                "required": ["action", "why"],
            },
        },
    },
    "required": ["answer", "cited_ids", "no_record"],
}

NO_RECORD_PHRASE = "No record of that in what the agent has stored."


def no_record_phrasing(question: str) -> str:
    """§18: "No record" is said as "no record", never "safe".

    The distinction is the whole value of the panel. "We have no record of that address" is a
    statement about our logs; "that address is safe" is a statement about the world, and the second
    one is never something a log search can support.
    """
    return (
        f"{NO_RECORD_PHRASE} That is a statement about the agent's own records for "
        f"{question.strip()[:80]!r}, not a statement that anything is safe or absent."
    )


class NotReadOnly(ValueError):
    """A tool that could change something was offered to the chat panel."""


@dataclass(frozen=True)
class Proposal:
    """An action the chat suggests. It is a button, not a command."""

    action: str
    why: str

    def as_dict(self) -> dict[str, str]:
        return {"action": self.action, "why": self.why, "executed": "false"}


@dataclass
class Answer:
    question: str
    text: str
    cited_ids: list[str] = field(default_factory=list)
    resolved_ids: list[str] = field(default_factory=list)
    proposals: list[Proposal] = field(default_factory=list)
    no_record: bool = False
    rejected: str | None = None
    tool_calls: list[Any] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.rejected is None

    @property
    def searches_run(self) -> int:
        return len(self.tool_calls)


@dataclass(frozen=True)
class AskTool:
    """A read-only tool a capability offers the panel."""

    name: str
    description: str
    run: Callable[..., Any]
    arguments: tuple[str, ...] = ()
    #: Declared, and checked. A tool that writes cannot be registered.
    writes: bool = False
    #: What kind of id this tool's results can be cited as.
    id_kind: str = "event"


class AskPanel:
    def __init__(
        self,
        gateway: ModelGateway,
        *,
        id_checker: Callable[[Sequence[str]], tuple[list[str], list[str]]],
        ledger=None,
        clock=None,
    ) -> None:
        self.gateway = gateway
        self.id_checker = id_checker
        self.ledger = ledger
        self.clock = clock
        self._tools: list[AskTool] = []

    def register(self, tool: AskTool) -> None:
        """§18: read-only tools only. A writing tool is refused, not quietly allowed."""
        if tool.writes:
            raise NotReadOnly(
                f"tool {tool.name!r} declares that it writes. The Ask panel is read-only: it "
                "cannot start scans, block anything or write memory (§18)."
            )
        self._tools.append(tool)

    @property
    def menu(self) -> ToolMenu:
        return ToolMenu(
            [
                Tool(t.name, t.description, t.run, t.arguments)
                for t in self._tools
            ]
        )

    def ask(self, question: str) -> Answer:
        from security_agent.core.harness.react import EvidenceBook

        answer = Answer(question=question, text="")
        menu = self.menu
        if not self._tools:
            answer.rejected = "no read-only tools are registered, so nothing can be answered"
            return answer

        def ask_json(prompt: str, schema: dict[str, Any]) -> dict[str, Any] | None:
            request = ModelRequest(
                prompt=prompt,
                purpose="ask_panel",
                priority=ASK_PRIORITY,
                response_schema=schema,
                template_version="ask-v1",
            )
            try:
                return self.gateway.call(request).parsed()
            except (Truncated, ValueError):
                return None

        transcript = run_react_loop(
            ask=ask_json,
            book=EvidenceBook(),
            menu=menu,
            task=(
                "A person has asked the agent a question. Use the read-only tools to find the "
                "answer in what the agent has stored.\n\n"
                f"QUESTION: {json.dumps(question)}\n\n"
                "Search before answering. If the records do not contain the answer, say so."
            ),
            budget=ASK_TOOL_BUDGET,
        )
        answer.tool_calls = list(transcript.tool_calls)

        final = ask_json(
            prompt_for(
                f"QUESTION: {json.dumps(question)}\n\n"
                f"{transcript.render()}\n\n"
                "Answer the question from the search results above.\n"
                "- Cite the id of every record you rely on, in cited_ids.\n"
                "- If the records do not contain the answer, set no_record to true and say so. "
                "Never say anything is safe because a search was empty.\n"
                "- Any action you suggest goes in proposals. Nothing you write is executed."
            ),
            ANSWER_SCHEMA,
        )
        if final is None:
            answer.rejected = "the model call was rejected (truncated or not valid JSON)"
            self._record(answer)
            return answer

        answer.text = str(final.get("answer") or "")
        answer.cited_ids = [str(i) for i in (final.get("cited_ids") or [])]
        answer.no_record = bool(final.get("no_record"))
        answer.proposals = [
            Proposal(action=str(p.get("action")), why=str(p.get("why")))
            for p in (final.get("proposals") or [])
            if isinstance(p, dict)
        ]

        # §18: the same mechanical check. An id that does not exist invalidates the answer.
        resolved, unknown = self.id_checker(answer.cited_ids)
        answer.resolved_ids = resolved
        if unknown:
            answer.rejected = (
                "the answer cited records that do not exist: "
                + ", ".join(sorted(unknown)[:5])
                + ". An answer whose citations cannot be checked is not an answer."
            )
            self._record(answer)
            return answer

        # An answer that found nothing must SAY nothing was found, not imply safety.
        if answer.no_record or (not resolved and transcript.all_empty):
            answer.no_record = True
            answer.text = no_record_phrasing(question) + (
                f"\n\n{answer.text}" if answer.text else ""
            )

        self._record(answer)
        return answer

    def _record(self, answer: Answer) -> None:
        """§18: every Q&A goes to the ledger."""
        if self.ledger is None:
            return
        from security_agent.core.ledger import ResultKind

        if answer.rejected:
            kind = ResultKind.REFUSED
            result = answer.rejected
        elif answer.no_record:
            kind = ResultKind.EMPTY
            result = "no record (NOT 'safe')"
        else:
            kind = ResultKind.ROWS
            result = answer.text[:300]

        self.ledger.append(
            actor="core/ask",
            action="ask",
            input=answer.question[:300],
            result=result,
            result_kind=kind,
            at=self.clock() if self.clock else None,
            details={
                "cited_ids": answer.cited_ids,
                "resolved_ids": answer.resolved_ids,
                "searches_run": answer.searches_run,
                "no_record": answer.no_record,
                "proposals": [p.as_dict() for p in answer.proposals],
                "rejected": answer.rejected,
                "nothing_executed": True,
                "tier2_requires_a_door": True,
            },
        )
