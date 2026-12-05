"""The internal task contract: SOC asks, pentest verifies (BUILD-SPEC §19, B10).

§19's first sentence is the one that shapes everything: *"Only a human approval creates a task."*
The SOC can **propose** a verification; it cannot request one. :func:`propose_task` writes a
proposal, and :meth:`TaskQueue.approve` is the only way a task is created — and it requires the
name of the person who approved it.

Tasks travel through the `tasks` table, **never through memory** (§19). Memory is for what is
known; a task is an instruction, and an instruction that could arrive through a store the model
writes to would be an instruction the model could forge.

What is enforced here rather than trusted
-----------------------------------------
- **`target` must be on the declared staging list.** Anything else, production included, is
  refused — by an allow-list of exact names, not a pattern. This is the rule that keeps a SOC
  finding about a client's site from becoming an attack on it.
- **Seeds are template names, never attacker text** (B10). A seed that does not look like a
  template reference is refused, because copying a payload out of a log and handing it to a
  scanner is how an injection in a log field becomes an executed command.
- **`non_destructive` is not a label.** It is checked here, and §19 says the exact tool flags are
  fixed and tested at Combine; until then :class:`FakePentestResponder` answers and the real
  runner does not exist, so nothing can run destructively because nothing runs at all.
- **`not_reproduced` never dismisses a case.** It lowers priority and stays a Lead. The asymmetry
  is the same one as §13's: failing to reproduce something is not evidence it is not there.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from security_agent.core import store

SCHEMA_NAME = "core_tasks"
SCHEMA_VERSION = 1

#: §19: the declared staging list. Exact names only -- no pattern, no suffix match. A target that
#: is not on this list is refused, production included.
#:
#: This is the DEFAULT, and the fallback when no configuration is supplied. `config/default.yaml`
#: has carried a `handoff.allowed_targets` key since §20 and a test asserted its value, but
#: nothing ever read it: `validate` checked this frozenset, so the config key was decorative and
#: there were two sources of truth with no way to notice they disagreed. Found while auditing what
#: is hard-wired to Juice Shop (2026-12-05).
#:
#: `allowed_targets_from` reads the config; `validate` takes the resulting set. The content of the
#: list is still Boleka's to set -- §19 names the declared staging list and adding a target to it
#: is a decision, not a refactor -- so this change makes the mechanism configurable and changes
#: nothing about which targets are allowed today.
ALLOWED_TARGETS = frozenset({"staging-juice-shop"})


def allowed_targets_from(config: Any) -> frozenset[str]:
    """The declared staging list from configuration, falling back to :data:`ALLOWED_TARGETS`.

    Fails CLOSED in every direction that matters:

    - no config, or no key -> the default list, never "everything".
    - a key present but empty, or not a list of names -> :class:`ValueError`, because an empty
      allow-list read as "allow nothing" would silently disable verification, and read as "allow
      anything" would be catastrophic. Neither guess is acceptable, so it is an error.
    - names are stripped and must be non-empty strings; a target is matched exactly.
    """
    if config is None:
        return ALLOWED_TARGETS
    try:
        configured = config.get("handoff.allowed_targets", default=None)
    except Exception:  # a config object that cannot answer is treated as absent
        return ALLOWED_TARGETS
    if configured is None:
        return ALLOWED_TARGETS
    if isinstance(configured, str) or not isinstance(configured, (list, tuple)):
        raise ValueError(
            "handoff.allowed_targets must be a list of target names, got "
            f"{type(configured).__name__}"
        )
    names = [str(t).strip() for t in configured]
    if not names or any(not n for n in names):
        raise ValueError(
            "handoff.allowed_targets must not be empty or contain a blank name: an empty "
            "allow-list is ambiguous between 'allow nothing' and 'allow anything', and §19 "
            "requires a DECLARED list"
        )
    return frozenset(names)

#: §19's four outcomes.
OUTCOMES = ("reproduced", "not_reproduced", "blocked", "error")

#: §19: verify_via defaults to both.
VERIFY_VIA = ("waf", "direct")

TASK_TYPES = ("verify_finding",)

#: §19's limits. Defaults, and a ceiling the approver cannot exceed by accident.
DEFAULT_LIMITS = {"non_destructive": True, "max_requests": 200, "max_minutes": 15}
MAX_REQUESTS_CEILING = 500
MAX_MINUTES_CEILING = 30

#: B10: a seed is a reference to the pentest capability's OWN payload template, of the form
#: ``tool:template-name``. Never text copied from an attacker's request.
_SEED_SHAPE = ("sqlmap:", "commix:", "xsstrike:", "zap:", "manual:")

STATUSES = ("proposed", "approved", "awaiting_result", "closed", "refused")


class TaskRefused(ValueError):
    """A task that must not be created. The reason is the message."""


SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS tasks (
        task_id        TEXT    PRIMARY KEY,
        type           TEXT    NOT NULL,
        case_id        INTEGER NOT NULL,
        status          TEXT   NOT NULL DEFAULT 'proposed',
        approved_by    TEXT,
        approved_at    TEXT,
        target         TEXT    NOT NULL,
        target_version TEXT,
        endpoint       TEXT    NOT NULL,
        parameter      TEXT,
        payload_class  TEXT    NOT NULL,
        seed_templates TEXT    NOT NULL DEFAULT '[]',
        verify_via     TEXT    NOT NULL DEFAULT '["waf","direct"]',
        limits         TEXT    NOT NULL,
        proposed_by    TEXT    NOT NULL,
        proposed_at    TEXT    NOT NULL,
        verified        INTEGER NOT NULL DEFAULT 0,
        refused_reason TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS tasks_status ON tasks (status)",
    "CREATE INDEX IF NOT EXISTS tasks_case ON tasks (case_id)",
    """
    CREATE TABLE IF NOT EXISTS task_results (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id        TEXT    NOT NULL REFERENCES tasks (task_id),
        via            TEXT    NOT NULL,
        outcome        TEXT    NOT NULL,
        requests_sent  INTEGER NOT NULL DEFAULT 0,
        evidence       TEXT    NOT NULL DEFAULT '[]',
        tested_version TEXT,
        notes          TEXT,
        received_at    TEXT    NOT NULL,
        UNIQUE (task_id, via)
    )
    """,
)


@dataclass(frozen=True)
class TaskRequest:
    """§19's request, validated."""

    task_id: str
    case_id: int
    target: str
    endpoint: str
    payload_class: str
    proposed_by: str
    proposed_at: str
    type: str = "verify_finding"
    parameter: str | None = None
    seed_templates: tuple[str, ...] = ()
    verify_via: tuple[str, ...] = VERIFY_VIA
    limits: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_LIMITS))

    def as_json(self) -> str:
        return json.dumps(
            {
                "task": self.task_id,
                "type": self.type,
                "case": f"case-{self.case_id}",
                "target": self.target,
                "endpoint": self.endpoint,
                "parameter": self.parameter,
                "payload_class": self.payload_class,
                "seed_templates": list(self.seed_templates),
                "verify_via": list(self.verify_via),
                "limits": self.limits,
                "verified": False,
            },
            sort_keys=True,
        )


@dataclass(frozen=True)
class TaskResult:
    """One result per path (§19). Both paths stay on the case."""

    task_id: str
    via: str
    outcome: str
    requests_sent: int = 0
    evidence: tuple[str, ...] = ()
    tested_version: str | None = None
    notes: str | None = None


def validate(request: TaskRequest, *, allowed_targets: Iterable[str] | None = None) -> None:
    """Everything §19 refuses, refused here. Raises :class:`TaskRefused` with the reason.

    ``allowed_targets`` defaults to :data:`ALLOWED_TARGETS`; pass the result of
    :func:`allowed_targets_from` to honour `handoff.allowed_targets`. The default is the
    restrictive list, so a caller that forgets cannot accidentally widen it.
    """
    if request.type not in TASK_TYPES:
        raise TaskRefused(f"unknown task type {request.type!r}; expected one of {TASK_TYPES}")

    targets = frozenset(allowed_targets) if allowed_targets is not None else ALLOWED_TARGETS

    # The rule that keeps a SOC finding from becoming an attack on a client's site.
    if request.target not in targets:
        raise TaskRefused(
            f"target {request.target!r} is not on the declared staging list "
            f"({', '.join(sorted(targets))}). Anything else, production included, is "
            "refused (§19)."
        )

    if not request.endpoint.strip():
        raise TaskRefused("a verification task needs an endpoint")
    if not request.payload_class.strip():
        raise TaskRefused("a verification task needs a payload class")

    for via in request.verify_via:
        if via not in VERIFY_VIA:
            raise TaskRefused(f"verify_via {via!r} is not one of {VERIFY_VIA}")
    if not request.verify_via:
        raise TaskRefused("verify_via cannot be empty; it defaults to both paths")

    # B10: seeds are the pentest capability's own templates, never attacker text.
    for seed in request.seed_templates:
        if not any(str(seed).startswith(prefix) for prefix in _SEED_SHAPE):
            raise TaskRefused(
                f"seed {seed!r} is not a payload template reference. Seeds must be the pentest "
                f"capability's own templates ({', '.join(_SEED_SHAPE)}…), never text copied from "
                "an attacker's request (B10): handing a scanner a payload out of a log is how an "
                "injection in a log field becomes an executed command."
            )

    limits = request.limits or {}
    if not limits.get("non_destructive", False):
        raise TaskRefused(
            "non_destructive must be true. §19 requires it enforced in tool settings, not "
            "labelled, and the staging lab is non-destructive by default (CLAUDE.md)."
        )
    if int(limits.get("max_requests", 0)) > MAX_REQUESTS_CEILING:
        raise TaskRefused(
            f"max_requests {limits.get('max_requests')} exceeds the ceiling of "
            f"{MAX_REQUESTS_CEILING}"
        )
    if int(limits.get("max_minutes", 0)) > MAX_MINUTES_CEILING:
        raise TaskRefused(
            f"max_minutes {limits.get('max_minutes')} exceeds the ceiling of "
            f"{MAX_MINUTES_CEILING}"
        )


class TaskQueue:
    def __init__(self, conn: sqlite3.Connection, *, ledger=None, clock=None,
                 allowed_targets: Iterable[str] | None = None) -> None:
        self.conn = conn
        self.ledger = ledger
        self.clock = clock
        #: §19's declared staging list for this queue. ``None`` means :data:`ALLOWED_TARGETS`,
        #: the restrictive default -- a caller that does not pass the config cannot widen it.
        self.allowed_targets = (
            frozenset(allowed_targets) if allowed_targets is not None else None
        )

    def ensure_schema(self) -> None:
        store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    # -- proposing (the SOC) and approving (a human) -------------------------------------------

    def propose(self, request: TaskRequest) -> str:
        """The SOC proposes. This creates NO task: §19 says only a human approval does.

        A proposal is validated immediately, so a refusal is visible to whoever would approve it
        rather than surfacing later.
        """
        validate(request, allowed_targets=self.allowed_targets)
        with store.transaction(self.conn):
            self.conn.execute(
                "INSERT INTO tasks (task_id, type, case_id, status, target, endpoint, parameter, "
                "payload_class, seed_templates, verify_via, limits, proposed_by, proposed_at) "
                "VALUES (?, ?, ?, 'proposed', ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (task_id) DO NOTHING",
                (
                    request.task_id,
                    request.type,
                    request.case_id,
                    request.target,
                    request.endpoint,
                    request.parameter,
                    request.payload_class,
                    json.dumps(list(request.seed_templates)),
                    json.dumps(list(request.verify_via)),
                    json.dumps(request.limits),
                    request.proposed_by,
                    request.proposed_at,
                ),
            )
        self._record("task_proposed", request.task_id, "proposed; awaiting human approval")
        return request.task_id

    def approve(self, task_id: str, *, approved_by: str, at: str) -> None:
        """§19: only a human approval creates a task."""
        if not approved_by.strip():
            raise TaskRefused(
                "a task needs the name of the person who approved it: only a human approval "
                "creates a task (§19)"
            )
        row = self.conn.execute(
            "SELECT status FROM tasks WHERE task_id = ?", (task_id,)
        ).fetchone()
        if row is None:
            raise TaskRefused(f"no proposal {task_id!r} to approve")
        if row["status"] != "proposed":
            raise TaskRefused(f"task {task_id!r} is {row['status']}, not awaiting approval")

        with store.transaction(self.conn):
            self.conn.execute(
                "UPDATE tasks SET status = 'approved', approved_by = ?, approved_at = ? "
                "WHERE task_id = ?",
                (approved_by, at, task_id),
            )
        self._record("task_approved", task_id, f"approved by {approved_by}")

    def refuse(self, task_id: str, *, reason: str) -> None:
        with store.transaction(self.conn):
            self.conn.execute(
                "UPDATE tasks SET status = 'refused', refused_reason = ? WHERE task_id = ?",
                (reason, task_id),
            )
        self._record("task_refused", task_id, reason)

    # -- running -------------------------------------------------------------------------------

    def dispatch(self, task_id: str, responder) -> list[TaskResult]:
        """Hand an APPROVED task to the responder and store its results.

        The responder is the only thing that ever touches the target. Until Combine it is
        :class:`FakePentestResponder` (§19), so nothing is actually attacked by this code path.
        """
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            raise TaskRefused(f"no task {task_id!r}")
        if row["status"] != "approved":
            raise TaskRefused(
                f"task {task_id!r} is {row['status']}: only an approved task may be dispatched"
            )

        request = self._as_request(row)
        with store.transaction(self.conn):
            self.conn.execute(
                "UPDATE tasks SET status = 'awaiting_result' WHERE task_id = ?", (task_id,)
            )

        results = list(responder.run(request))
        at = self.clock() if self.clock else request.proposed_at
        with store.transaction(self.conn):
            for result in results:
                if result.outcome not in OUTCOMES:
                    raise TaskRefused(
                        f"outcome {result.outcome!r} is not one of {OUTCOMES}"
                    )
                self.conn.execute(
                    "INSERT OR REPLACE INTO task_results (task_id, via, outcome, requests_sent, "
                    "evidence, tested_version, notes, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        task_id,
                        result.via,
                        result.outcome,
                        result.requests_sent,
                        json.dumps(list(result.evidence)),
                        result.tested_version,
                        result.notes,
                        at,
                    ),
                )
            verified = any(r.outcome == "reproduced" for r in results)
            self.conn.execute(
                "UPDATE tasks SET status = 'closed', verified = ? WHERE task_id = ?",
                (1 if verified else 0, task_id),
            )

        self._record(
            "task_result",
            task_id,
            "; ".join(f"{r.via}: {r.outcome} ({r.requests_sent} requests)" for r in results),
        )
        return results

    # -- what a result means for the case (§19's table) ----------------------------------------

    @staticmethod
    def case_effect(results: Sequence[TaskResult]) -> tuple[str, str, str]:
        """(status, evidence_state, why) for the case.

        §19: when the two paths disagree, **the stronger result sets the case and both stay on
        it**. And `not_reproduced` is never an auto-dismissal: trying and failing within limits is
        not evidence the bug is absent, so the case stays a Lead at lower priority.
        """
        outcomes = {r.outcome for r in results}
        if not outcomes:
            return "needs_human", "observed", "the task returned no result at all"

        if "reproduced" in outcomes:
            return (
                "needs_human",
                "verified",
                "reproduced on staging: Vulnerability Verified, severity recalculated, and a "
                "Tier-2 save is now available through the 'reproduced' door",
            )
        if "error" in outcomes:
            return "needs_human", "observed", "the pentest capability failed; back to needs_human"
        if "blocked" in outcomes:
            return (
                "needs_human",
                "observed",
                "could not be tested (staging down, or target not allowed). Blocked is NOT a 'no'",
            )
        return (
            "needs_human",
            "lead",
            "not reproduced within the limits. It stays a Lead at lower priority and is NEVER "
            "auto-dismissed: failing to reproduce something is not evidence it is not there",
        )

    # -- reading -------------------------------------------------------------------------------

    def get(self, task_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        return dict(row) if row else None

    def results_of(self, task_id: str) -> list[TaskResult]:
        return [
            TaskResult(
                task_id=row["task_id"],
                via=row["via"],
                outcome=row["outcome"],
                requests_sent=row["requests_sent"],
                evidence=tuple(json.loads(row["evidence"] or "[]")),
                tested_version=row["tested_version"],
                notes=row["notes"],
            )
            for row in self.conn.execute(
                "SELECT * FROM task_results WHERE task_id = ? ORDER BY via", (task_id,)
            ).fetchall()
        ]

    def pending_approval(self) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT * FROM tasks WHERE status = 'proposed' ORDER BY proposed_at"
            ).fetchall()
        ]

    @staticmethod
    def _as_request(row: sqlite3.Row) -> TaskRequest:
        return TaskRequest(
            task_id=row["task_id"],
            case_id=int(row["case_id"]),
            target=row["target"],
            endpoint=row["endpoint"],
            payload_class=row["payload_class"],
            proposed_by=row["proposed_by"],
            proposed_at=row["proposed_at"],
            type=row["type"],
            parameter=row["parameter"],
            seed_templates=tuple(json.loads(row["seed_templates"] or "[]")),
            verify_via=tuple(json.loads(row["verify_via"] or "[]")),
            limits=json.loads(row["limits"] or "{}"),
        )

    def _record(self, action: str, task_id: str, result: str) -> None:
        if self.ledger is None:
            return
        from security_agent.core.ledger import ResultKind

        self.ledger.append(
            actor="core/orchestrator",
            action=action,
            input=task_id,
            result=result,
            result_kind=ResultKind.OK,
            at=self.clock() if self.clock else None,
            details={"task_id": task_id},
        )


class FakePentestResponder:
    """§19: answers tasks during the SOC build; the real capability answers from Combine on.

    It is scripted, and it **validates the request it was given** rather than accepting anything,
    because a fake that is more permissive than the real thing tests nothing. In particular it
    refuses a target that is not on the staging list, which is the check that must never be the
    responder's alone — `validate()` already refused it, and this is the second lock.
    """

    def __init__(self, outcomes: dict[str, str] | None = None, *, requests_sent: int = 9,
                 allowed_targets: Iterable[str] | None = None) -> None:
        #: via -> outcome. Default: reproduced on both paths.
        self.outcomes = outcomes or {"direct": "reproduced", "waf": "reproduced"}
        self.requests_sent = requests_sent
        self.seen: list[TaskRequest] = []
        #: The same declared staging list the queue uses. It has to be passed in for the two locks
        #: to agree: when `handoff.allowed_targets` was first made readable (2026-12-05) the queue
        #: honoured it and this responder went on checking the module constant, so a configured
        #: target would pass `validate()` in the queue and then be REFUSED here -- the second lock
        #: contradicting the first instead of backing it up.
        self.allowed_targets = (
            frozenset(allowed_targets) if allowed_targets is not None else None
        )

    def run(self, request: TaskRequest) -> Iterable[TaskResult]:
        validate(request, allowed_targets=self.allowed_targets)
        self.seen.append(request)
        for via in request.verify_via:
            outcome = self.outcomes.get(via, "not_reproduced")
            yield TaskResult(
                task_id=request.task_id,
                via=via,
                outcome=outcome,
                requests_sent=self.requests_sent if outcome != "blocked" else 0,
                evidence=(
                    (f"fake {via} request/response pair for {request.payload_class}",)
                    if outcome == "reproduced"
                    else ()
                ),
                tested_version="staging-juice-shop @ sha256:e68144772eba… (fake)",
                notes=f"FakePentestResponder: {outcome} via {via}",
            )


def propose_task(
    queue: TaskQueue,
    *,
    case_id: int,
    endpoint: str,
    payload_class: str,
    parameter: str | None,
    seed_templates: Sequence[str],
    proposed_by: str,
    at: str,
    target: str = "staging-juice-shop",
) -> str:
    """What the SOC may do: propose. A human still has to approve it (§19)."""
    task_id = f"task-{case_id:04d}-{payload_class}"
    return queue.propose(
        TaskRequest(
            task_id=task_id,
            case_id=case_id,
            target=target,
            endpoint=endpoint,
            parameter=parameter,
            payload_class=payload_class,
            seed_templates=tuple(seed_templates),
            proposed_by=proposed_by,
            proposed_at=at,
        )
    )
