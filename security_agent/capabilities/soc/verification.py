"""Turning a case into a verification task (BUILD-SPEC §19, §16's "Approve pentest check").

§19's contract in `core/orchestrator/tasks.py` was complete and **entirely unwired**:
`propose_task` was called from tests and nowhere else, so §16's *"Approve pentest check — Creates
an internal task (section 19)"* button wrote a ledger entry and produced no task. This module is
the missing piece, and it lives in the SOC because every judgement in it is SOC knowledge: which
CRS family means which payload class, and which endpoint a case was actually attacking.

Three rules from the spec shape all of it
-----------------------------------------
**"Only a human approval creates a task" (§19).** So nothing here runs by itself. :func:`plan_for_
case` reads the case and returns a plan or a refusal; the dashboard calls it when Boleka presses
the button, and the task is proposed and approved in that one human action.

**Seeds are the pentest capability's own templates, never attacker text (B10).** The SOC names a
`payload_class` and a template reference like ``sqlmap:boolean-auth-bypass``; it never passes the
payload it saw. Handing a scanner a payload out of a log is how an injection in a log field becomes
an executed command.

**But the task is not free of attacker text, and saying so was wrong.** The method, the URL path
and the parameter name all come out of the request, because "verify this finding" means verifying
it *where it happened*. What B10 gives is narrower than "no attacker text": the **payload** is
never copied. The target is attacker-written by necessity, so it is constrained instead --
:data:`SAFE_METHODS`, :data:`_SAFE_PATH` and :data:`_SAFE_PARAMETER` refuse anything carrying shell
metacharacters, because §19's ``validate()`` only checks that the endpoint is non-empty and
``GET /x; rm -rf /`` would otherwise reach a tool's command line at Combine.

**Recommend-only (§13, CLAUDE.md).** A plan is a proposal. Nothing here scans, and the task waits
for the pentest capability, which does not exist until Combine.

What is NOT verifiable, said plainly
------------------------------------
Most alert families cannot be verified by a reproduction, and :class:`NotVerifiable` says which and
why rather than returning an empty plan. A scanner hit is not a vulnerability to reproduce; a
honeytoken touch is malicious by design and there is nothing to confirm; an anomaly has no payload
class at all. Offering a verification for those would be theater, and refusing with a reason is
what lets the dashboard explain itself.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from security_agent.capabilities.soc.detection.crs import family_of

#: The tag namespace a rule uses to declare what would settle it: `verify.sqli` and so on.
#:
#: **The rule that detects a thing names what would verify it.** That is declarative, it travels
#: with the rule, and it survives a retitling. The first version of this module matched on CRS
#: family numbers via `family_of(rule_id)` -- which silently produced "7a1" for every Sigma alert,
#: because a Sigma rule's id is a UUID, so every real case in the lab came back "not verifiable".
#: A table of rule titles in Python would have worked and would rot the first time a rule was
#: renamed.
VERIFY_TAG_PREFIX = "verify."

#: payload class -> the pentest capability's OWN template references (B10: never attacker text).
#: This stays in Python, not in the rule: which templates exist is the pentest capability's
#: business, and the rule should not have to know. §19's contract enforces the prefix shape.
SEED_TEMPLATES: dict[str, tuple[str, ...]] = {
    "sqli": ("sqlmap:boolean-blind", "sqlmap:union-based"),
    "xss-reflected": ("xsstrike:reflected-context",),
    "rce-command-injection": ("commix:classic",),
    "lfi-path-traversal": ("manual:lfi-traversal",),
    "rfi": ("manual:rfi-remote-include",),
    "code-injection": ("commix:eval-based",),
    "deserialisation-rce": ("manual:java-deserialisation",),
}

#: CRS families, mapped here rather than tagged, because the CRS rules are **not ours to edit**:
#: they come from the pinned coraza-crs image. Same payload classes, reached a different way.
VERIFIABLE_FAMILIES: dict[str, str] = {
    "942": "sqli",
    "941": "xss-reflected",
    "932": "rce-command-injection",
    "930": "lfi-path-traversal",
    "931": "rfi",
    "933": "code-injection",
    "944": "deserialisation-rce",
}

#: Why a family that IS detected is not a verification candidate. A refusal that explains itself
#: is the difference between "we considered this" and a gap.
UNVERIFIABLE_FAMILIES: dict[str, str] = {
    "911": "a method violation is a policy finding, not a bug to reproduce",
    "913": "a scanner hit means someone scanned us; there is no vulnerability to confirm",
    "920": "a protocol violation is malformed input, not an exploitable finding",
    "949": "an anomaly score is the sum of other rules, not a payload class of its own",
    "955": "an outbound-anomaly score is a response-side signal with nothing to send",
}

#: Why one of OUR OWN rules carries no `verify.` tag. Keyed by rule title, and used only to
#: explain a refusal -- never to decide one. The decision is the tag's absence.
UNVERIFIABLE_RULES: dict[str, str] = {
    "Honeytoken touched": "a honeytoken touch is malicious by design (§11); there is no benign "
                          "explanation to confirm and nothing to reproduce",
    "Known scanner or exploitation tool": "being scanned is not a vulnerability we have",
    "Prompt-injection string in a log field": "this detects text aimed at the AGENT, not a flaw "
                                              "in the application a scanner could exercise",
}


def _crs_family(rule_id: str) -> str | None:
    """The CRS family of a STORED rule id, which carries a `crs:` prefix.

    `crs.family_of` takes the bare numeric id -- `family_of("crs:942100")` returns "crs", not
    "942". The prefix is added when the alert is stored, so anything reading `alerts.rule_id` has
    to strip it first. Missing that is what made every CRS alert unverifiable in the first
    version, and it is the same class of mistake as reading a Sigma UUID as a family.
    """
    text = str(rule_id or "")
    if not text.startswith("crs:"):
        return None
    return family_of(text[len("crs:"):]) or None


def payload_class_of(rule_id: str, tags: str | None, rule_title: str | None = None) -> str | None:
    """The payload class this alert could be verified as, or None.

    A `verify.` tag wins, because a rule naming its own verification is the authoritative answer.
    A CRS alert has no such tag (the rules are not ours), so its family decides.
    """
    for tag in str(tags or "").split(","):
        tag = tag.strip()
        if tag.startswith(VERIFY_TAG_PREFIX):
            candidate = tag[len(VERIFY_TAG_PREFIX):]
            if candidate in SEED_TEMPLATES:
                return candidate
            return None  # a tag naming a class with no templates is not verifiable yet
    family = _crs_family(rule_id)
    if family:
        return VERIFIABLE_FAMILIES.get(family)
    return None


def _why_not(rule_id: str, tags: str | None, rule_title: str | None) -> str:
    title = str(rule_title or rule_id or "unknown rule")
    if title in UNVERIFIABLE_RULES:
        return UNVERIFIABLE_RULES[title]
    family = _crs_family(rule_id)
    if family:
        return UNVERIFIABLE_FAMILIES.get(
            family, f"CRS family {family} has no payload class mapped to it"
        )
    return (
        f"the rule carries no {VERIFY_TAG_PREFIX}* tag, so it does not claim a reproduction "
        "could settle it"
    )


#: Methods a verification task may name. Anything else is refused rather than carried: the method
#: comes out of the request, so it is attacker-written like the rest of it.
SAFE_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

#: A URL path a task may carry. No spaces, quotes, semicolons, backticks or shell metacharacters --
#: the path reaches a tool's command line at Combine, and §19's `validate()` only checks that the
#: endpoint is non-empty.
_SAFE_PATH = re.compile(r"/[A-Za-z0-9._~\-/%]{0,200}")

#: A query-parameter name a task may carry. Same reasoning, narrower alphabet.
_SAFE_PARAMETER = re.compile(r"[A-Za-z0-9_.\[\]\-]{1,64}")


class NotVerifiable(ValueError):
    """This case cannot be verified by a reproduction. The message says why."""


@dataclass(frozen=True)
class VerificationPlan:
    """What would be sent, for a human to look at before approving."""

    case_id: int
    endpoint: str
    payload_class: str
    seed_templates: tuple[str, ...]
    parameter: str | None
    #: The alert that justifies it, so the plan cites its reason like everything else here.
    from_rule: str
    from_alert_id: int

    def describe(self) -> str:
        return (
            f"verify {self.payload_class} against {self.endpoint}"
            + (f" (parameter {self.parameter})" if self.parameter else "")
            + f", from alert-{self.from_alert_id} ({self.from_rule})"
        )


def _endpoint_and_parameter(conn: sqlite3.Connection, alert_id: int) -> tuple[str, str | None]:
    """The endpoint the alert fired on, as "METHOD /path", and the query parameter if there is one.

    Read from the event, not from the rule: a rule says what was attempted, the event says where.
    """
    row = conn.execute(
        "SELECT e.method AS method, e.url_path AS url_path, e.url_query AS url_query "
        "FROM alerts a JOIN events e ON e.id = a.event_id WHERE a.id = ?",
        (alert_id,),
    ).fetchone()
    if row is None:
        raise NotVerifiable(
            f"alert-{alert_id} has no event behind it, so there is no endpoint to verify against"
        )

    method = (row["method"] or "GET").strip().upper()
    path = (row["url_path"] or "/").strip()

    # EVERY ONE OF THESE THREE IS ATTACKER-WRITTEN. The method, the path and the parameter name
    # all come out of the request, so "the task carries no attacker text" -- which I claimed in
    # the first version of this module -- was wrong. What B10 really gives is narrower and worth
    # stating exactly: the *payload* is never copied, because the seeds are the pentest
    # capability's own templates. The target is necessarily taken from the request, because that
    # is what "verify this finding" means.
    #
    # So these are CONSTRAINED instead. §19's `validate()` only checks the endpoint is non-empty,
    # which would pass `GET /x; rm -rf /` straight through to a tool's command line at Combine.
    if method not in SAFE_METHODS:
        raise NotVerifiable(
            f"the request method {method!r} is not one of {', '.join(sorted(SAFE_METHODS))}, so "
            "this endpoint is not safe to put in a task"
        )
    if not _SAFE_PATH.fullmatch(path):
        raise NotVerifiable(
            f"the URL path {path!r} contains characters a verification task will not carry "
            f"(allowed: {_SAFE_PATH.pattern}). The path is attacker-written, and it ends up on a "
            "tool's command line at Combine."
        )

    # The parameter NAME only -- never its value, which is the payload itself.
    parameter = None
    query = row["url_query"] or ""
    for part in query.split("&"):
        name, _, _value = part.partition("=")
        name = name.strip()
        if name and _SAFE_PARAMETER.fullmatch(name):
            parameter = name
            break

    return f"{method} {path}", parameter


def plan_for_case(conn: sqlite3.Connection, case_id: int) -> VerificationPlan:
    """The verification this case justifies, or :class:`NotVerifiable` with the reason.

    The worst alert on the case decides, because that is the finding a person would want settled.
    """
    # §12 links alerts to cases through `case_alerts`; `alerts` itself carries no case_id. Written
    # against the real schema after an assumed `alerts.case_id` raised "no such column" -- which
    # is the right way for that mistake to show up, loudly, rather than as an empty plan that
    # would have read as "nothing here is verifiable".
    try:
        rows = conn.execute(
            "SELECT a.id AS id, a.rule_id AS rule_id, a.rule_title AS rule_title, "
            "a.severity AS severity, a.tags AS tags FROM alerts a "
            "JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = ? ORDER BY a.id",
            (case_id,),
        ).fetchall()
    except sqlite3.Error as exc:
        raise NotVerifiable(
            f"cannot read the alerts on case {case_id}: {exc}. That is a missing table, NOT a "
            "case with nothing to verify."
        ) from exc
    if not rows:
        raise NotVerifiable(f"case {case_id} has no alerts, so there is nothing to verify")

    from security_agent.core.scoring import sort_key

    unverifiable: list[str] = []
    for row in sorted(rows, key=lambda r: sort_key(r["severity"])):
        payload_class = payload_class_of(
            str(row["rule_id"] or ""), row["tags"], row["rule_title"]
        )
        if payload_class:
            endpoint, parameter = _endpoint_and_parameter(conn, int(row["id"]))
            return VerificationPlan(
                case_id=case_id,
                endpoint=endpoint,
                payload_class=payload_class,
                seed_templates=SEED_TEMPLATES[payload_class],
                parameter=parameter,
                from_rule=str(row["rule_title"] or row["rule_id"] or "unknown rule"),
                from_alert_id=int(row["id"]),
            )
        reason = _why_not(str(row["rule_id"] or ""), row["tags"], row["rule_title"])
        unverifiable.append(f"{row['rule_title'] or row['rule_id']}: {reason}")

    raise NotVerifiable(
        f"nothing on case {case_id} can be settled by a reproduction. "
        + "; ".join(dict.fromkeys(unverifiable))[:500]
    )


def approve_verification(
    conn: sqlite3.Connection,
    queue: Any,
    *,
    case_id: int,
    approved_by: str,
    at: str,
) -> tuple[str, VerificationPlan]:
    """§19: *"Only a human approval creates a task."* One human action, both steps.

    Proposing and approving are separate calls in the contract because the queue refuses to
    dispatch an unapproved task. They happen together here because the human press IS the
    approval -- there is no earlier moment at which the SOC was allowed to ask.
    """
    from security_agent.core.orchestrator.tasks import propose_task

    queue.ensure_schema()
    plan = plan_for_case(conn, case_id)
    task_id = propose_task(
        queue,
        case_id=case_id,
        endpoint=plan.endpoint,
        payload_class=plan.payload_class,
        parameter=plan.parameter,
        seed_templates=plan.seed_templates,
        proposed_by=f"human/{approved_by}",
        at=at,
    )
    queue.approve(task_id, approved_by=approved_by, at=at)
    return task_id, plan
