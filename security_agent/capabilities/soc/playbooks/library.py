"""IR playbooks and the hunt library (BUILD-SPEC §24 P3).

§24 P3 names five playbooks — brute force, SQL injection, web shell, credential stuffing,
honeytoken touch — plus a hunt library mapped to MITRE ATT&CK and a coverage map.

Two rules hold throughout, and they are the reason these are data rather than code:

- **Recommend-only.** Every step is something a *person* does, or something the agent can *look
  at*. No step blocks, bans, resets or fixes anything, and :func:`check_recommend_only` asserts
  that across the whole library rather than trusting each entry.
- **A hunt that finds nothing is a hunt that found nothing.** Each hunt carries
  ``empty_means``, in its own words, so a report can never turn "the query returned no rows" into
  "the environment is clean". That phrase is the single most common way a hunt report lies.

The ATT&CK ids are the technique ids as used by SigmaHQ's web rules and CRS tagging. They are
written here as plain strings and **not** validated against a downloaded ATT&CK bundle: fetching
one is a decision about what leaves the Mac, and an unvalidated id that is honest about being
unvalidated is better than a silent dependency.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

#: Words that would make a step an action rather than a recommendation. Checked, not trusted.
_ACTING_VERBS = (
    "block ",
    "ban ",
    "firewall ",
    "delete ",
    "drop ",
    "reset the password",
    "disable the account",
    "rotate the key",
    "quarantine",
    "shut down",
)


@dataclass(frozen=True)
class Step:
    """One playbook step. `who` is who does it, and it is never "the agent" for an action."""

    what: str
    who: str
    why: str

    @property
    def is_recommendation(self) -> bool:
        return self.who != "agent" or not any(
            verb in self.what.lower() for verb in _ACTING_VERBS
        )


@dataclass(frozen=True)
class Playbook:
    name: str
    trigger: str
    attack_ids: tuple[str, ...]
    #: The questions the first responder has to answer, in order.
    triage_questions: tuple[str, ...]
    steps: tuple[Step, ...]
    #: What this playbook does NOT cover. Named, because the gap is the dangerous part.
    not_covered: tuple[str, ...] = ()


@dataclass(frozen=True)
class Hunt:
    """One hunt: a question, a query, and what an empty result means."""

    name: str
    question: str
    attack_ids: tuple[str, ...]
    sql: str
    #: In the hunt's own words. Never "clean", never "no threats".
    empty_means: str
    #: True when the hunt needs the loaded rule set as well as the database, because the answer is
    #: a difference against something the database does not contain.
    needs_rules: bool = False


@dataclass
class HuntResult:
    hunt: Hunt
    rows: list[dict] = field(default_factory=list)
    #: Set when the hunt could not run. A hunt that could not run is NOT a hunt that found
    #: nothing, and conflating the two is how a coverage gap gets reported as a clean result.
    unavailable: str | None = None

    @property
    def found_nothing(self) -> bool:
        return self.unavailable is None and not self.rows

    def summary(self) -> str:
        if self.unavailable:
            return f"COULD NOT RUN: {self.unavailable}. This is not a result."
        if not self.rows:
            return self.hunt.empty_means
        return f"{len(self.rows)} row(s)"


PLAYBOOKS: tuple[Playbook, ...] = (
    Playbook(
        name="brute_force",
        trigger="L2 brute_force: many failed logins for one account from one address",
        attack_ids=("T1110.001",),
        triage_questions=(
            "How many attempts, over how long, and against how many accounts?",
            "Did ANY attempt succeed? (a 200 on the login endpoint from the same address)",
            "Is the target account real, or does it not exist?",
            "Is the source address one of ours — the generator, a pentest run, a known office?",
        ),
        steps=(
            Step("Pull the full attempt timeline for the address and the account",
                 "agent", "the shape of the attempts says tool or human"),
            Step("Check for a success response from the same address after the attempts",
                 "agent", "this is the difference between an attempt and a breach"),
            Step("Check whether the account exists at all",
                 "agent", "attempts against a non-existent account are enumeration, not access"),
            Step("Recommend a rate limit on the login endpoint, with the measured rate",
                 "agent", "a recommendation carries the number that justifies it"),
            Step("Decide whether to rate-limit or block, and carry it out",
                 "human", "the agent never blocks (recommend-only)"),
            Step("If any attempt succeeded, treat it as credential compromise and open that path",
                 "human", "a successful brute force is a different incident"),
        ),
        not_covered=(
            "Slow brute force spread below the L2 threshold across many addresses — that is "
            "credential stuffing, and it has its own playbook.",
            "Attempts against an endpoint that is not the login form.",
        ),
    ),
    Playbook(
        name="sql_injection",
        trigger="L1 Sigma SQLi rule, or a CRS 942xxx hit",
        attack_ids=("T1190",),
        triage_questions=(
            "Which parameter, on which endpoint?",
            "Was the payload in a field masking redacts (a password)? If so, Sigma saw nothing "
            "and the CRS rule id is the only evidence.",
            "What did the application answer — an error, a 200, or an unusual response size?",
            "Is there a success response from the same address afterwards?",
        ),
        steps=(
            Step("Fetch the stored (masked) line and the CRS rule ids for the request",
                 "agent", "the rule id survives even when the payload was redacted"),
            Step("Look for the same payload class against other endpoints from the address",
                 "agent", "one probe is noise; a sweep is intent"),
            Step("Check the response status and size against the endpoint's baseline",
                 "agent", "a changed response is the cheapest evidence of success"),
            Step("Propose a verification task for the pentest capability (§19)",
                 "agent", "proposing is allowed; only a human approval creates the task"),
            Step("Approve or decline the verification task",
                 "human", "only a human approval creates a task"),
            Step("If reproduced, fix the query and re-test",
                 "human", "the agent never changes application code"),
        ),
        not_covered=(
            "Second-order injection, where the payload is stored and fires later: our rules see "
            "the request, not the later use of the stored value.",
            "Injection through a field we do not store at all (see pipeline.UNMAPPED_FIELDS).",
        ),
    ),
    Playbook(
        name="web_shell",
        trigger="CRS 955xxx (web shell), or an upload followed by requests to the uploaded path",
        attack_ids=("T1505.003",),
        triage_questions=(
            "Was anything uploaded, and to a path the web server will execute?",
            "Has that path been requested since, and by whom?",
            "Does the request to it carry parameters that look like commands?",
        ),
        steps=(
            Step("List every request to the suspected path, in order",
                 "agent", "the first request to a new path is the test"),
            Step("Check the upload request's body for a script signature",
                 "agent", "part C is the only place this is visible"),
            Step("Build the timeline from upload to first use",
                 "agent", "the gap tells you whether it was automated"),
            Step("Preserve the file and the logs before anything is changed",
                 "human", "evidence first; the agent cannot touch the filesystem"),
            Step("Remove the file and close the upload path",
                 "human", "the agent never deletes anything"),
        ),
        not_covered=(
            "A shell uploaded before logging started: we can only see what was logged.",
            "A shell on a host we do not proxy — the WAF only sees traffic through it.",
        ),
    ),
    Playbook(
        name="credential_stuffing",
        trigger="L2 credential_stuffing: many distinct usernames from one address",
        attack_ids=("T1110.004",),
        triage_questions=(
            "How many distinct accounts, and do they exist?",
            "What fraction succeeded? Even one success changes the incident.",
            "Is the address shared (an office NAT) or a single client?",
            "Are the usernames in a pattern that suggests a leaked list?",
        ),
        steps=(
            Step("Count distinct accounts tried and how many exist",
                 "agent", "a list of real accounts means a leak somewhere else"),
            Step("Find every success from the address in the window",
                 "agent", "one success is a compromised account"),
            Step("Check whether the same account list appears from other addresses",
                 "agent", "distributed stuffing hides under per-address thresholds"),
            Step("Recommend forced password resets for any account that succeeded",
                 "agent", "recommend-only: the agent cannot reset anything"),
            Step("Force the resets and notify the account holders",
                 "human", "the agent never changes an account"),
        ),
        not_covered=(
            "Stuffing spread thinly across many addresses, which stays under the per-address "
            "threshold. That needs a cross-address correlation we have not built.",
        ),
    ),
    Playbook(
        name="command_injection",
        trigger="L1 Sigma command-injection rule, or a CRS 932xxx hit",
        attack_ids=("T1059",),
        triage_questions=(
            "Which parameter carried the shell metacharacter, and on which endpoint?",
            "Was the command one that reads (cat, ls, id) or one that fetches "
            "(curl, wget, nc)? A fetch means they expect egress.",
            "Did the response change in size or status compared with a benign request to the "
            "same endpoint?",
            "Does the lab even have egress? Juice Shop is on an internal network with no "
            "internet (§8), so a fetch attempt cannot succeed here — but on a client it could.",
        ),
        steps=(
            Step("Pull the full request, including the decoded query and body",
                 "agent", "the metacharacter and the command are both in the decoded text"),
            Step("Check the response status and size against the endpoint's benign baseline",
                 "agent", "command injection that worked usually changes the response"),
            Step("List every other command-injection attempt from the same address",
                 "agent", "one probe is noise; a sequence of different commands is intent"),
            Step("Check whether the target host has outbound network access",
                 "agent", "a fetch payload against a host with no egress cannot have worked"),
            Step("Propose a verification task for the pentest capability (§19)",
                 "agent", "proposing is allowed; only a human approval creates the task"),
            Step("Approve the verification, then fix the input handling",
                 "human", "the agent never changes application code"),
        ),
        not_covered=(
            "A command that produced no response change and no egress: we would see the attempt "
            "and have no way to tell whether it ran.",
            "Injection into a process we do not proxy — the WAF only sees HTTP.",
        ),
    ),
    Playbook(
        name="honeytoken_touch",
        trigger="L0: any honeytoken touched",
        attack_ids=("T1078", "T1087"),
        triage_questions=(
            "Which token, and where was it planted?",
            "Was this the seeding run? (check the allow-list entry for the request id)",
            "What else did the same address do, before and after?",
        ),
        steps=(
            Step("Identify the token in config/honeytokens.yaml and where it was planted",
                 "agent", "the planted location says how the toucher found it"),
            Step("Check whether the request id is allow-listed as the seeding run",
                 "agent", "our own seeding is the ONE legitimate touch"),
            Step("Pull everything else from the same address, in both logs",
                 "agent", "a honeytoken touch is rarely the first thing they did"),
            Step("Treat the address as hostile for the purposes of this investigation",
                 "agent", "a honeytoken touch is malicious by design (§11)"),
            Step("Decide on containment",
                 "human", "the agent never contains anything"),
        ),
        not_covered=(
            "A token touched outside the lab: we only see traffic through our WAF.",
            "Working out HOW they found the token — that needs the attacker's own history.",
        ),
    ),
)


HUNTS: tuple[Hunt, ...] = (
    Hunt(
        name="scanners_that_came_back",
        question="Which addresses announced a scanner and then returned later with a real payload?",
        attack_ids=("T1595", "T1190"),
        sql="""
        SELECT e.source_ip, min(e.timestamp) AS first_seen, max(e.timestamp) AS last_seen,
               count(DISTINCT e.request_id) AS requests
        FROM alerts a JOIN events e ON e.id = a.event_id
        WHERE a.rule_title LIKE '%scanner%'
          AND e.source_ip IN (
              SELECT e2.source_ip FROM alerts a2 JOIN events e2 ON e2.id = a2.event_id
              WHERE a2.rule_title LIKE '%injection%' OR a2.rule_title LIKE '%scripting%')
        GROUP BY e.source_ip
        """,
        empty_means="No address in the stored window both announced a scanner and later sent a "
                    "payload. That says nothing about addresses that never announced themselves.",
    ),
    Hunt(
        name="success_after_attack",
        question="Which attack requests were followed by a non-error response to the same address?",
        attack_ids=("T1190",),
        sql="""
        SELECT e.source_ip, e.url_path, e.timestamp, a.rule_title
        FROM alerts a JOIN events e ON e.id = a.event_id
        WHERE EXISTS (
            SELECT 1 FROM events s WHERE s.source_ip = e.source_ip
              AND s.timestamp > e.timestamp AND s.status_code BETWEEN 200 AND 399
              AND s.dataset = 'nginx.access')
        ORDER BY e.timestamp DESC LIMIT 50
        """,
        empty_means="No attack in the window was followed by a success response from the same "
                    "address. A success response is not proof an attack worked, and its absence "
                    "is not proof none did.",
    ),
    Hunt(
        name="endpoints_nobody_benign_visits",
        question="Which endpoints were only ever reached by non-generator traffic?",
        attack_ids=("T1083",),
        sql="""
        SELECT url_path, count(DISTINCT request_id) AS requests,
               group_concat(DISTINCT source_ip) AS addresses
        FROM events WHERE dataset = 'nginx.access'
        GROUP BY url_path
        HAVING sum(CASE WHEN source_ip LIKE '%.1' THEN 0 ELSE 1 END) = 0
        ORDER BY requests DESC LIMIT 30
        """,
        empty_means="Every endpoint in the window was visited by at least one non-host address. "
                    "This hunt depends on the lab's address layout and means nothing elsewhere.",
    ),
    Hunt(
        name="rules_that_never_fire",
        question="Which rules have never produced an alert? A rule that never fires is either "
                 "unnecessary or broken, and the difference matters.",
        attack_ids=(),
        # NOT a plain GROUP BY on `alerts`: that can only ever return rules that DID fire, so it
        # answers the opposite of the question asked. The never-fired set is the difference
        # between the loaded rules and the ones with alerts, which needs the rule files --
        # hence `needs_rules`.
        sql="SELECT DISTINCT rule_id FROM alerts",
        needs_rules=True,
        empty_means="Every loaded rule has fired at least once. If the rule set itself is empty "
                    "this hunt says nothing -- check how many rules loaded.",
    ),
    Hunt(
        name="suppressed_by_the_allow_list",
        question="What has the allow-list hidden, and does every entry still deserve to be there?",
        attack_ids=(),
        sql="""
        SELECT s.rule_id, s.matched_kind, s.matched_key, s.reason, count(*) AS n
        FROM suppressions s GROUP BY s.rule_id, s.matched_key ORDER BY n DESC
        """,
        empty_means="Nothing has been suppressed. That is a fact about the allow-list, not about "
                    "whether anything should have been.",
    ),
    Hunt(
        name="coverage_gaps",
        question="Which endpoints have no usable baseline, so nothing is being compared?",
        attack_ids=(),
        sql="SELECT url_path, method, requests, status FROM baselines WHERE status != 'learned'",
        empty_means="Every baseline is usable, OR no baselines have been learned at all — check "
                    "the row count before reading this as good news.",
    ),
)


def attack_coverage() -> dict[str, list[str]]:
    """ATT&CK technique → what covers it. The map §24 P3 asks for.

    Built from the playbooks and hunts rather than maintained separately, so it cannot drift from
    what actually exists.
    """
    coverage: dict[str, list[str]] = {}
    for playbook in PLAYBOOKS:
        for technique in playbook.attack_ids:
            coverage.setdefault(technique, []).append(f"playbook:{playbook.name}")
    for hunt in HUNTS:
        for technique in hunt.attack_ids:
            coverage.setdefault(technique, []).append(f"hunt:{hunt.name}")
    return {k: sorted(set(v)) for k, v in sorted(coverage.items())}


def check_recommend_only() -> list[str]:
    """Every acting step must belong to a human. Returns the violations."""
    bad: list[str] = []
    for playbook in PLAYBOOKS:
        for step in playbook.steps:
            if not step.is_recommendation:
                bad.append(f"{playbook.name}: the agent must not '{step.what}'")
    return bad


def run_hunt(hunt: Hunt, conn, *, rules_dir=None) -> HuntResult:
    """Run one hunt. A missing table is reported as UNAVAILABLE, never as an empty result.

    That distinction is the whole point: "the baselines table does not exist" and "every baseline
    is fine" look identical in a row count, and only one of them is good news.
    """
    import sqlite3

    try:
        rows = [dict(r) for r in conn.execute(hunt.sql).fetchall()]
    except sqlite3.Error as exc:
        return HuntResult(hunt=hunt, unavailable=str(exc))

    if not hunt.needs_rules:
        return HuntResult(hunt=hunt, rows=rows)

    if rules_dir is None:
        return HuntResult(
            hunt=hunt,
            unavailable="this hunt needs the rule set, and no rules directory was given",
        )
    from security_agent.capabilities.soc.detection.rules import load_rules

    ruleset = load_rules(rules_dir)
    if not ruleset.compiled:
        return HuntResult(
            hunt=hunt, unavailable=f"no rules loaded from {rules_dir}, so nothing to compare"
        )
    fired = {str(r["rule_id"]) for r in rows}
    never = [
        {"rule_id": rule.rule_id, "rule_title": rule.title, "file": rule.source_path.name}
        for rule in ruleset.compiled
        if rule.rule_id not in fired
    ]
    return HuntResult(hunt=hunt, rows=never)


def run_all_hunts(conn, *, rules_dir=None) -> list[HuntResult]:
    return [run_hunt(hunt, conn, rules_dir=rules_dir) for hunt in HUNTS]


def playbook_for(trigger_kind: str) -> Playbook | None:
    """The playbook for an L2 correlation kind or a rule family."""
    by_name = {p.name: p for p in PLAYBOOKS}
    return by_name.get(trigger_kind)
