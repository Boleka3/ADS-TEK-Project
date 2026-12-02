"""The must-match / must-not-match harness for every rule (BUILD-SPEC §11, §24 P1).

§11 asks for `rules/tests/` with a must-match and a must-not-match case for every rule. A rule
with no test file is a test **failure**, not a gap: an untested detection rule is a claim with no
evidence behind it, and the one kind of bug that matters most here -- a rule that silently matches
nothing -- passes every other check.

A test case is a small event, written as the fields a real event would carry. The harness inserts
it through the **real** `EventStore`, so `search_text` is composed exactly as it is in production
(raw line plus decoded text plus the parsed fields). A harness that built that column by hand
could pass while the real pipeline failed.

Test file format, one per rule file, in `rules/tests/<same-stem>.yml`:

.. code-block:: yaml

    rule: web_sqli_in_uri.yml
    must_match:
      - name: union select in the query string
        event:
          url_query: "id=1 UNION SELECT NULL,NULL--"
    must_not_match:
      - name: a band name that contains the word union
        event:
          url_query: "q=union+of+concerned+scientists"

Every field is optional; anything omitted gets a benign default. `raw_line` defaults to a
reconstruction of the request, because that is what a real line would contain.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from security_agent.capabilities.soc.detection.rules import (
    CompiledRule,
    RuleSet,
    load_rules,
    run_rules,
    validate_rules,
)
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.core import store

#: A case needs none of these; they make an event that is valid and obviously benign.
DEFAULTS: dict[str, Any] = {
    "timestamp": "2026-12-02T10:00:00.000000Z",
    "original_time": "2026-12-02T10:00:00.000000Z",
    "dataset": "nginx.access",
    "request_id": "ruletest-0000",
    "source_ip": "172.18.0.9",
    "destination_domain": "staging-juice-shop",
    "method": "GET",
    "url_path": "/",
    "url_query": None,
    "status_code": 200,
    "user_agent": "Mozilla/5.0",
    "request_body": None,
    "decoded": None,
    "crs_matched_rules": None,
    "ingest_source": "rule-test",
    "ingest_time": "2026-12-02T10:00:01.000000Z",
}


@dataclass(frozen=True)
class RuleTestCase:
    rule_file: str
    name: str
    should_match: bool
    fields: dict[str, Any]


@dataclass(frozen=True)
class RuleTestResult:
    case: RuleTestCase
    matched: bool

    @property
    def passed(self) -> bool:
        return self.matched == self.case.should_match

    @property
    def message(self) -> str:
        if self.passed:
            return "ok"
        if self.case.should_match:
            return (
                f"{self.case.rule_file}: must_match case {self.case.name!r} did NOT fire — "
                "the rule does not detect what it claims to"
            )
        return (
            f"{self.case.rule_file}: must_not_match case {self.case.name!r} DID fire — "
            "a false positive the rule is supposed to avoid"
        )


def load_cases(tests_dir: Path) -> list[RuleTestCase]:
    cases: list[RuleTestCase] = []
    for path in sorted(tests_dir.glob("*.yml")):
        spec = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rule_file = spec.get("rule")
        if not rule_file:
            raise ValueError(f"{path}: the test file must name the rule it tests via `rule:`")
        for key, should_match in (("must_match", True), ("must_not_match", False)):
            for entry in spec.get(key) or []:
                cases.append(
                    RuleTestCase(
                        rule_file=rule_file,
                        name=str(entry.get("name") or "<unnamed>"),
                        should_match=should_match,
                        fields=dict(entry.get("event") or {}),
                    )
                )
    return cases


def untested_rules(rules_dir: Path, tests_dir: Path) -> list[str]:
    """Rule files with no test file. §11 requires both kinds of case for every rule."""
    tested: set[str] = set()
    for path in tests_dir.glob("*.yml"):
        spec = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if spec.get("rule"):
            tested.add(str(spec["rule"]))
    return sorted(p.name for p in rules_dir.glob("*.yml") if p.name not in tested)


def rules_without_both_kinds(tests_dir: Path) -> list[str]:
    missing: list[str] = []
    for path in sorted(tests_dir.glob("*.yml")):
        spec = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        name = str(spec.get("rule") or path.name)
        if not (spec.get("must_match") or []):
            missing.append(f"{name}: no must_match case")
        if not (spec.get("must_not_match") or []):
            missing.append(f"{name}: no must_not_match case")
    return missing


def _event_from(fields: dict[str, Any], offset: int) -> Event:
    """Build a real `Event`, so `search_text` is composed by production code."""
    merged = {**DEFAULTS, **fields}

    raw = merged.get("raw_line")
    if raw is None:
        query = merged.get("url_query")
        target = merged["url_path"] + (f"?{query}" if query else "")
        body = merged.get("request_body") or ""
        raw = (
            f'{merged["source_ip"]} - - [02/Dec/2026:10:00:00 +0000] '
            f'"{merged["method"]} {target} HTTP/1.1" {merged["status_code"]} 0 '
            f'"-" "{merged["user_agent"]}"'
        ) + (f" {body}" if body else "")

    crs = merged.get("crs_matched_rules")
    payload = {
        "@timestamp": merged["timestamp"],
        "event.original_time": merged["original_time"],
        "event.dataset": merged["dataset"],
        "http.request.id": merged["request_id"],
        "source.ip": merged["source_ip"],
        "destination.domain": merged["destination_domain"],
        "http.request.method": merged["method"],
        "url.path": merged["url_path"],
        "url.query": merged["url_query"],
        "http.response.status_code": merged["status_code"],
        "user_agent.original": merged["user_agent"],
        "http.request.body": merged["request_body"],
        "event.decoded": merged["decoded"],
        "crs.matched_rules": list(crs) if crs else [],
        "raw.line": raw,
        "raw.sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "raw.masked": False,
        "ingest.source": merged["ingest_source"],
        "ingest.offset": offset,
        "ingest.time": merged["ingest_time"],
    }
    return Event.model_validate(payload)


def run_rule_tests(rules_dir: Path, tests_dir: Path) -> list[RuleTestResult]:
    """Every case, against the rule it names, on a fresh in-memory store."""
    cases = load_cases(tests_dir)
    ruleset = load_rules(rules_dir)
    if ruleset.broken:
        broken = "; ".join(f"{b.source_path.name}: {b.reason}" for b in ruleset.broken)
        raise AssertionError(f"rules failed to compile, so no test can be trusted: {broken}")

    by_file: dict[str, list[CompiledRule]] = {}
    for rule in ruleset.compiled:
        by_file.setdefault(rule.source_path.name, []).append(rule)

    results: list[RuleTestResult] = []
    for index, case in enumerate(cases):
        rules_for_case = by_file.get(case.rule_file)
        if not rules_for_case:
            raise AssertionError(
                f"test case {case.name!r} names rule file {case.rule_file!r}, "
                f"which is not in {rules_dir}"
            )

        conn = store.connect(":memory:", journal_mode="memory")
        events = EventStore(conn)
        events.ensure_schema()
        events.insert(_event_from(case.fields, index))

        subset = RuleSet(compiled=list(rules_for_case))
        validate_rules(subset, conn)
        if subset.broken:
            raise AssertionError(
                f"{case.rule_file}: SQLite rejected the query: {subset.broken[0].reason}"
            )
        matched = bool(run_rules(subset, conn))
        conn.close()
        results.append(RuleTestResult(case=case, matched=matched))
    return results
