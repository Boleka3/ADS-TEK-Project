"""L0, L1-CRS, L2 and the allow-list (BUILD-SPEC §11, I10)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from security_agent.capabilities.soc.detection import crs
from security_agent.capabilities.soc.detection.rule_tests import (
    rules_without_both_kinds,
    run_rule_tests,
    untested_rules,
)
from security_agent.core import store
from security_agent.core.memory.facts import (
    ALLOW_REQUEST_ID,
    ALLOW_RULE_FOR_REQUEST,
    ALLOW_SOURCE_IP,
    AllowList,
    FactStore,
    allow_request_ids,
)

pytestmark = pytest.mark.unit

PROJECT_ROOT = Path(__file__).resolve().parents[5]
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"
TESTS_DIR = PROJECT_ROOT / "rules" / "tests"
HONEYTOKENS = PROJECT_ROOT / "config" / "honeytokens.yaml"

NOW = "2026-12-02T10:00:00.000000Z"


# --- every rule has both kinds of test, and they all pass -------------------------------------


def test_no_rule_is_untested() -> None:
    """§11 requires must-match and must-not-match for every rule. An untested detection rule is
    a claim with no evidence, and the bug that matters most -- a rule matching nothing -- passes
    every other check."""
    assert untested_rules(RULES_DIR, TESTS_DIR) == []


def test_every_rule_has_both_kinds_of_case() -> None:
    assert rules_without_both_kinds(TESTS_DIR) == []


def test_all_rule_test_cases_pass() -> None:
    results = run_rule_tests(RULES_DIR, TESTS_DIR)
    assert len(results) >= 40, "the corpus should not shrink silently"
    failures = [r.message for r in results if not r.passed]
    assert failures == [], "\n".join(failures)


# --- L0: the honeytoken inventory and the rule must agree --------------------------------------


def test_every_honeytoken_in_the_inventory_is_watched_by_the_rule() -> None:
    """A token that is planted but not watched is a trap that catches nothing -- and it widens the
    attack surface while doing it."""
    inventory = yaml.safe_load(HONEYTOKENS.read_text(encoding="utf-8"))
    rule_text = (RULES_DIR / "web_honeytoken_touch.yml").read_text(encoding="utf-8")
    missing = [
        token["match"]
        for token in inventory["honeytokens"]
        if token["match"] not in rule_text
    ]
    assert missing == [], f"planted but not watched: {missing}"


def test_every_string_the_honeytoken_rule_watches_is_in_the_inventory() -> None:
    """The other direction: a watched string with no inventory entry means nobody knows where it
    is planted, so an alert on it cannot be investigated."""
    inventory = yaml.safe_load(HONEYTOKENS.read_text(encoding="utf-8"))
    known = {token["match"] for token in inventory["honeytokens"]}
    rule = yaml.safe_load((RULES_DIR / "web_honeytoken_touch.yml").read_text(encoding="utf-8"))
    watched = set(rule["detection"]["keywords"])
    assert watched - known == set(), f"watched but not in the inventory: {watched - known}"


def test_a_honeytoken_is_never_placed_in_a_field_masking_redacts() -> None:
    """A token inside a password field would be replaced by *** before storage (B9), so the trap
    could never fire. The inventory records this as a rejected design; this asserts it."""
    inventory = yaml.safe_load(HONEYTOKENS.read_text(encoding="utf-8"))
    for token in inventory["honeytokens"]:
        assert token["kind"] != "password", token["id"]


# --- L1 second source: CRS hits ----------------------------------------------------------------


def test_the_numeric_host_rule_is_excluded_with_a_reason() -> None:
    """920350 fires on every request that reaches the lab as 127.0.0.1:8088, i.e. every request
    from the Mac. Treating it as a signal would separate host traffic from the generator's rather
    than attacks from benign requests -- and would look far more accurate than it is."""
    assert "920350" in crs.NON_SIGNAL_RULES
    assert len(crs.NON_SIGNAL_RULES["920350"]) > 40
    assert crs.signal_rules(["920350"]) == []
    assert crs.signal_rules(["920350", "942100"]) == ["942100"]


def test_an_anomaly_score_rule_on_its_own_raises_nothing() -> None:
    """"The score was exceeded" with every contributing rule excluded is an alert that says an
    attack was scored without saying what the attack was."""
    conn = _conn_with_event(crs_rules=["920350", "949110"])
    assert crs.crs_alerts(conn) == []


def test_a_real_crs_hit_becomes_an_alert_with_the_family_named() -> None:
    conn = _conn_with_event(crs_rules=["920350", "942100", "949110"])
    alerts = crs.crs_alerts(conn)
    ids = {a.rule_id for a in alerts}
    assert "crs:942100" in ids
    assert "crs:920350" not in ids, "the non-signal rule must not alert"
    sqli = next(a for a in alerts if a.rule_id == "crs:942100")
    assert "SQL injection" in sqli.rule_title
    assert sqli.severity == "High"
    assert sqli.source == "crs"
    assert sqli.rule_version.startswith("OWASP_CRS/")


def test_crs_severity_follows_the_family() -> None:
    assert crs.severity_of("932160") == "Critical"  # remote command execution
    assert crs.severity_of("941100") == "High"      # XSS
    assert crs.severity_of("913100") == "Medium"    # scanner detection
    assert crs.severity_of("920350") == "Low"       # protocol enforcement


def _conn_with_event(*, crs_rules: list[str]):
    from security_agent.capabilities.soc.event_store import EventStore
    from security_agent.capabilities.soc.events import Event

    conn = store.connect(":memory:", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    events.insert(
        Event.model_validate(
            {
                "@timestamp": NOW,
                "event.original_time": NOW,
                "event.dataset": "coraza.audit",
                "http.request.id": "r1",
                "source.ip": "172.18.0.1",
                "crs.matched_rules": crs_rules,
                "raw.line": "{}",
                "raw.sha256": "0" * 64,
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": 0,
                "ingest.time": NOW,
            }
        )
    )
    return conn


# --- the allow-list: exact keys only (§11, I10) -------------------------------------------------


def _facts():
    conn = store.connect(":memory:", journal_mode="memory")
    facts = FactStore(conn)
    facts.ensure_schema()
    return facts


def test_an_allow_listed_ip_does_not_match_a_neighbour() -> None:
    """§11, verbatim: "10.0.5.21 never matches 10.0.5.20"."""
    facts = _facts()
    facts.put(
        ALLOW_SOURCE_IP, "10.0.5.21", reason="known scanner host", added_by="t", added_at=NOW
    )
    allow = AllowList(facts)
    assert allow.suppression_for(
        rule_id="r", event_id=1, request_id=None, source_ip="10.0.5.21"
    ) is not None
    assert allow.suppression_for(
        rule_id="r", event_id=1, request_id=None, source_ip="10.0.5.20"
    ) is None


def test_a_cidr_or_prefix_is_never_interpreted() -> None:
    """An entry that looks like a range is stored as a literal string and matches only itself.
    A CIDR allow-list is how one over-broad entry silently disables a whole subnet."""
    facts = _facts()
    facts.put(ALLOW_SOURCE_IP, "10.0.5.0/24", reason="looks like a range", added_by="t", added_at=NOW)
    allow = AllowList(facts)
    for ip in ("10.0.5.1", "10.0.5.21", "10.0.5.255"):
        assert allow.suppression_for(
            rule_id="r", event_id=1, request_id=None, source_ip=ip
        ) is None, f"{ip} must not be covered by a CIDR-looking entry"


def test_a_fact_without_a_reason_is_refused() -> None:
    facts = _facts()
    with pytest.raises(ValueError, match="reason"):
        facts.put(ALLOW_SOURCE_IP, "10.0.0.1", reason="  ", added_by="t", added_at=NOW)


def test_an_allow_list_entry_is_scoped_to_one_rule_when_asked() -> None:
    """How the honeytoken seeding run is told apart from an attacker: the exact request ids, for
    the honeytoken rule only. Another rule on the same request still alerts."""
    facts = _facts()
    allow_request_ids(
        facts, ["req-1"], rule_id="honey-rule", reason="seeding run", added_by="t", added_at=NOW
    )
    allow = AllowList(facts)
    assert allow.suppression_for(
        rule_id="honey-rule", event_id=1, request_id="req-1", source_ip="1.2.3.4"
    ) is not None
    assert allow.suppression_for(
        rule_id="sqli-rule", event_id=1, request_id="req-1", source_ip="1.2.3.4"
    ) is None, "a different rule must still fire on an allow-listed request"


def test_an_expired_entry_stops_suppressing() -> None:
    facts = _facts()
    facts.put(
        ALLOW_REQUEST_ID,
        "req-9",
        reason="temporary",
        added_by="t",
        added_at=NOW,
        expires_at="2026-12-02T09:00:00.000000Z",
    )
    allow = AllowList(facts)
    assert allow.suppression_for(
        rule_id="r", event_id=1, request_id="req-9", source_ip=None, now=NOW
    ) is None


def test_unreviewed_entries_are_surfaced() -> None:
    """I10: allow-list changes are reviewed like rule changes, so unreviewed ones must be visible
    rather than quietly effective."""
    facts = _facts()
    facts.put(ALLOW_REQUEST_ID, "r1", reason="x", added_by="t", added_at=NOW)
    allow = AllowList(facts)
    assert len(allow.unreviewed()) == 1
    facts.review(ALLOW_REQUEST_ID, "r1", reviewed_by="boleka", reviewed_at=NOW)
    assert allow.unreviewed() == []


def test_the_suppression_carries_the_reason_it_happened() -> None:
    facts = _facts()
    facts.put(
        ALLOW_RULE_FOR_REQUEST,
        "rule-a|req-1",
        reason="the honeytoken seeding run",
        added_by="scripts/seed_honeytokens.py",
        added_at=NOW,
    )
    hit = AllowList(facts).suppression_for(
        rule_id="rule-a", event_id=7, request_id="req-1", source_ip=None
    )
    assert hit is not None
    assert hit.reason == "the honeytoken seeding run"
    assert hit.matched_kind == ALLOW_RULE_FOR_REQUEST
    assert hit.event_id == 7
