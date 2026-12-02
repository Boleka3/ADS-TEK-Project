"""The Sigma pipeline and rule loading (BUILD-SPEC §11, I6)."""

from __future__ import annotations

from pathlib import Path

import pytest

from security_agent.capabilities.soc.detection.pipeline import (
    FULLTEXT_COLUMN,
    UNMAPPED_FIELDS,
    WEB_FIELD_MAPPING,
    mapped_columns,
)
from security_agent.capabilities.soc.detection.rules import load_rules, validate_rules
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.core import store

pytestmark = pytest.mark.unit

PROJECT_ROOT = Path(__file__).resolve().parents[5]
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"
TESTS_DIR = PROJECT_ROOT / "rules" / "tests"


def _events_conn():
    conn = store.connect(":memory:", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    return conn


def _columns(conn) -> set[str]:
    return {row[1] for row in conn.execute("PRAGMA table_info(events)")}


# --- the mapping targets real columns ---------------------------------------------------------


def test_every_mapped_column_exists_in_the_events_table() -> None:
    """A mapping to a column that does not exist makes SQLite answer "no such column", which in a
    detector looks exactly like "no match". This is the test that stops a renamed column from
    silently disabling every community rule."""
    conn = _events_conn()
    columns = _columns(conn)
    missing = sorted(mapped_columns() - columns)
    assert missing == [], f"the pipeline maps to columns that do not exist: {missing}"


def test_the_fulltext_column_exists() -> None:
    assert FULLTEXT_COLUMN in _columns(_events_conn())


def test_the_confirmed_sigmahq_field_names_are_mapped() -> None:
    """The three names read off real SigmaHQ web rules (I6). If any of these is ever dropped from
    the mapping, every community web rule using it stops working."""
    for field in ("cs-uri-query", "cs-method", "sc-status"):
        assert field in WEB_FIELD_MAPPING, f"{field} was confirmed in a real SigmaHQ rule"


def test_the_uri_fields_map_to_both_the_raw_and_the_decoded_column() -> None:
    """§11: rules run against raw AND decoded text. A list mapping is what makes one rule cover
    both, so a double-encoded payload needs no second rule."""
    for field in ("cs-uri-query", "cs-uri-stem", "cs-uri"):
        target = WEB_FIELD_MAPPING[field]
        assert isinstance(target, list), f"{field} must map to several columns"
        assert "decoded" in target, f"{field} must also match the decoded text"


def test_a_field_we_have_no_column_for_is_not_mapped_to_a_near_miss() -> None:
    """A near-miss mapping is worse than none: `sc-bytes` -> `status_code` would turn
    `sc-bytes: 0` into `status_code = 0`, a rule that matches the wrong thing and calls it a
    detection."""
    for field in UNMAPPED_FIELDS:
        assert field not in WEB_FIELD_MAPPING, (
            f"{field} is documented as unmapped but appears in the mapping"
        )


def test_the_unmapped_list_explains_each_omission() -> None:
    for field, reason in UNMAPPED_FIELDS.items():
        assert len(reason) > 20, f"{field} is unmapped with no real reason given"


# --- the repository's own rules ----------------------------------------------------------------


def test_every_repository_rule_compiles() -> None:
    ruleset = load_rules(RULES_DIR)
    broken = [f"{b.source_path.name}: {b.reason}" for b in ruleset.broken]
    assert broken == [], "\n".join(broken)
    assert len(ruleset.compiled) >= 7


def test_every_repository_rule_is_accepted_by_sqlite() -> None:
    """Compiling is not enough: the query has to run. This is where an unmapped field is caught."""
    conn = _events_conn()
    ruleset = load_rules(RULES_DIR)
    newly_broken = validate_rules(ruleset, conn)
    assert newly_broken == [], [b.reason for b in newly_broken]


def test_every_rule_carries_a_version_stamp() -> None:
    """§11: the rule version is stamped on every alert."""
    for rule in load_rules(RULES_DIR).compiled:
        assert rule.rule_version, rule.rule_id
        assert rule.rule_sha256 and len(rule.rule_sha256) == 64
        stamp = rule.stamp
        assert stamp["rule_id"] and stamp["rule_version"] and stamp["rule_file"]


def test_rule_ids_are_unique() -> None:
    ids = [r.rule_id for r in load_rules(RULES_DIR).compiled]
    duplicates = {i for i in ids if ids.count(i) > 1}
    assert duplicates == set(), f"two rules share an id, so their alerts are indistinguishable: {duplicates}"


def test_the_prompt_injection_rule_exists() -> None:
    """§24 P1 lists it explicitly: someone targeting AI analysts is itself a signal."""
    titles = [r.title.lower() for r in load_rules(RULES_DIR).compiled]
    assert any("prompt-injection" in t or "prompt injection" in t for t in titles)


def test_the_honeytoken_rule_exists_and_is_critical() -> None:
    rules = {r.title: r for r in load_rules(RULES_DIR).compiled}
    honeytoken = [r for t, r in rules.items() if "honeytoken" in t.lower()]
    assert honeytoken, "L0 needs a honeytoken rule"
    assert honeytoken[0].severity == "Critical", "a honeytoken touch is malicious by design"


# --- broken rules are counted, never skipped ---------------------------------------------------


def test_an_unparseable_rule_is_reported_not_skipped(tmp_path: Path) -> None:
    (tmp_path / "broken.yml").write_text("this: is: not: a: sigma: rule\n", encoding="utf-8")
    ruleset = load_rules(tmp_path)
    assert ruleset.compiled == []
    assert len(ruleset.broken) == 1
    assert "broken.yml" in ruleset.broken[0].source_path.name


def test_a_rule_using_an_unmapped_field_fails_loudly(tmp_path: Path) -> None:
    """The whole reason the pipeline is not `strict`: the unmapped name survives into the SQL and
    SQLite rejects it, so the rule is reported broken instead of quietly matching nothing."""
    (tmp_path / "unmapped.yml").write_text(
        "title: Uses a field we have no column for\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "status: experimental\n"
        "logsource:\n"
        "    category: webserver\n"
        "detection:\n"
        "    selection:\n"
        "        sc-bytes: 0\n"
        "    condition: selection\n"
        "level: low\n",
        encoding="utf-8",
    )
    ruleset = load_rules(tmp_path)
    assert len(ruleset.compiled) == 1, "it compiles; the column is what does not exist"
    newly_broken = validate_rules(ruleset, _events_conn())
    assert len(newly_broken) == 1
    assert "no such column" in newly_broken[0].reason.lower()
    assert ruleset.compiled == [], "a broken rule must not stay in the active set"
