"""IR playbooks, the hunt library and the ATT&CK coverage map (BUILD-SPEC §24 P3)."""

from __future__ import annotations

from pathlib import Path

import pytest

from security_agent.capabilities.soc.playbooks.library import (
    HUNTS,
    PLAYBOOKS,
    attack_coverage,
    check_recommend_only,
    playbook_for,
    run_all_hunts,
    run_hunt,
)
from security_agent.core import store

pytestmark = pytest.mark.unit

PROJECT_ROOT = Path(__file__).resolve().parents[5]
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"


# --- the five playbooks §24 P3 names ------------------------------------------------------------


def test_all_five_playbooks_exist() -> None:
    names = {p.name for p in PLAYBOOKS}
    # §24 P3 names five. `command_injection` is a sixth, added because the coverage test below
    # caught that our command-injection rule tags T1059 with no playbook behind it -- an alert
    # arriving with nobody knowing what to do with it.
    assert {
        "brute_force",
        "sql_injection",
        "web_shell",
        "credential_stuffing",
        "honeytoken_touch",
    } <= names


def test_no_playbook_step_has_the_agent_act() -> None:
    """Recommend-only (§13) reaches the playbooks: the agent looks and proposes, a person acts."""
    assert check_recommend_only() == []


def test_every_acting_step_names_a_human() -> None:
    for playbook in PLAYBOOKS:
        acting = [s for s in playbook.steps if s.who == "human"]
        assert acting, f"{playbook.name} has no step a human carries out, which cannot be right"


def test_every_playbook_says_what_it_does_not_cover() -> None:
    """The gap is the dangerous part, so it is written down rather than left implicit."""
    for playbook in PLAYBOOKS:
        assert playbook.not_covered, f"{playbook.name} claims to cover everything"


def test_every_playbook_has_triage_questions_and_steps() -> None:
    for playbook in PLAYBOOKS:
        assert len(playbook.triage_questions) >= 3, playbook.name
        assert len(playbook.steps) >= 4, playbook.name


def test_the_sqli_playbook_knows_about_the_masking_blind_spot() -> None:
    """Measured in P1: a payload inside a password field fires no Sigma rule, and the CRS rule id
    is the only surviving evidence. A playbook that did not say so would send a responder looking
    for a payload that was correctly redacted."""
    playbook = playbook_for("sql_injection")
    assert playbook is not None
    text = " ".join(playbook.triage_questions).lower()
    assert "masking" in text or "redact" in text
    assert "rule id is the only evidence" in text or "only evidence" in text


def test_the_honeytoken_playbook_checks_the_seeding_run_first() -> None:
    """Our own seeding is the one legitimate touch; a responder has to be told to check."""
    playbook = playbook_for("honeytoken_touch")
    assert playbook is not None
    assert any("allow-list" in q or "seeding" in q for q in playbook.triage_questions)


# --- the hunts ---------------------------------------------------------------------------------


def test_every_hunt_says_what_an_empty_result_means() -> None:
    """"The query returned no rows" becoming "the environment is clean" is the single most common
    way a hunt report lies."""
    for hunt in HUNTS:
        assert len(hunt.empty_means) > 40, hunt.name
        lowered = hunt.empty_means.lower()
        for forbidden in ("clean", "no threats", "nothing malicious", "all clear", "secure"):
            assert forbidden not in lowered, f"{hunt.name} calls an empty result {forbidden!r}"


def test_every_hunt_query_runs_against_the_real_schema() -> None:
    """A hunt whose SQL does not even parse is worse than no hunt: it looks like coverage."""
    from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
    from security_agent.capabilities.soc.event_store import EventStore
    from security_agent.capabilities.soc.detection.baselines import SCHEMA as BASE

    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    store.apply_schema(conn, BASE, name="soc_baselines", version=1)

    for result in run_all_hunts(conn, rules_dir=RULES_DIR):
        assert result.unavailable is None, f"{result.hunt.name}: {result.unavailable}"


def test_a_missing_table_is_unavailable_not_empty() -> None:
    """"The baselines table does not exist" and "every baseline is fine" look identical in a row
    count, and only one of them is good news."""
    conn = store.connect(":memory:", journal_mode="memory")
    coverage = next(h for h in HUNTS if h.name == "coverage_gaps")
    result = run_hunt(coverage, conn, rules_dir=RULES_DIR)
    assert result.unavailable is not None
    assert not result.found_nothing, "a hunt that could not run has not found nothing"
    assert "not a result" in result.summary().lower()


def test_the_never_fired_hunt_answers_its_own_question() -> None:
    """A plain GROUP BY on `alerts` can only ever return rules that DID fire, so it answers the
    opposite of the question. The never-fired set is a difference against the rule files."""
    from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
    from security_agent.capabilities.soc.event_store import EventStore

    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)

    hunt = next(h for h in HUNTS if h.name == "rules_that_never_fire")
    result = run_hunt(hunt, conn, rules_dir=RULES_DIR)
    # No alerts at all, so EVERY rule is in the never-fired set.
    assert len(result.rows) >= 7, "with no alerts, every loaded rule has never fired"
    assert all("rule_title" in row for row in result.rows)


def test_the_never_fired_hunt_refuses_without_the_rule_set() -> None:
    from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
    from security_agent.capabilities.soc.event_store import EventStore

    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    hunt = next(h for h in HUNTS if h.name == "rules_that_never_fire")
    result = run_hunt(hunt, conn, rules_dir=None)
    assert result.unavailable is not None, "it must not silently report an empty difference"


# --- the ATT&CK coverage map -------------------------------------------------------------------


def test_the_coverage_map_is_built_from_what_exists() -> None:
    """Maintained separately it would drift; derived, it cannot."""
    coverage = attack_coverage()
    assert coverage, "§24 P3 asks for an ATT&CK coverage map"
    for technique, covered_by in coverage.items():
        assert technique.startswith("T"), technique
        assert covered_by
        for entry in covered_by:
            assert entry.startswith(("playbook:", "hunt:"))


def test_the_techniques_our_rules_tag_are_covered_by_something() -> None:
    """Every technique a detection rule claims should have a playbook or a hunt behind it --
    otherwise the alert arrives and nobody knows what to do with it."""
    import yaml

    tagged: set[str] = set()
    for path in RULES_DIR.glob("*.yml"):
        rule = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for tag in rule.get("tags") or []:
            if str(tag).startswith("attack.t"):
                tagged.add(str(tag).replace("attack.", "").upper())

    coverage = {t.upper() for t in attack_coverage()}
    uncovered = sorted(t for t in tagged if t not in coverage)
    assert uncovered == [], (
        f"these techniques are detected but have no playbook or hunt: {uncovered}"
    )
