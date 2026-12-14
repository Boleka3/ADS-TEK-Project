"""Analyst-facing enrichment for the console: ATT&CK mapping, SLA, dispositions (§16)."""

from __future__ import annotations

import pytest

from security_agent.capabilities.soc import analyst as A
from security_agent.capabilities.soc.cases.builder import TECHNIQUES

pytestmark = pytest.mark.unit

NOW = "2026-12-12T12:00:00.000000Z"


# --- ATT&CK mapping -----------------------------------------------------------------------------


def test_every_technique_has_an_attack_reference() -> None:
    """A console column that is blank for half the cases is useless, so every §12 technique maps."""
    for slug in TECHNIQUES:
        ref = A.attack_for(slug)
        assert ref.id, f"{slug} has no ATT&CK id"
        assert ref.tactic and ref.name


def test_an_unknown_technique_falls_back_not_crashes() -> None:
    assert A.attack_for("nonsense").name == "Uncategorised"
    assert A.attack_for(None).id == "—"


def test_prompt_injection_maps_to_atlas_not_attack() -> None:
    """Prompt injection has no ATT&CK technique; it belongs to MITRE ATLAS (adversarial ML)."""
    ref = A.attack_for("prompt-injection")
    assert ref.framework == "ATLAS"
    assert ref.id.startswith("AML.")


def test_sql_injection_is_exploit_public_facing_app() -> None:
    assert A.attack_for("sql-injection").id == "T1190"


# --- SLA ----------------------------------------------------------------------------------------


def test_a_fresh_critical_case_is_on_track() -> None:
    sla = A.sla_for("Critical", opened_at=NOW, now=NOW)
    assert sla.state == "on_track"
    assert sla.target_hours == 1.0


def test_a_critical_case_breaches_after_an_hour() -> None:
    opened = "2026-12-12T10:00:00.000000Z"  # 2h before NOW, target 1h
    sla = A.sla_for("Critical", opened_at=opened, now=NOW)
    assert sla.state == "breached"
    assert "breached" in sla.label


def test_a_case_past_three_quarters_of_its_target_is_due_soon() -> None:
    opened = "2026-12-12T08:30:00.000000Z"  # 3.5h before NOW; High target 4h -> 87.5%
    sla = A.sla_for("High", opened_at=opened, now=NOW)
    assert sla.state == "due_soon"


def test_info_severity_has_no_sla() -> None:
    assert A.sla_for("Info", opened_at=NOW, now=NOW).state == "none"


def test_a_closed_case_has_no_running_sla() -> None:
    opened = "2026-12-10T10:00:00.000000Z"  # long ago
    assert A.sla_for("Critical", opened_at=opened, now=NOW, closed=True).state == "none"


def test_sla_is_robust_to_a_bad_timestamp() -> None:
    sla = A.sla_for("Critical", opened_at="not-a-time", now=NOW)
    assert sla.age_hours == 0.0 and sla.state == "on_track"


# --- Dispositions -------------------------------------------------------------------------------


def test_dispositions_cover_the_three_soc_outcomes() -> None:
    assert set(A.DISPOSITIONS) == {"true_positive", "false_positive", "benign"}
    assert A.disposition_label("false_positive") == "False positive"
    assert A.disposition_label(None) == "—"
