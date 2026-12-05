"""The WAF's charset setting, pinned so it cannot regress silently (BUILD-SPEC §21, §22).

CRS 4.31.0 validates request parameters for UTF-8 by default (rule 920250). MEASURED on CSIC 2010,
a Spanish dataset whose benign traffic carries latin-1 `%E1 %E9 %F1 %F3`: that one rule produced
**67 false positives in 500 benign requests = 1,340 per 10,000**, against §22's P1 bar of 100. With
CRS's own documented opt-out (rule 900950) in place, the same 1,000 rows gave **0**.

Why these are tests and not a line in a report. The setting lives in a file that is mounted into a
container. Delete the file, or drop the mount, and nothing fails: the suite stays green, the lab
still starts, and the P1 false-positive bar quietly goes back to failing by 13x. The only thing
that would notice is a full CSIC replay, which takes a running lab and minutes. So the mount and
the directive are asserted here, where `pytest -m unit` runs them in milliseconds.

These read repository files only — no Docker, no network — so they are `unit` by §23.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

PROJECT_ROOT = Path(__file__).resolve().parents[5]
CONFIG_DIR = PROJECT_ROOT / "staging" / "coraza" / "config.d"
CONFIG_FILE = CONFIG_DIR / "900950-utf8-validation.conf"
COMPOSE = PROJECT_ROOT / "staging" / "compose.yaml"
MOUNT = "./coraza/config.d:/opt/coraza/config.d:ro"


def test_the_utf8_opt_out_file_exists() -> None:
    assert CONFIG_FILE.is_file(), (
        f"{CONFIG_FILE} is gone. Without it CRS validates UTF-8 again and the CSIC false-positive "
        "rate returns to ~1,340 per 10,000 (§22's bar is 100)."
    )


def test_it_disables_utf8_validation_using_crs_own_rule_id() -> None:
    """The directive must be CRS's documented 900950, not a hand-rolled rule.

    A `SecRuleRemoveById 920250` would also stop the alerts, but it would be our invention and it
    would leave the rule scoring inside Coraza. Setting `tx.crs_validate_utf8_encoding=0` is the
    switch CRS ships (commented out) in crs-setup.conf for exactly this case, and it has no free
    parameters -- so it cannot be fitted to a dataset.
    """
    text = CONFIG_FILE.read_text(encoding="utf-8")
    directives = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    assert "setvar:tx.crs_validate_utf8_encoding=0" in directives.replace(" ", ""), (
        "the file no longer sets tx.crs_validate_utf8_encoding=0"
    )
    assert "id:900950" in directives.replace(" ", ""), (
        "the opt-out must use CRS's own reserved id 900950 (crs-setup.conf's commented rule)"
    )
    assert "phase:1" in directives.replace(" ", ""), (
        "it must run in phase 1: rule 920250 is phase 2 and CRS's initialization (901169) sets the "
        "default in phase 1, so a later phase would be too late"
    )


def test_both_waf_profiles_mount_it() -> None:
    """Detection and blocking must differ ONLY in the rule engine mode.

    If only the detection WAF got the setting, the one blocking comparison run (decision 1) would
    be measuring two changes at once and its numbers would mean nothing.
    """
    compose = COMPOSE.read_text(encoding="utf-8")
    mounts = [line for line in compose.splitlines() if MOUNT in line]
    assert len(mounts) == 2, (
        f"expected {MOUNT!r} mounted into both `waf` and `waf-blocking`, found {len(mounts)}. "
        "A config.d that is not mounted has no effect whatsoever."
    )


def test_nothing_else_is_in_config_d() -> None:
    """An unreviewed second file here would change the WAF's behaviour invisibly.

    config.d is included before crs-setup.conf and before every rule file, so anything dropped in
    it can disable arbitrary rules. This is the audit: one file, named, reviewed.
    """
    present = sorted(p.name for p in CONFIG_DIR.glob("*.conf"))
    assert present == ["900950-utf8-validation.conf"], (
        f"unexpected WAF config files: {present}. Each one silently rewrites detection; add it to "
        "this test and to the phase report, with the measurement that justifies it."
    )
