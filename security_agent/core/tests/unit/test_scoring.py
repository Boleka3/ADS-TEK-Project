"""The one severity ladder (BUILD-SPEC §6.1 line 201, `core/scoring`).

`core/scoring/` was an empty package while the ladder it is meant to hold existed **twice** --
byte-identical in `cases/builder.py` and `reporting/incident.py`, each with its own identical
`_worse` -- and a third time, spelled out, as `SEVERITY_TO_BUCKET`. This project has already been
bitten by that exact shape: *"two patterns for one rule will always drift apart"*, which was the
safety-claim regex. A case's severity and the severity its own incident report prints are the same
number reached by two ladders.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from security_agent.core import scoring
from security_agent.core.reporting.tiers import SEVERITY_TO_BUCKET

pytestmark = pytest.mark.unit

PACKAGE_ROOT = Path(__file__).resolve().parents[3]


# --- the ladder ---------------------------------------------------------------------------------


def test_the_order_is_worst_first() -> None:
    ranks = [scoring.rank(s) for s in scoring.SEVERITIES]
    assert ranks == sorted(ranks), "SEVERITIES must be declared worst first"
    assert scoring.rank("Critical") < scoring.rank("Info")


def test_worse_picks_the_more_serious() -> None:
    assert scoring.worse("Low", "Critical") == "Critical"
    assert scoring.worse("Critical", "Low") == "Critical"
    assert scoring.worse("Medium", "Medium") == "Medium"


def test_worse_ignores_a_missing_side() -> None:
    assert scoring.worse(None, "Low") == "Low"
    assert scoring.worse("Low", None) == "Low"
    assert scoring.worse(None, None) is None


def test_worst_of_nothing_is_none_not_the_mildest() -> None:
    """"No alerts" and "the mildest alert" are different facts. A report printing `Info` for an
    empty case says something untrue."""
    assert scoring.worst([]) is None
    assert scoring.worst([None, None]) is None
    assert scoring.worst(["Low", "Critical", "Medium"]) == "Critical"


def test_sorting_puts_the_worst_first_and_is_stable() -> None:
    values = ["Info", "Critical", "Low", "High", "Medium"]
    assert sorted(values, key=scoring.sort_key) == [
        "Critical", "High", "Medium", "Low", "Info",
    ]


# --- an unknown severity is serious, not negligible ---------------------------------------------


def test_an_unknown_severity_ranks_with_critical_not_below_info() -> None:
    """A BEHAVIOUR CHANGE from the code this replaces, and the reason to make it.

    Both old copies used `_SEVERITY_ORDER.get(a, 9)`, putting anything unrecognised *below* Info.
    So a typo, a new Sigma level, or a feed using "Severe" would make a case LESS urgent than Info
    and sort to the end of a report. An unrecognised severity is one nobody has classified, and
    the safe reading is "serious until someone says otherwise".
    """
    assert scoring.rank("Severe") == scoring.UNKNOWN_RANK
    assert scoring.rank("Severe") == scoring.rank("Critical")
    assert scoring.rank("Severe") < scoring.rank("Info")
    assert scoring.worse("Severe", "Info") == "Severe"
    assert not scoring.is_known("Severe")


def test_is_known_lets_a_caller_report_the_unknown_rather_than_absorb_it() -> None:
    for name in scoring.SEVERITIES:
        assert scoring.is_known(name)
    assert not scoring.is_known("")
    assert not scoring.is_known(None)
    assert not scoring.is_known("critical"), "case matters; a mismatch must be visible"


# --- one definition, enforced -------------------------------------------------------------------


def test_the_fix_buckets_are_derived_from_the_ladder() -> None:
    assert set(SEVERITY_TO_BUCKET) == set(scoring.SEVERITIES)
    assert SEVERITY_TO_BUCKET["Critical"] == SEVERITY_TO_BUCKET["High"] == "fix_now"
    assert SEVERITY_TO_BUCKET["Medium"] == "fix_next"
    assert SEVERITY_TO_BUCKET["Low"] == SEVERITY_TO_BUCKET["Info"] == "fix_later"


def test_no_module_spells_the_ladder_out_again() -> None:
    """The guard. Any dict or tuple literal listing the severity names is a fourth copy waiting to
    drift, so it must come from `core.scoring` instead.
    """
    names = set(scoring.SEVERITIES)
    offenders: list[str] = []

    for path in PACKAGE_ROOT.rglob("*.py"):
        if "tests" in path.parts or path.name == "__init__.py" and path.parent.name == "scoring":
            continue
        try:
            tree = ast.parse(path.read_text())
        except SyntaxError:  # pragma: no cover
            continue
        for node in ast.walk(tree):
            literals: set[str] = set()
            if isinstance(node, ast.Dict):
                literals = {
                    k.value for k in node.keys
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                }
            elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
                literals = {
                    e.value for e in node.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)
                }
            # Three or more of the five is a ladder, not a coincidence.
            if len(literals & names) >= 3:
                offenders.append(
                    f"{path.relative_to(PACKAGE_ROOT.parent)}:{node.lineno} "
                    f"lists {sorted(literals & names)}"
                )

    assert offenders == [], (
        "the severity ladder must be imported from core.scoring, not written out again -- it was "
        "already duplicated three ways:\n" + "\n".join(offenders)
    )


def test_an_unknown_severity_buckets_as_fix_now_matching_its_rank() -> None:
    """The two disagreed: `rank` was changed to treat an unclassified severity as serious while
    `bucket_by_severity` still defaulted it to fix_later. The same finding was urgent when sorted
    and batched when bucketed."""
    from security_agent.core.reporting.tiers import bucket_by_severity

    buckets = bucket_by_severity([("Severe", "an unclassified finding"), ("Low", "a small one")])
    assert buckets["fix_now"] == ["an unclassified finding"]
    assert buckets["fix_later"] == ["a small one"]


def test_the_known_severities_bucket_exactly_as_before() -> None:
    from security_agent.core.reporting.tiers import bucket_by_severity

    buckets = bucket_by_severity([
        ("Critical", "c"), ("High", "h"), ("Medium", "m"), ("Low", "l"), ("Info", "i"),
    ])
    assert buckets == {"fix_now": ["c", "h"], "fix_next": ["m"], "fix_later": ["l", "i"]}
