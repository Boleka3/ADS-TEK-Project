"""The shared measurement helpers (BUILD-SPEC §22; `security_agent/core/measure.py`).

These matter more than their size suggests: `fp_verdict` is what decides whether a §22
false-positive bar is reported as met, and it was written to stop a thin sample being reported as a
pass. If it silently started judging on the observed rate, every FP bar in the project would get
easier to "pass" by collecting less data, and nothing else would notice.
"""

from __future__ import annotations

import math

import pytest

from security_agent.core.measure import (
    FP_PER_10K_BAR,
    binomial_upper_bound,
    fp_upper_per_10k,
    fp_verdict,
    sample_supports_bar,
)

pytestmark = pytest.mark.unit


def test_zero_hits_matches_the_closed_form() -> None:
    """At hits=0 the Clopper-Pearson bound is exactly 1 - alpha**(1/n), so the bisection is
    checkable against arithmetic rather than against itself."""
    for n in (10, 500, 10_000):
        expected = 1 - 0.05 ** (1 / n)
        assert binomial_upper_bound(0, n) == pytest.approx(expected, rel=1e-9)


def test_the_bound_is_always_above_the_observed_rate() -> None:
    for n in (100, 500, 10_000):
        for hits in (0, 1, 5, 50):
            if hits > n:
                continue
            observed = hits / n
            assert binomial_upper_bound(hits, n) >= observed


def test_more_data_tightens_the_bound() -> None:
    """The whole point: the same clean result says more when the sample is larger."""
    bounds = [fp_upper_per_10k(0, n) for n in (500, 5_000, 10_000, 20_000)]
    assert bounds == sorted(bounds, reverse=True), bounds
    assert bounds[0] > 50          # 0 of 500 is a weak claim
    assert bounds[-1] < 2          # 0 of 20,000 is a strong one


def test_the_measured_csic_numbers_reproduce() -> None:
    """The figures quoted in PHASE-P1-REPORT.md §10.5, so the report cannot drift from the code."""
    assert round(fp_upper_per_10k(67, 500)) == 1617     # before the fix
    assert round(fp_upper_per_10k(0, 500)) == 60        # tuning, after
    assert round(fp_upper_per_10k(0, 10_000)) == 3      # held-out — the gate number


def test_the_verdict_applies_SS22s_bar_literally_and_does_not_tighten_it() -> None:
    """§22 is a locked measurement; CLAUDE.md forbids redefining a bar in either direction.

    So the verdict is the OBSERVED rate against the bar, even where the sample is too thin to
    support it. The bound is reported next to it, never in place of it.
    """
    verdict, observed, upper = fp_verdict(0, 50)      # a deliberately thin sample
    assert verdict == "MET", "the observed rate is 0, which meets §22's bar as written"
    assert observed == 0.0
    assert upper > FP_PER_10K_BAR, "but the sample does not support the claim"
    assert sample_supports_bar(0, 50) is False


def test_sample_support_is_what_distinguishes_500_rows_from_10000() -> None:
    """Both clear §22's bar at 0 false positives; only one of them demonstrates the rate."""
    assert fp_verdict(0, 500)[0] == "MET" and sample_supports_bar(0, 500) is True
    assert fp_verdict(1, 500)[0] == "MET" and sample_supports_bar(1, 500) is True
    # 2 of 500: observed 40 per 10,000 meets the bar, but the bound is 126 -- over it.
    assert fp_verdict(2, 500)[0] == "MET"
    assert sample_supports_bar(2, 500) is False
    assert fp_upper_per_10k(2, 500) > FP_PER_10K_BAR
    # the held-out run's sample size backs its verdict with room to spare
    assert sample_supports_bar(0, 10_000) is True and sample_supports_bar(5, 10_000) is True


def test_a_genuinely_failing_rate_says_exceeds() -> None:
    verdict, observed, upper = fp_verdict(67, 500)
    assert verdict == "EXCEEDS"
    assert round(observed) == 1340
    assert upper > observed
    assert sample_supports_bar(67, 500) is False


def test_no_observations_is_not_a_pass() -> None:
    verdict, observed, upper = fp_verdict(0, 0)
    assert verdict == "NO DATA"
    assert math.isnan(observed) and math.isnan(upper)
    assert sample_supports_bar(0, 0) is False


def test_nonsense_inputs_are_refused_rather_than_guessed() -> None:
    with pytest.raises(ValueError):
        binomial_upper_bound(0, 0)
    with pytest.raises(ValueError):
        binomial_upper_bound(-1, 10)
    with pytest.raises(ValueError):
        binomial_upper_bound(11, 10)


def test_all_hits_is_a_rate_of_one() -> None:
    assert binomial_upper_bound(10, 10) == 1.0
    assert fp_upper_per_10k(10, 10) == 10_000.0
