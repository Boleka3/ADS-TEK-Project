"""Measurement helpers shared by the scorers (BUILD-SPEC §22).

Generic on purpose (CLAUDE.md: "generic `security_agent/core/`"): nothing here knows about SOC
events, CRS rules or CSIC. It answers one question that every false-positive bar in §22 needs —
*does this sample actually show the rate is under the bar?* — so both `scripts/measure_p1.py` and
`scripts/measure_csic.py` judge their bars the same way instead of each rolling its own arithmetic.

Why a confidence bound and not the observed rate. §22's false-positive bar is 100 per 10,000 = 1%.
A run that sees 0 false positives in 500 benign requests prints "0 per 10,000", which reads as
perfect and is not: 500 requests are consistent with a true rate near 60 per 10,000, and **2 of 500
already fails the bar at 126**. The observed rate says what happened; the bound says what the
sample can support. A bar reported met on the observed rate alone is a bar that gets easier the less
data you collect, which is the same failure as counting un-ingested requests as clean.
"""

from __future__ import annotations

import math

#: §22's false-positive bar, per 10,000 benign requests. One place, so no scorer can drift from it.
FP_PER_10K_BAR = 100


def binomial_upper_bound(hits: int, n: int, *, alpha: float = 0.05) -> float:
    """Exact one-sided upper confidence bound on a proportion (Clopper-Pearson).

    Returns the largest true rate, as a proportion in [0, 1], that would still produce `hits` or
    fewer in `n` trials with probability `alpha`. At `hits == 0` this is the familiar
    ``1 - alpha**(1/n)``; the general case is solved here by bisection on the exact binomial tail.

    No SciPy: the spec lists no such dependency (CLAUDE.md), and the tail needs only `k+1` terms,
    summed in log space because the binomial coefficient overflows and the powers underflow for the
    sample sizes we use (n in the tens of thousands, hits in the single digits).
    """
    if n <= 0:
        raise ValueError("n must be positive: a bound over no observations is meaningless")
    if hits < 0 or hits > n:
        raise ValueError(f"hits must be in 0..{n}, got {hits}")
    if hits == n:
        return 1.0

    def tail(p: float) -> float:
        """P(X <= hits) for X ~ Binomial(n, p)."""
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 0.0
        log_p, log_q = math.log(p), math.log1p(-p)
        total = 0.0
        for i in range(hits + 1):
            log_coefficient = (
                math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
            )
            total += math.exp(log_coefficient + i * log_p + (n - i) * log_q)
        return total

    low, high = 0.0, 1.0
    for _ in range(200):  # 200 halvings: far below float precision, so this is exact for our use
        mid = (low + high) / 2
        if tail(mid) > alpha:
            low = mid
        else:
            high = mid
    return high


def fp_upper_per_10k(hits: int, n: int, *, alpha: float = 0.05) -> float:
    """`binomial_upper_bound` expressed in §22's unit: false positives per 10,000 requests."""
    return binomial_upper_bound(hits, n, alpha=alpha) * 10_000


def fp_verdict(hits: int, n: int, *, bar: int = FP_PER_10K_BAR) -> tuple[str, float, float]:
    """Judge a false-positive bar. Returns (verdict, observed_rate, upper_bound).

    **The verdict is §22's bar, applied literally: the OBSERVED rate against the bar.** §22 is a
    locked measurement and CLAUDE.md forbids redefining a bar — in either direction — so this does
    not quietly substitute a stricter test. The verdict is one of:

    - ``"MET"``     — the observed rate is at or under the bar. This is §22's own verdict.
    - ``"EXCEEDS"`` — the observed rate is over the bar.
    - ``"NO DATA"`` — nothing was scored, so there is no rate. Not a pass.

    The upper bound is returned alongside so a caller can say *how well the sample supports* that
    verdict, which is a different question from whether the bar was met. Use `sample_supports_bar`
    for that, and report the two separately: a bar met on a thin sample is still met, but it is
    worth knowing that 0 of 500 is consistent with a true rate near 60 per 10,000 while 0 of 10,000
    is not consistent with anything above 3.

    Whether §22 *should* require the bound rather than the observed rate is a real question, and it
    is Boleka's to answer — raising a bar is explicitly his call (§22: "a bar cleared easily is
    raised by Boleka").
    """
    if n <= 0:
        return "NO DATA", float("nan"), float("nan")
    observed = hits / n * 10_000
    upper = fp_upper_per_10k(hits, n)
    return ("MET" if observed <= bar else "EXCEEDS"), observed, upper


def sample_supports_bar(hits: int, n: int, *, bar: int = FP_PER_10K_BAR) -> bool:
    """True when the 95% upper bound also clears the bar, i.e. the sample size backs the verdict.

    Reported next to `fp_verdict`, never instead of it. "We observed no false positives" and "the
    false-positive rate is below the bar" are different claims, and only this one is the second.
    """
    if n <= 0:
        return False
    return fp_upper_per_10k(hits, n) <= bar
