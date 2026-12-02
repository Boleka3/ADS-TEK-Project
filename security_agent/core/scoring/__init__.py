"""The severity ladder (BUILD-SPEC §6.1 line 201: *"core/scoring … evidence-based severity"*).

This package was an empty `__init__.py` while the ladder it is meant to hold existed **twice**:

    security_agent/capabilities/soc/cases/builder.py:103
    security_agent/capabilities/soc/reporting/incident.py:495

byte-identical, each with its own identical `_worse`. That is the same mistake this project already
made once with the safety-claim regex — *"two patterns for one rule will always drift apart"* — and
it had the same shape: two copies that must agree and nothing making them. A case's severity and
the severity its own incident report prints are the same number, reached by two ladders.

Generic and capability-agnostic (§6.1). This module knows that severities are ordered and that an
unknown one must not silently become the mildest. It knows nothing about alerts, cases, rules or
vulnerabilities. That matters at Combine: the pentest capability has its own `scoring.py` with
CVSS, and both capabilities have to agree on this ladder or a "Critical" will mean two things in
one report.

Why an unknown severity is the WORST, not the mildest
-----------------------------------------------------
The old `_SEVERITY_ORDER.get(a, 9)` put anything unrecognised at the bottom, below `Info`. So a
typo, a new Sigma level, or a rule from a feed using "Severe" would make a case *less* urgent than
`Info` and sort to the end of a report. :func:`rank` instead returns :data:`UNKNOWN_RANK`, which
sorts with `Critical`, and :func:`is_known` lets a caller detect it. An unrecognised severity is a
thing nobody has classified, and the safe reading of that is "treat it as serious until someone
says otherwise", not "ignore it".
"""

from __future__ import annotations

from typing import Iterable

#: Worst first. The names the pentest capability's `reporting.py` already uses, so the two merge
#: at Combine instead of colliding.
SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Info")

#: Rank of a severity nobody has classified. Equal to Critical's, so an unknown name is treated as
#: serious rather than sorted below Info. See the module docstring.
UNKNOWN_RANK = 0

_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def is_known(severity: str | None) -> bool:
    """Whether this is one of :data:`SEVERITIES`. Lets a caller report the unknown rather than
    silently absorb it."""
    return severity in _RANK


def rank(severity: str | None) -> int:
    """Position in the ladder, 0 = worst. An unknown name ranks with Critical (see the docstring),
    never below Info."""
    if severity in _RANK:
        return _RANK[severity]
    return UNKNOWN_RANK


def worse(a: str | None, b: str | None) -> str | None:
    """The more serious of two severities. Ties keep ``a``, so a fold is stable."""
    if a is None:
        return b
    if b is None:
        return a
    return a if rank(a) <= rank(b) else b


def worst(severities: Iterable[str | None]) -> str | None:
    """The most serious of many, or None if there are none at all.

    None rather than a default: "no alerts" and "the mildest alert" are different facts, and a
    report that prints `Info` for an empty case says something untrue.
    """
    result: str | None = None
    for severity in severities:
        result = worse(result, severity)
    return result


def sort_key(severity: str | None) -> tuple[int, str]:
    """For ``sorted(..., key=...)``: worst first, then by name so the order is stable."""
    return (rank(severity), str(severity or ""))
