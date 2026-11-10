
"""Transparent CVSS v3.1 and analyst-rated DREAD scoring helpers."""

from __future__ import annotations

import math
from typing import Any, Callable


DREAD_KEYS = (
    "damage",
    "reproducibility",
    "exploitability",
    "affected_users",
    "discoverability",
)

DREAD_GUIDANCE = {
    "damage": "Impact if exploited (0 = negligible, 10 = catastrophic)",
    "reproducibility": "How reliably it reproduces (0 = unreliable, 10 = repeatable every time)",
    "exploitability": "How easy it is to exploit (0 = extremely difficult, 10 = trivial)",
    "affected_users": "Scale of affected users (0 = one negligible case, 10 = essentially all users)",
    "discoverability": "How easy it is to discover (0 = very difficult, 10 = obvious/easy to find)",
}


def calculate_cvss31(vector: str) -> float:
    """Calculate a CVSS v3.1 base score from a complete base-metric vector."""

    if not isinstance(vector, str):
        raise ValueError("CVSS vector must be a string")

    value = vector.strip()

    if value.startswith("CVSS:3.1/"):
        value = value[len("CVSS:3.1/"):]

    elif value.startswith("CVSS:3.0/"):
        raise ValueError("Only CVSS v3.1 vectors are supported")

    metrics: dict[str, str] = {}

    for part in value.split("/"):
        if ":" not in part:
            raise ValueError(f"Invalid CVSS metric: {part!r}")

        key, metric_value = part.split(":", 1)

        if key in metrics:
            raise ValueError(f"Duplicate CVSS metric: {key}")

        metrics[key] = metric_value

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

    if not required.issubset(metrics):
        raise ValueError(
            f"CVSS vector is missing base metrics: "
            f"{sorted(required - set(metrics))}"
        )

    try:
        av = {
            "N": 0.85,
            "A": 0.62,
            "L": 0.55,
            "P": 0.2,
        }[metrics["AV"]]

        ac = {
            "L": 0.77,
            "H": 0.44,
        }[metrics["AC"]]

        scope_changed = metrics["S"] == "C"

        if metrics["S"] not in {"U", "C"}:
            raise ValueError("CVSS S must be U or C")

        pr_values = {
            "N": 0.85,
            "L": 0.68 if scope_changed else 0.62,
            "H": 0.5 if scope_changed else 0.27,
        }

        pr = pr_values[metrics["PR"]]

        ui = {
            "N": 0.85,
            "R": 0.62,
        }[metrics["UI"]]

        impact_values = {
            "H": 0.56,
            "L": 0.22,
            "N": 0.0,
        }

        c, i, a = (
            impact_values[metrics[key]]
            for key in ("C", "I", "A")
        )

    except KeyError as exc:
        raise ValueError(
            f"Invalid CVSS metric value: {exc}"
        ) from exc

    exploitability = 8.22 * av * ac * pr * ui

    isc_base = 1 - (
        (1 - c) * (1 - i) * (1 - a)
    )

    if scope_changed:
        impact = (
            7.52 * (isc_base - 0.029)
            - 3.25 * ((isc_base - 0.02) ** 15)
        )
    else:
        impact = 6.42 * isc_base

    if impact <= 0:
        return 0.0

    base = (
        min(1.08 * (impact + exploitability), 10.0)
        if scope_changed
        else min(impact + exploitability, 10.0)
    )

    return math.ceil(base * 10 - 1e-10) / 10


def calculate_dread(ratings: dict[str, Any]) -> float:
    """Return the mean of five complete DREAD ratings, each in [0, 10]."""

    values = []

    for key in DREAD_KEYS:
        if key not in ratings:
            raise ValueError(
                f"Missing DREAD rating: {key}"
            )

        try:
            score = float(ratings[key])

        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"DREAD rating {key} must be numeric"
            ) from exc

        if not math.isfinite(score) or not 0 <= score <= 10:
            raise ValueError(
                f"DREAD rating {key} must be between 0 and 10"
            )

        values.append(score)

    return round(sum(values) / len(values), 2)


# Valid letter choices for each CVSS v3.1 base metric, with plain-language help.
# Order matches the standard vector string so prompts read in a natural sequence.
CVSS_METRIC_CHOICES: dict[str, dict[str, str]] = {
    "AV": {"N": "Network — reachable over the network", "A": "Adjacent — same physical/logical network segment",
           "L": "Local — local access required", "P": "Physical — requires physical access to the device"},
    "AC": {"L": "Low — no special conditions needed", "H": "High — requires specific conditions to exploit"},
    "PR": {"N": "None — no privileges required", "L": "Low — basic user privileges required",
           "H": "High — administrative privileges required"},
    "UI": {"N": "None — no user interaction required", "R": "Required — a user must take some action"},
    "S":  {"U": "Unchanged — impact stays within the vulnerable component",
           "C": "Changed — impact extends beyond the vulnerable component"},
    "C":  {"N": "None", "L": "Low — some confidentiality loss", "H": "High — total confidentiality loss"},
    "I":  {"N": "None", "L": "Low — some integrity loss", "H": "High — total integrity loss"},
    "A":  {"N": "None", "L": "Low — some availability loss", "H": "High — total availability loss"},
}
CVSS_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def collect_cvss_vector(
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> str | None:
    """Interactively collect a real, instance-assessed CVSS v3.1 base vector.

    This never guesses a metric; it only records what the analyst explicitly
    chooses for this specific finding. Blank input at any prompt cancels the
    whole assessment (no partial/invented vector is ever produced).
    """
    output_fn(
        "\nCVSS v3.1 base-metric assessment. Answer based on THIS specific finding, "
        "not a generic class of issue. Press Enter at any prompt to cancel."
    )
    selected: dict[str, str] = {}
    for metric in CVSS_METRIC_ORDER:
        choices = CVSS_METRIC_CHOICES[metric]
        options_text = "; ".join(f"{letter}={label}" for letter, label in choices.items())
        while True:
            raw = input_fn(f"{metric} [{'/'.join(choices)}] — {options_text}: ").strip().upper()
            if not raw:
                output_fn("CVSS assessment cancelled; no vector will be invented.")
                return None
            if raw in choices:
                selected[metric] = raw
                break
            output_fn(f"Enter one of: {', '.join(choices)} (or press Enter to cancel).")
    vector = "CVSS:3.1/" + "/".join(f"{metric}:{selected[metric]}" for metric in CVSS_METRIC_ORDER)
    try:
        score = calculate_cvss31(vector)
    except ValueError as exc:
        output_fn(f"Computed vector was invalid ({exc}); assessment discarded.")
        return None
    output_fn(f"Vector: {vector}  ->  CVSS v3.1 base score: {score}")
    return vector


def collect_dread_ratings(
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> dict[str, float] | None:
    """
    Collect analyst ratings after reproduction.
    Blank input skips the assessment.
    """

    output_fn(
        "\nDREAD assessment (0–10). "
        "Press Enter at any prompt to skip DREAD scoring."
    )

    ratings: dict[str, float] = {}

    for key in DREAD_KEYS:

        while True:
            raw = input_fn(
                f"{key.replace('_', ' ').title()} — "
                f"{DREAD_GUIDANCE[key]}: "
            ).strip()

            if not raw:
                output_fn(
                    "DREAD assessment skipped; "
                    "no score will be invented."
                )
                return None

            try:
                value = float(raw)

            except ValueError:
                output_fn(
                    "Enter a number from 0 to 10, "
                    "or press Enter to skip."
                )
                continue

            if not math.isfinite(value) or not 0 <= value <= 10:
                output_fn(
                    "Value must be between 0 and 10."
                )
                continue

            ratings[key] = value
            break

    return ratings


def enrich_scoring(
    finding: dict[str, Any]
) -> dict[str, Any]:
    """Attach scores only when evidence/ratings are explicitly available."""

    vector = finding.get("cvss_vector")

    if vector and finding.get("cvss_score") is None:
        try:
            finding["cvss_score"] = calculate_cvss31(
                str(vector)
            )

        except (ValueError, KeyError):
            finding["cvss_score"] = None

    dread_ratings = finding.get("dread_ratings")

    if isinstance(dread_ratings, dict):
        try:
            finding["dread_score"] = calculate_dread(
                dread_ratings
            )

        except (TypeError, ValueError):
            finding["dread_score"] = None

    return finding
