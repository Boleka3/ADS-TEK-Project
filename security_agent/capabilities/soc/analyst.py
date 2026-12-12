"""Analyst-facing enrichment for the SOC console (BUILD-SPEC §16).

A real SOC analyst does not triage on raw severity alone. They reach for three things this module
provides, none of which the detection/triage pipeline needed but the *console* does:

- **MITRE ATT&CK mapping** — the shared language SOC teams use to say *what* an attacker is doing.
  Each detection technique maps to an ATT&CK (or ATLAS, for the LLM case) technique id and tactic.
  These are **indicative** mappings for triage context, not a formal threat model: a real team tunes
  them. They are presentation only — the stored case still carries the raw technique slug.
- **SLA** — how long a case of a given severity may sit before it is late. "Age" without a target
  is just a number; "42 m into a 1 h Critical SLA" is a decision.
- **Dispositions** — how an analyst *closes* a case: true positive, false positive, or benign. This
  is the outcome a SOC reports on (false-positive rate, true-positive count), and the SOC vocabulary
  had only an open/closed status before.

Everything here is pure: fixed tables and arithmetic over timestamps. No DB, no model, no network.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from security_agent.core import scoring


# --- MITRE ATT&CK mapping ------------------------------------------------------------------------

@dataclass(frozen=True)
class AttackRef:
    """One ATT&CK/ATLAS reference for a technique, as the console shows it."""

    id: str
    tactic: str
    name: str
    framework: str = "ATT&CK"

    @property
    def label(self) -> str:
        return f"{self.id} · {self.name}" if self.id != "—" else "—"


#: Detection technique (the §12 case-key slug) → an indicative ATT&CK/ATLAS reference. Several web
#: exploitation classes legitimately map to T1190 (Exploit Public-Facing Application); where a more
#: specific technique fits (XSS as scripting execution, scanning as active recon) it is used instead.
#: prompt-injection has no ATT&CK technique, so it maps to MITRE ATLAS (the adversarial-ML matrix).
_ATTACK: dict[str, AttackRef] = {
    "sql-injection": AttackRef("T1190", "Initial Access", "Exploit Public-Facing Application"),
    "path-traversal": AttackRef("T1190", "Initial Access", "Exploit Public-Facing Application"),
    "crs": AttackRef("T1190", "Initial Access", "Exploit Public-Facing Application"),
    "command-injection": AttackRef("T1059", "Execution", "Command and Scripting Interpreter"),
    "xss": AttackRef("T1059.007", "Execution", "JavaScript"),
    "scanner": AttackRef("T1595", "Reconnaissance", "Active Scanning"),
    "session-fixation": AttackRef("T1539", "Credential Access", "Steal Web Session Cookie"),
    "prompt-injection": AttackRef("AML.T0051", "ML Attack Staging", "LLM Prompt Injection",
                                  framework="ATLAS"),
    "honeytoken": AttackRef("T1083", "Discovery", "File and Directory Discovery"),
    "other": AttackRef("—", "—", "Uncategorised"),
}


def attack_for(technique: str | None) -> AttackRef:
    """The indicative ATT&CK/ATLAS reference for a technique slug (never raises)."""
    return _ATTACK.get(str(technique or ""), _ATTACK["other"])


# --- SLA -----------------------------------------------------------------------------------------

#: Response-time target, in hours, per severity RANK (aligned to `scoring.SEVERITIES`, worst first):
#: Critical 1h, High 4h, Medium 24h, Low 72h, Info none. The severity NAMES come from `core.scoring`
#: (one ladder, never re-spelled); only the numbers live here. The worse it is, the less time it may
#: sit. Tunable in one place.
_SLA_TARGET_BY_RANK: tuple[float, ...] = (1.0, 4.0, 24.0, 72.0, 0.0)  # 0 = no SLA
SLA_TARGET_HOURS: dict[str, float] = dict(zip(scoring.SEVERITIES, _SLA_TARGET_BY_RANK))

#: Fraction of the target at which a case is flagged "due soon" rather than merely open.
_DUE_SOON_FRACTION = 0.75


@dataclass(frozen=True)
class Sla:
    """Where a case stands against its severity's SLA."""

    state: str          # on_track | due_soon | breached | none
    target_hours: float
    age_hours: float

    @property
    def has_target(self) -> bool:
        return self.target_hours > 0

    @property
    def label(self) -> str:
        if self.state == "none":
            return "no SLA"
        if self.state == "breached":
            over = self.age_hours - self.target_hours
            return f"breached (+{_short_hours(over)})"
        remaining = self.target_hours - self.age_hours
        return f"{_short_hours(remaining)} left"


def _parse(ts: str | None) -> datetime | None:
    try:
        return datetime.strptime(str(ts)[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _short_hours(hours: float) -> str:
    """A compact '2h', '45m', '3d' for an hour count (always non-negative input)."""
    hours = max(0.0, hours)
    minutes = int(round(hours * 60))
    if minutes < 90:
        return f"{minutes}m"
    if hours < 48:
        return f"{int(round(hours))}h"
    return f"{int(round(hours / 24))}d"


def sla_for(severity: str | None, *, opened_at: str | None, now: str,
            closed: bool = False) -> Sla:
    """How a case of ``severity`` opened at ``opened_at`` stands against its SLA at ``now``.

    A closed case, or one whose severity has no target (Info), is ``none``. Otherwise the age is
    compared with the target: past it is ``breached``, past 75% of it is ``due_soon``, else
    ``on_track``. Robust to odd timestamps (treated as age 0).
    """
    target = SLA_TARGET_HOURS.get(str(severity or ""), 0.0)
    opened = _parse(opened_at)
    current = _parse(now)
    age_hours = 0.0
    if opened and current:
        age_hours = max(0.0, (current - opened).total_seconds() / 3600.0)
    if closed or target <= 0:
        return Sla(state="none", target_hours=target, age_hours=age_hours)
    if age_hours > target:
        state = "breached"
    elif age_hours >= target * _DUE_SOON_FRACTION:
        state = "due_soon"
    else:
        state = "on_track"
    return Sla(state=state, target_hours=target, age_hours=age_hours)


# --- Dispositions --------------------------------------------------------------------------------

#: How an analyst closes a case — the outcome a SOC reports on. `benign` is a true-but-not-malicious
#: positive (a real scan from an authorised scanner, say): it happened, it just needs no response.
DISPOSITIONS: tuple[str, ...] = ("true_positive", "false_positive", "benign")

DISPOSITION_LABELS: dict[str, str] = {
    "true_positive": "True positive",
    "false_positive": "False positive",
    "benign": "Benign",
    "": "—",
}


def disposition_label(value: str | None) -> str:
    return DISPOSITION_LABELS.get(str(value or ""), str(value))
