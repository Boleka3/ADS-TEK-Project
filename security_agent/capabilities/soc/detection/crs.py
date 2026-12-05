"""CRS rule hits as the second L1 alert source (BUILD-SPEC §11, I6).

Sigma rules read the text we **stored**, and B9 masks secrets before storage. So a payload hidden
inside a secret-named field is invisible to them, by design and on purpose. Measured on the real
probe set: a login with ``password = hunter2' OR 1=1--`` fires **no** Sigma rule, because
``' OR 1=1--`` was redacted along with the password it was hiding in.

Coraza saw the request before we masked anything, and recorded `942100` (SQL injection via
libinjection) in audit part K. That rule id is the only evidence of the attack that survives in
our store, which is why this source is not optional.

It is also why `crs_matched_rules` must never be treated as "the WAF handled it". The WAF runs in
DetectionOnly: a CRS hit means *detected*, never *blocked*. §19 reports SOC detections separately
from WAF blocks for exactly this reason.

**The 920350 problem.** Rule 920350 ("Host header is a numeric IP address") fires on every request
that reaches the lab as `127.0.0.1:8088`, which is every request from the Mac — including every
pentest request. The benign generator uses the host `waf:8080` and does not trip it. So a naive
"has a CRS match" signal separates pentest traffic from benign traffic *for the wrong reason* and
would score far better than it deserves. `NON_SIGNAL_RULES` excludes it, and the exclusion is a
measured decision recorded here rather than a tuning tweak buried in a config file.

**Why rule 920250 never appears.** UTF-8 validation is switched OFF at the WAF, not here: see
``staging/coraza/config.d/900950-utf8-validation.conf``. It is CRS's own documented opt-out for an
application whose parameters are not UTF-8, and it is set in the WAF because that is where the
charset of the protected application belongs — the engine has no business second-guessing a rule
set it did not run. MEASURED before switching it off: 920250 alone produced 67 false positives in
500 CSIC 2010 benign requests (1,340 per 10,000, against §22's bar of 100) on Spanish latin-1 text,
and it produced zero alerts anywhere in the Juice Shop attack set.

Note how the two mechanisms interact, because it is load-bearing: once 920250 stops matching, those
requests are left with 920350 (non-signal, dropped) and 949110 (scoring-only, suppressed by
`_is_only_scoring`), so they raise **no alert at all**. Neither mechanism needed changing.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from security_agent.capabilities.soc.detection.rules import Alert

#: CRS rule ids that carry no attack signal in OUR lab, with the reason. Excluded from alerting
#: but still stored on the event, so a hunt can always see the full list.
NON_SIGNAL_RULES: dict[str, str] = {
    "920350": (
        "Host header is a numeric IP address: fires on every request that arrives as "
        "127.0.0.1:8088, i.e. every request from the Mac. It separates host traffic from the "
        "generator's (host waf:8080) rather than attacks from benign requests."
    ),
}

#: CRS anomaly-scoring rules. A hit means the inbound score passed the threshold, which is a
#: summary of the other hits rather than a finding of its own. Kept as a signal but never alone:
#: see `_is_only_scoring`.
SCORING_RULES = frozenset({"949110", "949111", "959100", "980130", "980140"})

#: CRS rule-id prefix -> what that family detects, for the alert title. From the CRS file names.
RULE_FAMILIES: dict[str, str] = {
    "911": "method enforcement",
    "913": "scanner detection",
    "920": "protocol enforcement",
    "921": "protocol attack",
    "922": "multipart attack",
    "930": "local file inclusion",
    "931": "remote file inclusion",
    "932": "remote command execution",
    "933": "PHP injection",
    "934": "generic application attack",
    "941": "cross-site scripting",
    "942": "SQL injection",
    "943": "session fixation",
    "944": "Java attack",
    "949": "inbound anomaly score exceeded",
    "950": "response data leakage",
    "951": "SQL data leakage",
    "952": "Java data leakage",
    "953": "PHP data leakage",
    "954": "IIS data leakage",
    "955": "web shell",
    "959": "outbound anomaly score exceeded",
    "980": "correlation",
}

#: Severity by family, following §9's tiers. Anything unlisted is Medium.
FAMILY_SEVERITY: dict[str, str] = {
    "930": "High",
    "931": "High",
    "932": "Critical",
    "933": "High",
    "941": "High",
    "942": "High",
    "944": "High",
    "955": "Critical",
    "913": "Medium",
    "911": "Low",
    "920": "Low",
    "949": "High",
}


@dataclass(frozen=True)
class CrsHit:
    event_id: int
    rule_id: str
    request_id: str | None


def family_of(rule_id: str) -> str:
    return rule_id[:3] if len(rule_id) >= 3 else rule_id


def describe(rule_id: str) -> str:
    return RULE_FAMILIES.get(family_of(rule_id), "uncategorised CRS rule")


def severity_of(rule_id: str) -> str:
    return FAMILY_SEVERITY.get(family_of(rule_id), "Medium")


def _parse_rule_ids(raw: Any) -> list[str]:
    """`crs_matched_rules` is stored as a JSON array of strings."""
    if not raw:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(r) for r in raw]
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return [str(r) for r in parsed] if isinstance(parsed, list) else []


def signal_rules(rule_ids: Iterable[str]) -> list[str]:
    """The rule ids that mean something here, in order, with the non-signal ones dropped."""
    return [r for r in rule_ids if r not in NON_SIGNAL_RULES]


def _is_only_scoring(rules: Sequence[str]) -> bool:
    """True when the ONLY signal left is "the score was exceeded".

    That can happen when every contributing rule was a non-signal one, and it would be an alert
    that says an attack was scored without saying what the attack was. Treated as no alert, and
    the full rule list stays on the event either way.
    """
    return bool(rules) and all(r in SCORING_RULES for r in rules)


def crs_alerts(
    conn: sqlite3.Connection,
    *,
    event_ids: Sequence[int] | None = None,
    exclude_synthetic: bool = True,
) -> list[Alert]:
    """One alert per (event, meaningful CRS rule id).

    The alert is stamped with the CRS version from the rule set that produced it -- which we do not
    store per event, so the stamp names the pinned image's CRS version instead. That is honest: it
    is the version the WAF was running, pinned by digest in `staging/compose.yaml`.
    """
    clauses = ["crs_matched_rules IS NOT NULL", "crs_matched_rules != '[]'"]
    params: list[Any] = []
    if exclude_synthetic:
        clauses.append("dataset NOT IN ('soc.canary')")
    if event_ids is not None:
        if not event_ids:
            return []
        clauses.append(f"id IN ({', '.join('?' for _ in event_ids)})")
        params.extend(event_ids)

    sql = (
        "SELECT id, request_id, crs_matched_rules FROM events "
        f"WHERE {' AND '.join(clauses)} ORDER BY id"
    )

    alerts: list[Alert] = []
    for event_id, _request_id, raw in conn.execute(sql, params).fetchall():
        rules = signal_rules(_parse_rule_ids(raw))
        if _is_only_scoring(rules):
            continue
        for rule_id in rules:
            alerts.append(
                Alert(
                    event_id=event_id,
                    rule_id=f"crs:{rule_id}",
                    rule_title=f"CRS {rule_id}: {describe(rule_id)}",
                    # The rule set, not a file hash: these rules live in the WAF image.
                    rule_version="OWASP_CRS/4.31.0",
                    rule_sha256="image:5f67cad0f0aaabb56f35ca5de4f2468549aed876b2d296a70f858a628313a149",
                    severity=severity_of(rule_id),
                    source="crs",
                    tags=("crs", f"crs-family-{family_of(rule_id)}"),
                )
            )
    return alerts
