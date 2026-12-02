"""L1 signatures: Sigma rules compiled to SQLite and run over `events` (BUILD-SPEC §11, I6).

One rule becomes one SQL query against the `events` table, compiled through
:mod:`.pipeline` so SigmaHQ's W3C field names reach our columns. Keyword (fieldless) values go to
the ``search_text`` column, which holds the raw **and** decoded text.

Three things this module refuses to do:

- **Guess.** A rule that cannot be parsed, cannot be compiled, or compiles to SQL that SQLite
  rejects is recorded as a :class:`BrokenRule` and reported. It is never skipped quietly: a
  detector whose rules silently failed to load looks exactly like a quiet night.
- **Lose the version.** Every alert carries the rule id, the rule's own ``version`` if it has one,
  and a hash of the rule file, so an alert raised last week can be traced to the exact rule text
  that raised it (§11: "the rule version is stamped on every alert").
- **Mark anything benign.** A rule that matches nothing yields no alerts, and the run records
  ``result_kind=empty`` in the ledger. Empty is its own kind (CLAUDE.md), not an all-clear.
"""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from security_agent.capabilities.soc.detection.pipeline import (
    EVENTS_TABLE,
    FULLTEXT_COLUMN,
    soc_webserver_pipeline,
)

#: Severity is the rule's own `level`, mapped to the tiers §9 uses.
LEVEL_TO_SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Info",
}


@dataclass(frozen=True)
class CompiledRule:
    """One Sigma rule and the SQL it became."""

    rule_id: str
    title: str
    level: str
    severity: str
    query: str
    source_path: Path
    rule_version: str
    rule_sha256: str
    tags: tuple[str, ...] = ()

    @property
    def stamp(self) -> dict[str, str]:
        """What gets written onto every alert this rule raises (§11)."""
        return {
            "rule_id": self.rule_id,
            "rule_title": self.title,
            "rule_version": self.rule_version,
            "rule_sha256": self.rule_sha256,
            "rule_file": self.source_path.name,
        }


@dataclass(frozen=True)
class BrokenRule:
    """A rule that did not load. Counted and reported, never skipped silently."""

    source_path: Path
    reason: str
    rule_id: str | None = None


@dataclass
class RuleSet:
    compiled: list[CompiledRule] = field(default_factory=list)
    broken: list[BrokenRule] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.compiled)

    @property
    def ids(self) -> list[str]:
        return [rule.rule_id for rule in self.compiled]


@dataclass(frozen=True)
class Alert:
    """One rule firing on one event."""

    event_id: int
    rule_id: str
    rule_title: str
    rule_version: str
    rule_sha256: str
    severity: str
    source: str = "sigma"
    tags: tuple[str, ...] = ()

    def as_row(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "rule_version": self.rule_version,
            "rule_sha256": self.rule_sha256,
            "severity": self.severity,
            "source": self.source,
            "tags": ",".join(self.tags),
        }


def _rule_version(rule: Any, digest: str) -> str:
    """The rule's own declared version, or the file hash if it declares none.

    Sigma has no mandatory version field, and most community rules have none. Falling back to the
    content hash means the stamp is always meaningful: two alerts with the same stamp were raised
    by byte-identical rule text.
    """
    custom = getattr(rule, "custom_attributes", None) or {}
    declared = custom.get("version")
    if declared not in (None, ""):
        return str(declared)
    return f"sha256:{digest[:12]}"


def load_rules(
    rules_dir: Path,
    *,
    table: str = EVENTS_TABLE,
    fulltext_field: str = FULLTEXT_COLUMN,
) -> RuleSet:
    """Compile every ``*.yml`` under ``rules_dir`` into a SQL query.

    Each file is handled on its own, so one bad rule cannot stop the rest from loading -- but it
    is recorded in ``RuleSet.broken`` and the caller is expected to surface the count.
    """
    from sigma.backends.sqlite import sqliteBackend

    result = RuleSet()
    paths = sorted(p for p in rules_dir.rglob("*.yml") if p.is_file())

    for path in paths:
        text = path.read_text(encoding="utf-8")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        try:
            collection = SigmaCollection.from_yaml(text)
        except (SigmaError, Exception) as exc:  # noqa: BLE001 - a bad file must not stop the run
            result.broken.append(BrokenRule(source_path=path, reason=f"parse failed: {exc}"))
            continue

        for rule in collection.rules:
            rule_id = str(getattr(rule, "id", None) or rule.title)
            try:
                backend = sqliteBackend(
                    processing_pipeline=soc_webserver_pipeline(),
                    table=table,
                    fulltext_field=fulltext_field,
                )
                queries = backend.convert_rule(rule)
            except Exception as exc:  # noqa: BLE001
                result.broken.append(
                    BrokenRule(path, f"compile failed: {exc}", rule_id=rule_id)
                )
                continue

            if not queries:
                result.broken.append(
                    BrokenRule(path, "compiled to no query at all", rule_id=rule_id)
                )
                continue

            level = str(getattr(rule, "level", None) or "medium").lower()
            if hasattr(rule.level, "name") and rule.level is not None:
                level = rule.level.name.lower()

            result.compiled.append(
                CompiledRule(
                    rule_id=rule_id,
                    title=rule.title,
                    level=level,
                    severity=LEVEL_TO_SEVERITY.get(level, "Medium"),
                    query=queries[0],
                    source_path=path,
                    rule_version=_rule_version(rule, digest),
                    rule_sha256=digest,
                    tags=tuple(str(t) for t in (getattr(rule, "tags", None) or ())),
                )
            )

    return result


def validate_rules(ruleset: RuleSet, conn: sqlite3.Connection) -> list[BrokenRule]:
    """Run every compiled query with ``LIMIT 0``, so a bad column is found before a real pass.

    This is what turns "no such column: cs-uri-query" from a silent nightly non-detection into a
    load-time failure. It is the reason the pipeline uses ``strict=False``: an unmapped field
    survives into the SQL and is caught right here.
    """
    newly_broken: list[BrokenRule] = []
    for rule in list(ruleset.compiled):
        try:
            conn.execute(f"SELECT id FROM ({_as_select(rule.query)}) LIMIT 0").fetchall()
        except sqlite3.Error as exc:
            ruleset.compiled.remove(rule)
            broken = BrokenRule(rule.source_path, f"query rejected by SQLite: {exc}", rule.rule_id)
            ruleset.broken.append(broken)
            newly_broken.append(broken)
    return newly_broken


def _as_select(query: str) -> str:
    """The backend emits a WHERE body or a full SELECT depending on the rule; normalise both."""
    stripped = query.strip().rstrip(";")
    if stripped.lower().startswith("select"):
        return stripped
    return f"SELECT id FROM {EVENTS_TABLE} WHERE {stripped}"


def run_rules(
    ruleset: RuleSet,
    conn: sqlite3.Connection,
    *,
    event_ids: Sequence[int] | None = None,
    exclude_synthetic: bool = True,
) -> list[Alert]:
    """Every (event, rule) pair that matches, in rule order then event order.

    ``event_ids`` limits the pass to specific rows, which is how the 60-second interval (§11) runs
    only over what arrived since the last pass instead of rescanning the table.
    """
    alerts: list[Alert] = []
    for rule in ruleset.compiled:
        sql = _as_select(rule.query)
        params: list[Any] = []
        clauses = []
        if exclude_synthetic:
            clauses.append("dataset NOT IN ('soc.canary')")
        if event_ids is not None:
            if not event_ids:
                continue
            clauses.append(f"id IN ({', '.join('?' for _ in event_ids)})")
            params.extend(event_ids)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        wrapped = f"SELECT id FROM ({sql}){where} ORDER BY id"

        for (event_id,) in conn.execute(wrapped, params).fetchall():
            alerts.append(
                Alert(
                    event_id=event_id,
                    rule_id=rule.rule_id,
                    rule_title=rule.title,
                    rule_version=rule.rule_version,
                    rule_sha256=rule.rule_sha256,
                    severity=rule.severity,
                    tags=rule.tags,
                )
            )
    return alerts


def rule_ids_of(alerts: Iterable[Alert]) -> set[str]:
    return {alert.rule_id for alert in alerts}
