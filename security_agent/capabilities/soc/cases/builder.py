"""Case building: alerts become cases (BUILD-SPEC §12).

§12's rules, each implemented here and each with a reason it is shaped that way:

- **Correlation key**: ``source.ip`` + ``destination.domain`` -- same attacker, same target site.
- **Join vs open**: an alert joins an *open* case with its key inside the window, else opens one.
- **Window**: a rolling **30-minute gap**. No new alert for 30 minutes and the case goes quiet; a
  later alert from the same key opens a *new* case, **linked** to the quiet one.
- **De-duplication**: the same rule on the same event never makes a second row. An access line and
  its audit entry share a request id and **count once** -- without that, every number in every
  report would be exactly doubled.
- **Flood cap**: a case holds at most 500 alerts; beyond that they are counted and summarised, so
  one attacker spamming 10,000 payloads is one case rather than 10,000.
- **Honeytoken hits** always open their **own** high-priority case and link to any other case from
  the same address.
- **Kill-chain linking, not merging**: scan -> exploit -> success from one address is *linked* into
  an incident view. Each case keeps its own evidence; the link shows the story.

**Status and evidence state are two fields** (§24 P2), and keeping them apart is the point. Status
is where the case is in the workflow (new, triaging, needs_human, closed). Evidence state is how
well it is known (observed, lead, corroborated, verified). A case can be *closed* while its
evidence is only a *lead* -- that is a real and important combination, and one field could not say
it.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

from security_agent.core import store
from security_agent.core.scoring import worse as _worse

SCHEMA_NAME = "soc_cases"
SCHEMA_VERSION = 3

#: §12: a rolling 30-minute gap.
WINDOW_MINUTES = 30

#: §12: a case holds at most this many alerts; the rest are counted and summarised.
FLOOD_CAP = 500

#: Boleka's amendment to §12 (2026-12-10): the correlation key is `source_ip` + `destination` +
#: **technique**, not just `source_ip` + `destination`. One attacker hammering one site from one
#: address used to collapse into ONE case holding every technique (the pentest scan became a single
#: 500-alert case). Splitting on technique turns that into "SQLi from X", "XSS from X",
#: "path-traversal from X" -- smaller cases a person can actually act on, each still kill-chain
#: LINKED to the others from the same address so the whole story is one click away.
#:
#: The family is derived from the alert, in priority order, by what the rule is ABOUT (its title and
#: tags) and, for coraza/CRS alerts that carry a numeric rule id, by the CRS id range.
_CRS_FAMILY = {
    "913": "scanner",          # scanner / tool detection
    "930": "path-traversal",   # LFI
    "931": "path-traversal",   # RFI (grouped with traversal)
    "932": "command-injection",  # RCE
    "933": "command-injection",  # PHP injection (grouped with RCE)
    "941": "xss",
    "942": "sql-injection",
    "943": "session-fixation",
    "949": "crs",              # the CRS anomaly/blocking rule
}

TECHNIQUES = (
    "honeytoken", "sql-injection", "xss", "path-traversal", "command-injection",
    "prompt-injection", "scanner", "session-fixation", "crs", "other",
)


def technique_of(rule_id: str | None, rule_title: str | None, tags: str | None = "") -> str:
    """The attack family a single alert belongs to — the third part of the case key.

    Keyword match on the rule's title and tags first (the SOC's own Sigma rules are named for what
    they catch), then the CRS numeric id range for coraza alerts. Deterministic and side-effect
    free, so it can be used both when building cases and when displaying them."""
    hay = f"{rule_title or ''} {tags or ''}".lower()
    if "honeytoken" in hay:
        return "honeytoken"
    if "prompt injection" in hay or "prompt-injection" in hay:
        return "prompt-injection"
    if "traversal" in hay or "lfi" in hay or "/etc/passwd" in hay:
        return "path-traversal"
    if "command inj" in hay or "command-inj" in hay or "rce" in hay or "attack.t1059" in hay:
        return "command-injection"
    if "sql" in hay:
        return "sql-injection"
    if "xss" in hay or "scripting" in hay or "cross-site script" in hay:
        return "xss"
    if "scanner" in hay or "user agent" in hay or "user-agent" in hay:
        return "scanner"
    digits = "".join(ch for ch in str(rule_id or "") if ch.isdigit())
    if len(digits) >= 3 and digits[:3] in _CRS_FAMILY:
        return _CRS_FAMILY[digits[:3]]
    if digits:  # some other numeric WAF/CRS rule we do not have a specific family for
        return "crs"
    return "other"

#: Workflow position. Separate from evidence state, on purpose.
STATUSES = ("new", "triaging", "needs_human", "closed")

#: How well the case is known (§13's ladder).
EVIDENCE_STATES = ("observed", "lead", "corroborated", "verified")

#: Why two cases are linked. Linking never merges: each case keeps its own evidence.
LINK_REASONS = ("quiet_predecessor", "same_source_honeytoken", "kill_chain")

SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS cases (
        case_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        source_ip      TEXT    NOT NULL,
        destination    TEXT    NOT NULL,
        technique      TEXT    NOT NULL DEFAULT 'other',
        opened_at      TEXT    NOT NULL,
        last_alert_at  TEXT    NOT NULL,
        status         TEXT    NOT NULL DEFAULT 'new',
        evidence_state TEXT    NOT NULL DEFAULT 'observed',
        severity       TEXT    NOT NULL DEFAULT 'Low',
        priority       INTEGER NOT NULL DEFAULT 3,
        alert_count    INTEGER NOT NULL DEFAULT 0,
        suppressed_overflow INTEGER NOT NULL DEFAULT 0,
        is_honeytoken  INTEGER NOT NULL DEFAULT 0,
        quiet          INTEGER NOT NULL DEFAULT 0,
        closed_at      TEXT,
        -- Analyst workflow (§16 console). `assignee` is who owns the case (NULL = unassigned);
        -- `disposition` is how it was closed (true_positive / false_positive / benign; NULL = open).
        assignee       TEXT,
        disposition    TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS cases_key ON cases (source_ip, destination, technique, quiet)",
    "CREATE INDEX IF NOT EXISTS cases_status ON cases (status)",
    """
    CREATE TABLE IF NOT EXISTS case_alerts (
        case_id   INTEGER NOT NULL REFERENCES cases (case_id),
        alert_id  INTEGER NOT NULL REFERENCES alerts (id),
        added_at  TEXT    NOT NULL,
        PRIMARY KEY (case_id, alert_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS case_links (
        from_case INTEGER NOT NULL REFERENCES cases (case_id),
        to_case   INTEGER NOT NULL REFERENCES cases (case_id),
        reason    TEXT    NOT NULL,
        linked_at TEXT    NOT NULL,
        PRIMARY KEY (from_case, to_case, reason)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS case_overflow (
        case_id   INTEGER NOT NULL REFERENCES cases (case_id),
        rule_id   TEXT    NOT NULL,
        extra     INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (case_id, rule_id)
    )
    """,
)

#: §12: a honeytoken case is high priority. 1 matches the model gateway's CRITICAL lane.
HONEYTOKEN_PRIORITY = 1
DEFAULT_PRIORITY = 3


@dataclass
class CaseResult:
    opened: list[int] = field(default_factory=list)
    joined: list[int] = field(default_factory=list)
    linked: list[tuple[int, int, str]] = field(default_factory=list)
    overflowed: int = 0
    alerts_placed: int = 0
    duplicates_skipped: int = 0

    @property
    def touched(self) -> set[int]:
        return set(self.opened) | set(self.joined)


def _parse(ts: str) -> datetime:
    return datetime.strptime(ts[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)




class CaseBuilder:
    def __init__(self, conn: sqlite3.Connection, *, window_minutes: int = WINDOW_MINUTES) -> None:
        self.conn = conn
        self.window = timedelta(minutes=window_minutes)

    def ensure_schema(self) -> None:
        # An older `cases` table is missing columns a newer version adds, and `apply_schema` runs
        # every statement blindly -- including the technique-keyed index, which would fail on a table
        # with no `technique` column. So bring the columns up to date FIRST, idempotently, then
        # apply. The migration is additive (ADD COLUMN only): no case is ever lost or rewritten.
        self._migrate_cases_columns()
        store.apply_schema(self.conn, SCHEMA, name=SCHEMA_NAME, version=SCHEMA_VERSION)

    #: Columns added after schema v1, with the `ALTER` that adds each. All additive and nullable (or
    #: defaulted), so a migrated store ends up identical to a freshly created one.
    #:  v2 -> technique (the §12 case key)   v3 -> assignee, disposition (the §16 analyst workflow)
    _ADDED_COLUMNS = (
        ("technique", "ALTER TABLE cases ADD COLUMN technique TEXT NOT NULL DEFAULT 'other'"),
        ("assignee", "ALTER TABLE cases ADD COLUMN assignee TEXT"),
        ("disposition", "ALTER TABLE cases ADD COLUMN disposition TEXT"),
    )

    def _migrate_cases_columns(self) -> None:
        try:
            cols = [r[1] for r in self.conn.execute("PRAGMA table_info(cases)").fetchall()]
        except sqlite3.Error:
            return
        if not cols:
            return  # no table yet; apply_schema will CREATE it with every column
        missing = [(name, ddl) for name, ddl in self._ADDED_COLUMNS if name not in cols]
        if not missing:
            return
        with store.transaction(self.conn):
            for _name, ddl in missing:
                self.conn.execute(ddl)
            if any(name == "technique" for name, _ in missing):
                # Drop the v1 correlation index so `apply_schema` rebuilds it WITH `technique`:
                # `CREATE INDEX IF NOT EXISTS` is a no-op when the name already exists, so without
                # this a migrated store keeps the old (source_ip, destination, quiet) index and
                # never matches a freshly built one. Correctness does not depend on it -- `_case_for`
                # filters `technique` explicitly in its WHERE -- but a migrated store should be
                # indistinguishable from a new one.
                self.conn.execute("DROP INDEX IF EXISTS cases_key")

    # -- building ------------------------------------------------------------------------------

    def build(self, *, now: str) -> CaseResult:
        """Place every alert not yet in a case. Idempotent: running twice places nothing twice."""
        result = CaseResult()
        rows = self.conn.execute(
            """
            SELECT a.id, a.request_id, a.source_ip, a.rule_id, a.rule_title, a.severity,
                   a.tags, a.detected_at, e.destination_domain AS destination
            FROM alerts a
            JOIN events e ON e.id = a.event_id
            WHERE a.id NOT IN (SELECT alert_id FROM case_alerts)
            ORDER BY a.detected_at, a.id
            """
        ).fetchall()

        for row in rows:
            source_ip = row["source_ip"] or "unknown"
            destination = row["destination"] or "unknown"
            technique = technique_of(row["rule_id"], row["rule_title"], row["tags"])
            is_honeytoken = technique == "honeytoken"

            case_id, opened = self._case_for(
                source_ip=source_ip,
                destination=destination,
                technique=technique,
                at=row["detected_at"],
                now=now,
                is_honeytoken=is_honeytoken,
                result=result,
            )
            if opened:
                result.opened.append(case_id)
            elif case_id not in result.joined:
                result.joined.append(case_id)

            self._attach(case_id, row, now=now, result=result)

        self._link_kill_chains(now=now, result=result)
        self._mark_quiet(now=now)
        return result

    def _case_for(
        self,
        *,
        source_ip: str,
        destination: str,
        technique: str,
        at: str,
        now: str,
        is_honeytoken: bool,
        result: CaseResult,
    ) -> tuple[int, bool]:
        """The open case for this key (source_ip + destination + technique) inside the window, or a
        new one."""
        if is_honeytoken:
            # §12: a honeytoken hit ALWAYS opens its own high-priority case. It is never folded
            # into a noisy case about the same address, where it would be one line among 500.
            existing = self.conn.execute(
                "SELECT case_id, last_alert_at FROM cases "
                "WHERE source_ip = ? AND destination = ? AND is_honeytoken = 1 AND quiet = 0 "
                "ORDER BY case_id DESC LIMIT 1",
                (source_ip, destination),
            ).fetchone()
            if existing and _parse(at) - _parse(existing["last_alert_at"]) <= self.window:
                return int(existing["case_id"]), False
            case_id = self._open(
                source_ip, destination, "honeytoken", at,
                is_honeytoken=True, priority=HONEYTOKEN_PRIORITY,
            )
            self._link_same_source(case_id, source_ip, destination, now=now, result=result)
            return case_id, True

        # The case key now includes the technique (Boleka's §12 amendment): SQLi and XSS from the
        # same address are SEPARATE cases, each small enough to act on, and linked as a kill chain.
        existing = self.conn.execute(
            "SELECT case_id, last_alert_at FROM cases "
            "WHERE source_ip = ? AND destination = ? AND technique = ? "
            "AND quiet = 0 AND is_honeytoken = 0 "
            "ORDER BY case_id DESC LIMIT 1",
            (source_ip, destination, technique),
        ).fetchone()
        if existing:
            gap = _parse(at) - _parse(existing["last_alert_at"])
            if gap <= self.window:
                return int(existing["case_id"]), False
            # The window lapsed: the old case goes quiet and a NEW case opens, linked to it, so
            # the history is visible without pretending one long case was continuous.
            self.conn.execute(
                "UPDATE cases SET quiet = 1 WHERE case_id = ?", (existing["case_id"],)
            )
            case_id = self._open(source_ip, destination, technique, at)
            self._link(case_id, int(existing["case_id"]), "quiet_predecessor", now, result)
            return case_id, True

        return self._open(source_ip, destination, technique, at), True

    def _open(
        self,
        source_ip: str,
        destination: str,
        technique: str,
        at: str,
        *,
        is_honeytoken: bool = False,
        priority: int = DEFAULT_PRIORITY,
    ) -> int:
        cursor = self.conn.execute(
            "INSERT INTO cases (source_ip, destination, technique, opened_at, last_alert_at, "
            "status, evidence_state, is_honeytoken, priority, severity) "
            "VALUES (?, ?, ?, ?, ?, 'new', 'observed', ?, ?, ?)",
            (
                source_ip,
                destination,
                technique,
                at,
                at,
                1 if is_honeytoken else 0,
                priority,
                "Critical" if is_honeytoken else "Low",
            ),
        )
        return int(cursor.lastrowid)

    def _attach(self, case_id: int, row: sqlite3.Row, *, now: str, result: CaseResult) -> None:
        current = self.conn.execute(
            "SELECT alert_count, severity FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()

        if int(current["alert_count"]) >= FLOOD_CAP:
            # §12's flood cap: counted and summarised, never dropped and never a new case.
            self.conn.execute(
                "INSERT INTO case_overflow (case_id, rule_id, extra) VALUES (?, ?, 1) "
                "ON CONFLICT (case_id, rule_id) DO UPDATE SET extra = extra + 1",
                (case_id, row["rule_id"]),
            )
            self.conn.execute(
                "UPDATE cases SET suppressed_overflow = suppressed_overflow + 1, "
                "last_alert_at = ? WHERE case_id = ?",
                (row["detected_at"], case_id),
            )
            result.overflowed += 1
            return

        cursor = self.conn.execute(
            "INSERT OR IGNORE INTO case_alerts (case_id, alert_id, added_at) VALUES (?, ?, ?)",
            (case_id, row["id"], now),
        )
        if cursor.rowcount == 0:
            result.duplicates_skipped += 1
            return

        result.alerts_placed += 1
        self.conn.execute(
            "UPDATE cases SET alert_count = alert_count + 1, last_alert_at = ?, severity = ? "
            "WHERE case_id = ?",
            (row["detected_at"], _worse(current["severity"], row["severity"]), case_id),
        )

    # -- linking (never merging) ---------------------------------------------------------------

    def _link(
        self, from_case: int, to_case: int, reason: str, now: str, result: CaseResult
    ) -> None:
        if from_case == to_case or reason not in LINK_REASONS:
            return
        cursor = self.conn.execute(
            "INSERT OR IGNORE INTO case_links (from_case, to_case, reason, linked_at) "
            "VALUES (?, ?, ?, ?)",
            (from_case, to_case, reason, now),
        )
        if cursor.rowcount:
            result.linked.append((from_case, to_case, reason))

    def _link_same_source(
        self, case_id: int, source_ip: str, destination: str, *, now: str, result: CaseResult
    ) -> None:
        """§12: a honeytoken case links to any other case from the same address."""
        for row in self.conn.execute(
            "SELECT case_id FROM cases WHERE source_ip = ? AND case_id != ?",
            (source_ip, case_id),
        ).fetchall():
            self._link(case_id, int(row["case_id"]), "same_source_honeytoken", now, result)

    def _link_kill_chains(self, *, now: str, result: CaseResult) -> None:
        """Scan -> exploit -> success from one address becomes one incident view.

        The cases are LINKED, not merged: each keeps its own alerts and its own verdict, and the
        link is what shows the sequence. Merging would destroy the per-case evidence that makes a
        verdict auditable.
        """
        rows = self.conn.execute(
            """
            SELECT c.case_id, c.source_ip,
                   group_concat(DISTINCT a.rule_title) AS titles
            FROM cases c
            JOIN case_alerts ca ON ca.case_id = c.case_id
            JOIN alerts a ON a.id = ca.alert_id
            GROUP BY c.case_id
            """
        ).fetchall()

        by_ip: dict[str, list[tuple[int, str]]] = {}
        for row in rows:
            by_ip.setdefault(row["source_ip"], []).append(
                (int(row["case_id"]), (row["titles"] or "").lower())
            )

        for cases in by_ip.values():
            if len(cases) < 2:
                continue
            has_scan = [c for c, t in cases if "scanner" in t or "traversal" in t]
            has_exploit = [
                c for c, t in cases if "injection" in t or "scripting" in t or "crs" in t
            ]
            if has_scan and has_exploit:
                for scan in has_scan:
                    for exploit in has_exploit:
                        self._link(exploit, scan, "kill_chain", now, result)

    def _mark_quiet(self, *, now: str) -> None:
        cutoff = (_parse(now) - self.window).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
        self.conn.execute(
            "UPDATE cases SET quiet = 1 WHERE quiet = 0 AND last_alert_at < ?", (cutoff,)
        )

    # -- reading -------------------------------------------------------------------------------

    def case(self, case_id: int) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()
        return dict(row) if row else None

    def alerts_of(self, case_id: int, *, limit: int = FLOOD_CAP) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT a.* FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
                "WHERE ca.case_id = ? ORDER BY a.id LIMIT ?",
                (case_id, limit),
            ).fetchall()
        ]

    def overflow_summary(self, case_id: int) -> list[str]:
        """What the flood cap hid, as §12's "+4,200 similar" line."""
        return [
            f"+{row['extra']} more from {row['rule_id']}"
            for row in self.conn.execute(
                "SELECT rule_id, extra FROM case_overflow WHERE case_id = ? ORDER BY extra DESC",
                (case_id,),
            ).fetchall()
        ]

    def links_of(self, case_id: int) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT to_case, reason FROM case_links WHERE from_case = ? "
                "UNION SELECT from_case, reason FROM case_links WHERE to_case = ?",
                (case_id, case_id),
            ).fetchall()
        ]

    def open_cases(self) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT * FROM cases WHERE status != 'closed' ORDER BY priority, case_id"
            ).fetchall()
        ]

    def set_status(self, case_id: int, status: str, *, at: str) -> None:
        if status not in STATUSES:
            raise ValueError(f"unknown status {status!r}; expected one of {STATUSES}")
        self.conn.execute(
            "UPDATE cases SET status = ?, closed_at = ? WHERE case_id = ?",
            (status, at if status == "closed" else None, case_id),
        )

    def set_evidence_state(self, case_id: int, state: str) -> None:
        """Separate from status on purpose: a case can be CLOSED while its evidence is only a
        LEAD, and one field could not express that."""
        if state not in EVIDENCE_STATES:
            raise ValueError(f"unknown evidence state {state!r}; expected {EVIDENCE_STATES}")
        self.conn.execute(
            "UPDATE cases SET evidence_state = ? WHERE case_id = ?", (state, case_id)
        )

    def set_assignee(self, case_id: int, assignee: str | None) -> None:
        """Who owns the case (§16 console). ``None`` unassigns it. The agent never assigns itself:
        this is only ever set from a human action on the dashboard."""
        self.conn.execute(
            "UPDATE cases SET assignee = ? WHERE case_id = ?",
            ((assignee or None), case_id),
        )

    def close_with_disposition(self, case_id: int, disposition: str, *, at: str) -> None:
        """Close a case AND record its outcome (§16): true_positive / false_positive / benign.

        Status and disposition are separate fields -- status is where the case is in the workflow,
        disposition is the analyst's verdict on what it turned out to be -- so a SOC can report a
        false-positive rate without overloading 'closed'."""
        from security_agent.capabilities.soc.analyst import DISPOSITIONS

        if disposition not in DISPOSITIONS:
            raise ValueError(f"unknown disposition {disposition!r}; expected {DISPOSITIONS}")
        self.conn.execute(
            "UPDATE cases SET status = 'closed', closed_at = ?, disposition = ? WHERE case_id = ?",
            (at, disposition, case_id),
        )
