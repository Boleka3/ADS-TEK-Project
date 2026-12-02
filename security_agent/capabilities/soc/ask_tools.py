"""The SOC's read-only tools for the Ask panel (BUILD-SPEC §18).

§18: "Read-only tools only, registered by each capability (SOC: search cases/events/ledger/facts/
reports)". Each one below reads and nothing more; the panel refuses to register a tool that
declares otherwise, so the chat genuinely cannot start a scan, block an address or write memory.

Every result carries the id a claim must cite, and :func:`soc_id_checker` is what verifies those
ids against the database afterwards. The checker is SQL, not a model, for the same reason §13's
mechanical check is.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Sequence

from security_agent.core.harness.ask import AskPanel, AskTool

#: Prefixes the SOC's ids carry, so a checker knows which table to look in and a reader knows
#: what kind of thing was cited.
ID_PREFIXES = {
    "case": "cases",
    "event": "events",
    "alert": "alerts",
    "fact": "memory_facts",
    "ledger": "ledger",
}


def soc_tools(conn: sqlite3.Connection) -> list[AskTool]:
    def search_cases(status: str = "") -> list[dict[str, Any]]:
        """All cases, or those with one exact status.

        An unknown status RAISES rather than returning nothing. Measured: asked "how many cases
        are open", the model filtered by `status="open"` -- not one of our statuses -- got zero
        rows, and answered "no record" while cases existed. A silently empty result from an
        invalid filter is indistinguishable from "there are none", which is the single failure
        mode the whole no-record discipline exists to prevent.
        """
        from security_agent.capabilities.soc.cases.builder import STATUSES

        wanted = str(status).strip()
        if wanted and wanted not in STATUSES:
            raise ValueError(
                f"{wanted!r} is not a case status. The statuses are {', '.join(STATUSES)}. "
                "Leave it empty for every case; 'open' is not a status -- it means any status "
                "other than 'closed'."
            )
        sql = (
            "SELECT 'case-' || case_id AS id, severity, status, evidence_state, alert_count, "
            "opened_at FROM cases"
        )
        params: tuple[Any, ...] = ()
        if wanted:
            sql += " WHERE status = ?"
            params = (wanted,)
        sql += " ORDER BY case_id DESC LIMIT 20"
        return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def search_events(text: str = "") -> list[dict[str, Any]]:
        if not str(text).strip():
            return []
        return [
            dict(r)
            for r in conn.execute(
                "SELECT 'event-' || id AS id, timestamp, method, url_path, status_code "
                "FROM events WHERE instr(search_text, ?) > 0 "
                "AND dataset NOT IN ('soc.canary') ORDER BY id LIMIT 20",
                (str(text),),
            ).fetchall()
        ]

    def search_alerts(rule: str = "") -> list[dict[str, Any]]:
        sql = (
            "SELECT 'alert-' || id AS id, rule_id, rule_title, severity, source, detected_at "
            "FROM alerts"
        )
        params: tuple[Any, ...] = ()
        if str(rule).strip():
            sql += " WHERE rule_id LIKE ? OR rule_title LIKE ?"
            params = (f"%{rule}%", f"%{rule}%")
        sql += " ORDER BY id DESC LIMIT 20"
        return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def search_ledger(action: str = "") -> list[dict[str, Any]]:
        sql = "SELECT 'ledger-' || seq AS id, actor, action, result_kind, result FROM ledger"
        params: tuple[Any, ...] = ()
        if str(action).strip():
            sql += " WHERE action LIKE ?"
            params = (f"%{action}%",)
        sql += " ORDER BY seq DESC LIMIT 20"
        return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def search_facts(kind: str = "") -> list[dict[str, Any]]:
        try:
            sql = (
                "SELECT fact_id AS id, tier, kind, fact, evidence_state, door FROM memory_facts "
                "WHERE revoked = 0"
            )
            params: tuple[Any, ...] = ()
            if str(kind).strip():
                sql += " AND kind = ?"
                params = (str(kind),)
            sql += " ORDER BY tier DESC LIMIT 20"
            return [dict(r) for r in conn.execute(sql, params).fetchall()]
        except sqlite3.Error:
            return []

    def coverage_report() -> list[dict[str, Any]]:
        """What the agent can and cannot see. An honest answer to "are we covered?"."""
        out: list[dict[str, Any]] = []
        try:
            for row in conn.execute(
                "SELECT source, last_run_at, last_event_at FROM ingest_state ORDER BY source"
            ).fetchall():
                out.append(dict(row))
        except sqlite3.Error:
            pass
        try:
            gaps = conn.execute(
                "SELECT count(*) AS n FROM baselines WHERE status != 'learned'"
            ).fetchone()
            out.append({"baselines_without_enough_data": gaps["n"] if gaps else 0})
        except sqlite3.Error:
            pass
        return out

    return [
        AskTool("search_cases",
                "cases; status is optional and must be one of new, triaging, needs_human, "
                "closed (leave empty for all -- 'open' is not a status)",
                search_cases, ("status",), id_kind="case"),
        AskTool("search_events", "events whose stored text contains a string", search_events,
                ("text",), id_kind="event"),
        AskTool("search_alerts", "alerts, optionally filtered by rule", search_alerts,
                ("rule",), id_kind="alert"),
        AskTool("search_ledger", "what the agent did, optionally filtered by action",
                search_ledger, ("action",), id_kind="ledger"),
        AskTool("search_facts", "remembered facts (Tier 1 and Tier 2)", search_facts,
                ("kind",), id_kind="fact"),
        AskTool("coverage_report", "which sources are being read and which baselines are unusable",
                coverage_report, (), id_kind="none"),
    ]


def soc_id_checker(conn: sqlite3.Connection):
    """Verify cited ids against the database. SQL, never a model (§18, §13).

    Returns (ids that exist, ids that do not). An id in the second list invalidates the answer:
    §18 says the same mechanical check rejects non-existent ids.
    """

    def check(ids: Sequence[str]) -> tuple[list[str], list[str]]:
        good: list[str] = []
        bad: list[str] = []
        for raw in ids:
            text = str(raw).strip()
            prefix, _, rest = text.partition("-")
            table = ID_PREFIXES.get(prefix.lower())
            if table is None or not rest:
                # A fact id has its own shape (M-2041), so try the facts table before giving up.
                if _fact_exists(conn, text):
                    good.append(text)
                else:
                    bad.append(text)
                continue
            if _row_exists(conn, table, rest):
                good.append(text)
            else:
                bad.append(text)
        return good, bad

    return check


_KEY_COLUMN = {
    "cases": "case_id",
    "events": "id",
    "alerts": "id",
    "ledger": "seq",
    "memory_facts": "fact_id",
}


def _row_exists(conn: sqlite3.Connection, table: str, key: str) -> bool:
    column = _KEY_COLUMN.get(table)
    if column is None:
        return False
    try:
        value: Any = int(key) if column != "fact_id" else key
    except ValueError:
        return False
    try:
        row = conn.execute(
            f"SELECT 1 FROM {table} WHERE {column} = ? LIMIT 1", (value,)
        ).fetchone()
    except sqlite3.Error:
        return False
    return row is not None


def _fact_exists(conn: sqlite3.Connection, fact_id: str) -> bool:
    try:
        row = conn.execute(
            "SELECT 1 FROM memory_facts WHERE fact_id = ? LIMIT 1", (fact_id,)
        ).fetchone()
    except sqlite3.Error:
        return False
    return row is not None


def build_soc_panel(conn: sqlite3.Connection, gateway, *, ledger=None, clock=None) -> AskPanel:
    panel = AskPanel(gateway, id_checker=soc_id_checker(conn), ledger=ledger, clock=clock)
    for tool in soc_tools(conn):
        panel.register(tool)
    return panel
