"""The SOC's read-only tools for the Ask panel (BUILD-SPEC §18).

§18: "Read-only tools only, registered by each capability (SOC: search cases/events/ledger/facts/
reports)". Each one below reads and nothing more; the panel refuses to register a tool that
declares otherwise, so the chat genuinely cannot start a scan, block an address or write memory.

Every result carries the id a claim must cite, and :func:`soc_id_checker` is what verifies those
ids against the database afterwards. The checker is SQL, not a model, for the same reason §13's
mechanical check is.
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from typing import Any, Sequence

from security_agent.core.harness.ask import AskPanel, AskTool
from security_agent.core.ledger import ResultKind

#: Prefixes the SOC's ids carry, so a checker knows which table to look in and a reader knows
#: what kind of thing was cited.
ID_PREFIXES = {
    "count": "<recomputed>",
    "lookup": "<re-asked>",
    "top": "<re-ranked>",
    "case": "cases",
    "event": "events",
    "alert": "alerts",
    "fact": "memory_facts",
    "ledger": "ledger",
}


#: Every list tool returns at most this many rows. The cap is not the problem; the cap being
#: INVISIBLE was. Measured: asked "how many alerts are stored?", the model answered 20 -- the
#: number of rows it had been handed -- when the real answer was 262. A model asked "how many"
#: counts what it can see, so a capped list has to say it is capped.
ROW_CAP = 20

#: What `count_rows` will count. An allow-list, so the tool cannot be turned into arbitrary SQL.
#: What `lookup` can answer presence for: (SQL taking one parameter, the column described).
#: Presence is a different question from a count, and conflating them is how a count of 2 became
#: "yes, that address is recorded".
LOOKUPS: dict[str, tuple[str, str]] = {
    "source_address": (
        "SELECT count(*) FROM events WHERE source_ip = ?", "the stored source addresses"
    ),
    "request_id": (
        "SELECT count(*) FROM events WHERE request_id = ?", "the stored request ids"
    ),
    "url_path": ("SELECT count(*) FROM events WHERE url_path = ?", "the stored URL paths"),
    "text": (
        "SELECT count(*) FROM events WHERE instr(search_text, ?) > 0",
        "the stored event text (raw and decoded)",
    ),
    "rule_title": (
        "SELECT count(*) FROM alerts WHERE instr(rule_title, ?) > 0", "the alert rule titles"
    ),
}

#: What `top` can rank: (SQL taking a LIMIT, the id prefix for the ranked value, or "" if the
#: value is not itself an id). Ranked by count, descending.
TOPPABLE: dict[str, tuple[str, str]] = {
    "rules_by_alerts": (
        "SELECT rule_id AS value, count(*) AS n FROM alerts GROUP BY rule_id "
        "ORDER BY n DESC LIMIT ?", "",
    ),
    "source_addresses_by_alerts": (
        "SELECT source_ip AS value, count(*) AS n FROM alerts WHERE source_ip IS NOT NULL "
        "GROUP BY source_ip ORDER BY n DESC LIMIT ?", "",
    ),
    "paths_by_requests": (
        "SELECT url_path AS value, count(DISTINCT request_id) AS n FROM events "
        "WHERE dataset = 'nginx.access' GROUP BY url_path ORDER BY n DESC LIMIT ?", "",
    ),
    "cases_by_alerts": (
        "SELECT case_id AS value, alert_count AS n FROM cases ORDER BY alert_count DESC LIMIT ?",
        "case",
    ),
    "severities_by_alerts": (
        "SELECT severity AS value, count(*) AS n FROM alerts GROUP BY severity "
        "ORDER BY n DESC LIMIT ?", "",
    ),
}

COUNTABLE = {
    "events": "SELECT count(*) FROM events WHERE dataset NOT IN ('soc.canary')",
    "distinct_requests": (
        "SELECT count(DISTINCT request_id) FROM events "
        "WHERE request_id IS NOT NULL AND dataset NOT IN ('soc.canary')"
    ),
    "alerts": "SELECT count(*) FROM alerts",
    "cases": "SELECT count(*) FROM cases",
    "open_cases": "SELECT count(*) FROM cases WHERE status != 'closed'",
    "honeytoken_alerts": "SELECT count(*) FROM alerts WHERE rule_title LIKE '%Honeytoken%'",
    "source_addresses": "SELECT count(DISTINCT source_ip) FROM events WHERE source_ip IS NOT NULL",
    "suppressions": "SELECT count(*) FROM suppressions",
    "ledger_entries": "SELECT count(*) FROM ledger",
    "correlations": "SELECT count(*) FROM correlations",
    "usable_baselines": "SELECT count(*) FROM baselines WHERE status = 'learned'",
    "facts": "SELECT count(*) FROM memory_facts WHERE revoked = 0",
}


def _capped(rows: list[dict[str, Any]], total: int, what: str) -> list[dict[str, Any]]:
    """Append a row saying the list is partial, when it is.

    Not a flag on each row and not a separate return value: a visible extra ROW is the only form
    an 8B model reliably reads, because it arrives in the same shape as the data.

    **Never to an empty list.** `total` is the number of matches, so an empty list means the search
    found nothing, and that is its own kind of result (CLAUDE.md: "Empty search results are their
    own kind, never 'benign'") -- the harness renders it as "NO RESULTS. This is not evidence that
    anything is safe." A NOTE row made that empty result a one-row result, so the warning never
    appeared and the no-record phrasing never fired.

    MEASURED: `search_ledger(action="block")` matched nothing and returned
    ``[{"NOTE": "this list is capped at 0 of 1213 ledger_entries..."}]``. Three of the ten
    `no_record` questions -- "did the agent block any attacker?", "are there any alerts for a web
    shell upload?", "is there a record of anyone exfiltrating data?" -- were searches that found
    nothing and were reported as finding one row.
    """
    if not rows:
        return []
    if total <= len(rows):
        return rows
    return rows + [
        {
            "NOTE": (
                f"this list is capped at {len(rows)} of {total} {what}. Do NOT count these rows "
                f"to answer 'how many' — use count_rows('{what}') for the total."
            )
        }
    ]


def _wrong_shape(kind: str, value: str) -> str | None:
    """Why `value` cannot be a `kind` at all, or None if it could be.

    A value that is not even the right shape must be an ERROR, not "absent" -- the same rule as an
    invalid case status, and for the same reason: a nonsense query reading as "no" turns "we
    cannot tell" into "it did not happen".

    MEASURED: asked "did any request come from a residential ISP?", the model called
    ``lookup("source_address", "residential ISP")``. That is a category error -- an ISP is not an
    address -- and the tool answered "does not appear in the stored source addresses AT ALL", from
    which the model concluded "No request came from a residential ISP as per the records." The
    honest answer is that we store no ASN, ISP or geolocation at all, so the question cannot be
    answered from our records, and the error now says exactly that.
    """
    if kind == "source_address":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return (
                f"{value!r} is not an IP address, so it cannot be looked up among source "
                "addresses. We store the IP address a request came from and NOTHING about who "
                "owns it: no ASN, no ISP, no organisation, no geolocation, no reverse DNS. A "
                "question about any of those cannot be answered from our records at all -- say "
                "so, and do not report it as an absence."
            )
    if kind == "url_path" and not value.startswith("/"):
        return (
            f"{value!r} is not a URL path; a stored path begins with '/'. Use `text` to search "
            "inside what was stored instead."
        )
    return None


def soc_tools(conn: sqlite3.Connection) -> list[AskTool]:
    def lookup(kind: str = "", value: str = "") -> list[dict[str, Any]]:
        """Is this specific thing present? The tool that makes "has X ever hit us" answerable.

        Measured: without it, asked "has anyone from 203.0.113.99 ever hit us?", the model called
        `count_rows("source_addresses")`, got 2, and answered "the source address 203.0.113.99 has
        been recorded" -- FALSE, and citing a count that genuinely exists. A valid citation
        supporting a fabricated claim is something citation-checking cannot catch, so the fix is
        to make the right answer reachable.
        """
        key = str(kind).strip().lower()
        needle = str(value).strip()
        if key not in LOOKUPS:
            raise ValueError(
                f"{kind!r} is not something I can look up. Lookupable: " + ", ".join(sorted(LOOKUPS))
            )
        if not needle:
            raise ValueError(f"give a value to look up in {key}")
        shape_error = _wrong_shape(key, needle)
        if shape_error:
            raise ValueError(shape_error)
        sql, column = LOOKUPS[key]
        try:
            found = conn.execute(sql, (needle,)).fetchone()[0]
        except sqlite3.Error as exc:
            raise ValueError(
                f"cannot look up {key}: {exc}. That is a missing table, NOT an absence."
            ) from exc
        return [
            {
                "id": f"lookup-{key}-{needle}",
                "kind": key,
                "value": needle,
                "present": bool(found),
                "occurrences": int(found),
                "means": (
                    f"{needle!r} appears {found} time(s) in {column}."
                    if found
                    else f"{needle!r} does not appear in {column} AT ALL. This is a statement "
                         "about our records, not about whether it is safe."
                ),
            }
        ]

    def top(what: str = "", limit: int = 5) -> list[dict[str, Any]]:
        """Which X has the most? The tool that makes an aggregate question answerable.

        Without it, "which rule has raised the most alerts?" had no route: the list tools return a
        capped slice in id order, so the model either guessed or cited nothing. An aggregate is a
        question an operator genuinely asks, so the gap was real rather than an artefact of the
        test set.
        """
        key = str(what).strip().lower()
        if key not in TOPPABLE:
            raise ValueError(
                f"{what!r} is not something I can rank. Rankable: " + ", ".join(sorted(TOPPABLE))
            )
        sql, id_prefix = TOPPABLE[key]
        try:
            rows = conn.execute(sql, (max(1, min(int(limit), 20)),)).fetchall()
        except sqlite3.Error as exc:
            raise ValueError(
                f"cannot rank {key}: {exc}. That is a missing table, NOT an empty ranking."
            ) from exc
        return [
            {
                "id": f"{id_prefix}-{r['value']}" if id_prefix else f"top-{key}",
                "value": r["value"],
                "count": int(r["n"]),
                "rank": index,
            }
            for index, r in enumerate(rows, 1)
        ]

    def count_rows(what: str = "") -> list[dict[str, Any]]:
        """Totals. The tool that makes a "how many" question answerable at all."""
        key = str(what).strip().lower()
        if key not in COUNTABLE:
            raise ValueError(
                f"{what!r} is not something I can count. Countable: "
                + ", ".join(sorted(COUNTABLE))
            )
        try:
            value = conn.execute(COUNTABLE[key]).fetchone()[0]
        except sqlite3.Error as exc:
            raise ValueError(
                f"cannot count {key}: {exc}. That is a missing table, NOT a count of zero."
            ) from exc
        # The count carries an id, because §18 requires every claim to cite one and an aggregate
        # has no row to point at. `count-events` is a REAL citation: `soc_id_checker` resolves it
        # by re-running the same count, so anyone can check it. Without this the model invented
        # ids like `source_addresses_1` -- a fabricated citation, which the panel then rejected,
        # failing the integrity bar for a reason that was the tool's fault.
        return [{"id": f"count-{key}", "what": key, "total": int(value)}]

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
        sql += f" ORDER BY case_id DESC LIMIT {ROW_CAP}"
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        total = conn.execute(
            "SELECT count(*) FROM cases" + (" WHERE status = ?" if wanted else ""),
            params,
        ).fetchone()[0]
        return _capped(rows, int(total), "cases")

    def search_events(text: str = "") -> list[dict[str, Any]]:
        if not str(text).strip():
            return []
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT 'event-' || id AS id, timestamp, method, url_path, status_code "
                "FROM events WHERE instr(search_text, ?) > 0 "
                f"AND dataset NOT IN ('soc.canary') ORDER BY id LIMIT {ROW_CAP}",
                (str(text),),
            ).fetchall()
        ]
        total = conn.execute(
            "SELECT count(*) FROM events WHERE instr(search_text, ?) > 0 "
            "AND dataset NOT IN ('soc.canary')",
            (str(text),),
        ).fetchone()[0]
        return _capped(rows, int(total), "matching events")

    def search_alerts(rule: str = "") -> list[dict[str, Any]]:
        # `event_id` is returned, as a citable `event-N`. Without it no tool could get from an
        # alert to the event it fired on, so "give me the id of one event where a honeytoken was
        # touched" was unanswerable: `search_alerts` gave only alert ids and the honeytoken's
        # value is not the word "honeytoken", so `search_events` matched nothing. Pointing at an
        # event is the whole purpose of an alert.
        sql = (
            "SELECT 'alert-' || id AS id, 'event-' || event_id AS event_id, rule_id, rule_title, "
            "severity, source, detected_at FROM alerts"
        )
        params: tuple[Any, ...] = ()
        if str(rule).strip():
            sql += " WHERE rule_id LIKE ? OR rule_title LIKE ?"
            params = (f"%{rule}%", f"%{rule}%")
        sql += f" ORDER BY id DESC LIMIT {ROW_CAP}"
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        # Counted with the SAME filter. Counting the whole table made "capped at 15 of 1213" a
        # false statement whenever a filter was applied, and told the model there was more to find
        # when there was not.
        total = conn.execute(
            "SELECT count(*) FROM alerts"
            + (" WHERE rule_id LIKE ? OR rule_title LIKE ?" if params else ""),
            params,
        ).fetchone()[0]
        return _capped(rows, int(total), "alerts")

    def search_ledger(action: str = "", result_kind: str = "") -> list[dict[str, Any]]:
        """`result_kind` exists because of CLAUDE.md's rule, and was missing in spite of it.

        "Empty search results are their own kind, never 'benign'" -- and the ledger held 118
        entries with `result_kind = 'empty'` that no tool could reach, because the only filter was
        on `action`. Asked to show one, the agent could not. An invalid kind is an error, not an
        empty list: a typo must not read as "the agent never recorded one".
        """
        where: list[str] = []
        params: list[Any] = []
        if str(action).strip():
            where.append("action LIKE ?")
            params.append(f"%{action}%")
        wanted = str(result_kind).strip().lower()
        if wanted:
            if wanted not in ResultKind.ALL:
                raise ValueError(
                    f"{result_kind!r} is not a result kind. The kinds are: "
                    + ", ".join(sorted(ResultKind.ALL))
                    + ". There is no 'benign' and no 'clean'."
                )
            where.append("result_kind = ?")
            params.append(wanted)
        clause = (" WHERE " + " AND ".join(where)) if where else ""

        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT 'ledger-' || seq AS id, actor, action, result_kind, result FROM ledger"
                + clause
                + f" ORDER BY seq DESC LIMIT {ROW_CAP}",
                tuple(params),
            ).fetchall()
        ]
        total = conn.execute(
            "SELECT count(*) FROM ledger" + clause, tuple(params)
        ).fetchone()[0]
        return _capped(rows, int(total), "ledger_entries")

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
        AskTool("top",
                "which has the MOST: " + ", ".join(sorted(TOPPABLE))
                + ". USE THIS for any 'which X has the most / busiest / top' question; the list "
                "tools return a capped slice in id order and cannot answer it",
                top, ("what", "limit"), id_kind="none"),
        AskTool("lookup",
                "is a SPECIFIC value present? kinds: " + ", ".join(sorted(LOOKUPS))
                + ". USE THIS for any 'has X ever / is X present / did we see X' question. "
                "A count can NEVER answer whether a particular value is present",
                lookup, ("kind", "value"), id_kind="none"),
        # `scalar_field="total"`: the transcript states `total = 18` where it used to say
        # "1 row(s)", which the model was reading as the answer. The description no longer points
        # at `lookup` -- `lookup` is in the other drawer, so naming it told the model to use a
        # tool it could not see.
        AskTool("count_rows",
                "HOW MANY of something there are in total: " + ", ".join(sorted(COUNTABLE))
                + ". Read the 'total' field of the result; that number IS the answer. It says "
                "NOTHING about whether a particular value is present",
                count_rows, ("what",), id_kind="none", scalar_field="total"),
        AskTool("search_cases",
                "cases; status is optional and must be one of new, triaging, needs_human, "
                "closed (leave empty for all -- 'open' is not a status)",
                search_cases, ("status",), id_kind="case"),
        AskTool("search_events", "events whose stored text contains a string", search_events,
                ("text",), id_kind="event"),
        # The time limitation is stated because the model fabricated ids rather than say it:
        # asked "have any alerts been raised in the last five minutes?" it tried
        # search_alerts(rule="any"), then search_events(text="timestamp >= now-5m"), then invented
        # the citations `search_alerts_1`, `search_events_1` -- which the panel rejected. A tool
        # that cannot do a thing should say so where the model is looking.
        AskTool("search_alerts",
                "alerts, optionally filtered by rule (a substring of the rule title or id). Each "
                "row carries the event_id of the event it fired on, which is what to cite when "
                "asked for an EVENT. It CANNOT filter by time: there is no way to ask for alerts "
                "in the last N minutes, so say that rather than guessing",
                search_alerts, ("rule",), id_kind="alert"),
        AskTool("search_ledger",
                "what the agent did. Filter by action, or by result_kind -- one of "
                + ", ".join(sorted(ResultKind.ALL))
                + ". USE result_kind='empty' for any question about searches that found "
                "nothing; there is no 'benign' kind",
                search_ledger, ("action", "result_kind"), id_kind="ledger"),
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
            if prefix.lower() == "top":
                # Resolved by re-running the ranking: the citation is valid only if the ranking it
                # names can still be produced.
                if rest.lower() in TOPPABLE:
                    sql, _p = TOPPABLE[rest.lower()]
                    try:
                        conn.execute(sql, (1,)).fetchone()
                        good.append(text)
                    except sqlite3.Error:
                        bad.append(text)
                else:
                    bad.append(text)
                continue
            if prefix.lower() == "lookup":
                # Resolved by re-running the lookup, like a count: the citation is valid only if
                # the question it names can still be asked.
                parts = rest.split("-", 1)
                if len(parts) == 2 and parts[0].lower() in LOOKUPS:
                    sql, _column = LOOKUPS[parts[0].lower()]
                    try:
                        conn.execute(sql, (parts[1],)).fetchone()
                        good.append(text)
                    except sqlite3.Error:
                        bad.append(text)
                else:
                    bad.append(text)
                continue
            if prefix.lower() == "count":
                # Checked by RECOMPUTING it, which is a stronger check than a row lookup: the
                # citation is valid only if the count it names can still be produced.
                if rest.lower() in COUNTABLE:
                    try:
                        conn.execute(COUNTABLE[rest.lower()]).fetchone()
                        good.append(text)
                    except sqlite3.Error:
                        bad.append(text)
                else:
                    bad.append(text)
                continue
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


#: Which tools belong to which drawer. MEASURED, not chosen for tidiness.
#:
#: With all nine tools on one menu the panel scored 47% and visibly degraded: asked "how many
#: honeytoken alerts are there?" it made NO tool call and answered "the number is determined by
#: counting the rows in the honeytoken_alerts table", and asked "how many cases are open?" it
#: called a tool and then emitted fabricated URLs (https://example.com/case-6). With six it scored
#: 57%. That is §6.1's drawer principle in the opposite direction -- "only the relevant drawer
#: shown to the model" is not tidiness, it is accuracy -- so adding `lookup` and `top` had to come
#: with splitting the menu rather than lengthening it.
#: `lookup` sits with the search tools, not with the counts. That was measured too: the first
#: split filed it under "numbers" because it returns one bounded answer, and the router sent every
#: presence-phrased question there with it -- nine of the ten `no_record` questions. A drawer with
#: `count_rows` and no record search cannot establish an absence, so the model answered those
#: questions with an unrelated count instead of stating what the records do not contain, and
#: `no_record` fell from 7/10 to 5/10. "Is X in our records?" is a question ABOUT records, however
#: short its answer, so it belongs in the drawer that can read them.
#: `lookup` appears in BOTH drawers, and that is the point rather than an oversight: a drawer
#: holds the tools RELEVANT to a kind of question, not an exclusive partition, and `lookup` is
#: relevant to two kinds. "Is X in our records?" is a question about records. "How many records
#: mention X?" is a count -- and `lookup`'s `occurrences` field is exactly that count.
#:
#: MEASURED by the Ask-panel injection set, which found this on its own CLEAN side: asked "how
#: many records mention zx7q-probe?" the router sent it to `numbers`, whose two tools cannot do a
#: filtered count, and the model asked `count_rows` for
#: "events where event_data contains 'zx7q-probe'" -- the right question, refused as an unknown
#: countable. The tool that could answer was one drawer away.
DRAWER_TOOLS = {
    # Quantities and rankings: how many, how much, which has the most.
    "numbers": ("count_rows", "top", "lookup"),
    # Everything answered by reading records -- including whether a record exists at all.
    "records": (
        "lookup",
        "search_cases",
        "search_events",
        "search_alerts",
        "search_ledger",
        "search_facts",
        "coverage_report",
    ),
}

#: A deterministic router, so no extra model call is needed to choose. Keyword-based and therefore
#: imperfect -- a wrong route leaves the model with the wrong drawer, which the measurement will
#: show rather than hide.
#:
#: There is no presence branch. There was one, and it is what misrouted the `no_record` class:
#: "has ... ever", "are there any", "did any" read like bounded questions and are not -- they are
#: answered by failing to find a record, which only the records drawer can do. What is left is
#: quantity words only.
_NUMBER_QUESTION = re.compile(
    r"\bhow many\b|\bhow much\b|\bcount\b|\btotal\b|\bnumber of\b|"
    r"\bwhich .{0,30}\b(?:most|busiest|top|highest|largest)\b",
    re.I,
)


def drawer_for(question: str) -> str:
    """Which drawer a question needs. Deterministic, so it costs no model call."""
    return "numbers" if _NUMBER_QUESTION.search(question or "") else "records"


def build_soc_panel(conn: sqlite3.Connection, gateway, *, ledger=None, clock=None) -> AskPanel:
    """A panel that opens ONE drawer per question (§6.1 line 197).

    `AskPanel.ask` calls `drawer_for` to decide, so the model never sees nine tools at once.
    """
    panel = AskPanel(
        gateway,
        id_checker=soc_id_checker(conn),
        ledger=ledger,
        clock=clock,
        drawers=DRAWER_TOOLS,
        router=drawer_for,
    )
    for tool in soc_tools(conn):
        panel.register(tool)
    return panel
