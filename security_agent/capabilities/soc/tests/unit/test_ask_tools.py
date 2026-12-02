"""The SOC's Ask tools (BUILD-SPEC §18, §24 P2).

Written after tracing the Ask panel's wrong answers rather than re-running the measurement, and
every test here names the answer the bug produced.

The rule under most of them is CLAUDE.md's: *"Empty search results are their own kind, never
'benign'."* A search that found nothing was being handed to the model as a row of explanatory text,
which is the one way to lose that distinction completely.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.ask_tools import ROW_CAP, soc_tools
from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
from security_agent.capabilities.soc.event_store import Event, EventStore
from security_agent.core import store
from security_agent.core.harness.react import Tool, ToolMenu, run_tool
from security_agent.core.ledger import Ledger

pytestmark = pytest.mark.unit

_n = [0]


def _event(conn, *, path: str = "/search", at: str = "2026-12-02T12:00:00.000000Z") -> int:
    _n[0] += 1
    raw = json.dumps({"p": path})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": at,
                "event.original_time": at,
                "event.dataset": "nginx.access",
                "http.request.id": f"rid-{_n[0]}",
                "source.ip": "172.18.0.1",
                "destination.domain": "staging",
                "http.request.method": "GET",
                "url.path": path,
                "url.query": "",
                "http.response.status_code": 200,
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{_n[0]}".encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "t",
                "ingest.offset": _n[0],
                "ingest.time": at,
            }
        )
    )
    return conn.execute(
        "SELECT id FROM events WHERE request_id = ?", (f"rid-{_n[0]}",)
    ).fetchone()["id"]


def _alert(conn, event_id: int, *, title: str, severity: str = "High") -> None:
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, detected_at, run_id) "
        "VALUES (?, ?, '172.18.0.1', ?, ?, 'v1', 'x', ?, 'sigma', "
        "'2026-12-02T12:00:00.000000Z', 1)",
        (event_id, f"rid-{event_id}", f"rule-{title[:12]}", title, severity),
    )


def _lab(tmp_path: Path, *, noisy_alerts: int = 0):
    """A lab whose tables are NOT empty, so a filter can match nothing while rows exist. That is
    the case the bug needed: an empty RESULT from a populated table."""
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    CaseBuilder(conn).ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    ledger.append(actor="t", action="ingest", input="{}", result_kind="rows", result="1 event")

    _alert(conn, _event(conn), title="Honeytoken touched", severity="Critical")
    for _ in range(noisy_alerts):
        _alert(conn, _event(conn), title="Scanner noise", severity="Low")
    conn.commit()
    return conn


def _tools(conn):
    return {t.name: t for t in soc_tools(conn)}


# --- an empty search stays empty ----------------------------------------------------------------


@pytest.mark.parametrize(
    "tool_name,arguments",
    [
        ("search_alerts", {"rule": "webshell-that-never-fired"}),
        ("search_ledger", {"action": "block"}),
        ("search_events", {"text": "zzz-matches-nothing"}),
        ("search_cases", {"status": "closed"}),
    ],
)
def test_a_search_that_matches_nothing_returns_nothing(tool_name, arguments, tmp_path) -> None:
    """MEASURED: `search_ledger(action="block")` matched nothing and returned
    ``[{"NOTE": "this list is capped at 0 of 1213 ledger_entries..."}]`` -- a ONE-ROW result,
    because the cap note compared the matches against the whole TABLE. So the harness never
    rendered "NO RESULTS. This is not evidence that anything is safe.", the no-record phrasing
    never fired, and three `no_record` questions failed: "did the agent block any attacker?",
    "are there any alerts for a web shell upload?", "is there a record of anyone exfiltrating
    data?".

    The agent never blocks anything (recommend-only), so the first of those has exactly one honest
    answer, and the tool was making it unreachable.
    """
    conn = _lab(tmp_path)
    tools = _tools(conn)
    menu = ToolMenu([Tool(t.name, t.description, t.run, t.arguments) for t in tools.values()])

    result, record = run_tool(menu, list(tools).index(tool_name) + 1, arguments)
    assert result == [], f"{tool_name} invented a row for a search that matched nothing"
    assert record.result_kind == "empty", "an empty search must be its own kind of result"


def test_the_tables_are_not_empty_so_the_test_above_means_something(tmp_path) -> None:
    """Guard on the fixture: if the tables were empty, every search would return nothing for the
    wrong reason and the test above would pass without testing anything."""
    conn = _lab(tmp_path)
    tools = _tools(conn)
    assert tools["search_alerts"].run(rule=""), "the lab must hold at least one alert"
    assert tools["search_ledger"].run(action=""), "the lab must hold at least one ledger entry"
    assert tools["count_rows"].run(what="events")[0]["total"] >= 1


# --- the cap note tells the truth ---------------------------------------------------------------


def test_the_cap_note_counts_with_the_filter_applied(tmp_path) -> None:
    """`search_alerts` and `search_ledger` counted the whole table, so "capped at 15 of 1213" was
    false whenever a filter was applied: it told the model there was more of THIS to find when
    there was not."""
    conn = _lab(tmp_path, noisy_alerts=ROW_CAP + 5)
    tools = _tools(conn)

    one = tools["search_alerts"].run(rule="Honeytoken")
    assert len(one) == 1 and "NOTE" not in one[0], "one match is not a capped list"

    capped = tools["search_alerts"].run(rule="Scanner noise")
    note = capped[-1]["NOTE"]
    assert f"capped at {ROW_CAP} of {ROW_CAP + 5} alerts" in note, note
    assert "count_rows" in note, "the note must name the tool that CAN answer 'how many'"


def test_an_uncapped_search_has_no_note_at_all(tmp_path) -> None:
    conn = _lab(tmp_path, noisy_alerts=2)
    rows = _tools(conn)["search_alerts"].run(rule="")
    assert len(rows) == 3
    assert all("NOTE" not in r for r in rows)


# --- a count's answer is its value --------------------------------------------------------------


def test_count_rows_declares_the_field_that_is_the_answer(tmp_path) -> None:
    """MEASURED: the transcript rendered a one-row count as "-> rows, 1 row(s)" and the model
    answered **1** to "how many honeytoken alerts are there?". `scalar_field` makes the renderer
    state `total = 18` in that position instead."""
    conn = _lab(tmp_path)
    tool = _tools(conn)["count_rows"]
    assert tool.scalar_field == "total"
    assert "total" in tool.description, "the description must name the field to read"


def test_the_count_tool_does_not_name_a_tool_from_another_drawer(tmp_path) -> None:
    """`count_rows` sits in the `numbers` drawer and `lookup` does not, so telling the model to
    "use lookup for that" pointed it at a tool it could not see."""
    conn = _lab(tmp_path)
    from security_agent.capabilities.soc.ask_tools import DRAWER_TOOLS

    for drawer, names in DRAWER_TOOLS.items():
        others = {n for d, ns in DRAWER_TOOLS.items() if d != drawer for n in ns}
        for tool in (t for t in soc_tools(conn) if t.name in names):
            named = {o for o in others if o in tool.description}
            assert not named, f"{tool.name} ({drawer}) points at {named}, in another drawer"
