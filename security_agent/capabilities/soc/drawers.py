"""The SOC's tool drawers (BUILD-SPEC §197, §13, §18).

Three drawers, each for one job, so no role ever sees a twenty-item menu:

- **query** — §13's read-only Query drawer, what the Investigator searches with.
- **ask** — §18's panel tools: cases, alerts, the ledger, facts, coverage.
- **hunt** — the hunt library, for a person hunting rather than a case being triaged.

The pentest capability will register its own at Combine, and the SOC's menus must not grow when
it does. That is the property `test_drawers.py` asserts, not just the behaviour today.
"""

from __future__ import annotations

import sqlite3

from security_agent.core.harness.react import Tool
from security_agent.core.mcp.drawers import Drawer, DrawerSet


def query_drawer(conn: sqlite3.Connection, *, case_id: int) -> Drawer:
    """§13's Query drawer, exactly the four tools the templates name."""
    from security_agent.capabilities.soc.triage.pipeline import query_drawer as build

    menu = build(conn, case_id=case_id)
    return Drawer(
        name="query",
        purpose="search the stored events for one case",
        tools=menu.tools,
        read_only=True,
        roles=("investigator", "judge"),
    )


def ask_drawer(conn: sqlite3.Connection) -> Drawer:
    """§18's panel tools."""
    from security_agent.capabilities.soc.ask_tools import soc_tools

    return Drawer(
        name="ask",
        purpose="answer a person's question from what the agent has stored",
        tools=tuple(
            Tool(t.name, t.description, t.run, t.arguments) for t in soc_tools(conn)
        ),
        read_only=True,
        roles=("ask_panel",),
    )


def hunt_drawer(conn: sqlite3.Connection) -> Drawer:
    """The hunt library as tools. For a person hunting, not for case triage."""
    from security_agent.capabilities.soc.playbooks.library import HUNTS, run_hunt

    def make(hunt):
        def run() -> list[dict]:
            result = run_hunt(hunt, conn)
            if result.unavailable:
                raise RuntimeError(
                    f"this hunt could not run: {result.unavailable}. That is not a result."
                )
            return result.rows

        return Tool(hunt.name, hunt.question, run, ())

    return Drawer(
        name="hunt",
        purpose="run a named hunt from the library",
        tools=tuple(make(h) for h in HUNTS),
        read_only=True,
        roles=("hunter",),
    )


def soc_drawers(conn: sqlite3.Connection, *, case_id: int | None = None) -> DrawerSet:
    """Every drawer the SOC offers. `case_id` is needed only for the query drawer."""
    drawers = DrawerSet()
    if case_id is not None:
        drawers.register(query_drawer(conn, case_id=case_id))
    drawers.register(ask_drawer(conn))
    drawers.register(hunt_drawer(conn))
    return drawers
