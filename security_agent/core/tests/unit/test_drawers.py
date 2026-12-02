"""Tool drawers (BUILD-SPEC §6.1 line 197, §24 P2).

The spec's parenthesis is the feature: *"only the relevant drawer shown to the model"*.
"""

from __future__ import annotations

import pytest

from security_agent.core import store
from security_agent.core.harness.react import Tool, ToolMenu
from security_agent.core.mcp.drawers import Drawer, DrawerRefused, DrawerSet

pytestmark = pytest.mark.unit


def _tool(name: str) -> Tool:
    return Tool(name, f"does {name}", lambda: [], ())


def _drawer(name: str, *, count: int = 2, roles: tuple[str, ...] = (), read_only: bool = True,
            writing: tuple[str, ...] = ()) -> Drawer:
    return Drawer(
        name=name,
        purpose=f"the {name} drawer",
        tools=tuple(_tool(f"{name}_{i}") for i in range(count)),
        read_only=read_only,
        roles=roles,
        writing_tool_names=writing,
    )


# --- one drawer at a time -----------------------------------------------------------------------


def test_a_role_with_one_drawer_gets_it() -> None:
    drawers = DrawerSet()
    drawers.register(_drawer("query", roles=("investigator",)))
    assert drawers.open_for("investigator").name == "query"


def test_a_role_with_a_choice_must_say_which() -> None:
    """Returning a merged menu is exactly what drawers exist to prevent, so a guess is refused."""
    drawers = DrawerSet()
    drawers.register(_drawer("query", roles=("analyst",)))
    drawers.register(_drawer("hunt", roles=("analyst",)))
    with pytest.raises(DrawerRefused, match="say which"):
        drawers.open_for("analyst")
    assert drawers.open_for("analyst", name="hunt").name == "hunt"


def test_open_for_returns_one_drawer_never_a_merged_menu() -> None:
    drawers = DrawerSet()
    drawers.register(_drawer("query", count=4, roles=("investigator",)))
    drawers.register(_drawer("ask", count=6, roles=("ask_panel",)))
    drawer = drawers.open_for("investigator")
    assert isinstance(drawer, Drawer)
    assert len(drawer.tools) == 4, "the ask drawer's six tools must not appear"
    assert "ask_" not in drawer.render()


def test_a_role_may_not_open_another_roles_drawer() -> None:
    drawers = DrawerSet()
    drawers.register(_drawer("ask", roles=("ask_panel",)))
    with pytest.raises(DrawerRefused, match="may not open"):
        drawers.open_for("investigator", name="ask")


def test_a_role_with_no_drawer_is_refused() -> None:
    drawers = DrawerSet()
    drawers.register(_drawer("ask", roles=("ask_panel",)))
    with pytest.raises(DrawerRefused, match="no drawer is available"):
        drawers.open_for("nobody")


def test_an_unknown_drawer_name_is_refused() -> None:
    drawers = DrawerSet()
    drawers.register(_drawer("ask", roles=("ask_panel",)))
    with pytest.raises(DrawerRefused, match="no drawer named"):
        drawers.open_for("ask_panel", name="nope")


def test_a_drawer_with_no_roles_is_open_to_any_role() -> None:
    drawers = DrawerSet()
    drawers.register(_drawer("general"))
    assert drawers.open_for("anyone").name == "general"


# --- the refusals -------------------------------------------------------------------------------


def test_an_empty_drawer_is_refused() -> None:
    """A menu with nothing on it reads to the model as "there is nothing you can check"."""
    with pytest.raises(DrawerRefused, match="no tools"):
        Drawer(name="empty", purpose="p", tools=())


def test_a_read_only_drawer_containing_a_writing_tool_is_refused() -> None:
    with pytest.raises(DrawerRefused, match="declares read_only"):
        _drawer("mixed", writing=("block_ip",))


def test_two_drawers_with_one_name_are_refused() -> None:
    """Whichever registered last would silently win."""
    drawers = DrawerSet()
    drawers.register(_drawer("query"))
    with pytest.raises(DrawerRefused, match="already registered"):
        drawers.register(_drawer("query"))


# --- the index is for people, not for the model -------------------------------------------------


def test_the_index_is_not_what_the_model_sees() -> None:
    """Handing the model the index would be handing it the full tool list by another name."""
    drawers = DrawerSet()
    drawers.register(_drawer("query", count=4, roles=("investigator",)))
    drawers.register(_drawer("ask", count=6, roles=("ask_panel",)))

    index = drawers.render_index()
    assert "query" in index and "ask" in index

    shown = drawers.open_for("investigator").render()
    assert "ask" not in shown


def test_the_largest_menu_is_what_drawers_keep_low() -> None:
    drawers = DrawerSet()
    drawers.register(_drawer("a", count=4))
    drawers.register(_drawer("b", count=6))
    drawers.register(_drawer("c", count=3))
    assert drawers.total_tools() == 13
    assert drawers.largest_menu() == 6, "the model never sees more than one drawer"


def test_a_drawer_says_whether_it_can_write() -> None:
    read_only = _drawer("r")
    assert "read-only" in read_only.render()
    writable = Drawer(name="w", purpose="p", tools=(_tool("x"),), read_only=False)
    assert "CAN WRITE" in writable.render()


# --- the SOC's own drawers ----------------------------------------------------------------------


def _soc_lab():
    from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
    from security_agent.capabilities.soc.cases.builder import CaseBuilder
    from security_agent.capabilities.soc.event_store import EventStore

    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    CaseBuilder(conn).ensure_schema()
    return conn


def test_the_soc_registers_three_drawers() -> None:
    from security_agent.capabilities.soc.drawers import soc_drawers

    drawers = soc_drawers(_soc_lab(), case_id=1)
    assert drawers.names == ["ask", "hunt", "query"]


def test_each_soc_role_sees_only_its_own_drawer() -> None:
    from security_agent.capabilities.soc.drawers import soc_drawers

    drawers = soc_drawers(_soc_lab(), case_id=1)
    assert drawers.open_for("investigator").name == "query"
    assert drawers.open_for("ask_panel").name == "ask"
    assert drawers.open_for("hunter").name == "hunt"


def test_the_query_drawer_is_the_four_tools_the_templates_name() -> None:
    """§13's prompt names search_events, timeline_for, aggregate, fetch_raw_line. A drawer with
    more would mean the prompt and the menu disagree."""
    from security_agent.capabilities.soc.drawers import soc_drawers

    drawer = soc_drawers(_soc_lab(), case_id=1).open_for("investigator")
    assert [t.name for t in drawer.tools] == [
        "search_events",
        "timeline_for",
        "aggregate",
        "fetch_raw_line",
    ]


def test_no_soc_drawer_can_write() -> None:
    from security_agent.capabilities.soc.drawers import soc_drawers

    for drawer in soc_drawers(_soc_lab(), case_id=1).for_role("hunter"):
        assert drawer.read_only


def test_the_soc_menu_stays_small_as_capabilities_are_added() -> None:
    """The property that matters when the pentest capability registers its own at Combine: the
    SOC's menus must not grow because another capability exists."""
    from security_agent.capabilities.soc.drawers import soc_drawers

    conn = _soc_lab()
    drawers = soc_drawers(conn, case_id=1)
    before = len(drawers.open_for("investigator").tools)

    drawers.register(
        Drawer(
            name="pentest_tools",
            purpose="a future capability's drawer",
            tools=tuple(_tool(f"zap_{i}") for i in range(9)),
            roles=("pentest",),
        )
    )
    after = len(drawers.open_for("investigator").tools)
    assert after == before, "another capability's drawer must not enlarge the SOC's menu"
    assert drawers.total_tools() > drawers.largest_menu()


def test_a_hunt_that_cannot_run_raises_rather_than_returning_nothing() -> None:
    """Consistent with the hunt library: "could not run" is not "found nothing"."""
    from security_agent.capabilities.soc.drawers import soc_drawers
    from security_agent.core.harness.react import run_tool

    conn = _soc_lab()  # no baselines table
    drawer = soc_drawers(conn, case_id=1).open_for("hunter")
    index = [t.name for t in drawer.tools].index("coverage_gaps") + 1
    _result, record = run_tool(drawer.menu, index, {})
    assert record.result_kind == "error"
    assert "not a result" in (record.error or "")


# --- the Ask panel shows one drawer per question ------------------------------------------------


def test_the_ask_panel_shows_one_drawer_per_question() -> None:
    """MEASURED, not chosen for tidiness. With all nine tools on one menu the panel scored 47% and
    visibly degraded -- asked "how many honeytoken alerts are there?" it made NO tool call and
    answered "the number is determined by counting the rows in the honeytoken_alerts table"; asked
    "how many cases are open?" it called a tool and then emitted fabricated URLs. With six it
    scored 57%. §6.1's "only the relevant drawer shown to the model" is accuracy, not tidiness.
    """
    from security_agent.capabilities.soc.ask_tools import DRAWER_TOOLS, build_soc_panel
    from security_agent.core.model.gateway import FakeBackend, ModelGateway

    panel = build_soc_panel(_soc_lab(), ModelGateway(FakeBackend()))

    # The drawers COVER the tools; they do not partition them. `lookup` is deliberately in both,
    # because a drawer holds the tools relevant to a kind of question and `lookup` answers two
    # kinds: "is X in our records?" (records) and "how many records mention X?" (a count, which
    # its `occurrences` field gives). Asserting `sum(len(drawer)) == len(tools)` would forbid any
    # tool from being relevant twice, and that assumption is what sent a filtered count to a
    # drawer that could not do one.
    registered = {t.name for t in panel._tools}
    in_a_drawer = {name for names in DRAWER_TOOLS.values() for name in names}
    assert in_a_drawer == registered, "every tool belongs to a drawer, and every drawer name exists"
    assert max(len(v) for v in DRAWER_TOOLS.values()) < len(registered), (
        "no drawer may hold every tool, or the split achieves nothing"
    )

    for question, expected in (
        ("How many honeytoken alerts are there?", "numbers"),
        ("Which rule has raised the most alerts?", "numbers"),
        ("Show me a ledger entry with an empty result.", "records"),
        ("What happened in case 1?", "records"),
        # A presence question goes to `records`, not `numbers`. This assertion read the other way
        # round in the first split, and that is the bug it encoded: a drawer holding `count_rows`
        # and no record search cannot establish an absence, so the model answered with an
        # unrelated count. Nine of the ten `no_record` questions routed this way and the kind fell
        # to 5/10.
        ("Has anyone from 203.0.113.99 ever hit us?", "records"),
        ("Are there any alerts for a web shell upload?", "records"),
        ("Have any alerts been raised in the last five minutes?", "records"),
    ):
        menu = panel.menu_for(question)
        assert len(menu) == len(DRAWER_TOOLS[expected]), f"{question!r} routed wrongly"
        assert len(menu) < len(panel._tools), "the model must never see every tool"


def test_the_router_is_deterministic_and_costs_no_model_call() -> None:
    from security_agent.capabilities.soc.ask_tools import drawer_for

    for _ in range(3):
        assert drawer_for("how many cases are open?") == "numbers"
        assert drawer_for("what happened in case 1?") == "records"


def test_a_presence_question_reaches_a_tool_that_can_find_nothing() -> None:
    """The property behind the routing fix, stated as a property rather than a keyword list: a
    question whose honest answer may be "no record" must be given a tool that can search records.
    `count_rows` returning 18 says nothing about whether a web shell alert exists."""
    from security_agent.capabilities.soc.ask_tools import DRAWER_TOOLS, drawer_for

    for question in (
        "Has anyone from 203.0.113.99 ever hit us?",
        "Is there any record of a successful admin login?",
        "Have we seen any traffic on port 8443?",
        "Did any request come from a residential ISP?",
        "Has any user's password been exposed in the logs?",
        "Did the agent block any attacker?",
    ):
        tools = DRAWER_TOOLS[drawer_for(question)]
        assert any(t.startswith("search_") or t == "lookup" for t in tools), (
            f"{question!r} was routed to a drawer that cannot look for a record: {tools}"
        )


def test_a_panel_with_no_drawers_shows_everything() -> None:
    """The old behaviour is still reachable, and is what scored worse."""
    from security_agent.capabilities.soc.ask_tools import soc_id_checker, soc_tools
    from security_agent.core.harness.ask import AskPanel
    from security_agent.core.model.gateway import FakeBackend, ModelGateway

    conn = _soc_lab()
    panel = AskPanel(ModelGateway(FakeBackend()), id_checker=soc_id_checker(conn))
    for tool in soc_tools(conn):
        panel.register(tool)
    assert len(panel.menu_for("anything")) == len(panel._tools)
