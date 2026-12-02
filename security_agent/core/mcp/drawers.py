"""Tool drawers: only the relevant drawer is shown to the model (BUILD-SPEC §197, §24 P2).

§6.1's diagram is specific: *"core/mcp — tool drawers (only the relevant drawer shown to the
model)"*. The parenthesis is the whole feature.

**Why drawers rather than one tool list.** A numbered menu of four tools is something an 8B model
picks from reliably; a menu of twenty is one it picks from badly, and every unused tool also costs
context that the evidence needs — measured at 1.65 chars/token for log text, so a long menu is
expensive in exactly the place we are tightest. Grouping tools by what they are *for*, and showing
one group at a time, keeps the menu short as capabilities are added. The pentest capability will
bring its own drawers at Combine, and the SOC's menu must not grow when it does.

**What a drawer is not.** It is not a permission boundary on its own. A read-only drawer declares
``read_only=True`` and :meth:`DrawerSet.register` refuses a read-only drawer containing a tool that
writes — but the real guarantee is that the writing tool does not exist in the drawer the model is
shown. Declaring intent and then checking it is the same pattern as the Ask panel's.

**Generic and capability-agnostic** (§6.1). This module knows about drawers; it knows nothing about
events, cases or findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

from security_agent.core.harness.react import Tool, ToolMenu


class DrawerRefused(ValueError):
    """A drawer that would mislead the model or the reader about what it can do."""


@dataclass(frozen=True)
class Drawer:
    """One named group of tools, for one purpose."""

    name: str
    purpose: str
    tools: tuple[Tool, ...]
    #: Declared, and checked against the tools at registration.
    read_only: bool = True
    #: Which roles may open this drawer. Empty means any role.
    roles: tuple[str, ...] = ()
    #: Set for a tool that writes, so the contradiction is catchable.
    writing_tool_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.tools:
            raise DrawerRefused(
                f"drawer {self.name!r} has no tools. An empty drawer shown to the model is a "
                "menu with nothing on it, which reads as 'there is nothing you can check'."
            )
        if self.read_only and self.writing_tool_names:
            raise DrawerRefused(
                f"drawer {self.name!r} declares read_only but lists writing tools "
                f"{list(self.writing_tool_names)}. The real guarantee is that the writing tool "
                "is not in the drawer the model is shown."
            )

    @property
    def menu(self) -> ToolMenu:
        return ToolMenu(list(self.tools))

    def render(self) -> str:
        access = "read-only" if self.read_only else "CAN WRITE"
        lines = [f"DRAWER: {self.name} — {self.purpose} ({access})"]
        lines.append(self.menu.render())
        return "\n".join(lines)


class DrawerSet:
    """Every drawer any capability registered, and the rule for which one is opened.

    The rule: **one drawer at a time**. :meth:`open_for` returns a single drawer, never a merged
    menu, because merging them is the thing drawers exist to prevent.
    """

    def __init__(self) -> None:
        self._drawers: dict[str, Drawer] = {}

    def register(self, drawer: Drawer) -> None:
        if drawer.name in self._drawers:
            raise DrawerRefused(
                f"a drawer named {drawer.name!r} is already registered. Two drawers with one name "
                "means whichever registered last silently wins."
            )
        self._drawers[drawer.name] = drawer

    def __len__(self) -> int:
        return len(self._drawers)

    @property
    def names(self) -> list[str]:
        return sorted(self._drawers)

    def get(self, name: str) -> Drawer | None:
        return self._drawers.get(name)

    def for_role(self, role: str) -> list[Drawer]:
        """Every drawer this role may open."""
        return [
            drawer
            for _name, drawer in sorted(self._drawers.items())
            if not drawer.roles or role in drawer.roles
        ]

    def open_for(self, role: str, *, name: str | None = None) -> Drawer:
        """The ONE drawer to show this role.

        Naming it is preferred. With no name, a role that may open exactly one drawer gets it, and
        a role with a choice must say which — guessing would reintroduce the merged menu by
        accident.
        """
        available = self.for_role(role)

        # A NAMED drawer is checked before "this role has no drawers", so the refusal says the
        # useful thing. The other order produced "no drawer is available to the role
        # 'investigator'" when the real answer was "that drawer belongs to the ask panel" — true,
        # and not what the caller needed to know.
        if name is not None:
            drawer = self._drawers.get(name)
            if drawer is None:
                raise DrawerRefused(
                    f"no drawer named {name!r}; registered drawers are {self.names}"
                )
            if drawer not in available:
                raise DrawerRefused(
                    f"the role {role!r} may not open the drawer {name!r} "
                    f"(it is for {list(drawer.roles)})"
                )
            return drawer

        if not available:
            raise DrawerRefused(f"no drawer is available to the role {role!r}")
        if len(available) == 1:
            return available[0]
        raise DrawerRefused(
            f"the role {role!r} may open {len(available)} drawers "
            f"({[d.name for d in available]}); say which. Showing all of them is what drawers "
            "exist to prevent."
        )

    def render_index(self) -> str:
        """A one-line summary per drawer, for a human reading the configuration.

        Never shown to the model: handing it the index would be handing it the full tool list by
        another name.
        """
        lines = ["Registered tool drawers:"]
        for name in self.names:
            drawer = self._drawers[name]
            access = "read-only" if drawer.read_only else "CAN WRITE"
            roles = ", ".join(drawer.roles) if drawer.roles else "any role"
            lines.append(
                f"  {name:16} {len(drawer.tools):>2} tools  {access:10} [{roles}] — "
                f"{drawer.purpose}"
            )
        return "\n".join(lines)

    def total_tools(self) -> int:
        return sum(len(d.tools) for d in self._drawers.values())

    def largest_menu(self) -> int:
        """The biggest menu the model can ever see at once. The number drawers exist to keep low."""
        return max((len(d.tools) for d in self._drawers.values()), default=0)
