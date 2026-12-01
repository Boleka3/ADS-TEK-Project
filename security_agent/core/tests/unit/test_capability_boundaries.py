"""The boundaries between the capabilities, enforced (BUILD-SPEC §2.12, §5, §6.1, CLAUDE.md).

These are the rules that keep "one agent with capability modules" from collapsing into one tangle,
and that keep the SOC's code away from the pentest code until Boleka starts the Combine phase.

Why a test and not a convention: Python puts the **current directory** on ``sys.path``, so a stray
``import memory`` inside the SOC would silently succeed whenever the agent is run from the repo
root — and ``memory.py`` opens the pentest ChromaDB (~197 MB) **at import time**. CLAUDE.md forbids
opening it at all. Nothing but a check like this one would catch that before it happened.

The scan is static (the AST), so it holds regardless of which directory anything runs from.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from security_agent.core.config import PROJECT_ROOT

pytestmark = pytest.mark.unit

PACKAGE_ROOT = PROJECT_ROOT / "security_agent"

#: The pentest capability's flat modules at the repo root (§4). Importable from the repo root by
#: accident, forbidden until Combine.
PENTEST_MODULES = frozenset(
    {"agent", "memory", "scoring", "reporting", "tools_registry", "export_memory", "api"}
)

#: Paths that belong to the pentest capability. The SOC must not name them at all; `agent_memory/`
#: most of all (CLAUDE.md: "Never open or point anything at agent_memory/").
PENTEST_PATHS = ("agent_memory", "XSStrike", "Commix", "memory_observed", "memory_verified")


def python_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.rglob("*.py") if "__pycache__" not in p.parts)


def imported_top_level_modules(path: Path) -> set[str]:
    """Top-level module names imported by one file, from its AST."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            # level > 0 is a relative import, which cannot reach outside the package.
            if node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
    return names


def imported_dotted_paths(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
    return names


# --- the Security Agent never reaches into the pentest code (§2.12) ---------------------------


def test_the_package_has_files_to_scan() -> None:
    """Guard against the scans below passing because they found nothing."""
    assert len(python_files(PACKAGE_ROOT)) > 20


def test_no_security_agent_file_imports_a_pentest_module() -> None:
    offenders: list[str] = []
    for path in python_files(PACKAGE_ROOT):
        forbidden = imported_top_level_modules(path) & PENTEST_MODULES
        if forbidden:
            offenders.append(f"{path.relative_to(PROJECT_ROOT)} imports {sorted(forbidden)}")
    assert offenders == [], (
        "the pentest capability must not be imported before the Combine phase; "
        "note that `import memory` opens the pentest ChromaDB at import time:\n"
        + "\n".join(offenders)
    )


def test_no_security_agent_file_names_a_pentest_path() -> None:
    offenders: list[str] = []
    for path in python_files(PACKAGE_ROOT):
        if "tests" in path.parts:
            continue  # a test may legitimately name one to assert it is absent
        text = path.read_text(encoding="utf-8")
        for needle in PENTEST_PATHS:
            if needle in text:
                offenders.append(f"{path.relative_to(PROJECT_ROOT)} mentions {needle!r}")
    assert offenders == [], "\n".join(offenders)


def test_the_pentest_capability_folder_is_still_empty() -> None:
    """§6.1: it holds only .gitkeep until Combine."""
    pentest = PACKAGE_ROOT / "capabilities" / "pentest"
    assert pentest.is_dir()
    assert [p.name for p in pentest.iterdir()] == [".gitkeep"]


def test_the_sast_dast_capability_folder_is_still_empty() -> None:
    """§24: no code before Boleka approves its plan."""
    sast = PACKAGE_ROOT / "capabilities" / "sast_dast"
    assert sast.is_dir()
    assert [p.name for p in sast.iterdir()] == [".gitkeep"]


# --- capabilities never import each other (§5, §6.1) ------------------------------------------


def test_capabilities_do_not_import_each_other() -> None:
    """They talk through the orchestrator and the `tasks` table, never directly."""
    capabilities = PACKAGE_ROOT / "capabilities"
    offenders: list[str] = []
    for capability in sorted(p for p in capabilities.iterdir() if p.is_dir()):
        others = {
            f"security_agent.capabilities.{p.name}"
            for p in capabilities.iterdir()
            if p.is_dir() and p.name != capability.name
        }
        for path in python_files(capability):
            for dotted in imported_dotted_paths(path):
                if any(dotted.startswith(other) for other in others):
                    offenders.append(f"{path.relative_to(PROJECT_ROOT)} imports {dotted}")
    assert offenders == [], (
        "capabilities must not import each other (§6.1):\n" + "\n".join(offenders)
    )


def test_core_does_not_import_a_capability() -> None:
    """`core/` is generic and capability-agnostic: the dependency only runs capability -> core.

    `cli.py` is the entry point, not core, so it may wire them together.
    """
    offenders: list[str] = []
    for path in python_files(PACKAGE_ROOT / "core"):
        if "tests" in path.parts:
            continue
        for dotted in imported_dotted_paths(path):
            if dotted.startswith("security_agent.capabilities"):
                offenders.append(f"{path.relative_to(PROJECT_ROOT)} imports {dotted}")
    assert offenders == [], (
        "core/ must stay capability-agnostic so every capability can use it (§3):\n"
        + "\n".join(offenders)
    )


# --- separate storage (§9, §14, CLAUDE.md) -----------------------------------------------------


def test_the_soc_store_paths_are_its_own() -> None:
    """The SOC writes under ./data/; the pentest capability owns ./agent_memory/ and ./output/."""
    from security_agent.core.config import load_config

    config = load_config(use_local=False)
    for key in ("store.path", "ledger.head_hash_file"):
        resolved = config.path(key)
        assert resolved.is_relative_to(PROJECT_ROOT / "data"), f"{key} -> {resolved}"


def test_the_recall_index_is_not_the_pentest_chroma() -> None:
    """§14: never point anything at `agent_memory/` before Combine. The SOC uses a Chroma
    **server** on its own port with its own directory."""
    from security_agent.core.config import load_config

    config = load_config(use_local=False)
    assert config.get("memory.recall.host") == "http://127.0.0.1:8001"
    assert "agent_memory" not in str(config.as_dict())


def test_the_soc_does_not_use_the_pentest_ports() -> None:
    """§7: 8000 is the pentest dashboard and 8080 is its ZAP. The SOC uses 8010/8001/8002."""
    from security_agent.core.config import load_config

    config = load_config(use_local=False)
    assert config.get("ui.bind") == "127.0.0.1:8010"
    assert config.get("gateway.url") == "http://127.0.0.1:8002"
    # The staging WAF is published on 8088 on the host precisely because ZAP owns 8080.
    assert config.get("staging.waf_host_url") == "http://127.0.0.1:8088"


# --- packaging isolation (§24 S0) --------------------------------------------------------------


def test_the_distribution_packages_only_the_security_agent() -> None:
    """`pip install -e .` must not put the repo root on sys.path, or `import memory` would work
    from anywhere and open the pentest ChromaDB."""
    text = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'include = ["security_agent*"]' in text
    assert "py-modules = []" in text


def test_pytest_does_not_collect_outside_our_trees() -> None:
    """Otherwise `pytest -m unit` would wander into XSStrike/, Commix/ and venv/."""
    text = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["security_agent", "tests"]' in text
