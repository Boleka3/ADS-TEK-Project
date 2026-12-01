"""Unit tests for the layered YAML config loader (BUILD-SPEC §20, S0)."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from security_agent.core import config as cfg

pytestmark = pytest.mark.unit

DEFAULTS = """
model:
  name: qwen3:8b
  num_ctx: 32768
  temperature: 0
gateway:
  priority: [honeytoken, critical, routine]
store:
  path: ./data/soc.db
review_queue:
  approver: boleka
  backup_approver: null
notifications:
  topic_env: NTFY_TOPIC
"""


def _write(directory: Path, name: str, text: str) -> None:
    (directory / name).write_text(text, encoding="utf-8")


@pytest.fixture()
def config_dir(tmp_path: Path) -> Path:
    d = tmp_path / "config"
    d.mkdir()
    _write(d, "default.yaml", DEFAULTS)
    return d


def test_defaults_load_without_local_file(config_dir: Path) -> None:
    c = cfg.load_config(config_dir, root=config_dir.parent)
    assert c.get("model.name") == "qwen3:8b"
    assert c.get("model.num_ctx") == 32768
    assert c.get("review_queue.backup_approver") is None


def test_empty_local_file_is_allowed(config_dir: Path) -> None:
    _write(config_dir, "local.yaml", "")
    c = cfg.load_config(config_dir, root=config_dir.parent)
    assert c.get("model.name") == "qwen3:8b"


def test_local_overrides_one_nested_key_and_keeps_siblings(config_dir: Path) -> None:
    _write(config_dir, "local.yaml", "model:\n  num_ctx: 8192\n")
    c = cfg.load_config(config_dir, root=config_dir.parent)
    assert c.get("model.num_ctx") == 8192
    assert c.get("model.name") == "qwen3:8b"
    assert c.get("model.temperature") == 0


def test_local_list_replaces_default_list_whole(config_dir: Path) -> None:
    _write(config_dir, "local.yaml", "gateway:\n  priority: [critical]\n")
    c = cfg.load_config(config_dir, root=config_dir.parent)
    assert c.get("gateway.priority") == ["critical"]


def test_local_can_set_a_key_whose_default_is_null(config_dir: Path) -> None:
    _write(config_dir, "local.yaml", "review_queue:\n  backup_approver: someone\n")
    c = cfg.load_config(config_dir, root=config_dir.parent)
    assert c.get("review_queue.backup_approver") == "someone"


def test_unknown_key_in_local_is_rejected_with_its_path(config_dir: Path) -> None:
    # A typo must not silently do nothing.
    _write(config_dir, "local.yaml", "model:\n  num_cxt: 8192\n")
    with pytest.raises(cfg.ConfigError, match=r"model\.num_cxt"):
        cfg.load_config(config_dir, root=config_dir.parent)


def test_unknown_top_level_section_in_local_is_rejected(config_dir: Path) -> None:
    _write(config_dir, "local.yaml", "modle:\n  name: x\n")
    with pytest.raises(cfg.ConfigError, match=r"modle"):
        cfg.load_config(config_dir, root=config_dir.parent)


def test_missing_default_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(cfg.ConfigError, match="default.yaml"):
        cfg.load_config(tmp_path, root=tmp_path)


@pytest.mark.parametrize("text", ["- a\n- b\n", "just a string\n", "42\n"])
def test_non_mapping_file_is_an_error(config_dir: Path, text: str) -> None:
    _write(config_dir, "local.yaml", text)
    with pytest.raises(cfg.ConfigError, match="local.yaml"):
        cfg.load_config(config_dir, root=config_dir.parent)


def test_invalid_yaml_is_an_error_naming_the_file(config_dir: Path) -> None:
    _write(config_dir, "local.yaml", "model: [unclosed\n")
    with pytest.raises(cfg.ConfigError, match="local.yaml"):
        cfg.load_config(config_dir, root=config_dir.parent)


def test_missing_key_raises_keyerror_with_dotted_path(config_dir: Path) -> None:
    c = cfg.load_config(config_dir, root=config_dir.parent)
    with pytest.raises(KeyError, match=r"model\.nope"):
        c.get("model.nope")
    assert c.get("model.nope", default="fallback") == "fallback"


def test_relative_paths_resolve_against_root_not_cwd(
    config_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    c = cfg.load_config(config_dir, root=config_dir.parent)
    assert c.path("store.path") == (config_dir.parent / "data" / "soc.db").resolve()


def test_secret_comes_only_from_the_environment(
    config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = cfg.load_config(config_dir, root=config_dir.parent)
    monkeypatch.delenv("NTFY_TOPIC", raising=False)
    assert c.secret("notifications.topic_env") is None  # unset = feature off
    monkeypatch.setenv("NTFY_TOPIC", "long-random-topic")
    assert c.secret("notifications.topic_env") == "long-random-topic"
    # The secret value never enters the config data itself.
    assert "long-random-topic" not in repr(c.as_dict())


def test_empty_secret_counts_as_unset(config_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c = cfg.load_config(config_dir, root=config_dir.parent)
    monkeypatch.setenv("NTFY_TOPIC", "")
    assert c.secret("notifications.topic_env") is None


def test_as_dict_returns_a_copy(config_dir: Path) -> None:
    c = cfg.load_config(config_dir, root=config_dir.parent)
    d = c.as_dict()
    d["model"]["name"] = "changed"
    assert c.get("model.name") == "qwen3:8b"
    got = c.get("gateway.priority")
    got.append("x")
    assert c.get("gateway.priority") == ["honeytoken", "critical", "routine"]


def test_deep_merge_does_not_mutate_inputs() -> None:
    base = {"a": {"b": 1, "c": [1, 2]}, "d": 1}
    override = {"a": {"b": 2}}
    base_before, override_before = copy.deepcopy(base), copy.deepcopy(override)
    merged = cfg.deep_merge(base, override)
    assert merged == {"a": {"b": 2, "c": [1, 2]}, "d": 1}
    assert base == base_before and override == override_before


def test_committed_default_yaml_matches_build_spec_section_20() -> None:
    """The real config/default.yaml parses and carries the §20 decisions."""
    c = cfg.load_config(cfg.PROJECT_ROOT / "config", root=cfg.PROJECT_ROOT, use_local=False)
    expected_sections = {
        "model", "gateway", "memory", "store", "ledger", "ingest", "detection", "triage",
        "case_merging", "ui", "review_queue", "notifications", "handoff", "retention", "staging",
    }
    assert set(c.as_dict()) == expected_sections
    assert c.get("model.name") == "qwen3:8b"
    assert c.get("model.num_ctx") == 32768
    assert c.get("model.temperature") == 0
    assert c.get("model.think") is False
    assert c.get("ui.bind") == "127.0.0.1:8010"
    assert c.get("gateway.url") == "http://127.0.0.1:8002"
    assert c.get("memory.recall.host") == "http://127.0.0.1:8001"
    assert c.get("staging.waf_host_url") == "http://127.0.0.1:8088"
    assert c.get("handoff.allowed_targets") == ["staging-juice-shop"]
    assert c.get("handoff.responder") == "fake"
    assert c.get("triage.max_tool_calls") == {"critical": 8, "high": 8, "medium": 6, "low": 4}
    assert c.get("notifications.daily_brief.time") == "09:00"  # a string, not YAML sexagesimal
    assert c.get("notifications.topic_env") == "NTFY_TOPIC"
    assert [s["type"] for s in c.get("ingest.sources")] == ["nginx_access", "coraza_audit"]
