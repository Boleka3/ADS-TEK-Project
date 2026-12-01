"""Layered YAML configuration (BUILD-SPEC §20).

``config/default.yaml`` (committed) is overridden by ``config/local.yaml`` (gitignored).

Merge rules:
- mappings merge key by key, recursively;
- a list or scalar in ``local.yaml`` replaces the default value whole;
- a key in ``local.yaml`` that ``default.yaml`` doesn't define is an error (a typo must never
  silently do nothing). New settings are added to ``default.yaml`` first.

Secrets never live in YAML. The config holds only the *name* of the environment variable
(e.g. ``notifications.topic_env: NTFY_TOPIC``); ``Config.secret()`` reads the value at call time.
Relative paths resolve against the repository root, not the current working directory.
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any, Mapping

import yaml

# security_agent/core/config.py -> repo root (editable install points at the source tree).
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "config"
DEFAULT_FILE = "default.yaml"
LOCAL_FILE = "local.yaml"

_MISSING = object()


class ConfigError(Exception):
    """The configuration files are missing, malformed, or contain unknown keys."""


def deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """Return a new dict: ``override`` merged onto ``base``. Neither input is modified."""
    merged: dict[str, Any] = copy.deepcopy(dict(base))
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _unknown_keys(base: Mapping[str, Any], override: Mapping[str, Any], prefix: str = "") -> list[str]:
    """Dotted paths in ``override`` that ``base`` doesn't define."""
    unknown: list[str] = []
    for key, value in override.items():
        path = f"{prefix}{key}"
        if key not in base:
            unknown.append(path)
        elif isinstance(value, Mapping) and isinstance(base[key], Mapping):
            unknown.extend(_unknown_keys(base[key], value, prefix=f"{path}."))
    return unknown


def _read_yaml_mapping(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path.name}: invalid YAML: {exc}") from exc
    if data is None:  # empty file
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name}: top level must be a mapping, got {type(data).__name__}")
    return data


class Config:
    """Read-only view of the merged configuration. Every accessor returns a copy."""

    def __init__(self, data: Mapping[str, Any], root: Path) -> None:
        self._data = copy.deepcopy(dict(data))
        self.root = Path(root).resolve()

    def get(self, dotted: str, default: Any = _MISSING) -> Any:
        node: Any = self._data
        for part in dotted.split("."):
            if isinstance(node, Mapping) and part in node:
                node = node[part]
            elif default is not _MISSING:
                return default
            else:
                raise KeyError(f"config key not found: {dotted}")
        return copy.deepcopy(node)

    def path(self, dotted: str) -> Path:
        """A configured filesystem path; relative values resolve against the repo root."""
        p = Path(self.get(dotted)).expanduser()
        return (p if p.is_absolute() else self.root / p).resolve()

    def secret(self, dotted_env_key: str) -> str | None:
        """Value of the env var whose NAME is stored at ``dotted_env_key``. Unset/empty -> None."""
        env_name = self.get(dotted_env_key)
        value = os.environ.get(str(env_name), "")
        return value or None

    def as_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self._data)


def load_config(
    config_dir: Path | str | None = None,
    *,
    root: Path | str | None = None,
    use_local: bool = True,
) -> Config:
    """Load ``default.yaml`` and, if present and ``use_local``, merge ``local.yaml`` onto it."""
    config_dir = Path(config_dir) if config_dir is not None else DEFAULT_CONFIG_DIR
    root = Path(root) if root is not None else PROJECT_ROOT

    default_path = config_dir / DEFAULT_FILE
    if not default_path.is_file():
        raise ConfigError(f"{DEFAULT_FILE} not found in {config_dir}")
    data = _read_yaml_mapping(default_path)

    local_path = config_dir / LOCAL_FILE
    if use_local and local_path.is_file():
        local = _read_yaml_mapping(local_path)
        unknown = _unknown_keys(data, local)
        if unknown:
            raise ConfigError(
                f"{LOCAL_FILE}: unknown key(s) not defined in {DEFAULT_FILE}: {', '.join(unknown)}"
            )
        data = deep_merge(data, local)

    return Config(data, root=root)
