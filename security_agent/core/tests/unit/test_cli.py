"""Unit tests for the `security-agent` / `python -m security_agent` command line (S0)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_agent import cli

pytestmark = pytest.mark.unit


def test_help_exits_zero_and_names_the_agent(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "security-agent" in out
    assert "config" in out


def test_no_command_prints_help_and_returns_nonzero(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 2
    assert "usage:" in capsys.readouterr().out


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "0.0.1" in capsys.readouterr().out


def test_config_prints_the_merged_config_as_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = tmp_path / "config"
    d.mkdir()
    (d / "default.yaml").write_text("model:\n  name: qwen3:8b\n  num_ctx: 32768\n", encoding="utf-8")
    (d / "local.yaml").write_text("model:\n  num_ctx: 4096\n", encoding="utf-8")
    assert cli.main(["config", "--config-dir", str(d)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {"model": {"name": "qwen3:8b", "num_ctx": 4096}}


def test_config_error_is_reported_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["config", "--config-dir", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "default.yaml" in err
    assert "Traceback" not in err
