"""Unit tests for the `security-agent` / `python -m security_agent` command line (S0)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_agent import cli
from security_agent.core import store
from security_agent.core.ledger import Ledger, ResultKind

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


# --- verify-ledger (BUILD-SPEC §9) ------------------------------------------------------------


def _project(tmp_path: Path) -> Path:
    """A project root with a config dir whose relative paths resolve inside tmp_path."""
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "default.yaml").write_text(
        "store:\n  path: ./data/soc.db\n  journal_mode: memory\n  busy_timeout_ms: 5000\n"
        "ledger:\n  head_hash_file: ./data/ledger.head\n",
        encoding="utf-8",
    )
    return config_dir


def _seed_ledger(config_dir: Path, entries: int = 3) -> Ledger:
    root = config_dir.parent
    conn = store.connect(root / "data" / "soc.db", journal_mode="memory")
    led = Ledger(conn, head_path=root / "data" / "ledger.head")
    led.ensure_schema()
    for i in range(entries):
        led.append(
            actor="soc/ingest", action="query", input=f"q{i}", result="0 rows",
            result_kind=ResultKind.EMPTY,
        )
    return led


def test_verify_ledger_passes_on_a_clean_chain(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _project(tmp_path)
    _seed_ledger(config_dir)
    assert cli.main(["verify-ledger", "--config-dir", str(config_dir)]) == 0
    assert "OK" in capsys.readouterr().out


def test_verify_ledger_fails_on_a_tampered_chain(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _project(tmp_path)
    led = _seed_ledger(config_dir)
    led.conn.execute("DROP TRIGGER ledger_no_update")
    led.conn.execute("UPDATE ledger SET result = 'benign' WHERE seq = 2")
    led.conn.close()

    assert cli.main(["verify-ledger", "--config-dir", str(config_dir)]) == 1
    out = capsys.readouterr().out
    assert "FAILED" in out and "seq 2" in out


def test_verify_ledger_reports_a_missing_database_without_creating_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _project(tmp_path)
    assert cli.main(["verify-ledger", "--config-dir", str(config_dir)]) == 1
    err = capsys.readouterr().err
    assert "soc.db" in err and "Traceback" not in err
    assert not (tmp_path / "data" / "soc.db").exists(), "verifying must not create the database"


def test_verify_ledger_reports_a_database_with_no_ledger_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _project(tmp_path)
    store.connect(tmp_path / "data" / "soc.db", journal_mode="memory").close()
    assert cli.main(["verify-ledger", "--config-dir", str(config_dir)]) == 1
    assert "ledger" in capsys.readouterr().err.lower()


def test_verify_ledger_is_listed_in_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "verify-ledger" in capsys.readouterr().out


# --- ingest (BUILD-SPEC §10, §20) --------------------------------------------------------------

NGINX_LINE = json.dumps(
    {
        "time": "2026-11-24T12:02:31+00:00",
        "request_id": "rid-1",
        "remote_addr": "172.18.0.5",
        "host": "staging-juice-shop",
        "method": "POST",
        "uri": "/rest/user/login",
        "query": "password=hunter2",
        "status": 401,
        "bytes_sent": 123,
        "referer": "",
        "user_agent": "sqlmap/1.8",
    }
)


def _soc_project(tmp_path: Path) -> Path:
    """A config dir wired like config/default.yaml, with paths inside tmp_path."""
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    access = tmp_path / "staging" / "logs" / "nginx" / "access.log"
    access.parent.mkdir(parents=True)
    access.write_text(NGINX_LINE + "\n", encoding="utf-8")
    (config_dir / "default.yaml").write_text(
        "store:\n  path: ./data/soc.db\n  journal_mode: memory\n  busy_timeout_ms: 5000\n"
        "ledger:\n  head_hash_file: ./data/ledger.head\n"
        "ingest:\n  sources:\n"
        "    - {type: nginx_access, path: ./staging/logs/nginx/access.log, name: staging-nginx}\n"
        "retention:\n  events_days: 30\n  purge_by: ingest_time\n  keep_cited: true\n"
        "  exempt: [datasets]\n",
        encoding="utf-8",
    )
    return config_dir


def test_every_command_reads_the_configured_rules_directory(tmp_path: Path) -> None:
    """§20: a configured key must be the only source of truth for it.

    `detect` and `hunt` built `<root>/rules/sigma` by hand while `loop` read
    `detection.rules_dir`, so one config could feed two commands different rule sets and nothing
    would report the disagreement. That is the `handoff.allowed_targets` defect again: a key that
    exists, is asserted by a test, and is read by nothing.

    Source-level rather than behavioural, because running `detect` needs a store and a rule set,
    and the thing worth pinning is that no command hardcodes the path.
    """
    source = Path(cli.__file__).read_text(encoding="utf-8")
    hardcoded = [
        line.strip()
        for line in source.splitlines()
        if 'rules_dir' in line and '"rules"' in line and not line.strip().startswith("#")
    ]
    assert hardcoded == [], (
        "a command builds the Sigma rules path by hand instead of reading "
        f"`detection.rules_dir`: {hardcoded}"
    )
    assert source.count('config.path("detection.rules_dir")') >= 3, (
        "fewer than three commands read the configured rules directory; one of them has "
        "regressed to a hardcoded path"
    )


def test_detect_resolves_the_rules_directory_from_the_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The behavioural half: a config pointing somewhere real is used, and its absence is named.

    This is what the staging suite tripped over on 2026-12-05 -- it generated a config with an
    absolute `detection.rules_dir`, and `detect` looked for rules beside the config instead.
    """
    config_dir = _soc_project(tmp_path)
    assert cli.main(["ingest", "--config-dir", str(config_dir)]) == 0
    capsys.readouterr()

    elsewhere = tmp_path / "somewhere" / "else"
    (config_dir / "default.yaml").write_text(
        (config_dir / "default.yaml").read_text(encoding="utf-8")
        + f"detection:\n  rules_dir: {elsewhere}\n",
        encoding="utf-8",
    )
    assert cli.main(["detect", "--config-dir", str(config_dir)]) == 1
    assert str(elsewhere) in capsys.readouterr().err, (
        "detect did not even look where the config pointed"
    )

    elsewhere.mkdir(parents=True)
    assert cli.main(["detect", "--config-dir", str(config_dir)]) == 0


def test_ingest_reads_the_configured_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _soc_project(tmp_path)
    assert cli.main(["ingest", "--config-dir", str(config_dir)]) == 0
    out = capsys.readouterr().out
    assert "staging-nginx: 1 new" in out
    assert "1 events, 1 distinct requests" in out
    assert (tmp_path / "data" / "soc.db").is_file()


def test_ingest_is_idempotent_across_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _soc_project(tmp_path)
    cli.main(["ingest", "--config-dir", str(config_dir)])
    capsys.readouterr()
    assert cli.main(["ingest", "--config-dir", str(config_dir)]) == 0
    assert "staging-nginx: 0 new" in capsys.readouterr().out


def test_ingest_writes_a_verifiable_ledger(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _soc_project(tmp_path)
    cli.main(["ingest", "--config-dir", str(config_dir)])
    capsys.readouterr()
    assert cli.main(["verify-ledger", "--config-dir", str(config_dir)]) == 0
    assert "OK" in capsys.readouterr().out


def test_ingest_never_stores_a_secret(tmp_path: Path) -> None:
    """End to end through the CLI: the planted password must be in no column of soc.db."""
    config_dir = _soc_project(tmp_path)
    assert cli.main(["ingest", "--config-dir", str(config_dir)]) == 0

    conn = store.connect(tmp_path / "data" / "soc.db", journal_mode="memory")
    columns = [row[1] for row in conn.execute("PRAGMA table_info(events)")]
    leaking = [
        column
        for column in columns
        if conn.execute(
            f"SELECT count(*) FROM events WHERE instr(CAST({column} AS TEXT), 'hunter2') > 0"
        ).fetchone()[0]
    ]
    assert leaking == []
    # ...while the attacker's tooling is still visible as evidence.
    assert conn.execute(
        "SELECT count(*) FROM events WHERE instr(search_text, 'sqlmap') > 0"
    ).fetchone()[0] == 1


def test_ingest_reports_a_missing_log_file_as_a_coverage_gap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _soc_project(tmp_path)
    (tmp_path / "staging" / "logs" / "nginx" / "access.log").unlink()
    assert cli.main(["ingest", "--config-dir", str(config_dir)]) == 0
    assert "coverage gap" in capsys.readouterr().out


def test_ingest_can_purge(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config_dir = _soc_project(tmp_path)
    assert cli.main(["ingest", "--purge", "--config-dir", str(config_dir)]) == 0
    assert "retention: 0 purged before" in capsys.readouterr().out


def test_an_unimplemented_purge_by_is_refused_rather_than_ignored(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = _soc_project(tmp_path)
    (config_dir / "local.yaml").write_text("retention:\n  purge_by: event_time\n", encoding="utf-8")
    assert cli.main(["ingest", "--config-dir", str(config_dir)]) == 1
    assert "ingest_time" in capsys.readouterr().err


def test_ingest_is_listed_in_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "ingest" in capsys.readouterr().out


# --- §11 L3: baselines had no caller -----------------------------------------------------------


def test_baselines_refuses_to_learn_without_a_labelled_benign_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """§11's rule, and the reason the command exists at all: `baselines.learn` had NO CALLER, so
    L3 compared against whatever happened to be in the table.

    It REFUSES rather than learning from unlabelled traffic, because a baseline learned from
    attack traffic teaches the detector that scanning is normal — and then the one thing L3 is for
    is inverted.
    """
    config_dir = _soc_project(tmp_path)
    cli.main(["ingest", "--config-dir", str(config_dir)])
    capsys.readouterr()

    assert cli.main(["baselines", "--learn", "--config-dir", str(config_dir)]) == 1
    err = capsys.readouterr().err
    assert "nothing was learned" in err
    assert "teaches the detector that scanning is normal" in err


def test_baselines_is_listed_in_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "baselines" in out
    assert "brief" in out, "§17's brief must be reachable too"
    assert "metrics" in out
