# ADS-TEK Security Agent

One agent with capability modules sharing one core, one dashboard, one model, one memory and one
audit ledger. The **SOC** capability is being built now; **pentest** joins at the Combine phase
(it lives as flat files at the repo root until then); **SAST/DAST** needs its own approved plan
first.

The specification is [`docs/plans/BUILD-SPEC.md`](../docs/plans/BUILD-SPEC.md). Progress and the
current phase are in [`docs/progress/STATUS.md`](../docs/progress/STATUS.md).

## Layout

| Path | Holds |
| --- | --- |
| `core/` | What two or more capabilities use: `orchestrator/`, `harness/`, `mcp/`, `model/` (gateway), `memory/`, `ledger/`, `scoring/`, `reporting/`, and `config.py` |
| `capabilities/soc/` | `adapters/`, `detection/`, `cases/`, `triage/`, `hunting/`, `playbooks/`, and its own tests |
| `capabilities/pentest/`, `capabilities/sast_dast/` | Empty until their phases |
| `ui/` | The one dashboard (FastAPI) |
| `cli.py` | The `security-agent` command |

Capabilities never import each other. They talk through the orchestrator and the `tasks` table.

## Install

The Security Agent uses its **own** `.venv/` at the repo root. The pentest code's `venv/` is left
alone, so the two sets of dependencies can't break each other. They merge at Combine.

```bash
cd /Users/boleka/Documents/GitHub/ADS-TEK-Project
python3.12 -m venv .venv
.venv/bin/pip install -e .
```

Python is 3.12.13 (`.python-version`). `pyproject.toml` reads the pinned versions from
[`requirements.txt`](requirements.txt), so that file is the single source of the pins.

## Run

```bash
.venv/bin/security-agent --help
```

```bash
.venv/bin/security-agent config
```

`config` prints the merged configuration as JSON. `python -m security_agent …` does the same as the
`security-agent` command.

## Configuration

`config/default.yaml` (committed) is overridden by `config/local.yaml` (gitignored). Mappings merge
key by key; a list or scalar replaces the default whole. A key in `local.yaml` that `default.yaml`
doesn't define is **rejected**, so a typo can't silently do nothing: add new settings to
`default.yaml` first.

Secrets never go in YAML. The config stores only the *name* of the environment variable that holds
one (for example `notifications.topic_env: NTFY_TOPIC`), and an unset or empty variable means the
feature is off.

## Tests

```bash
.venv/bin/pytest -m unit
```

Markers: `unit` (no model, no Docker, no pentest), `component` (one capability with the real model),
`staging` (against the local Docker lab), `integration` and `system` (Combine on). `pytest -m unit`
must stay green on every commit.

## Scope

Attack traffic and verification go only against the local staging lab (`127.0.0.1:8088` and the
internal Docker network), never against a client site or any external host. Everything stays on this
Mac, apart from counts-only ntfy notifications. The agent is **recommend-only**: it never blocks,
bans or fixes anything itself.
