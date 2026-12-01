# Phase S0 — Setup: report

- **Date:** 2026-12-01 (gate run 2026-12-01T16:20:56Z)
- **Spec:** BUILD-SPEC §24 "S0 — Setup", with §6.1 (layout), §7 (environment, pins), §20 (config)
- **Status:** all S0 tasks done; gate checks pass (output below). **Waiting for Boleka's sign-off.**
  P0 has not been started.

## Tasks

| S0 task (§24) | Done | Where |
| --- | --- | --- |
| §6.1 layout; empty folders get `.gitkeep`; `capabilities/pentest/` and `capabilities/sast_dast/` stay empty | ✅ | `security_agent/` (incl. `README.md`), `staging/`, `rules/`, `config/`, `scripts/`, `tests/`, `docs/progress/` |
| `pyproject.toml`: packages **only** `security_agent*` (explicit `include`), console script `security-agent`; `.python-version` = 3.12.13 | ✅ | `pyproject.toml`, `.python-version` |
| `.venv/` (Python 3.12.13) + pinned `security_agent/requirements.txt` | ✅ | `.venv/` (gitignored), `security_agent/requirements.txt` |
| Append to `.gitignore` (keep every existing line) | ✅ | 7 lines appended, 0 removed (`git diff .gitignore`) |
| `config/default.yaml` (§20) + layered loader; `config/local.yaml` gitignored | ✅ | `config/default.yaml`, `security_agent/core/config.py` |
| `docs/progress/STATUS.md` | ✅ | `docs/progress/STATUS.md` |

### What was built, briefly

- **Layout.** Python packages (`core/{orchestrator,harness,mcp,model,memory,ledger,scoring,reporting}`,
  `capabilities/soc/{adapters,detection,cases,triage,hunting,playbooks}`, `ui/`) have an empty
  `__init__.py`. Non-package and empty folders have `.gitkeep`. `capabilities/pentest/` and
  `capabilities/sast_dast/` hold only `.gitkeep` (no `__init__.py`). No placeholder code, scripts or stub
  commands were added. `start.sh`, `ci.sh` and the dataset loaders come in their own phases.
- **Packaging.** setuptools with `packages.find include = ["security_agent*"]`, `py-modules = []`.
  Version and dependencies are single-sourced: version from `security_agent.__version__`,
  dependencies read from `security_agent/requirements.txt`. The editable install maps only
  `security_agent`, and the repo root is **not** put on `sys.path` (proved below).
- **Pins.** The shared libraries match the pentest code exactly: `ollama==0.6.3`, `chromadb==1.5.9`,
  `fastapi==0.115.6`, `uvicorn[standard]==0.34.0`, `requests==2.34.2`. `pydantic==2.14.3` and
  `PyYAML==6.0.3` are pinned to what the pentest `venv/` has. New: `pySigma==2.1.2`,
  `pySigma-backend-sqlite==2.3.0`, `pytest==9.2.0` (as resolved). No conflict with any shared pin
  (`pip check`: no broken requirements). The token counter is deliberately **not** chosen yet (see
  open questions).
- **Config loader** (`security_agent/core/config.py`):
  - `default.yaml` is required; `local.yaml` is optional and may be empty.
  - Mappings merge key by key; lists and scalars replace.
  - A key in `local.yaml` that `default.yaml` doesn't define is **rejected**, so a typo never
    silently does nothing.
  - Relative paths resolve against the repo root, not the working directory.
  - Secrets are read from the env var whose *name* the config stores (`Config.secret()`); unset or
    empty means off. Secret values never enter the config data.
  - Accessors return copies.
- **CLI.** `security-agent` / `python -m security_agent` has `--help`, `--version` and one real
  command, `config`, which prints the merged config as JSON.
- **pytest.** The five markers are registered with `--strict-markers`. `testpaths` is limited to
  `security_agent` and `tests`, so it never collects inside `XSStrike/`, `Commix/` or `venv/`.
  `--import-mode=importlib` is set. The tests were written first and failed before the code
  existed (`ImportError: cannot import name 'config'`).

## Gate (BUILD-SPEC §24, S0)

| Gate item | Result |
| --- | --- |
| `pip install -e .` works in `.venv` | ✅ `Successfully installed ads-tek-security-agent-0.0.1`, **exit 0** (re-run unpiped) |
| `security-agent --help` runs | ✅ exit 0 |
| `pytest -m unit` runs (even if empty) | ✅ **24 passed**, **exit 0** (re-run unpiped) |
| The pentest code still works unchanged: `python agent.py --help` from the root with `venv/` | ✅ **exit 0**, full help printed. **Deviation:** run with the pentest's own env overrides (see below) |

**Note on exit codes.** In the first gate run three commands were piped into `tail`, and zsh has no
`pipefail` by default, so the printed `[exit 0]` was `tail`'s status, not the command's. The three
were re-run **unpiped**; the real exit codes are all 0 and are shown at the end of this section.
| `git status` shows no changes to pentest files | ✅ 0 lines for all pentest paths; the only modified tracked file is `.gitignore` |

### Deviation from the literal gate command

The literal `python agent.py --help` conflicts with the CLAUDE.md rule "Never open or point
anything at `agent_memory/`". The cause: `agent.py` imports `memory`, and `memory.py` lines 17–22
run `MEMORY_DIR.mkdir(...)` and `chromadb.PersistentClient(path=MEMORY_DIR)` **at import time**,
even for `--help`.

I ran the check with the pentest code's **existing** environment overrides. No code was changed:

- `PENTEST_AGENT_MEMORY_DIR` and `PENTEST_AGENT_OUTPUT_DIR` were pointed at a scratch folder outside
  the repo.
- `PYTHONDONTWRITEBYTECODE=1`, so nothing was written to the root `__pycache__/`.
- `ANONYMIZED_TELEMETRY=False` as belt and braces. Checked: in chromadb 1.5.9 the Python posthog
  `capture()` is a no-op (`pass`).

The redirect worked: the scratch memory folder got a fresh `chroma.sqlite3`. The env override is the
main evidence. I did not stat `agent_memory/` directly: the auto-mode classifier refused that
command. A plain root `ls -la` before and after both show `agent_memory` at `Dec 1 14:32`, which is
**weak evidence** only — a directory's mtime moves when entries are created or deleted, not when a
file inside is opened or written.

### Real output

Verbatim, with one substitution: this session's scratchpad path (outside the repo) is written as
`<scratchpad>`. Nothing else is shortened or edited.

```text
== S0 gate run 2026-12-01T16:20:56Z ==

$ .venv/bin/python --version
Python 3.12.13
[exit 0]

$ .venv/bin/pip install -e . 2>&1 | tail -2
      Successfully uninstalled ads-tek-security-agent-0.0.1
Successfully installed ads-tek-security-agent-0.0.1
[exit 0]

$ .venv/bin/pip check
No broken requirements found.
[exit 0]

$ .venv/bin/security-agent --help
usage: security-agent [-h] [--version] <command> ...

ADS-TEK Security Agent: one agent with capability modules (SOC now; pentest
and SAST/DAST join later).

positional arguments:
  <command>
    config    print the merged configuration (default.yaml + local.yaml) as
              JSON; secrets are never included, only the names of their
              environment variables

options:
  -h, --help  show this help message and exit
  --version   show program's version number and exit
[exit 0]

$ .venv/bin/security-agent --version
security-agent 0.0.1
[exit 0]

$ .venv/bin/python -m security_agent --help | head -3
usage: security-agent [-h] [--version] <command> ...

ADS-TEK Security Agent: one agent with capability modules (SOC now; pentest
[exit 0]

$ .venv/bin/security-agent config | head -12
{
  "model": {
    "provider": "ollama",
    "name": "qwen3:8b",
    "host": "http://127.0.0.1:11434",
    "num_ctx": 32768,
    "temperature": 0,
    "think": false
  },
  "gateway": {
    "url": "http://127.0.0.1:8002",
    "priority": [
[exit 0]

$ .venv/bin/pytest -m unit -v 2>&1 | tail -30
testpaths: security_agent, tests
plugins: anyio-4.16.0
collecting ... collected 24 items

security_agent/core/tests/unit/test_cli.py::test_help_exits_zero_and_names_the_agent PASSED [  4%]
security_agent/core/tests/unit/test_cli.py::test_no_command_prints_help_and_returns_nonzero PASSED [  8%]
security_agent/core/tests/unit/test_cli.py::test_version PASSED          [ 12%]
security_agent/core/tests/unit/test_cli.py::test_config_prints_the_merged_config_as_json PASSED [ 16%]
security_agent/core/tests/unit/test_cli.py::test_config_error_is_reported_without_a_traceback PASSED [ 20%]
security_agent/core/tests/unit/test_config.py::test_defaults_load_without_local_file PASSED [ 25%]
security_agent/core/tests/unit/test_config.py::test_empty_local_file_is_allowed PASSED [ 29%]
security_agent/core/tests/unit/test_config.py::test_local_overrides_one_nested_key_and_keeps_siblings PASSED [ 33%]
security_agent/core/tests/unit/test_config.py::test_local_list_replaces_default_list_whole PASSED [ 37%]
security_agent/core/tests/unit/test_config.py::test_local_can_set_a_key_whose_default_is_null PASSED [ 41%]
security_agent/core/tests/unit/test_config.py::test_unknown_key_in_local_is_rejected_with_its_path PASSED [ 45%]
security_agent/core/tests/unit/test_config.py::test_unknown_top_level_section_in_local_is_rejected PASSED [ 50%]
security_agent/core/tests/unit/test_config.py::test_missing_default_file_is_an_error PASSED [ 54%]
security_agent/core/tests/unit/test_config.py::test_non_mapping_file_is_an_error[- a\n- b\n] PASSED [ 58%]
security_agent/core/tests/unit/test_config.py::test_non_mapping_file_is_an_error[just a string\n] PASSED [ 62%]
security_agent/core/tests/unit/test_config.py::test_non_mapping_file_is_an_error[42\n] PASSED [ 66%]
security_agent/core/tests/unit/test_config.py::test_invalid_yaml_is_an_error_naming_the_file PASSED [ 70%]
security_agent/core/tests/unit/test_config.py::test_missing_key_raises_keyerror_with_dotted_path PASSED [ 75%]
security_agent/core/tests/unit/test_config.py::test_relative_paths_resolve_against_root_not_cwd PASSED [ 79%]
security_agent/core/tests/unit/test_config.py::test_secret_comes_only_from_the_environment PASSED [ 83%]
security_agent/core/tests/unit/test_config.py::test_empty_secret_counts_as_unset PASSED [ 87%]
security_agent/core/tests/unit/test_config.py::test_as_dict_returns_a_copy PASSED [ 91%]
security_agent/core/tests/unit/test_config.py::test_deep_merge_does_not_mutate_inputs PASSED [ 95%]
security_agent/core/tests/unit/test_config.py::test_committed_default_yaml_matches_build_spec_section_20 PASSED [100%]

============================== 24 passed in 0.06s ==============================
[exit 0]

-- packaging isolation: pentest root modules must NOT be importable from .venv (cwd outside repo) --

$ (cd <scratchpad> && /Users/boleka/Documents/GitHub/ADS-TEK-Project/.venv/bin/python -c "import importlib.util as u; print({m: u.find_spec(m) for m in ['agent','memory','scoring','reporting','tools_registry','export_memory','api']})")
{'agent': None, 'memory': None, 'scoring': None, 'reporting': None, 'tools_registry': None, 'export_memory': None, 'api': None}
[exit 0]

$ cat .venv/lib/python3.12/site-packages/__editable__.ads_tek_security_agent-0.0.1.pth; echo; grep -n 'MAPPING' .venv/lib/python3.12/site-packages/__editable___ads_tek_security_agent_0_0_1_finder.py | head -3
import __editable___ads_tek_security_agent_0_0_1_finder; __editable___ads_tek_security_agent_0_0_1_finder.install()
9:MAPPING: dict[str, str] = {'security_agent': '/Users/boleka/Documents/GitHub/ADS-TEK-Project/security_agent'}
18:        if fullname in MAPPING:
19:            pkg_path = MAPPING[fullname]
[exit 0]

-- pentest code unchanged: agent.py --help with venv/, memory+output redirected to scratch, chromadb telemetry off, no bytecode written --

$ PYTHONDONTWRITEBYTECODE=1 ANONYMIZED_TELEMETRY=False PENTEST_AGENT_MEMORY_DIR=<scratchpad>/pentest_memory PENTEST_AGENT_OUTPUT_DIR=<scratchpad>/pentest_output venv/bin/python agent.py --help
usage: agent.py [-h] [--target TARGET] [--authorized] [--max-steps MAX_STEPS]
                [--auth-header "Authorization: Bearer <token>"]
                [--juiceshop-auto-login] [--full-scan]
                [--max-actions MAX_ACTIONS] [--promote-finding FINDING_ID]
                [--report-only] [--assess-cvss]

Qwen3 local Juice Shop pentesting agent

options:
  -h, --help            show this help message and exit
  --target TARGET       Target URL: localhost Juice Shop needs no
                        confirmation; any other host (e.g. your own company's
                        site) requires --authorized or an interactive typed
                        confirmation, since every run is still locked to
                        exactly this one host.
  --authorized          Skip the interactive authorization prompt for a non-
                        local --target. Pass this only once you have confirmed
                        you own/are permitted to test that host.
  --max-steps MAX_STEPS
                        Maximum tool actions (default: 10)
  --auth-header "Authorization: Bearer <token>"
                        Send this header on every tool call, so authenticated
                        routes (anything behind a login) are reachable too.
                        Works for any target. Obtain the token yourself (e.g.
                        log in via the app's own API/browser); never guessed
                        or invented.
  --juiceshop-auto-login
                        Convenience for the default Juice Shop target only:
                        register a throwaway test account and log in
                        automatically, using that session for every tool call.
                        Ignored if --auth-header is also supplied.
  --full-scan           OPTIONAL alternative to the default reasoning loop: a
                        deterministic, non-interactive sweep that runs every
                        applicable tool against every discovered
                        endpoint/parameter with no model involved, for a
                        guaranteed-complete baseline (e.g. an
                        unattended/overnight run). The default mode (no flag)
                        keeps the model choosing and reacting step by step and
                        is recommended for normal use; use this when you
                        specifically want an exhaustive sweep without needing
                        to budget steps.
  --max-actions MAX_ACTIONS
                        Only with --full-scan: hard safety ceiling on total
                        actions (default: 500). Not a budget the scan tries to
                        use — a small app finishes well under it.
  --promote-finding FINDING_ID
                        Interactively promote a finding from agent-
                        results.json after manual reproduction.
  --report-only         Regenerate the three reports from the existing results
                        JSON without scanning.
  --assess-cvss         Interactively assign a real, type-level CVSS v3.1
                        vector to a finding type.
[exit 0]

$ ls <scratchpad>/pentest_memory
chroma.sqlite3
[exit 0]

-- git: no tracked file modified except .gitignore; no pentest file touched --

$ git diff --name-only
.gitignore
[exit 0]

$ git status --porcelain -- agent.py tools_registry.py reporting.py scoring.py memory.py export_memory.py api cvss_assessments.json requirements.txt Dockerfile .dockerignore install_tools.sh wordlists README.md DESIGN.md PRODUCT.md .gemini .impeccable | wc -l
       0
[exit 0]

$ git status --porcelain
 M .gitignore
?? .claude/
?? .python-version
?? CLAUDE.md
?? config/
?? docs/
?? pyproject.toml
?? rules/
?? scripts/
?? security_agent/
?? staging/
?? tests/
[exit 0]

$ git check-ignore -v .claude/settings.local.json .env data/soc.db staging/logs/nginx/access.log config/local.yaml .venv/bin/python
.gitignore:33:.claude/settings.local.json	.claude/settings.local.json
.gitignore:34:.env	.env
.gitignore:35:data/	data/soc.db
.gitignore:36:staging/logs/	staging/logs/nginx/access.log
.gitignore:37:config/local.yaml	config/local.yaml
.gitignore:9:.venv/	.venv/bin/python
[exit 0]
```

### Re-run of the three piped commands, unpiped (true exit codes)

```text
$ .venv/bin/pip install -e . > <scratchpad>/install.log 2>&1; echo "pip install -e . exit=$?"; tail -2 <scratchpad>/install.log
pip install -e . exit=0
      Successfully uninstalled ads-tek-security-agent-0.0.1
Successfully installed ads-tek-security-agent-0.0.1

$ .venv/bin/pytest -m unit -q > <scratchpad>/pytest.log 2>&1; echo "pytest -m unit exit=$?"; tail -2 <scratchpad>/pytest.log
pytest -m unit exit=0
........................                                                 [100%]
24 passed in 0.05s

$ PYTHONDONTWRITEBYTECODE=1 ANONYMIZED_TELEMETRY=False PENTEST_AGENT_MEMORY_DIR=<scratchpad>/pentest_memory PENTEST_AGENT_OUTPUT_DIR=<scratchpad>/pentest_output venv/bin/python agent.py --help > <scratchpad>/agent_help.log 2>&1; echo "agent.py --help exit=$?"; wc -l <scratchpad>/agent_help.log
agent.py --help exit=0
      52 <scratchpad>/agent_help.log

$ ls -la | grep -E 'agent_memory|output'
drwxr-xr-x@  6 boleka  staff      192 Dec  1 14:32 agent_memory
drwxr-xr-x@  9 boleka  staff      288 Nov 12 04:02 output
```

### After the commit

```text
$ .venv/bin/pytest -m unit -q
24 passed in 0.05s
$ .venv/bin/security-agent --version
security-agent 0.0.1
```

## Open questions / decisions for Boleka

1. **Gate-command deviation** (above). Recommendation: accept the env-override form as the
   standing way to run pentest checks before Combine. The literal form opens `agent_memory/`.
2. **Token counter "matched to qwen3"** (§7) names no package. The qwen3 tokenizer would come from
   a Hugging Face `tokenizer.json`, which is a download. Recommendation: decide in P2, where it's
   first used. `tokenizers==0.23.3` is already installed as a chromadb dependency.
3. **Commits.** BUILD-SPEC §2.11 and §27 say commit only when asked. KICKOFF-PROMPT keeps the
   "you may make local commits" line, which I followed (local only, explicit paths, no push). I did
   **not** commit your own untracked files: `CLAUDE.md`, `docs/plans/`, `.claude/settings.json`.
   They're yours to decide.
4. **Small choices made where the spec is silent** (tell me if you want them different):
   - core tests live in `security_agent/core/tests/unit/` (§6.1 only names the SOC test folders)
   - `config/local.yaml` added to `.gitignore` (§20 says it's gitignored; the §24 list omitted it)
   - unknown keys in `local.yaml` are rejected

## Honest limits (BUILD-SPEC §28)

- **It only sees what is logged.** No login logs means no answer to "did they get in?"
- **An attempt is not a success.** Reproduced on staging is not breached on production.
- **Staging isn't a client.** Juice Shop is one Node/Angular REST app; v1 proves the capability, not
  production accuracy.
- **Generated benign traffic is kinder than real users**, so FP rates are optimistic until real
  client traffic.
- **The 8B model may not be good enough at triage.** P2 decides.
- **Laptop limits.** If the Mac sleeps, nothing is ingested.
- **Prompt injection is reduced, not removed.**
- **Recommend-only.** People carry out every block, ban and fix.
- S0 itself only proves setup: no detection, triage or SOC behaviour exists yet.
