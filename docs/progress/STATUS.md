# STATUS — ADS-TEK Security Agent

**Updated:** 2026-12-01 · **Phase:** S0 complete, **waiting for Boleka's sign-off** · **Next:** P0 (not started)

## Where we are

S0 Setup is built and its gate passes with real output: see
[PHASE-S0-REPORT.md](PHASE-S0-REPORT.md). Nothing from P0 onward has been started. No pentest file
was modified.

The build order is S0 → **P0** → P1 → P2 → P3 → P4 → SAST/DAST (plan first) → Combine C0–C5.

## Done (S0)

- §6.1 layout: `security_agent/{core,capabilities,ui}`, `staging/`, `rules/{sigma,tests}`, `config/`,
  `scripts/`, `tests/{integration,system}`, `docs/progress/`.
  `capabilities/pentest/` and `capabilities/sast_dast/` hold only `.gitkeep`.
- `pyproject.toml`: packages only `security_agent*`; console script `security-agent`; version and
  dependencies single-sourced. `.python-version` = 3.12.13.
- `.venv/` with Python 3.12.13 and `security_agent/requirements.txt` pinned (§7). Shared libraries
  match the pentest `venv/` exactly; `pip check` is clean.
- `.gitignore`: 7 lines appended, none removed.
- `config/default.yaml` (§20 verbatim) + layered loader `security_agent/core/config.py`
  (unknown `local.yaml` keys rejected; paths resolve against the repo root; secrets only from env).
- CLI with one real command, `security-agent config`.
- pytest: five markers registered, `--strict-markers`, `testpaths` limited to our trees.
  **`pytest -m unit`: 24 passed.**
- `security_agent/README.md` (§6.1): what the package is, plus the real install, run and test commands.
- `docs/progress/` with this file and the S0 report.

**Committed locally** as `ce5baea` on `main` (plus a follow-up commit for the report fixes).
Nothing was pushed, so your next push carries them.

## Next (P0 — Foundations, BUILD-SPEC §24)

P0 starts with commands **Boleka must run on the Mac himself**, and the kickoff says to list them
and wait for his confirmation:

- Docker Desktop running
- `ollama pull qwen3:8b`
- `launchctl setenv OLLAMA_CONTEXT_LENGTH 32768`, `launchctl setenv OLLAMA_NUM_PARALLEL 1`,
  then restart the Ollama app
- `PENTEST_AGENT_MODEL=qwen3:8b` in the environment
- **Boleka re-runs one pentest scan afterwards** to confirm it still works at 32k (non-sabotage rule)

Then: staging compose (Juice Shop internal only, coraza-crs nginx DetectionOnly, audit parts
ABCFHKZ, WAF on 127.0.0.1:8088), shared request ID across both logs, Locust generator + answer file,
`reset.sh`, `start.sh` health checks, event schema, the two adapters, SQLite store (WAL, unique
`(source, offset, sha256)`), rotation-aware tailing, masking (hash before mask), retention, dataset
loaders, heartbeat + canary, the hash-chained ledger with `verify_ledger`, and request-join metrics.

## Blockers

None. S0 needs only sign-off.

## `# TEMPORARY:` items

None. No shortcut was taken in S0, and no `# TEMPORARY:` marker exists in the code.

## Decisions awaiting Boleka (details in the S0 report)

1. **S0 gate deviation:** `python agent.py --help` was run with `PENTEST_AGENT_MEMORY_DIR` and
   `PENTEST_AGENT_OUTPUT_DIR` redirected to a scratch folder, because `memory.py` opens
   `agent_memory/` at import time and CLAUDE.md forbids that. No code changed.
   Recommendation: make this the standing form before Combine.
2. **Token counter "matched to qwen3"** (§7): no package named; needs a Hugging Face tokenizer
   download. Recommendation: decide in P2.
3. **Commits:** made locally per the kickoff line, explicit paths, never pushed. Your own untracked
   files (`CLAUDE.md`, `docs/plans/`, `.claude/settings.json`) were left for you.
4. Spec-silent choices: core tests in `security_agent/core/tests/unit/`; `config/local.yaml` added
   to `.gitignore`; unknown `local.yaml` keys rejected.

## §26 verification items

| Item | State |
| --- | --- |
| coraza-crs env var names and listen port for the pinned tag | Not started (P0) |
| One shared request ID across the nginx access line and the Coraza audit entry | Not started (P0) |
| Where matched rule IDs live in Coraza's JSON audit entry | Not started (P0) |
| SigmaHQ web-rule field names for the processing pipeline | Not started (P1) |
| A working CSIC 2010 mirror and its file layout | Not started (P0) |
| `ollama pull qwen3:8b` reuses the existing `qwen3:latest` files; `ollama ps` shows one model | Not started (P0, needs Boleka) |
| Memory at 32k stays 100% GPU with the staging stack + Chroma running | Not started (P0) |
| Exact sqlmap flags for non-destructive verification | Not started (Combine) |
| Whether the pentest results JSON can score purple team by step | Not started (P3) |
| **New, found in S0:** whether the Chroma **server** (`chroma run`, P2) phones home. In chromadb 1.5.9 the Python client's posthog `capture()` is a no-op (`pass`); the `chroma run` server is unchecked | Open, P2 |

## Ports in use so far

Nothing is listening yet: S0 started no service. The §7 map stands (Ollama 11434 · pentest dashboard
8000 · Security Agent dashboard 8010 · Chroma 8001 · gateway 8002 · ZAP 8080 · staging WAF 8088).
