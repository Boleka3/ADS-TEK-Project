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
and wait for his confirmation. State of each, checked read-only on 2026-12-01:

| §24 P0 prerequisite | State |
| --- | --- |
| Docker Desktop running | ✅ **already satisfied** — Docker 29.9.2, Docker Compose v5.6.1, aarch64 |
| `ollama pull qwen3:8b` | ✅ **already done** — `qwen3:8b` and `qwen3:latest` both show ID `500a1f067a9f` |
| `launchctl setenv OLLAMA_NUM_PARALLEL 1` | ✅ effectively satisfied — the running server reports `OLLAMA_NUM_PARALLEL:1`. Setting it explicitly would make it durable |
| `launchctl setenv OLLAMA_CONTEXT_LENGTH 32768` + restart | ❌ **still to do.** The running server reports `OLLAMA_CONTEXT_LENGTH:0` (unset, so the built-in default applies — consistent with the 4096 measured in planning). **§7's method needs correcting first:** see the conflict below |
| `PENTEST_AGENT_MODEL=qwen3:8b` | ✅ satisfied by default — `agent.py:51` already defaults to `qwen3:8b`, and that tag now exists. Setting it explicitly is belt and braces |
| **Boleka re-runs one pentest scan afterwards** (non-sabotage rule) | ❌ still to do, after the context change |

### Conflict: §7 says "restart the Ollama app", but there is no Ollama app

Ollama is installed via **Homebrew** and runs as a user LaunchAgent
(`~/Library/LaunchAgents/sh.brew.ollama.plist`, `brew services`, PID 1135,
`/opt/homebrew/opt/ollama/bin/ollama serve`). `/Applications/Ollama.app` does not exist, so the
spec's "restart the Ollama app" has nothing to restart.

That LaunchAgent plist is **byte-identical to the one in the keg** (`/opt/homebrew/opt/ollama/`),
so the Homebrew formula generated it, not Boleka. Hand-editing it is therefore liable to be undone
on a `brew upgrade` or `brew services restart`.

**Needs Boleka's decision before P0.** Whichever route is chosen, the proof is `ollama ps` showing
context 32768 after a service restart **and** again after a re-login, because the durability of
`launchctl setenv` across logout and reboot is untested here. The §7 `start.sh` Ollama check is what
would catch a silent revert later.

### New finding: the Homebrew formula sets two model-call settings

The running server reports `OLLAMA_FLASH_ATTENTION:true` and `OLLAMA_KV_CACHE_TYPE:q8_0` (a
quantized KV cache), both from the brew-generated plist. Consequences:

- §26's "~9 GB expected at 32k" estimate **predates** knowing about `q8_0`. The real figure gets
  measured in P0; no estimate is claimed here.
- These are **today's pentest behaviour**, so rule 13 (non-sabotage) says leave them alone. No change
  is proposed.
- **Proposed §15 addition, for Boleka to decide:** record flash attention and the KV cache type
  alongside model name, digest, temperature, seed and `num_ctx` in the ledger for every model call,
  since they are part of the environment that produced the output.

### Then (code, no approval needed beyond sign-off)

Staging compose (Juice Shop internal only, coraza-crs nginx DetectionOnly, audit parts ABCFHKZ, WAF
on 127.0.0.1:8088), shared request ID across both logs, Locust generator + answer file, `reset.sh`,
`start.sh` health checks, event schema, the two adapters, SQLite store (WAL, unique
`(source, offset, sha256)`), rotation-aware tailing, masking (hash before mask), retention, dataset
loaders, heartbeat + canary, the hash-chained ledger with `verify_ledger`, and request-join metrics.

### Downloads P0 needs, each requiring Boleka's explicit OK

| What | Source | Note |
| --- | --- | --- |
| `ghcr.io/coreruleset/coraza-crs` (nginx variant, pinned tag) | ghcr.io | **Not pulled.** Tag to be chosen |
| Juice Shop at a **pinned** tag | Docker Hub | The local image is `:latest` = **v20.1.1**, digest `sha256:e68144772ebaaca0ec117b38d44903af92416793230288ef7c5437fc4f26850a`, linux/arm64, MIT. Recommend pinning to that digest, which needs no new download |
| Locust base image + package | Docker Hub / PyPI | Inside the staging container only, never in `.venv` |
| CSIC 2010 | a mirror, to be found | §21 says the original site is unreliable. I will quote the mirror's own stated terms and ask before downloading |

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
| `ollama pull qwen3:8b` reuses the existing `qwen3:latest` files; `ollama ps` shows one model | **Half verified** (2026-12-01): `ollama list` shows both tags at ID `500a1f067a9f`, so the files are shared. "One loaded model" is **not** verified: `ollama ps` is currently empty, nothing loaded |
| Memory at 32k stays 100% GPU with the staging stack + Chroma running | Not started (P0). Note the estimate predates `OLLAMA_KV_CACHE_TYPE=q8_0`, found 2026-12-01 |
| **New, found 2026-12-01:** that the context setting survives a `brew services restart` **and** a re-login (Ollama is a Homebrew LaunchAgent, not the app; `launchctl setenv` durability untested) | Open, P0, needs Boleka |
| Exact sqlmap flags for non-destructive verification | Not started (Combine) |
| Whether the pentest results JSON can score purple team by step | Not started (P3) |
| **New, found in S0:** whether the Chroma **server** (`chroma run`, P2) phones home. In chromadb 1.5.9 the Python client's posthog `capture()` is a no-op (`pass`); the `chroma run` server is unchecked | Open, P2 |

## Ports in use so far

S0 started no service. Checked 2026-12-01: the only listener among the §7 ports is **Ollama on
127.0.0.1:11434**. 8000, 8001, 8002, 8010, 8080, 8088 and 3000 are all free, so there is no port
conflict ahead. The §7 map stands.

## Machine facts (checked 2026-12-01)

Apple M4 Pro, 24 GB unified memory, 182 GB free disk. One stopped container, `funny_mclaren` from a
`bkimminich/juice-shop` run two weeks ago, exists and is untouched.
