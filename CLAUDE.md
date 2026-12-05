# CLAUDE.md — ADS-TEK Security Agent

You are building the **ADS-TEK Security Agent**: **one** agent with capability modules (pentest,
SOC, later SAST/DAST) sharing one core, one dashboard, one model, one memory and one ledger.

## Read first, every session
1. `docs/progress/STATUS.md`: where we are, what's next. Create it in S0 if it's missing.
2. `docs/plans/BUILD-SPEC.md`: **the** specification. It wins over everything except Boleka's
   latest instruction. Re-read the section for the task you're doing.
3. `docs/plans/reference/walkthrough-2026-12-01.md`: background and scenarios only.

## Current build order
S0 setup → SOC capability P0 → P1 → P2 → P3 → P4 (standalone) → SAST/DAST (**plan first**, no code
without Boleka's approved plan) → Combine C0–C5 (only when Boleka starts it).
**Work on one phase at a time.** A phase is done only when its gate is proven with real output in
`docs/progress/PHASE-<id>-REPORT.md` **and Boleka signs off**. Then stop and wait.

## Hard rules
- **Real, validated results; never theater; never fabricate.** No invented numbers, findings,
  progress or confidence percentages. Run it, inspect the real output, then report, misses included.
- **Build for scale.** Clean module boundaries; generic `security_agent/core/`; config-driven. Mark
  any shortcut `# TEMPORARY:` with the scalable version, and list it in STATUS.md.
- **Don't touch the pentest code** (repo-root `agent.py`, `tools_registry.py`, `reporting.py`,
  `scoring.py`, `memory.py`, `export_memory.py`, `api/`, `cvss_assessments.json`, `requirements.txt`,
  `Dockerfile`, `.dockerignore`, `install_tools.sh`, `wordlists/`, `README.md`, `DESIGN.md`,
  `PRODUCT.md`, and the untracked `XSStrike/`, `Commix/`, `output/`, `agent_memory/`, `memory_*`,
  `venv/`) until Boleka starts the Combine phase. Reading is fine. **Never open or point anything at
  `agent_memory/`.**
- **Git:** never `git push`; never add or change a remote. Commit locally **only when Boleka asks**
  (or when the session's kickoff prompt explicitly allows commits).
- **Scope:** attack traffic and verification only against the local staging lab
  (`127.0.0.1:8088` / internal Docker network). Never against confira.adstek.co or any external host.
  Non-destructive by default. Recommend-only: the agent never blocks, bans or fixes anything itself.
- **Local-first:** nothing leaves the Mac, except counts-only/pointer-only ntfy messages. No cloud
  APIs, no telemetry. Free/open-source dependencies only.
- **Secrets** only from environment variables (`NTFY_TOPIC`, …). Never commit `.env` or
  `.claude/settings.local.json`.
- **Ports (127.0.0.1 only):** Ollama 11434 · pentest dashboard 8000 (until Combine) · Security Agent
  dashboard 8010 · Chroma 8001 · model gateway 8002 · ZAP 8080 (the pentest code's; don't reuse) ·
  staging WAF 8088.
- **Environment:** Python 3.12.13 in **`.venv/`** (the Security Agent's own env; leave the pentest
  `venv/` alone). Model `qwen3:8b`, 32,768 context, temperature 0, `think: false`.

## How to work
- Before coding a task, state which BUILD-SPEC section and phase task it implements.
- Tests first where practical. Markers: `unit`, `component`, `staging`, `integration`, `system`.
  `pytest -m unit` must stay green. The model and the pentest code are reached only through the
  model gateway and the `tasks` contract (fakes in tests).
- Everything the agent does is written to the ledger. Empty search results are their own kind,
  never "benign".
- Verify before claiming done: run the tests and commands, and paste the real output into the
  phase report.
- Update `docs/progress/STATUS.md` at the end of every session: done, next, blockers, `# TEMPORARY:`
  items, items from BUILD-SPEC §26 verified or failed.

## Stop and ask Boleka when
- the spec is ambiguous or conflicts with itself or the code
- a dependency isn't listed in the spec
- a pentest file would change
- data would leave the Mac
- something is destructive or irreversible
- a dataset licence is unclear
- a pass bar can't be met (report it; never redefine it)
- a §26 verification fails

Ask one clear question with your recommended answer.
