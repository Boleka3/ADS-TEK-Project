# Kickoff prompt for Claude Code

Paste everything between the lines into Claude Code, started in
`~/Documents/GitHub/ADS-TEK-Project`.

---

You're the lead engineer building the **ADS-TEK Security Agent** in this repository.

**Read these fully before doing anything:**
1. `CLAUDE.md` (rules for every session)
2. `docs/plans/BUILD-SPEC.md` (the complete specification: decisions, architecture, layout,
   staging, data model, detection, triage prompts, memory, gateway, dashboard, notifications,
   Ask panel, task contract, config, datasets, pass bars, testing strategy, phases with gates,
   acceptance scenarios, things to verify, honest limits)
3. `docs/progress/STATUS.md` if it exists

**What exists today:** a working pentest capability as flat files at the repo root. You must **not**
modify it (or `agent_memory/`, `output/`, `XSStrike/`, `Commix/`, `venv/`) until I start the Combine
phase. Read it to understand the conventions.

**What to do in this session:**
1. Summarize back to me, in at most 15 bullets: the build order, the phase you're starting, its tasks
   and its gate, and anything in the spec you find ambiguous or contradictory. If something blocks
   you, ask me first (one question at a time, with your recommendation).
2. Then execute **phase S0 — Setup** exactly as in BUILD-SPEC §24. Use **`.venv/`** (Python 3.12.13),
   never the pentest `venv/`.
3. Prove the S0 gate with real command output, write `docs/progress/PHASE-S0-REPORT.md`, update
   `docs/progress/STATUS.md`, and **stop** for my sign-off. Don't start P0 until I say so.

**Working rules for this session:**
- One phase at a time; tests first where practical; `pytest -m unit` stays green.
- Never fabricate results. If a command fails, show the real error and what you'll try next.
- Never `git push` or touch remotes. *(Delete the next line if you want no commits.)*
- You may make **local** commits after each completed task, with clear messages. Never push.
- Anything not covered by the spec, anything destructive, or anything that would change pentest
  files: stop and ask.

---

## Prompts for the next phases (after I sign off the previous gate)

- **P0:** "S0 is signed off. Read BUILD-SPEC §7–§10, §20, §21, §24 (P0) and §26. Before P0 needs
  Docker/Ollama changes, list the exact commands I must run myself on the Mac (Ollama `launchctl`
  settings, `ollama pull qwen3:8b`, `PENTEST_AGENT_MODEL`) and wait for my confirmation. Then build P0,
  verify every §26 item it depends on, prove the P0 gate with real output, write
  PHASE-P0-REPORT.md, and stop."
- **P1 / P2 / P3 / P4:** "<previous phase> is signed off. Do phase <Pn> exactly as in BUILD-SPEC §24
  (read the sections it references first). Prove the gate with real numbers against §22, misses
  included, write PHASE-<Pn>-REPORT.md, update STATUS.md, and stop."
- **SAST/DAST:** don't ask Claude Code to build it until its plan is approved in a planning session.
- **Combine:** "Start Combine C0 per BUILD-SPEC §24. Back up first, follow C0→C5 one step at a time,
  run the pentest end to end after each step, and stop after each step for my sign-off."
