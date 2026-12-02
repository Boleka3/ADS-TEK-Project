# Letting Claude Code work while you're away (safe setup)

Checked against the Claude Code docs, 2026-12-01: Remote Control
(https://code.claude.com/docs/en/remote-control.md) and permissions
(https://code.claude.com/docs/en/permissions.md).

## Before you leave (2 minutes)

1. **Plug in the charger and keep the lid open.** A closed lid or a sleeping Mac pauses the work.
   Remote Control reconnects when the Mac wakes, but nothing happens while it sleeps.
2. **Start what the phase needs:** open Docker Desktop and Ollama (needed from P0 on).
3. **Start Claude Code in the project, kept awake, with Remote Control on:**
   ```bash
   cd ~/Documents/GitHub/ADS-TEK-Project
   caffeinate -i claude --remote-control "ADS-TEK Security Agent"
   ```
   `caffeinate -i` (built into macOS) stops the Mac idle-sleeping while Claude runs. Remote Control
   lets you follow and answer from the **Claude app on your iPhone**. It needs a Pro/Max plan and
   being signed in (`/login`).
4. **Paste the kickoff prompt** (or the next-phase prompt) and confirm it starts.
5. **Leave the terminal open.** Closing it stops the session.

## While you're out

- Open the **Claude app → Code** on your iPhone to see the session, read progress, and answer
  questions. You get push notifications when it needs you.
- Claude Code runs in **auto mode** by default: routine actions don't wait for you, and a safety
  classifier checks risky ones.
- `.claude/settings.json` in the repo adds **hard deny rules** that hold in every mode: no
  `git push`, no remote changes, no `rm -rf`, no history rewrites, no reading `.env`, and **no edits
  to the pentest files**. Remove those pentest rules only when you start the Combine phase.
- **Don't** use `--dangerously-skip-permissions` / `bypassPermissions`. The docs say it only makes
  sense in a disposable container.

## Good habits

- Give it **one phase per absence** ("do S0 and stop"). Each phase ends at a gate that needs your
  sign-off anyway.
- When you're back: read `docs/progress/PHASE-<id>-REPORT.md` and `STATUS.md`, check the real
  numbers, then sign off or ask for fixes.
