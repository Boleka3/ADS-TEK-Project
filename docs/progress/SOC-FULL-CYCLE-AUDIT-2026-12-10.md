# SOC full-cycle audit — 2026-12-10

A whole-pipeline check: does ingest → detect → case → triage → verdict → dashboard hang together
logically, what did I actually run this session, and what is missing. **Ran this session** and
**carried from STATUS** are kept separate on purpose — the second is someone's earlier claim, the
first is output from today.

---

## 0. Fixes applied + stack brought up (after the audit below)

**The stack is now running and the full cycle is proven live on a clean store.** Docker started,
lab recreated (`staging/reset.sh --logs`), the bloated store moved to `backups/reset-20261210T000721Z/`,
gateway + loop started, honeytokens seeded, and the SOC-safe 28-step attack sent (`staging/attack.sh`
— NOT the pentest agent, which opens `agent_memory/` and is off-limits). One loop pass then did the
whole cycle:

```
pass 2 · ingest: 66 new events · detect: 134 new alerts, 2 cases opened
       · triage: case 2: escalate; case 1: needs_human
```
- **case 2 is a honeytoken case → escalated** (raw judge `needs_human` → final `escalate` via the
  deterministic floor): the floor working LIVE, the thing that was stale on the old store.
- **`ci.sh --model-free`: green** — all stages pass on the fresh store (unit, B9, report-render,
  ledger, rules, §23 level-3, WAF serving, port 3000 not exposed). The earlier B9 + report-render
  failures were the contaminated store, now confirmed gone.
- Still running: gateway (:8002), loop (60s passes). **Dashboard not started** — it needs your UI
  password (command in the hand-off below).

Four bugs the audit found were fixed, tests-first. **Unit suite 1363 → 1372 passed.**

0. **Fresh-store loop startup failed every pass (found during bring-up).** `security-agent loop`
   ensured only the ledger + case schema, not the events/ingest_runs/retention tables the `ingest`
   command ensures — so on an empty store every pass failed `no such table: events` and never
   self-healed. `cli.py` now ensures the same four schemas `ingest` does. Proven by the live run
   above (this is why `reset-soc-clean.sh` on a truly fresh store would have stalled).

1. **Safety-language guard false positive (§5.0, the real CI failure).** `check_language` in
   `core/reporting/tiers.py` now has a negative lookahead so a safety word joined to a threat word by
   "or"/"vs" ("benign or malicious") no longer trips it; a bare assertion ("is benign.") still does.
   *Verified:* cases 18 and 21 engineer reports, refused before, now render (16,569 / 14,125 chars).
   New tests pin both the uncertainty phrasing (must pass) and a real safety claim (must still fail).
2. **One bad case aborted the whole triage batch (§5.3).** `loop.py` now isolates each case: one that
   raises is reported inline and the rest are still triaged; a whole batch failing still fails the
   stage (systemic). 2 new tests.
3. **Duplicate daily brief on restart + UTC/Cairo mismatch (§5.3).** `SocLoop` gained `brief_tz` so
   the once-a-day guard and the late-brief check use the brief's own zone (was UTC while `brief_due`
   is Cairo); the CLI now seeds `last_brief_date` from the last `ntfy_brief` ledger row so a restart
   after the brief hour does not re-send. 2 new tests + seed smoke-tested on the isolated store.

**Not fixed (need you / bigger):** triage quality / labelled set (§5.1), the store reset (§5.2), the
`GET /` recon rule and CSIC licence (§5.4/§5.6), the `parse_json_bodies` dead key (§5.5). The B9 CI
"failure" needs no fix — it is a false positive (§5.0).

---

## 1. Verdict

**The code is logically sound and the full cycle works on current code — I proved the one stage that
was only ever verified on a copy before. But nothing is running right now, and the live store is a
stale, bloated pre-reset snapshot, so "is it working?" answered against the live system today is
*no, because it is switched off*, not because the logic is wrong.**

Two different questions, two different answers:
- *Does the pipeline logic work?* — Essentially yes. 1363 unit + 15 component tests pass, and a real
  end-to-end triage escalated a honeytoken case correctly (§3). Model-free CI surfaced **one real bug**
  (the safety-language guard blocks the engineer report tier for "benign or malicious" phrasing, §5.0)
  and one false positive.
- *Is the live SOC working right now?* — No. Loop, gateway, dashboard and the WAF (Docker) are all
  down; the newest data is from **2026-12-06**.

---

## 2. Runtime state (ran this session)

| Component | State |
| --- | --- |
| `security-agent loop` | **down** |
| `security-agent gateway` (:8002) | **down** |
| `security-agent dashboard` (:8010) | **down** |
| WAF / Docker (:8088) | **down** (docker daemon not running) |
| Ollama (:11434) | up |
| Live store | **1,873,340 events · 161,586 alerts · 28 cases · 6,985 ledger** · last event `2026-12-06T13:25Z` |

The store is the known pre-reset bloat (a long run + a crawler redirect-loop CRS read as traversal).
Nothing has ingested, detected or triaged in ~4 days.

---

## 3. Tests + the real end-to-end run (ran this session, with output)

- `pytest -m unit` → **1363 passed**, 30 deselected.
- `pytest -m component` (real qwen3:8b) → **15 passed, 4 skipped** (the 4 skips are the live-Chroma
  recall tests; Chroma is down — recall degrades gracefully to "could not read memory", which is the
  designed behaviour).
- `security-agent verify-ledger` on the **live** store → **OK, 6,985 entries, chain intact**.
- `scripts/ci.sh --model-free` → **FAILED 2 of its stages this session** (not green, contrary to
  STATUS): unit, capability-boundary, ledger-hash, rule-compile, §23-level-3-structure, compose and
  log-perms stages all PASS, but **B9 masking FAIL** and **report-render FAIL**. Both read the live
  store. Diagnosed in §5.0: **B9 is a false positive** (no credential leaked; fuzzer URL-path noise),
  **report-render is a real guard bug** (the safety-language check refuses engineer reports that say
  "benign or malicious").

**The decisive run — the deterministic floor, on current code, with the real model, on an isolated
copy of `soc.db` (live store never touched, counts identical before/after):**

Re-triaged honeytoken **case 2**:
```
raw judge verdict : needs_human
final verdict      : escalate
cited              : 6 honeytoken events
rejection recorded : "deterministic floor (§11,§13): the model returned 'needs_human' on a
                      honeytoken touch … escalated mechanically, citing the honeytoken alerts."
```
This is the exact claim STATUS could only show "on a copy" on 2026-12-06. It is now re-proven on the
current tree. **So the pipeline is correct — the live store's `needs_human` honeytoken verdicts are
stale rows written *before* the fix (commit `af7b1e8`, 2026-12-06 11:21; all five honeytoken verdict
rows are dated 12-02/12-03/12-05, i.e. earlier) and were never re-triaged because the loop stopped.**

Live verdict reality, for contrast: **30 verdicts, 30 `needs_human`, 0 escalate, 0 dismiss.** AI
triage has filtered nothing on the live store — see §5.1.

---

## 4. Stage-by-stage logic check

| Stage | Logic | Notes |
| --- | --- | --- |
| Ingest | sound | idempotent `(source,offset,sha256)`; rotation-aware; masks before store (B9); rejects unparseable lines with a named reason |
| Detect | sound | L0 honeytoken / L1 Sigma+CRS / L2 correlations / L3 baselines; drains backlog in bounded batches under `catchup_seconds`, defers the whole-window L2/L3 pass to once at the end (good — avoids re-running 20s analysis per batch) |
| Cases | sound | group by source+destination, 30-min quiet-gap split; flood cap at 500 alerts/case |
| Triage | sound | Investigator→Challenger→Judge via ReAct tools; mechanical citation check; asymmetric rule; **deterministic floor in `_finish` so every exit path (incl. failed triage) is covered** — verified §3 |
| Verdict/ledger | sound | one serialized writer, hash chain, raw-vs-final verdict both stored |
| Memory | sound-but-degradable | recall + remember both fail-open (a memory error never loses a verdict) |
| Dashboard | sound | queue auto-refresh 10s, `/case/<id>`, `/feed`, `/ask`, `/report`; CSP `default-src 'none'`; attacker text escaped+labelled |

---

## 5. What is missing / weak (prioritised)

### 5.0 — The two model-free CI failures, diagnosed (ran this session)
`ci.sh --model-free` reported 2 failed stages. Both read the live store. One is noise, one is a real
bug.

- **B9 masking — FALSE POSITIVE, not a regression.** `check_b9.py` flags 184 rows "containing a
  password". On inspection: **zero** planted secrets appear in any request body or auth field
  (`request_body`/form/query all clean — masking is working). All 184 hits are the planted strings
  `admin123`/`_admin123` sitting in **URL paths** of scanner traffic (`/rest/admin/application-version/admin123/`,
  `/api/Challenges/admin123/`, `/socket.io/_admin123/`, …). A URL path is evidence and is not masked.
  `check_b9` can't tell "the subject's credential leaked" from "an attacker typed that string into a
  path", so the contaminated store's crawler/fuzzer noise trips it. *Expected to go green on a clean
  post-reset store.* Optional hardening: scope the check to credential-bearing columns/fields.

- **Report-render — REAL BUG in the safety-language guard.** 2 of 112 renders refused: **case 18 and
  case 21, engineer tier.** The guard caught `is benign` / `are benign`. But the actual sentences are:
  - case 18: *"…requires human review to determine if the activity **is benign** or malicious."*
  - case 21: *"…requires human judgment to determine if these **are benign** or malicious activities."*

  These are explicit statements of **uncertainty** — the correct, safe thing for the Judge to say —
  yet `check_language` matches the bare substring and **refuses the whole engineer report**. Net
  effect: the **deepest report tier cannot be produced for any case whose triage reasoning contains
  "benign or malicious"**, which is common and correct phrasing. *Fix:* make the guard not fire on
  `benign`/`safe`/`clean` when it is part of a "X or malicious" / "X vs malicious" uncertainty
  construction (disjunction/negation context), rather than on the bare word. This is a precision fix
  to the §18 safety-language check, with tests for both the uncertainty phrasing (must pass) and a
  real safety assertion (must still be refused).


### 5.1 — Triage quality: the headline gap (carried from STATUS, confirmed on live data)
Every one of the 30 live verdicts is `needs_human`. The AI triage, as a *filter*, does nothing today
— it escalates everything to a human except where the deterministic floor forces the call. The floor
only covers L0 honeytoken cases (5 of 28). The other 23 are the model saying "I don't know" every
time.
- **Root cause** (diagnosed, not guessed): prompt framing — given a honeytoken touch *and* a confirmed
  CRS SQLi hit, the Judge writes the escalate condition and still returns `needs_human`.
- **Blocker:** there is no labelled case set to measure or tune against, and tuning against the 1–2
  hand-made examples would overfit. Whether `attack.sh`'s answer file may serve as truth, or it waits
  for Combine, is **your** call (BUILD-SPEC §22/§7.1).

### 5.2 — The live store is unusable as-is
1.87M events / 161k mostly-noise alerts floods LLM triage and starves detection. `reset-soc-clean.sh`
exists to fix this (backup + one bounded attack run). **Needs you:** it must restart the dashboard
with your UI password, and the WAF needs Docker Desktop running first.

### 5.3 — Loop fragilities (found this session, real, minor)
- **Duplicate daily brief on restart.** `SocLoop.last_brief_date` starts `None` and is never seeded
  from the ledger, and the late-brief check uses the **UTC** hour (`now.hour > 9`) while the brief's
  zone is Africa/Cairo. Any loop restart after 09:00 UTC re-sends a "LATE" brief even if today's
  already fired. *Fix:* seed `last_brief_date` from the last `ntfy_brief` ledger row on startup; make
  the 09:00 check timezone-aware.
- **One bad case aborts the whole triage batch.** `triage_one` calls `triage_case` with no try/except
  and `run_once` builds the batch with a list comprehension — so a single case that raises fails the
  entire triage stage for that pass, and will do so again next pass (starvation) if it is first in
  `pending`. *Fix:* wrap per-case triage so one failure is recorded and the batch continues.

### 5.4 — Detection coverage gaps (carried from STATUS)
- **Bare `GET /` reconnaissance** is undetected and deliberately so — no honest single-request signal
  separates it from benign automation. Closing it needs either an L2 correlation that can credit a
  no-`request_id` alert, or accepting it as a documented limit. Your call (§22 P3).
- **Log formats:** only nginx/Apache-combined, the staging JSON, and configured one-JSON-per-line
  feeds are parsed. syslog/CEF/LEEF/logfmt/W3C/ALB/CSV are **not** (dropped on your instruction).

### 5.5 — Small dead/stale config
- `parse_json_bodies: true` on the coraza source in `config/default.yaml` is **read by nothing**
  (`CorazaAuditAdapter` has no such constructor arg). Either wire it or remove it — a config key that
  looks like a switch and changes nothing is a trap.

### 5.6 — Decided-by-you items still open (carried from STATUS)
CSIC dataset **licence** (commercial terms unknown); your one pentest scan at 32k; the Ask panel's 30
expected answers; the 99 CSIC rows + case 10 leaked into the live store (purge or keep — destructive,
so not done).

---

## 6. How to improve — recommended order

1. **Get it running again** (you): start Docker Desktop, then run `./scripts/reset-soc-clean.sh`, then
   restart the dashboard with your password. Everything below is invisible until this happens.
2. **Build a labelled case set** (the real unblock for §5.1). Without it, triage quality cannot be
   measured or improved and P2 cannot pass. Decide the truth source first.
3. **Fix the safety-language guard false positive (§5.0)** — real bug: it blocks the engineer report
   tier for any case whose triage says "benign or malicious". Small, self-contained, high value (the
   deepest report tier is how a human reviews a case).
4. **Fix the two loop fragilities (§5.3)** — small, self-contained, and they cause real misbehaviour
   (spurious phone pings; a stuck case freezing triage).
5. **Decide the `GET /` recon gap and the CSIC licence** — both are one-line rulings that unblock
   recorded items.
6. **Remove or wire `parse_json_bodies` (§5.5); optionally tighten `check_b9` to credential fields.**

---

## 7. Honest limits of this audit

- The **WAF-integration leg was not exercised** — Docker is down, so I could not run live traffic
  through Coraza → ingest. That leg is covered by `pytest -m staging` (when the lab is up) and by
  committed real-Coraza fixtures, neither of which is the same as a live run today.
- `ci.sh --model-free` finished and failed 2 stages; both are diagnosed in §5.0 (one false positive,
  one real guard bug). The other 7 stages passed.
- Everything in §5.6 and parts of §5.4 is **carried from STATUS**, re-read but not independently
  re-measured this session.
