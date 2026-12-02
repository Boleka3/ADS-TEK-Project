# SAST/DAST capability — plan

**Status: DRAFT FOR BOLEKA'S APPROVAL. No code exists and none will be written against this until
you approve it.** `security_agent/capabilities/sast_dast/` holds only `.gitkeep`, and
`test_capability_boundaries.py` fails if that changes — so this plan cannot quietly become code.

**Date:** 2026-12-02 · **Spec:** BUILD-SPEC §24 (SAST/DAST), §2.12, §5, §6.1, §112

---

## 0. The decisions I need from you

Everything else here follows from these five. I have given a recommendation for each.

| # | Decision | My recommendation |
|---|---|---|
| 1 | **Scope**: our own code only, or client code too? | **Our own code first.** Scanning a client's repository is a different engagement, with different consent and a different data-handling story. |
| 2 | **Where DAST ends and the pentest capability begins** | **SAST/DAST never attacks.** It reasons about *findings*; the pentest capability is the only thing that sends an exploit. §1 below. |
| 3 | **Languages to support at v1** | **Python and JavaScript/TypeScript** — what ADS-TEK and Juice Shop are written in. |
| 4 | **Whether a finding may be promoted to Tier 2 without being reproduced** | **No.** A SAST finding is a `lead` until the pentest capability reproduces it, exactly as §14's doors require. |
| 5 | **Whether SAST runs in CI** | **Yes, but model-free** — the same I7 split as `scripts/ci.sh`. |

If you disagree with #2 in particular, most of §3 changes, so it is worth settling first.

---

## 1. Scope, and the boundary with the pentest capability

This is the question §24 names explicitly, and getting it wrong would duplicate the pentest
capability or quietly give a scanner permission to attack.

**The line I propose:** *SAST/DAST finds and reasons; the pentest capability proves.*

| | SAST/DAST | pentest capability |
|---|---|---|
| Reads source code | **yes** | no |
| Crawls a running app | **yes** (unauthenticated, read-only, GET/HEAD) | yes |
| Sends an exploit payload | **no** | **yes** |
| Decides a finding is real | **no** — it proposes | yes, by reproducing it |
| Runs ZAP active scan / sqlmap | **no** | **yes** |

So "DAST" here means the **passive** half: crawl, observe, fingerprint, check headers and
configuration, and diff what is reachable against what the code says should be. The moment a check
needs a payload, it becomes a §19 task for the pentest capability — which already owns ZAP and
sqlmap, already has the non-destructive flags, and already requires a human approval.

**Why not give SAST/DAST its own active scanner:** two things in one agent that both send attack
traffic is two things that can both get it wrong, and §19's "only a human approval creates a task"
would have to be re-implemented in a second place. One attack path, one approval gate.

**What this costs:** SAST/DAST alone will produce findings it cannot confirm. That is the intended
shape — the SOC has the same property, and §19 is the bridge.

## 2. Tools, with licences checked before anything is chosen

Following `docs/LICENCES.md`'s lesson: a tool's licence gets read before it is picked, not after.

| Purpose | Candidate | Licence to verify | Note |
|---|---|---|---|
| Python AST / taint | **Bandit** | Apache-2.0 | mature, noisy; good for a baseline |
| Multi-language patterns | **Semgrep** | **LGPL-2.1 (CLI), but the rules registry has its own terms** | the registry terms are the risk, not the engine — must be read |
| Dependency CVEs (Python) | **pip-audit** | Apache-2.0 | uses the PyPA advisory DB |
| Dependency CVEs (JS) | `npm audit` | — | built in, no new dependency |
| Secret scanning | **detect-secrets** | Apache-2.0 | we already have masking patterns to reuse |
| Passive DAST | **our own crawler** | ours | see §3; a crawler is small, and a general-purpose one brings a lot we would not use |
| Header/config checks | ours | ours | small, and we already parse HTTP |

**Local-first (CLAUDE.md).** `pip-audit` and `npm audit` fetch an advisory database, which is a
network call. Options: accept it as a dependency fetch, mirror the database locally, or skip CVE
checks at v1. **My recommendation: mirror the advisory data locally and refresh it deliberately**,
so a scan result is reproducible and a scan never silently depends on being online.

**Semgrep is the one to be careful about.** The engine's licence is not the issue; the *rules
registry* has its own terms, and pulling community rules at scan time is both a network call and a
licensing question. If Semgrep is used, use it with **our own rules only**, kept in
`rules/sast/` beside `rules/sigma/`, with the same must-match / must-not-match discipline.

## 3. Architecture

Mirrors the SOC, because the SOC's shape earned it — and because §5 says capabilities share one
core.

```text
capabilities/sast_dast/
├── ingest/          source tree + a reachability crawl become findings
├── analysis/        L1 patterns, L2 correlation, L3 baselines  (mirrors soc/detection/)
├── triage/          Investigator → Challenger → Judge, same harness
└── reporting/       the three tiers, same as the SOC's
```

**What is reused rather than rebuilt** (§5: one core):

- `core/store.py`, `core/ledger/` — findings and every action go to the same ledger.
- `core/model/gateway.py` — the same priority queue. SAST triage is **priority 3 (TRIAGE)**;
  a finding is never more urgent than a live honeytoken touch.
- `core/harness/` — the same ReAct loop, numbered tool menu, E-labels and mechanical check.
- `core/memory/` — the same Tier 1 / Tier 2 and the same four doors.
- `core/orchestrator/tasks.py` — the same §19 contract, with a new task type.

**Levels 1–3, like the SOC** (§24 asks for this explicitly):

- **L1 — patterns.** A rule matches code or a response. Deterministic, versioned, stamped on every
  finding, with must-match / must-not-match tests. Same as L1 in the SOC, and the same rule:
  a pattern we have no field for is **not mapped** rather than approximated.
- **L2 — correlation.** The findings a single file or endpoint cannot show: a tainted parameter
  reaching a sink across two functions; an endpoint in the code with no authentication check *and*
  reachable in the crawl; a dependency CVE in a package that is actually imported.
- **L3 — baselines.** Per repository, learned from **its own history**: a file that has always had
  twelve Bandit warnings is not news; the thirteenth is. The SOC's lesson applies directly — a
  baseline learned from whatever is present teaches the system that the current state is normal, so
  the baseline is learned from a **known-good commit** you nominate, not from `HEAD`.

**New task type for §19:** `verify_sast_finding`, same shape, same ceilings, same
`non_destructive`, same target allow-list. Seeds stay template references (B10). The three new
outcomes are the existing four — `reproduced`, `not_reproduced`, `blocked`, `error` — and
`not_reproduced` still never dismisses a finding.

## 4. The three things I expect to get wrong, and the plan for them

Written now because the SOC build taught me what the expensive mistakes look like.

1. **False positives will be the whole problem.** A SAST tool on a real codebase produces hundreds
   of findings and almost all are noise. The SOC's answer — measure first, fix the test data before
   the thresholds — applies, but the P1 numbers will look nothing like 0 per 10,000. **Proposal:**
   the v1 bar is not a recall bar. It is *"every finding links to a real line of code, and the
   false-positive rate is reported per rule"*, with a rule whose rate is above a threshold you set
   being **disabled with its number recorded**, not silently tuned.
2. **"The scanner found nothing" will be read as "the code is safe".** Exactly the hunt-report
   failure. **Proposal:** every report carries what was **not** scanned — languages without a
   parser, files skipped, dependencies without advisory data — as a first-class section, and a
   scan that could not run is `unavailable`, never an empty result.
3. **A SAST finding is not a vulnerability.** It is a lead. **Proposal:** the vocabulary is the
   SOC's: `observed → lead → corroborated → verified`, and only the pentest capability's
   `reproduced` outcome reaches `verified`.

## 5. Phases, mirroring the SOC's

| Phase | Content | Gate |
|---|---|---|
| **D0** | layout, config, the `sast_dast` store tables, boundary tests | `pytest -m unit` green; `capabilities/pentest/` and the SOC untouched |
| **D1** | L1 patterns + our own rules with both kinds of test; the passive crawler | every rule compiles and is tested; a planted vulnerability in a fixture repo is found; a clean fixture produces **zero** findings |
| **D2** | L2 correlation, L3 baselines, triage through the shared harness | per-rule false-positive rates published; every finding cites a real file and line; 0 flips on the injection set |
| **D3** | §19 tasks for verification, the three report tiers | all four outcomes tested with the fake responder; `not_reproduced` leaves the finding a lead |
| **D4** | hardening, CI, licence notes for whatever was chosen | `ci.sh` green including the SAST stages |

**A fixture repository with planted vulnerabilities** is needed before D1 — one we write, so we
know the ground truth and are not guessing at someone else's labels. That is the same lesson as
CSIC: a set whose labels we cannot verify cannot measure anything.

## 6. What this plan does not cover

- **Client code.** Decision #1. Scanning someone else's repository needs its own consent,
  data-handling and retention story.
- **Compiled languages.** No Go, Java, C# or C at v1. A parser per language is the cost, and
  nothing we run is written in them.
- **IaC and container scanning.** Worth having, out of scope for v1.
- **Fixing anything.** The agent proposes patches at most, and recommend-only is unchanged: nothing
  is applied, nothing is committed, nothing is merged.
- **Combine.** This plan ends where §24's Combine phase begins, and Combine only starts when you
  start it.
