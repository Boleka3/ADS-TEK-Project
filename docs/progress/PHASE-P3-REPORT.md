# Phase P3 — Hunting, response, purple team — report

**Date:** 2026-12-02 · **Spec:** BUILD-SPEC §19, §22, §24 (P3) · **Tests:** 692 unit, green

> **Verdict: P3 is NOT passed, and one clause is blocked on you by design.** Everything that does
> not require running the pentest code is built and tested: the task contract with all four
> outcomes, six IR playbooks, six hunts, the ATT&CK map, the three report tiers with timelines,
> scoping and a postmortem, and the scoring mechanism with §24's decision made. The gate —
> *"≥ 80% of attack steps detected, by request ID"* — needs a purple-team run, and that needs the
> pentest code, which imports a store CLAUDE.md says never to point anything at. That one is
> yours.

---

## 1. The gate

§24's P3 gate: *"≥ 80% of attack steps detected (by request ID), every other step listed as a known
gap; new rules scored on a held-out run; the task contract passes with all four fake outcomes."*

| Clause | Result |
|---|---|
| Task contract passes with all four fake outcomes | ✅ all four tested, plus every refusal — §2 |
| ≥ 80% of attack steps detected, by request ID | ⚠️ **the mechanism is built and tested; no purple-team run has happened** — §3 |
| Every other step listed as a known gap | ✅ `gaps_from_misses`, and every miss is named in the report |
| New rules scored on a held-out run | ❌ needs two runs; the first has not happened |

## 2. The task contract (§19)

`core/orchestrator/tasks.py`, with `FakePentestResponder`. §19's first sentence shapes the module:
*"Only a human approval creates a task."* The SOC proposes; `approve()` is the only thing that
creates a task and it requires the approver's name. A proposed task cannot be dispatched.

Tasks travel through the `tasks` table and **never through memory**, with a test asserting the
queue does not even create the memory tables. Memory holds what is *known*; a task is an
*instruction*, and an instruction arriving through a store the model writes to would be an
instruction the model could forge.

What is refused rather than trusted:

- **A target off the declared staging list, by exact name.** Tested against `confira.adstek.co`,
  `production-juice-shop`, a different letter case, and `staging-juice-shop.evil.com` — that last
  one is why it is exact-match and not a suffix check.
- **A seed that is not one of the pentest capability's own templates** (B10). Tested against
  `' OR 1=1--`, a script tag, a `UNION SELECT` and a traversal string. Handing a scanner a payload
  lifted out of a log is how an injection in a log field becomes an executed command.
- `non_destructive: false`, and limits above a ceiling.

All four outcomes are tested, and the two that matter most are the ones that must **not** close
anything: `not_reproduced` leaves the case a Lead at lower priority and is never auto-dismissed
(failing to reproduce something is not evidence it is not there — the same asymmetry as §13), and
`blocked` is explicitly *"NOT a 'no'"*. When the two paths disagree the stronger result sets the
case and **both stay on it**.

The fake responder validates the request it is handed, because a fake more permissive than the real
thing tests nothing: it refuses an off-list target too, so that check is never the responder's
alone.

## 3. Scoring by request ID — §24's decision, made

§24 P3 asked for a **decision**: *"decide between a small recording proxy and a stripped step
header; fallback endpoint + time window (B8)"*.

**The decision is a recording proxy.** Not a step header, on three counts:

1. It needs a change to the pentest code, which is untouchable until Combine. The one P3 task that
   depends on editing it would be the one task that cannot be done.
2. The header travels **in the request**, so it lands in the SOC's own logs. §8 is explicit that
   the benign generator's label goes in the *response* precisely so the SOC never ingests it — a
   step header would hand the SOC the answer key it is being tested against. "Stripped" is meant to
   solve that, but then the strip becomes a thing that can fail silently, and a scoring run whose
   labels leaked is worse than no scoring run.
3. The tools are separate processes with their own HTTP clients. Any one that ignored a custom
   header would produce unlabelled steps that score as misses.

A proxy needs no change to the pentest code, the label never enters the SOC's logs, and a tool that
ignores everything still goes through it, because the proxy is its target.

**B8's fallback is kept, and it records a confidence**, because a fallback match is a reasoned
guess and must never read as an exact one. Measured on real data, this is the number that justifies
the decision:

```text
  step  4 sqli   fallback  conf=0.05  matched on endpoint + time window:
                                      20 candidate(s) in ±20s
```

**Confidence 0.05.** Twenty requests hit the same endpoint inside the window — which is exactly
what a scanner produces. The fallback is near-useless on the traffic it would most often be needed
for, and that is the strongest argument for the proxy.

**An unlabelled step is excluded, not counted as a miss.** The same distinction `measure_p1.py`
needed: counting a labelling failure as a detection failure understates the rate for a reason that
has nothing to do with detection.

§19's two separations hold: an alert on generator traffic is a **false positive**, counted apart
from the detection rate, and **WAF blocks are reported separately from SOC detections** — a WAF
block is not a SOC detection, and conflating them would flatter the SOC.

**A miss becomes a named gap, not a draft rule.** `gaps_from_misses` names the technique and the
endpoint and says *"write a rule for the TECHNIQUE, not for this payload, with a must-match and a
must-not-match case; then score it on the NEXT run"*. Writing a rule that matches the payload that
beat you is how a rule set comes to score 100% on the run it was written from and nothing else.

## 4. Playbooks, hunts and the ATT&CK map

Six IR playbooks (§24 names five; the sixth exists because a test found a gap — below) and six
hunts, as data rather than code, with two properties checked rather than trusted:

- **Recommend-only reaches the playbooks.** Every step declares who does it, and
  `check_recommend_only()` asserts across the whole library that no step has the *agent* block,
  ban, delete, reset, rotate, quarantine or shut down anything.
- **A hunt that finds nothing found nothing.** Every hunt carries `empty_means` in its own words,
  and a test forbids "clean", "no threats", "nothing malicious", "all clear" and "secure" in it.

Three things the tests caught in my own work:

1. **`rules_that_never_fire` could not answer its own question.** A `GROUP BY` on `alerts` only
   ever returns rules that *did* fire. The never-fired set is a difference against the loaded rule
   files, so the hunt now takes the rules directory and **refuses** rather than reporting an empty
   difference when it has none.
2. **A missing table was indistinguishable from an empty result.** "The baselines table does not
   exist" and "every baseline is fine" look identical in a row count, and only one is good news.
   `HuntResult` separates `unavailable` from `found_nothing` and says *"COULD NOT RUN … This is not
   a result."*
3. **The coverage test found that our command-injection rule tags T1059 with no playbook behind
   it** — an alert arriving with nobody knowing what to do with it. Hence the sixth playbook, which
   also records something specific to this lab: Juice Shop has no egress, so a `curl`/`wget`
   payload cannot have succeeded here, but on a client it could.

Run against the real database, `endpoints_nobody_benign_visits` found
`/api/v1/internal/db-backup` and `/admin` — the honeytoken endpoint and a scanner's guess.

## 5. Timelines, scoping, three report tiers, postmortem

The tiers follow the pentest capability's existing convention, **read off `reporting.py` rather
than invented** (engineer / summary / remediation, with *fix now / fix next / fix later*), so the
two merge at Combine instead of colliding.

Two rules the renderer enforces:

- **A report must say what it does not cover.** `render()` refuses without it.
- **A report may not claim safety from an absence.** The rendered text is scanned for "is secure",
  "no threats", "all clear", "nothing malicious occurred", "fully protected", and refused on a
  match. A claim with no citation is refused unless explicitly marked as being about an absence —
  in which case it renders *with* the caveat attached.

- **The timeline includes requests that did not alert**, because the first request an attacker
  sends is almost never the one that alerts and a timeline starting at the alert starts in the
  middle. It is in **event-time order, not ingest order**, with the ingest lag printed beside it.
- **Scoping counts the quiet requests separately.** On the real case: 61 requests from one address,
  56 alerting and 5 not. "What else did they touch" is a different question from "what alerted",
  and reconnaissance lives in the quiet ones.
- **The postmortem fills every factual section and leaves every judgement section with the question
  in it.** A postmortem the agent wrote by itself would be a summary pretending to be a reflection.

Two things fixed by reading the output: thirteen CRS rules each produced a generic "review the
detection X" line, because a CRS title says *"local file inclusion"* and *"remote command
execution"* rather than our rule names; and five CRS SQL-injection rules produced the same sentence
five times. Proposals are now de-duplicated by the **proposal** rather than by the rule, and CRS
949110 proposes nothing, being a summary of the rules already listed. **From 125 alerts across 14
rules: five distinct actions.**

Also fixed: a report crashed outright when the ledger table was absent. A report that cannot be
produced because a table is missing is the least useful possible outcome.

## 6. The one clause that is yours

§24 P3 wants the pentest code run **as a plain traffic source** against `127.0.0.1:8088`, and the
≥ 80% gate scores that run. I have not run it.

Running `agent.py` imports `memory.py`, which opens the pentest ChromaDB at import time, and
CLAUDE.md says **"Never open or point anything at `agent_memory/`."** It *can* be run with the
memory directory pointed elsewhere — the S0 gate command did exactly that — but that is my reading
of a rule written to be absolute, applied to the single most consequential action left: it produces
both P2's missing verdict truth and P3's missing step scoring.

**Everything needed for it is built.** `staging/attack.sh` shows the labelling pattern,
`purple_scoring.score()` does the scoring with the B8 fallback, `gaps_from_misses` turns each miss
into a gap, and §19's contract is tested on all four outcomes with the fake responder. The missing
piece is the recording proxy itself, which belongs with the run.

## 7. Not done

- **The purple-team run** — §6.
- **A second run**, which the "new rules scored on a held-out run" clause needs by definition.
- **The recording proxy** — the decision is made and the scoring is built; the proxy belongs with
  the run so it is written against the real tool traffic rather than against my guess at it.
- **BOTS v1 web-sourcetype exercise** — same dataset-licence class of blocker as CSIC.
- **One `blocking`-profile run, reported** — ✅ actually done in P0: 403 on an XSS where detection
  gives 200, with its logs separated. Recorded here because §24 lists it under P3.
