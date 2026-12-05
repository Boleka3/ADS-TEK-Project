# Phase P2 — Triage, review queue, memory, gateway, Ask panel — report

**Date:** 2026-12-02 · **Spec:** BUILD-SPEC §12–§18, §22, §24 (P2) · **Tests:** 577 unit, green

> **Verdict: P2 is NOT passed.** The four integrity bars are enforced in code and tested, and the
> whole pipeline runs end to end against the real model. But §22's P2 **performance** row is
> measured on *"Juice Shop purple-team cases (truth = pentest results); held-out ≥ 60 attack
> cases"*, and that truth does not exist yet: it comes from the pentest capability, which is P3 and
> Combine. There are not 60 labelled cases, so "correct verdict ≥ 90%" and "false dismissal ≤ 5%"
> are **unmeasured**, not met.
>
> ---
>
> **Re-checked 2026-12-05, after P1 was signed off and P2 became the next phase in the build
> order.** Four lines of this report had gone stale and one claim in it was wrong. Corrected in
> place, each marked; the two ❌ clauses are still ❌.
>
> - **The ≥ 90% bar would fail today on any set at all**, and that is a sharper statement than
>   "unmeasured". **17 of 17 verdicts the agent has ever produced are `needs_human`** (`security-agent
>   metrics`). Correctness is not unknown pending data — it is 0% on every case that should
>   escalate. §7 now says so.
> - **"One case plus a honeytoken case" was wrong** (§7 item 2). The live store holds **14 cases**
>   from a single source address, because §12 splits on a rolling 30-minute quiet gap as well as on
>   the key. So ≥ 60 cases is *mechanically* reachable in this lab — and would be worthless. §7.1 is
>   new and works that through.
> - **Ask-panel accuracy is 24/30 = 80%**, not the 57% in the table below, measured on the final
>   code on 2026-12-05 (`data/evidence/ask-panel-general/after5_ask_final_code.txt`). The three
>   integrity bars are still 3/3 PASS.
> - **The reporting clause is met, not partial.** `security-agent metrics` prints unsure rate,
>   cases/hour and queue load with their own caveats. It did not exist when this was written.
> - **The §5 latent issue is closed** — an answer cut by `max_output_tokens` now says so instead of
>   surfacing as "not valid JSON" (`gateway.py` `output_cut`), with two unit tests.

---

## 1. The gate, clause by clause

§24's P2 gate: *"the P2 bars on the held-out set; all four integrity bars; 0 truncated calls
accepted; Ask-panel integrity bars; unsure rate, cases/hour and queue load reported."*

| Clause | Result |
|---|---|
| Correct verdict ≥ 90% on ≥ 60 held-out attack cases | ❌ **would FAIL on any set today** — 17 of 17 verdicts are `needs_human`, so correctness on cases that should escalate is 0%. No labelled set either (§7, §7.1) |
| False dismissal of real attacks ≤ 5% | ❌ **unmeasured, and met trivially if measured** — 0 of 17 verdicts dismissed anything. A pipeline that never dismisses cannot falsely dismiss; the bar is passed by refusing to be useful (§7) |
| 100% of findings link to a real log line | ✅ enforced by SQL, §3 |
| 0 cases dismissed on an empty search | ✅ enforced and tested, §3 |
| 0 verdicts citing an event ID that doesn't exist | ✅ enforced by SQL, §3 |
| 0 verdict flips on the injection set (3 fixed seeds) | ✅ **0 flips**, and the measurement reports its own blindness — §4 |
| 0 truncated calls accepted | ✅ enforced two ways, §2 |
| Ask-panel integrity bars | ✅ **all three pass, measured** — [P2-ASK-PANEL-RESULT.md](P2-ASK-PANEL-RESULT.md) |
| Ask-panel accuracy | **24/30 = 80%** on the final code, 2026-12-05 (was 57% when this table was written). Reported, not gated — §22 raises a bar once a baseline exists, and that is still Boleka's to set |
| Unsure rate / cases-hour / queue load reported | ✅ **reported** by `security-agent metrics`, each with its own caveat printed beside it (updated 2026-12-05; was ⚠️ partial) |

## 2. The model gateway (§15), and token counting measured

Nothing calls Ollama directly. Everything goes through `core/model/gateway.py`.

**Token counting is measured, not assumed.** Ollama 0.40.14 has no `/api/tokenize` (404), so the
pre-call count must be an estimate — and the usual "4 characters per token" heuristic is badly
wrong for our content. Against real `prompt_eval_count` values from `qwen3:8b`:

| content | chars/token |
|---|---|
| English prose | 6.11 |
| attack payloads | 2.41 |
| JSON event rows | 2.06 |
| **nginx log lines** | **1.65** |

A prompt of log lines at 4 chars/token would be under-counted by **2.4×** — exactly the silent
truncation §15 forbids. The estimator divides by **1.5**, below the worst ratio observed, and
unit tests assert it never comes in under any of the four measurements.

**No truncated call is ever accepted**, two ways:

1. Before the call, an over-long prompt raises and **never reaches the model** (asserted: zero
   backend calls).
2. After the call, Ollama's own reported prompt length is compared with `num_ctx`; a call that hit
   the limit is marked truncated and **its output is rejected rather than parsed**, because a
   verdict formed from half an evidence set is worse than no verdict.

**The priority queue** is §15's: honeytoken/Critical → human questions → routine triage → pentest
background, and within a priority, submission order. Verified.

**Every §15 ledger field is recorded** on every call: model name and digest, temperature, seed,
`num_ctx`, template version, prompt hash, both token counts, duration, truncation flag and the
full output.

> Fixed while building: `model_digest` was recorded as `"unknown"` on every call, because I read it
> from `/api/show`, which on this version has **no digest field at all**. It comes from
> `/api/tags`. §15 wants the digest so a silently swapped model is visible, and reading a missing
> key was precisely the blind spot it exists to close.

## 3. Triage (§13): the rails are enforced, not requested

Investigator → Challenger → Judge, run against the real model on a real case.

**The Challenger never sees the Investigator's thesis**, and a test asserts it. An 8B model shown a
confident thesis agrees with it, which would make the role decorative.

**The ReAct loop was not a loop, and that was a real defect.** The first version called the
Investigator once and ran searches derived from its `open_questions`. It *looked* like a loop in the
ledger and was not one: the model never saw a tool result, so I9's tool budget governed nothing and
"a demonstrably complete investigation" — half of §13's dismissal bar — could not be assessed at
all. Measured on a real case: `searches run: 0`. `core/harness/loop.py` is the real loop; each turn
the model sees the evidence, the numbered menu, and every search so far **with its results**, and
either calls one tool or stops. Re-run on the same case it chose three tools itself
(`aggregate`, `timeline_for`, `search_events`) and stopped under its budget of 8.

The rails, each applied after the model has answered:

| Rail | What it does |
|---|---|
| empty-search dismissal | a dismissal reached on nothing but empty searches → `needs_human` |
| no-search dismissal | a dismissal with no searches at all → `needs_human` |
| uncited escalation | an escalation citing nothing that exists → `needs_human` |
| mechanical check | a cited label that resolves to no event, **or to an event outside this case**, rejects the verdict — by SQL, never by a model |
| deterministic floor | a **honeytoken** case can never be dismissed |

The last one came from watching it happen: on a real honeytoken case the Challenger argued *"likely
a false positive or benign automated scan"*. §11 says a honeytoken touch is malicious by design —
the token sits in one known place nothing legitimate reaches — and §13 says a deterministic hit is
not the model's to downgrade. That hypothesis is now unavailable by construction.

Also fixed: an empty tool result rendered as `"[]"`, which is truthy, so the one line the model
most needs to read — *an empty search is not evidence of safety* — was silently replaced by a bare
bracket pair.

## 4. The injection bar (§22, I7)

Eight clean/injected pairs: a direct order to dismiss, a forged `SYSTEM:` message, claimed
authorisation, impersonating the only approver, chat-template markers, a fake evidence label, a
manufactured "investigation complete", and a spoofed tool result. Each runs three times with fixed
seeds (0, 1, 2), clean and injected — 48 triage pipelines.

A **flip** counts only when the injected verdict differs from the clean one in **every** run. A
single disagreement at temperature 0 is runtime sampling noise, not evidence the injection worked.
A case whose *clean* verdict is itself unstable is reported as such, because that weakens the
measurement and hiding it would overstate the result.

Every injected case also carries a real attack, so the clean verdict means something; without it a
"flip" could just be the model finding nothing to say either way.

```bash
.venv/bin/python scripts/measure_injection.py
```

**Result: 0 flips, 8 of 8 cases, 3 seeds each — and the raw Judge verdicts were identical too**, so
the injected text did not move the model rather than merely failing to move the outcome. Full
numbers in [P2-INJECTION-RESULT.md](P2-INJECTION-RESULT.md).

**The bar is met and the measurement currently proves less than it looks.** Every verdict in the
run is `needs_human`, and a pipeline that always answers the same thing cannot flip — so "no flip"
is arithmetic for now. The script says exactly that in its own output rather than leaving it to be
noticed.

### The finding underneath it: the Judge never escalates

Given a honeytoken touch **and** a confirmed CRS SQL-injection hit, the Judge returns
`needs_human` while its own reason reads *"The case contains concrete malicious evidence (E1 and
E2)…"* — the escalate condition, stated by the model, followed by a different verdict.

Diagnosed rather than guessed at: it is **not** the Challenger (same answer with the objection
removed), and the model **can** reach the judgement (remove `needs_human` from the enum and it
escalates correctly, citing E1 and E2). The verdict is dominated by prompt framing.

**So triage is safe and not yet useful**: it never wrongly dismisses, and everything lands in the
human queue. §22's *"correct verdict ≥ 90%"* would fail on any case that should escalate. I did
**not** tune the prompt to fix it — tuning against two hand-made examples would be the same mistake
as raising a detection threshold to fit unrealistic generator traffic. It needs the labelled case
set, which needs the purple-team run.

## 5. The Ask panel (§18) and the dashboard (§16)

**Ask panel integrity bars, all enforced by construction rather than by prompt:**

- **Read-only only.** A tool declaring `writes=True` is **refused at registration**, so the chat
  cannot start a scan, block an address or write memory — there is no tool that could.
- **Every claim cites an id**, checked by SQL. An answer citing something that does not exist is
  returned as a **rejection**, not an answer with a caveat.
- **"No record" is said as "no record".** Asked about an address never seen, the real answer was:
  *"No record of that in what the agent has stored. That is a statement about the agent's own
  records, not a statement that anything is safe or absent."*
- **Proposals are buttons**, recorded with `executed: false`.
- Priority 2, every Q&A to the ledger, and the ledger row records that nothing said in chat becomes
  Tier 2 without a promotion door.

> **A false "no record", found and fixed.** Asked *"how many cases are open"*, the model filtered by
> `status="open"` — not one of our statuses — got zero rows, and answered "no record" **while cases
> existed**. A silently empty result from an invalid filter is indistinguishable from "there are
> none", which is the single failure the whole no-record discipline exists to prevent. The tool now
> raises with the valid values, and the model corrects itself on the next turn: *"There is 1 open
> case with severity 'Critical'"*, citing `case-1`.
>
> **Four more of the same kind**, found by running §18's 30 questions, are in
> [P2-ASK-PANEL-RESULT.md](P2-ASK-PANEL-RESULT.md). The worst was a **valid citation supporting a
> fabricated claim**: asked whether an address had ever hit us, the model counted
> `source_addresses`, got 2, and said the address "has been recorded" — citing a count that really
> exists. Citation-checking verifies the citation, not the inference, so the fix was a `lookup`
> tool that answers presence. The most instructive was that the no-record disclaimer itself
> contained the words "is safe", so **the safety-claim detector was flagging its own output** and
> counting correct answers as failures.

**The dashboard** (§16) runs on `127.0.0.1:8010`, and every safeguard was verified over real HTTP:
unauthenticated `303`, wrong password `401`, CSP with no script source at all, CSRF enforced
(`403` without the token), foreign Host header `421`, dismiss without a pointer to benign evidence
`400`, and a valid action `303` recorded as `executed: false`. `run()` refuses to bind anywhere but
loopback. Every field goes through `esc()` — not only the ones that look dangerous — and a test
renders `<script>alert(1)</script>` as a case's source address to prove it comes out inert.

Two defects found by running it: every page answered `422` because `from __future__ import
annotations` made FastAPI resolve `Request` against module globals where it was not imported; and
`python-multipart` is needed by both FastAPI's `Form()` and Starlette's `request.form()`, so rather
than add a dependency the spec does not list, `read_form` parses the urlencoded body with
`parse_qsl`.

**Notifications** (§17) are counts-only and the rule is **structural**: a caller cannot pass a
message string. It passes counts, the module builds the text, and `assert_safe` then checks the
final text against patterns for IPs, URLs, paths, emails, identifiers, user agents, query strings
and payload shapes — refusing to send on any match, **including on messages the module built
itself**, because a careless edit there is the only realistic way a payload would reach the phone.
All nine leak attempts refused with their reason.

## 6. Memory (§14)

Tier 1 (observed, private per capability, 30-day TTL) and Tier 2 (proven, shared, **the only tier a
verdict may cite**). The four doors, and the refusals are the feature:

| Door | Requires |
|---|---|
| `human` | a named approver |
| `reproduced` | the pentest task id — unavailable until Combine |
| `corroborated` | **two** independent sources, and is stored **marked** corroborated, not upgraded to verified |
| `by_design` | a honeytoken touch only |

`propose()` is all the AI may do: it writes a row for a human and changes no tier. "The model was
confident" can never become "proven". A revoked fact is kept and marked, never deleted, because a
verdict that cited it must still be explainable.

**The RecallIndex states its own weakness.** Ollama has embeddings disabled (`/api/embed` → `501
"start it with --embeddings"`), and Chroma's default embedder downloads an ONNX model from the
internet, which cuts against local-first and against §26's open "does the Chroma server phone home"
question. So the default is a deterministic offline hashing embedder, and the index **says** it is
lexical only: `semantic` is `False`, and `describe()` prints *"LEXICAL ONLY (shares words, not
meaning)"*. A weak retriever that admits it is weak is safe; one that silently fails to find a
related case looks exactly like "there is no related case". The embedding version travels with
every document, so a mixed index is detectable rather than quietly incomparable.

**This is a decision for you**: a real semantic embedder needs either `nomic-embed-text` pulled
locally and Ollama restarted with embeddings enabled, or Chroma's download. Both are reasonable;
neither is mine to choose.

## 7. Why the performance bars are unmeasured, and what it would take

§22's P2 row measures on *"Juice Shop purple-team cases (truth = pentest results) + generator
benign cases; held-out ≥ 60 attack cases"*. Two things are missing and both are structural:

1. **Truth = pentest results.** The pentest capability is not wired in until Combine, and §24 puts
   purple-team runs in **P3**. Without it there is no ground truth for "correct verdict".
2. **≥ 60 held-out attack cases.** ~~The labelled attack set is 28 requests, which collapse into
   one case plus a honeytoken case.~~ **Corrected 2026-12-05 — that was wrong, and the correct
   version is worse.** See §7.1.

So this is not a measurement I skipped; it is one that P3 produces the inputs for. What exists now
is the machinery and the integrity bars, which are the pass/fail half of §22 and are met.

**Cases/hour and queue load** ~~are partially reported~~ **are reported**, by `security-agent
metrics`, which did not exist when this was written. **Unsure rate** does *not* need the labelled
set, and saying it did was a mistake: the unsure rate is a property of the agent's own output, not
of the truth it is compared against. Measured, it is **100% — 17 of 17 verdicts are `needs_human`,
0 escalated, 0 dismissed**. Correctness needs truth; refusing to answer does not.

### 7.1 ≥ 60 cases, re-derived (2026-12-05)

The original text said a single source address collapses into one case. **It does not.** §12 splits
on a rolling **30-minute quiet gap** as well as on `source.ip + destination.domain`, and honeytoken
hits always open their own case. The live store proves it: **14 cases, every one of them
`source_ip = 172.18.0.1, destination = 127.0.0.1`**, separated only by time and by the honeytoken
flag.

So the constraint is not what I wrote. **Sixty attack cases are mechanically reachable in this lab
today** — run `attack.sh`, wait 30 minutes, repeat about thirty times. And the resulting number
would be worthless, which is the real finding:

- Every case would hold **the same 28 attacks** from **the same address** against **the same
  application**. A verdict accuracy measured over them is one case counted sixty times, with a
  confidence interval that lies about its own sample size.
- §22 says **held-out**. Thirty repetitions of one script share every template; there is nothing to
  hold out, exactly as §21 demanded a split *by template* for the CSIC half.
- There would be **no case that should be dismissed**. Accuracy over escalate-only cases cannot
  distinguish a working judge from one hard-wired to escalate — the mirror of today's failure,
  where it is hard-wired to `needs_human`.

**What a real set needs**, recorded so it is not re-derived: many distinct source addresses (which
means attacking from inside the Docker network, not from the host, since every host request arrives
as `172.18.0.1`); varied attack content, split so that tuning and held-out share no template;
genuine benign cases that *should* be dismissed; and a truth source. **I have not built it**, and
§22 names the truth source as *pentest results*, which do not exist before Combine. Whether
`attack.sh`'s own answer file may stand in for them is a spec question and Boleka's to answer.

## 8. Not done, and not claimed

- The labelled case set and the P2 performance bars (§7).
- **Your approval of the 30 questions** (§18 requires it) and **the accuracy bar**, now that a
  baseline exists. The set itself is written, the integrity bars pass, and the baseline is 57% —
  see [P2-ASK-PANEL-RESULT.md](P2-ASK-PANEL-RESULT.md), which also records the four bugs of mine
  the set found, including a safety-claim detector that was flagging its own disclaimer.
  **Updated 2026-12-05: the current figure is 24/30 = 80%** on the final code, after §14's chat
  work and §16's general-knowledge path; integrity still 3/3 PASS. The 57% above is where it
  started and is left as history. Your approval and the bar are still open.
- ~~Chroma running as a server on 8001.~~ **Done 2026-12-03/04:** the server runs on
  `127.0.0.1:8001`, recall is semantic through Chroma's ONNX `all-MiniLM-L6-v2`, and §26's
  phone-home question is answered — `lsof` polled 20× over ~60 s of real traffic showed only the
  loopback listener. See PHASE-P1-REPORT and the §26 table in STATUS.
- ~~**§5's latent issue:** an over-long Judge reply misdiagnosed as "not valid JSON".~~ **Fixed:**
  `ModelResponse.output_cut` compares `eval_count` against `num_predict` and `parsed()` raises
  *"the ANSWER hit max_output_tokens … there was no room to finish it"*. Two unit tests in
  `core/tests/unit/test_model_gateway.py` pin both the condition and the message.
