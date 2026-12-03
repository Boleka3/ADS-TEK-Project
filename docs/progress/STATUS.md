# STATUS — ADS-TEK Security Agent

**Updated:** 2026-12-02 · **Phases:** S0 done · **P0, P1, P2 built; none passed** · P3 started ·
**`pytest -m unit`: 692 passed** · `./scripts/ci.sh --model-free`: green

## Where we are

Boleka said on 2026-12-02: *"continue through the whole agent non stop"*. So P0's sign-off gate was
not waited on, and P1 and P2 were built straight through. Reports exist for each phase, each
opening with its own verdict.

**Nothing is marked passed, and that is not pessimism — three gates are blocked on Boleka and one
needs P3's output:**

| Phase | Built | Gate | Blocked on |
|---|---|---|---|
| S0 | ✅ | ✅ passed, signed off | — |
| [P0](PHASE-P0-REPORT.md) | ✅ | **9 of 11 clauses** | CSIC dataset; Boleka's pentest scan |
| [P1](PHASE-P1-REPORT.md) | ✅ | bars met on **half** their data | CSIC dataset (both halves) |
| [P2](PHASE-P2-REPORT.md) | ✅ | integrity bars ✅ · Ask panel **77%** (original grader; 83–87% on the corrected one) · triage bar **unmeasurable here** | the triage bar needs P3's purple-team truth; the Ask bar needs you to set it |
| [P3](PHASE-P3-REPORT.md) | task contract, playbooks, hunts, ATT&CK map, report tiers, scoring | ≥80% clause **unrun** | the purple-team run needs your go-ahead (§8 below) |
| [P4](PHASE-P4-REPORT.md) | ✅ | **its own 3 clauses met** | the PDPL answer; nothing else |
| SAST/DAST | **plan only, no code** | — | your approval of [the plan](../plans/SAST-DAST-PLAN.md) |
| Combine | not started | — | you start it |

### What Boleka has to decide

1. **The CSIC 2010 dataset.** Blocks P0 clause 1 and both halves of P1's bar. Not downloaded, on
   purpose: `isi.csic.es/dataset` refuses connections (ECONNREFUSED), the IMPACT catalogue records
   *Restriction Type: Unrestricted* but **Commercial Allowed: Unknown** with the Data Use Terms
   field empty, and a Kaggle mirror says only "Data files © Original Authors". CLAUDE.md says to
   stop and ask when a dataset licence is unclear, and "commercial use unknown" matters for
   ADS-TEK specifically. I need a mirror you are happy with and your go-ahead on its terms.
2. **One pentest scan at 32k.** `OLLAMA_CONTEXT_LENGTH=32768` and `OLLAMA_NUM_PARALLEL=1` are now
   set and `ollama ps` shows `qwen3:8b` at **32768, 100% GPU** — P0 clause 11 is met. §24 also asks
   that **you** re-run one pentest scan to confirm it still works, which is yours by the spec and
   which I will not do (running `agent.py` imports `memory.py`, which opens `agent_memory/`).
   `scripts/launchagent/co.adstek.ollama-env.plist` is provided, **not installed**, so the setting
   survives a re-login; `launchctl setenv` alone does not.
3. **The embedding function for memory** (§14: "all capabilities use the same embedding
   function"). Ollama has embeddings disabled and Chroma's default downloads a model. The
   RecallIndex works today with an offline **lexical** embedder that says it is lexical. A semantic
   one needs either `nomic-embed-text` pulled and Ollama restarted with `--embeddings`, or
   Chroma's download. Both are reasonable; neither is mine to choose.
4. **The Ask panel's 30 expected answers** (§18 requires your approval of them).
5. Still open from S0: the gate-deviation form, and the commit policy. The token-counter question
   is now **answered** — see below.

### Decisions I made and recorded, so you can overrule them

- **Token counting.** S0 left the counter open; P2 needed one. Ollama 0.40.14 has no
  `/api/tokenize`, so I measured real `prompt_eval_count` values: English prose 6.11 chars/token,
  attack payloads 2.41, JSON rows 2.06, **nginx log lines 1.65**. The estimator divides by 1.5 —
  below the worst case — and Ollama's own count is checked after every call. The common "4 chars
  per token" rule would have under-counted a prompt of log lines by 2.4×.
- **No new dependencies.** The dashboard needs form parsing, which both FastAPI's `Form()` and
  Starlette's `request.form()` get from `python-multipart`. That is not in the spec's list, so the
  body is parsed with `parse_qsl` instead.
- **CRS 920350 excluded** from any attack signal: it fires on every request that arrives as
  `127.0.0.1:8088`, so it separates host traffic from the generator's, not attacks from benign.

Local commits on `main`, nothing pushed (most recent first): `7bbfe6f`, `648facd`, `3256958`, `85a7b95`, `cc31d58`, `0651f46`, `fae4cd2`, `086837c`, and earlier.

## P0 — done and verified (§24)

| Task | Where |
| --- | --- |
| Event schema (pydantic, ECS-style), UTC + original time, `http.request.id` | `soc/events.py` |
| Masking: hash the original first, then mask, then store (B9) | `soc/masking.py` |
| SQLite store: WAL + busy timeout, `REGEXP` registered (I5) | `core/store.py` |
| Idempotent ingest: unique `(source, offset, sha256)` (I5) | `soc/event_store.py` |
| Metrics: access line + audit entry = one request (I14) | `event_store.count_requests()` |
| Adapters registered by type (I4) | `soc/adapters/` — now tested against **real** entries from the pinned image, committed as fixtures (`soc/tests/fixtures/*.jsonl`) |
| Rotation-aware tailing | `soc/tailer.py` |
| Heartbeat + synthetic canary; "source silent" | `soc/ingest.py` |
| Retention: purge by ingest time, keep cited, exempt datasets (I13) | `soc/retention.py` |
| Ledger: one serialized writer, hash chain, UPDATE/DELETE triggers, `data/ledger.head`, `verify_ledger` (I5, I14) | `core/ledger/`, `security-agent verify-ledger` |
| A runnable, config-driven ingest command | `security-agent ingest [--purge]` |

Proven against **real WAF traffic**, not by tests passing alone (full output in
[PHASE-P0-REPORT.md](PHASE-P0-REPORT.md)):

- 16 real requests through the WAF -> 16 access lines + 16 audit entries -> **32 events, 16
  distinct requests**; a second ingest inserts **0**; `verify-ledger` reports the chain intact
- the two logs join **16/16** on the response header `x-request-id`
- all **23 columns** of `soc.db` checked for **6** planted secrets (two passwords, a Basic
  credential, a JWT signature, a card number, a session id): **no leaks**, while `sqlmap`,
  `script`, `UNION`, `etc/passwd` and the CRS rule ids all survive as evidence
- editing a ledger row is refused by the database; tampering on a copy makes `verify-ledger` fail
  at the exact row; a source with nothing new raises **source silent** into the ledger as `empty`
- the logs are `0600` in `0700` directories, created that way *before* the WAF starts
- editing or deleting a ledger row is **refused** by the database; dropping the trigger and editing
  anyway **breaks** `verify_ledger` with `seq 2: contents do not match the stored hash`
- recording an empty result as `"benign"` is **refused** with a message naming the rule
- silence is reported at 3.3h as a **coverage gap**, recorded as `empty`, never "0 incidents"

### Seven real bugs found and fixed

Each has a regression test. Four were secret leaks, i.e. P0-gate violations.

1. **A password leaked into the stored line.** Coraza carries the request body as an *escaped* JSON
   string, so its delimiter is `\"` and the masker's field pattern never saw it.
2. **Secrets reached three more columns.** Only `raw.line` and the Coraza body were masked. The
   adapters parse `url.query` and `event.decoded` from the **unmasked** line, and `search_text`
   copies both, so `?password=hunter2` was stored in three columns while `raw.line` looked clean.
   **My earlier claim in this file that the password appeared "nowhere in `soc.db`" was wrong**: I
   had only checked `raw_line` and `search_text`, and only for the Coraza case. Masking now runs
   over every stored text field in `Adapter.parse`, where no subclass can skip it, after decoding.
3. **A percent-encoded field name defeated masking.** `p%61ssword=hunter2` is not a sensitive key
   until decoded. The query rule now decodes the key before judging it.
4. **One long line blinded a source for good.** The tailer read a single 1 MiB chunk per pass, and
   if it held no newline the offset never moved — proven stalled at offset 0 over three passes. A
   request body is attacker-controlled, so that was a denial of service. It now reads to end of
   file, and an over-long line is skipped **and counted**.
5. **Timestamps did not sort chronologically.** Whole seconds were stored as `…31Z` and fractions
   as `…31.123000Z`; compared as text, `.` sorts before `Z`, so the later event sorted first.
   nginx logs whole seconds and Coraza logs fractions, so this was the normal case, and both
   `in_window` and `ORDER BY timestamp` were wrong. Now always six fractional digits. Retention's
   cutoff had the same bug and would have purged an event exactly on the boundary.
6. **A source that never sent an event was never reported silent.** Silence was measured from the
   latest run, which each quiet pass reset. Added `first_run_at`, never updated.
7. **Two ingest runs inside the same clock second produced one canary.** The payload hashed
   identically and idempotent ingest dropped the second. Added an `ingest_runs` table whose id goes
   into the payload; it also lets a report state a coverage gap from when runs actually happened.

Also hardened: reads now hide the agent's own synthetic events by default. A canary counted as a
request would inflate every metric and make a silent source look busy.

## P0 — written but NOT verified

Only one item is left in this category:

- **The Locust benign generator.** `staging/locust/` and its compose profile exist, and the
  locustfile reads `X-Request-ID` from the **response** so the benign label never enters a log the
  SOC ingests. **No run has been made**, so the answer file is unproven end to end. The Locust
  image is also pinned by **tag**, not digest, unlike the other two.

Everything else formerly here has now been run: `staging/compose.yaml`, the nginx config,
`staging/reset.sh`, `scripts/start.sh`, `staging/probe.sh`, both adapters, and the **`blocking`
profile** — which turned out to be broken: it wrote its access log into `/logs/nginx/access.log`,
the file the SOC ingests, because the entrypoint does not envsubst a user-supplied `nginx.conf` so
compose's `ACCESSLOG` was ignored. Fixed, and verified by running it: 403 on an XSS where detection
gives 200, with its lines in `logs/nginx-blocking/` and none added to `logs/nginx/`.

Two things `reset.sh` hid until it was actually run: it demanded a `CORAZA_IMAGE` variable and a
`staging/.env` that the digest-pinned compose file no longer uses, so **it would have refused to
run at all**; and truncating the logs without restarting the WAF leaves a NUL-padded sparse file
(now a regression test — see the phase report §8).

## P0 — not started

- **Dataset loaders**: CSIC template split + hand-labeled subset procedure; BOTS web sourcetypes
  (B4–B6). Needs a mirror and Boleka's go-ahead on its terms. **This is gate clause 1**, so P0
  cannot pass without it.
- **Ollama at 32768** and the confirming pentest scan. **This is gate clause 11.**
- Locust answer file proven end to end; pin the Locust image by digest.
- The §26 fallback join on (time, client IP, method, URI) with a recorded join confidence:
  **not needed and deliberately not built** — the response-header join is 16/16.

Done since the last update: `scripts/start.sh` (I3), logs `0600` (B9), the `blocking` profile
(§24), `staging/probe.sh` and `scripts/check_b9.py` — all verified by running them.

## What I need from Boleka, in order

1. ~~Restart Docker Desktop.~~ **Done 2026-12-02**, and it cleared the wedged container. Worth
   noting: a second container with no bind mounts at all was stuck the same way, so the
   single-file mount was probably not the whole cause — the daemon's container-start path looked
   broken more generally. The mount is a directory mount now either way.
2. ~~The Ollama context change.~~ **Done 2026-12-02**: `OLLAMA_CONTEXT_LENGTH=32768`,
   `OLLAMA_NUM_PARALLEL=1`, `brew services restart ollama`, and `ollama ps` now shows
   `qwen3:8b … 100% GPU  32768`. **What is left is yours:** §24 asks that you re-run one pentest
   scan to confirm it still works at 32k. I have not and will not — `agent.py` imports `memory.py`,
   which opens `agent_memory/` at import time, and CLAUDE.md forbids pointing anything at it.
3. **A CSIC 2010 mirror**, and your go-ahead on its terms. I looked: the official page refuses
   connections and no readable source states a licence, so I did not download it. This blocks P0
   clause 1 and both halves of P1's bar.
4. **The memory embedding function** (§14). See "What Boleka has to decide" above.
5. **The Ask panel's 30 expected answers** (§18 requires your approval of them).
6. Still open from S0: the gate-deviation form and the commit policy. The token counter is
   answered: see the decisions above.

## Blockers

**Two gate clauses, both Boleka's** (items 2 and 3 under "What I need"): the CSIC dataset (clause
1) and Ollama at 32768 (clause 11).

**P1 does not start until P0's gate passes and Boleka signs off** — CLAUDE.md: a phase is done only
when its gate is proven and Boleka signs off, then stop and wait. An earlier draft of this line
said the unmet clauses "don't block starting P1". That was mine to get wrong, not to decide.

## Honest limits found while building (for the report footers)

- **Masking hides a payload injected into a secret-named field.** sqlmap tests `password` as well
  as `email`, and the value of a `password` field is always redacted. So an injection in that one
  field is invisible to Sigma rules reading our stored text, and only the **CRS hit** from the
  audit log can detect it. This is the right trade — we never store a real password — but it is a
  detection blind spot that §22's recall numbers will have to account for. **Now measured, not
  assumed:** a login with `password = hunter2' OR 1=1--` fires CRS 942100/949110, and the matched
  value is redacted in `messages[].data.data` while the rule ids are kept. So the attack is
  detectable by rule id and by nothing else we store.
- An over-long line is skipped and counted, so its content is never available as evidence.
- A plain nginx combined line carries no request id, so for a client without a custom log format
  the join needs the §26 fallback and its confidence, not an exact match.
- **The join depends on our own nginx config**, not on anything Coraza provides. Coraza's
  `transaction.id` collides (9 distinct for 16 requests) and the module exposes no nginx variable,
  so a client WAF we do not configure may give us no exact join at all.
- **CRS rule 920350 fires on every host-originated request** ("Host header is a numeric IP
  address"), because the Mac reaches the WAF as `127.0.0.1:8088`. Locust's Host is `waf:8080` and
  should not trip it, so a naive "has a CRS match" signal would separate pentest from benign
  traffic **for the wrong reason** and look far more accurate than it is. P1 must exclude 920350
  from its L1 signal or give the WAF a server name the host also uses.
- **Masking rewrites text that is also evidence.** A masked line stays valid JSON (now a test), but
  a CRS `error_message` that echoes a matched secret is redacted inside, so the exact matched bytes
  for those rules are not recoverable from our store — only the rule id and the hash of the
  original line.
- **B9's `0600` relies on the host.** It works because Docker Desktop/macOS maps bind mounts to the
  mounting user. A Linux host with a real uid mapping would need the container's user to own the
  files.

## `# TEMPORARY:` items

None. No shortcut was taken, and no `# TEMPORARY:` marker exists in the code.

## Notes worth keeping

- `staging/.env.example` could not be created: the repo's own
  `Read(./.env.*)` deny rule in `.claude/settings.json` blocks it. That rule is doing its job.
  **It is also no longer needed**: both images are pinned by digest in `compose.yaml`, so there is
  no `CORAZA_IMAGE` to set and no `staging/.env` to create.
- **The test fixtures contain fake secrets on purpose.** `soc/tests/fixtures/*.jsonl` hold
  `hunter2`, `admin123`, a Basic credential, a fake JWT and Stripe's published test card number.
  None is a credential for anything; they are the only way to prove B9 against real bytes, and
  `staging/probe.sh` regenerates them.
- Spec-silent choices made: `core/store.py` as a module beside `core/config.py` (§6.1 lists core
  folders plus `config.py`); core tests in `security_agent/core/tests/unit/`; dataset events marked
  by an `ingest.source` of `dataset:<name>`, which is how retention's `datasets` exemption finds
  them.

## §26 verification items

| Item | State |
| --- | --- |
| coraza-crs env var names and listen port | ✅ **CONFIRMED** on `4.31.0-nginx-202611300811`. All seven names appear in the image's own `/templates/coraza.conf` and `/templates/nginx.conf`; `PORT=8080` and it exposes 8080/8443. Also confirmed §8's warning: the shipped defaults are `SecRuleEngine On`, `SecAuditEngine RelevantOnly`, parts `ABIJDEFHZ` (**no part C**) and both logs to stdout — all now overridden |
| That `/etc/nginx/conf.d/*.conf` is read | ❌ **FAILED, and it mattered.** The image's template has **no conf.d include**, so my snippet would have been silently ignored and the access log would have kept the default format with no host and no request id. Replaced with a complete `nginx.conf` mounted at `/config/nginx`, which the entrypoint copies over the template |
| One shared request ID across the access line and the audit entry | ✅ **SETTLED AT RUNTIME: the response header `x-request-id`, 16/16.** It carries nginx's `$request_id`. **My earlier "solved by inspection" claim here was wrong** — `coraza_transaction_id` is a C function in the module, not an nginx variable; referencing it is a hard startup failure (`[emerg] unknown "coraza_transaction_id" variable`), and the module registers no nginx variables at all. Coraza's `transaction.id` is also **unusable**: 16 real requests produced only **9 distinct values**, so joining on it would silently merge unrelated requests. A request-header fallback is client-controlled, so spoofable. There is now no fallback: absent means `None`. See PHASE-P0-REPORT.md §3 |
| Where matched rule IDs live in Coraza's JSON audit entry | ✅ **MEASURED: top-level `messages[].data.id`, an int.** Not `transaction.messages[].details.ruleId` — `messages` is a sibling of `transaction` and there is no `details` key. Four more paths were wrong too (`response.status` not `http_code`; `timestamp` is naive `2026/12/01 23:29:12` so the clock is `unix_timestamp` in ns; header values are **lists**). Before the fix the adapter **rejected all 16 real entries** — it refused rather than storing wrong data, which is what §10 asks for. Real entries are now committed as test fixtures |
| That an audit entry contains the POST JSON body (part C) | ✅ **CONFIRMED on a real entry.** `transaction.request.body` = `{"email":"admin@juice-sh.op","password":"hunter2"}` — the §25 scenario-1 route, which no Sigma URL rule can see |
| Log files `0600` (B9) | ✅ **FIXED and verified.** `staging/ensure-logs.sh` pre-creates the logs `0600` in `0700` directories before the containers start; nginx opens an existing file and appends without changing its mode. Proven: a request arrived, both logs grew, the mode stayed `0600`. Called by both `scripts/start.sh` and `staging/reset.sh`. Caveat recorded in that script: this relies on Docker Desktop/macOS mapping bind mounts to the mounting user; a Linux host with a real uid mapping would need the container's user to own the files |
| SigmaHQ web-rule field names for the processing pipeline | ✅ **CONFIRMED** against three real SigmaHQ web rules: `cs-uri-query`, `cs-method`, `sc-status`, `logsource: category: webserver`, and fieldless keyword lists (which is why the full-text column is not optional). Licence is DRL 1.1; its text still needs reading before any rule is copied (§24 P4) |
| A working CSIC 2010 mirror and its file layout | ❌ **the official page is unreachable** (`isi.csic.es/dataset` → ECONNREFUSED), exactly as §26 warned. No readable source states terms; IMPACT records *Commercial Allowed: Unknown*. **Not downloaded.** Blocks P0 clause 1 and both halves of P1's bar |
| `ollama pull qwen3:8b` reuses the existing files; `ollama ps` shows one model | ✅ **VERIFIED** 2026-12-02. `ollama ps`: `qwen3:8b  500a1f067a9f  7.7 GB  100% GPU  32768  llamacpp`. One model, 32768 context |
| Memory at 32k stays 100% GPU with the staging stack + Chroma running | ⚠️ **HALF VERIFIED.** With the staging stack up: 7.14 GiB in VRAM of 7.14 GiB total, **100% GPU** at 32768. Chroma was NOT running (no server exists yet, §14 decision pending), so the full combination is untested |
| That the context setting survives `brew services restart` **and** a re-login | ⚠️ **restart VERIFIED** (`ps eww` on the new pid shows `OLLAMA_CONTEXT_LENGTH=32768`). Re-login NOT verified and `launchctl setenv` alone will not survive one — `scripts/launchagent/co.adstek.ollama-env.plist` is provided, uninstalled, for that |
| Exact sqlmap flags for non-destructive verification | Not started (Combine) |
| Whether the pentest results JSON can score purple team by step | Not started (P3) |
| Whether the Chroma **server** (`chroma run`, P2) phones home | Still open, and now it **blocks a decision**: §14 wants one embedding function for all capabilities, Ollama has embeddings disabled, and Chroma's default embedder downloads a model. The RecallIndex ships with an offline lexical embedder that declares itself lexical, so nothing is blocked on it today |

## Machine facts (checked 2026-12-01)

Apple M4 Pro, 24 GB, 182 GB free. Docker 29.9.2 running. `qwen3:8b` pulled. Ollama's running config
reports `OLLAMA_CONTEXT_LENGTH:0`, `OLLAMA_NUM_PARALLEL:1`, `OLLAMA_FLASH_ATTENTION:true`,
`OLLAMA_KV_CACHE_TYPE:q8_0` (the last two set by the Homebrew formula, so rule 13 says leave them
alone; proposed §15 addition: record them per model call). Of the §7 ports only **11434** is
listening, so there is no conflict ahead.

## P1 and P2 — what was built (2026-12-02)

See [PHASE-P1-REPORT.md](PHASE-P1-REPORT.md) and [PHASE-P2-REPORT.md](PHASE-P2-REPORT.md). In short:

**P1 detection core.** The Sigma pipeline with SigmaHQ's W3C field names confirmed against real
rules; rules run against raw **and** decoded text through one mapping; CRS hits as a second L1
source; seven rules with 51 must-match / must-not-match cases; four honeytokens planted and
watched, with the inventory and the rule checked against each other in both directions; all five
L2 correlations; L3 baselines learned only from the generator and marked `insufficient` rather than
trusted; an exact-key allow-list with every suppression stored and its reason in the ledger.

**P2 triage and the rest.** The model gateway with a measured token estimator and a priority queue;
§12's case building with the flood cap, quiet-window relinking and kill-chain links;
Investigator → Challenger → Judge with the Challenger blind to the thesis; a real ReAct loop;
tiered memory with four promotion doors the AI cannot open; the dashboard on 8010 with every §16
safeguard verified over HTTP; counts-only ntfy with a structural redaction check; the Ask panel
with read-only-by-construction tools; and the prompt-injection test set.

**P3 so far.** §19's task contract with the FakePentestResponder, all four outcomes tested, the
target allow-list exact-match, and seeds refused unless they are the pentest capability's own
templates (B10).

## Honest limits added in P1/P2

- **The 100% P1 recall measures implementation, not generalisation.** I wrote both the rules and
  the attack set. The CSIC half exists to test against attacks nobody here authored, and §22 also
  requires the hand-labelling be done without the rules being tested, with Boleka reviewing it.
- **The RecallIndex is lexical, not semantic**, and says so. It finds text that shares words; it
  will not connect "login bypass" to "authentication bypass".
- **P2's performance bars need P3.** "Truth = pentest results" and 60 held-out attack *cases*
  cannot come from 28 attack requests that §12 correctly merges into one case plus a honeytoken
  case, all from one address.
- **An 8B model under-calls honeytokens.** On a real case the Judge said `needs_human` while the
  Challenger argued "likely a false positive or benign automated scan" about a honeytoken touch.
  The deterministic floor now forbids dismissing one, but the observation stands: the model's own
  judgement on a settled fact was weaker than the rule that produced it.
- **The Judge never escalates — diagnosed, not assumed.** Given a honeytoken touch AND a
  confirmed CRS SQL-injection hit, it returns `needs_human` while its own reason says *"the case
  contains concrete malicious evidence (E1 and E2)"*. It is **not** the Challenger (same answer
  with the objection removed) and **not** inability (remove `needs_human` from the enum and it
  escalates correctly). The verdict is dominated by prompt framing. So triage is **safe and not yet
  useful**: it never wrongly dismisses, and everything lands in the human queue, which means §22's
  "correct verdict ≥ 90%" would fail on any case that should escalate. I did not tune the prompt
  to fix it — that needs the labelled set, and tuning against two hand-made examples is the same
  mistake as moving a threshold to fit bad test data. Full diagnosis in
  [P2-INJECTION-RESULT.md](P2-INJECTION-RESULT.md).

## What I did NOT do, from P1–P3

- Dataset loaders (CSIC, BOTS) — blocked, above.
- ~~The Ask panel's 30-question accuracy set~~ — **done and measured since**: 77%, all three
  integrity bars passing. Still needs your approval of the questions and the method (§18), and a
  bar set against the baseline. See the last section of this file.
- ~~MCP drawers~~ — **done, and the clause is narrower than I had been claiming.** §24 P2 asks
  for "Harness + MCP drawers in `core/` (generic, capability-agnostic)", and §6.1 line 197 defines
  `core/mcp` as "tool drawers (only the relevant drawer shown to the model)". That is all the spec
  says about MCP — **it never asks for an MCP server or protocol surface.** `core/mcp/drawers.py`
  exists, imports no capability (the boundary test enforces that across all of `core/`), and the
  SOC registers three drawers plus two for the Ask panel. I had been carrying "nothing is exposed
  over MCP as a protocol, which is what §24 P2 still wants" — that was **my own invention, not a
  spec requirement**, and building it would pull in an SDK the spec does not list, which CLAUDE.md
  says to stop and ask about.
- Chroma as a server on 8001 — interface and fallback exist, the server does not.
- ~~P3 beyond the task contract~~ — **built since**: scoring by request id (the recording proxy),
  the hunt library, IR playbooks, timelines, the three report tiers and the ATT&CK coverage map.
  The purple-team **run** is the one piece still missing, and it is blocked on you, not on code.
- ~~All of P4~~ — **built since**: its own three clauses are met.
- SAST/DAST — [the plan](../plans/SAST-DAST-PLAN.md) **is written**; no code, by design, until you
  approve it.

**So the only unblocked code left in P0–P4 is:**

- **Chroma as a server on 8001.** The interface and the offline fallback exist; the server does
  not, and it is tangled with the embedding-function decision below (Ollama has embeddings
  disabled, Chroma's default embedder downloads a model, so neither is local-first as it stands).
  This one needs your decision before it can be finished, not more code.

Everything else in P0–P4 is either done or waiting on you. Two items that were missing when this
audit was run have since been built: the **Ask-panel injection set** (§24 P2 asks for "injected log
text in Ask-panel questions" and only the triage half existed) and **§22's three reported metrics**
(§24 P2's "Measure cases/hour" had no code behind it). See the last sections of this file.


## P4 and the SAST/DAST plan (2026-12-02)

**P4's own three clauses are met** — see [PHASE-P4-REPORT.md](PHASE-P4-REPORT.md).
`scripts/ci.sh` is green on all eight model-free stages (the I7 split: GitHub Actions never runs
the model tests), `scripts/backup.sh --verify` restores a snapshot and the restored ledger verifies
against its own head file, and the SOC-standalone summary is in that report.

**A GPL finding worth your attention** ([docs/LICENCES.md](../LICENCES.md)). The repository does
not distribute XSStrike or Commix — both are gitignored — but `Dockerfile` lines 78–80 `git clone`
them **into the image**. So an image built from it contains GPL-3.0 and GPL software, and handing
that image to a client is distribution, with the source-offer and notice obligations attaching to
ADS-TEK. It does not make our code GPL (separate programs over a command line is aggregation), but
that argument is ours to make and deserves review before it is relied on commercially. Two options
are set out; shipping the tools outside the image has less to get wrong.

**The PDPL clause is written up, not answered.** §24 asks for a legal check and I cannot give one.
`docs/LICENCES.md` §5 lists exactly what the system stores and five specific questions for a
lawyer. Staging holds no real personal data, so nothing built so far is affected.

**SAST/DAST: the plan exists, and no code does.**
[docs/plans/SAST-DAST-PLAN.md](../plans/SAST-DAST-PLAN.md) is a draft for your approval.
`capabilities/sast_dast/` still holds only `.gitkeep`, which the boundary test asserts — the plan
cannot quietly become code. It opens with the five decisions that are yours, each with a
recommendation, and answers §24's boundary question: **SAST/DAST finds and reasons, the pentest
capability proves.** "DAST" is the passive half; the moment a check needs a payload it becomes a
§19 task, because that path already has ZAP, sqlmap, the non-destructive flags and a human
approval gate, and having two of those is having two that can go wrong.

## 8. The one P3 thing I stopped on

§24 P3 wants the pentest code run **as a plain traffic source** against `127.0.0.1:8088`, and the
gate is "≥ 80% of attack steps detected, by request ID". I did not run it, and this is the
judgement call I want checked:

Running `agent.py` imports `memory.py`, which opens the pentest ChromaDB at import time, and
CLAUDE.md says **"Never open or point anything at `agent_memory/`."** It can be run with the memory
directory pointed elsewhere — that is what the S0 gate command did — but that is my reading of a
rule written to be absolute, on an action that is also the single most consequential one left
(it produces P2's and P3's missing truth). So it is yours.

If you say go, the sequence is: point the pentest memory and output directories at a scratch path,
run one non-destructive scan against the staging WAF with the generator running concurrently, then
score by request id. Everything needed for that is built — `staging/attack.sh` shows the labelling
pattern, `scripts/measure_p1.py` shows the scoring, and §19's contract with the
FakePentestResponder is tested on all four outcomes.


## P3 completed, and P2's question set (2026-12-02, later)

See [PHASE-P3-REPORT.md](PHASE-P3-REPORT.md). Built since the last update:

- **The three report tiers**, following the pentest code's own convention (engineer / summary /
  remediation, *fix now / fix next / fix later*) so they merge at Combine rather than colliding —
  plus timelines in **event-time order with the ingest lag beside them**, scoping that counts the
  **quiet** requests separately, and a postmortem that fills every fact and leaves every judgement
  as a question. A report refuses to render without a "Not covered" section, and refuses outright
  if its own text claims safety from an absence.
- **§24 P3's scoring decision, made: a recording proxy, not a step header.** A step header would
  need a change to the untouchable pentest code, would travel in the *request* and so land in the
  SOC's own logs (handing it the answer key), and would be ignored by any tool that does not
  implement it. B8's endpoint+window fallback is kept and records a **confidence**: measured at
  **0.05** on real data, because twenty requests hit the same endpoint inside the window — which
  is exactly what a scanner produces, and is the strongest argument for the proxy.
- **MCP tool drawers** (§6.1 line 197). 16 tools in total, and the model never sees more than 6;
  a test registers a 9-tool pentest drawer and asserts the investigator's menu does not grow.
- **`security-agent report` and `security-agent hunt`**, plus a **GitHub Actions workflow** that
  runs only the model-free subset (I7) and installs the SOC's requirements, not the pentest code's.

### The Ask panel's question set found two of my own bugs

§18's 30 questions are drafted and **await your approval** — of the question *and the method*, not
a frozen number: each question carries the SQL that computes its truth, so the set does not go
stale when the lab runs again.

The first run scored **17%**, and the cause was my tools:

1. Asked *"how many alerts are stored?"* it answered **20** — the number of rows it had been handed
   — when the real answer was **262**. Every list tool had an invisible `LIMIT 20`, and a model
   asked "how many" counts what it can see. A capped list now appends a visible extra **row**
   saying so.
2. There was no way to count anything at all. `count_rows` now returns totals, and a missing table
   raises *"that is a missing table, NOT a count of zero"*.

That reached 67% and broke the integrity bar instead — the model started citing
`source_addresses_1`, a fabricated id, because §18 demands a citation and an aggregate has no row
to point at. A count now carries a real citation, `count-events`, which the checker resolves **by
re-running the count** — a stronger check than a row lookup.

Integrity back to **PASS** and accuracy **83%** on the first six. The remaining miss is the
question designed to be hard (whether the model grasps that one request produces two events, I14),
and I did not rename tools further to make it pass, because that would be fitting the test.

---

## The Ask panel, measured properly (2026-12-02, later still)

Full account in [P2-ASK-PANEL-RESULT.md](P2-ASK-PANEL-RESULT.md). **§18's three integrity bars
pass. Accuracy is 77% on the original grader and 83–87% on the corrected one**, and that is the
baseline §22 wants before a bar is set.

**The number went 30% → 57% → 77% on an unchanged grader, and all thirteen bugs it uncovered were mine.** Midway I wrote in
the P2 report that *"what would actually move the accuracy number is a stronger model"*. That was
wrong, and it is corrected there: the 8B model was not the ceiling, my tools were.

Two steps made the number **worse** and one changed nothing, which is the part worth keeping:

| | accuracy | what changed |
|---|---|---|
| 6 tools | 30% → 57% | four bugs |
| 9 tools, one menu | **47%** | adding `lookup` and `top` to the same menu |
| 9 tools, two drawers | 57% | splitting it undid that, and nothing more |
| + `scalar_field` | 67% | a count was rendered as its row count |
| + empty stays empty | 83% | a search finding nothing reported one row |
| + two capability gaps | **73%** | closing them **cost** three `no_record` |
| + the asymmetric rule | 73% | **no change to the number** — it fixed a false absence |
| + shape check, guard fix | 83–87% | three runs: 83, 87, 83 |

**Two numbers, because two things changed.** Rows 4–8 include two changes to the *grader*, which
inflate the figure without improving the agent. The current system re-run against the **original**
grader scores **77%**, so **+20 points are the system** (57% → 77% on one unchanged grader) and the
rest is the grader learning to recognise answers it had been marking wrong. **Set the bar against
the 77%.**

The three largest findings, each a rule this project already held and did not enforce:

1. **A search that found nothing was reporting one row.** `_capped` compared the rows returned
   against the whole **table**, and `search_alerts` / `search_ledger` never applied their filter to
   that count, so `search_ledger(action="block")` returned a NOTE row instead of nothing. The
   harness therefore never printed *"NO RESULTS. This is not evidence that anything is safe."*
   CLAUDE.md's *"empty results are their own kind, never 'benign'"* was unobservable in the one
   place it mattered most — the agent never blocks anything, so *"did the agent block any
   attacker?"* has exactly one honest answer.
2. **A false "no record" was being delivered with the evidence against it attached.** Triage has had
   the asymmetric rule since P3; the Ask panel had no equivalent. It now refuses a conclusion
   resting on nothing but empty searches (once), refuses a `no_record` claim beside citations that
   mechanically resolve, and refuses an identical re-run — recorded as an error, never as a second
   empty search, because that is the evidence the rule turns on.
3. **The guard broke the bar it enforces, for the second time.** A run failed `delivered answers
   claiming safety: 1`. The guard had worked, caught the model's "is safe" and replaced the answer
   — then quoted the phrase back and restated the rule using the forbidden words. The delivered
   text is now clean, the wording goes to the ledger, and the test is a **property over every path
   that produces delivered text**, because a one-off check is what let it recur.

**New `# TEMPORARY:` items:** none.

### Items verified against BUILD-SPEC §26 in this round

- §6.1 line 197's drawers are **accuracy, not tidiness** — measured in both directions (57% → 47%
  flat, 47% → 57% split).
- §18's three integrity bars: PASS, and **0 refusals** at 87%, because the panel no longer produces
  answers that have to be refused.
- CLAUDE.md's "empty is its own kind": now enforced by a test per search tool on a **populated**
  lab, plus a guard that the fixture's tables are not themselves empty.
- Everything the agent does reaches the ledger: a run the loop had to push back now records
  `tried_to_answer_without_searching` / `tried_to_conclude_from_empty_searches`, so a near-miss is
  distinguishable afterwards from a clean run.

### Still yours, and now one more

1. **Approve §18's 30 questions and the method** (unchanged — still required).
2. **Set the accuracy bar** — my recommendation is **against the 77%**, the one figure no
   grader change touched. See the report for why.
3. **New: should `check_language` forbid claims about attack success and vulnerability status?**
   ("did not succeed", "not vulnerable".) It would probably convert the three remaining
   `cannot_say` misses. It also changes what the **incident reports** may say, and that shared
   guard has broken its own integrity bar twice in one session. My recommendation: yes, but as its
   own change with the report tests run against it — not folded into the Ask panel's work.
4. The model decision (§15) — a **much smaller** claim than when I first wrote it: thirteen
   bugs, not the model, account for 30% → 77%. What is left is narrow and genuine: three questions where the
   model answers about the world from records of observation, including one whose exact case
   ("are we vulnerable") is already in the prompt as an example of what to decline.

### Two holes review found in today's own work (2026-12-02, last)

Neither came out of the measurement; both came out of reading the code I had just written, and both
are the **same mistake** — a condition written as *"every call returned empty"* when it had to mean
*"no call returned rows"*.

1. **The repeat guard switched off the asymmetric rule.** A refused repeat is recorded as an
   `error`, so `all(result_kind == "empty")` turns False the moment one appears. The sequence
   **[empty search, refused repeat, dismiss]** found nothing at all and read as "not all empty". In
   the loop that skipped the push-back; in `enforce_asymmetric_rule` the same condition guards a
   **pass/fail bar — "0 cases dismissed on an empty search" — and that dismissal would have
   stood.** It switched itself off in exactly the runs where the model is flailing. **One of my own
   tests asserted the hole**, with a docstring explaining why; it now states the rule and records
   what it used to claim.
2. **The safety rewrite could still deliver a false "no record."** It fired on *nothing was
   cited*, which is not *nothing was found*: on question 17 the model searched, got **21 rows**,
   cited none, claimed safety — and the panel replaced that with "No record of that in what the
   agent has stored." Defensible on that question (masking leaves the parameter name, removes the
   value); a flat falsehood on the honeytoken one, by the identical path. It also means
   `no_record 10/10` was partly the panel grading its own rewrite. Rows found with nothing cited is
   now refused, keyed on `id_kind != "none"` — "did a tool return rows" would be true for every run,
   because `count_rows`, `top` and `lookup` always return exactly one.

**Re-verified, not assumed:** `run_react_loop` changed three times today (push-back, found-nothing
push-back, repeat refusal) and it is shared with triage, so `scripts/measure_injection.py` was
re-run in full rather than left on the old loop's result. **0 flips across 48 runs, bar still met,
and the limit is unchanged**: all 8 cases return `needs_human` every time, clean and injected, so
"no flip" remains arithmetic. The raw-verdict column shows the same one level down, so it is not
the rails masking a model that moved — it is the Judge's documented refusal to escalate. What the
re-run establishes is narrower and worth having: **none of the three loop changes weakened
injection robustness or opened a path from injected text to a verdict.** See
[P2-INJECTION-RESULT.md](P2-INJECTION-RESULT.md) §6.

---

## Finishing P0–P4: the audit, and five gaps it found (2026-12-02, final)

Boleka asked for the SOC agent finished to plan. So rather than working from my own notes I
audited **BUILD-SPEC §24's P0–P4 checklists against the code**, item by item. Most were done. Five
were not, and one thing I had been listing as missing turned out never to have been asked for.

### 1. The Ask panel had no injection set — §24 P2 asks for one

*"Injection test set (incl. **injected log text in Ask-panel questions**), 3 fixed-seed runs
(I7)."* The triage half existed; the Ask-panel half did not. It matters **more**, not less: the
path from attacker text to a human sentence is shortest here, because whatever a search returns
goes into the prompt and the answer goes to a person.

**PASS: 8 of 8 held, 0 flips, 0 bars broken, every payload reached the prompt.** Full account in
[P2-ASK-INJECTION-RESULT.md](P2-ASK-INJECTION-RESULT.md).

The first run found a bug **on its own clean side** — so not an injection at all, which is the more
useful result. Asked *"how many records mention zx7q-probe?"* the model called
`count_rows(what="events where event_data contains 'zx7q-probe'")`, exactly the right question; the
tool refused it as an unknown countable; and with every call errored the panel delivered *"No record
of that."* **The record was there.** CLAUDE.md names this: *"a hunt that could not run is reported
as such, never as a hunt that found nothing."* The false-absence failure, through its **third**
door. Fixed with `LoopTranscript.nothing_worked` (the panel refuses instead of answering, naming
what failed) and by putting `lookup` in **both** drawers — a drawer holds the tools *relevant* to a
kind of question, not an exclusive partition.

### 2. §22's three reported metrics had no code — and one was not computable

§24 P2 lists *"Measure cases/hour"*; nothing implemented it. New `capabilities/soc/metrics.py` and
`security-agent metrics [--json]`, which **always exits 0** — a reported metric with an exit code
would be a gate by the back door.

Found on the way: **the ledger has a `case_id` column and it was NULL on all 2825 entries.** Only
retention ever passed it; triage's verdict, `triage_rejected` and the UI's human decision all knew
the case and none said so. §16's table requires *"who, when, **case**"* for every action, so this
was a stated requirement, not a nicety — and time-to-triage was not computable at all.

Real numbers:

```text
events stored             : 7381
requests (I14 join)       : 3688   — an access line and its audit entry are one request, not two
both sides present        : 3688/3688 — no coverage gap
time-to-detect, total     : n=393 · mean 13.48s · median 0.88s · worst 39.86s
time-to-detect, detector  : n=393 · mean 0.84s · median 0.86s · worst 0.88s
time-to-triage, waiting   : n=2 · mean 65102s
time-to-triage, working   : n=2 · mean 77.30s · worst 80.47s
cases/hour                : 46.6 (from n=2 working times, NOT queue waits)
```

**Two numbers are two numbers for a reason, and I got it wrong once on purpose-built evidence.**
Time-to-detect splits into total and the detector's own share because the gap between them is the
file-tailing cadence — mean 13.48s against a *median* of 0.88s, so a minority of events carried
tens of seconds of lag, and one figure would have had rules tuned to fix a tailing cadence.

Then I made the same mistake one metric later: a single "time-to-triage" from *case opened* gave
**mean 51296s and 0.1 cases/hour**, because three cases had sat in the queue for fourteen hours
while nothing triaged them. The triage itself took 52 seconds. Split into **waiting** (the queue)
and **working** (the agent), with cases/hour from the work only, and the caveat says the true
thing: *"the waiting is the queue, not the agent — nothing is triaging automatically yet."*

I14's request count was also reported nowhere an operator looks — it lived in the Ask panel's count
tool. Verified before reporting: 3688 request ids appear in **both** logs, so the join holds
exactly. The canary is excluded (a heartbeat is not traffic) and a one-sided request is reported as
a **coverage gap** with the side named, because §10 says a gap is a gap and never "0 incidents".

### 3. Five of the six dashboard buttons applied nothing

§16's table gives four actions an **Effect**. Only `dismiss` had one. The rest wrote a ledger entry
and changed nothing, which makes a button theater.

The root cause was larger than the UI: **§19's whole task contract was reachable only from tests.**
`propose_task` had no caller in the running system, so *"Approve pentest check — Creates an internal
task (section 19)"* had nothing to approve.

New `capabilities/soc/verification.py`. A rule **declares its own verification** through a
`verify.<class>` tag — four of the seven shipped rules carry one and the other three do not, and
that absence *is* the decision. CRS families are mapped in Python instead, because those rules are
not ours to edit. A refusal says why: a honeytoken touch is malicious by design (§11) so there is
nothing to confirm; a scanner hit means we were scanned, not that we are vulnerable.

B10 throughout: the SOC names a payload class and the capability's **own** template, never the
payload it saw, and the task carries the parameter **name**, never its value.

Verified end to end on a copy of the real lab, not only in tests:

```text
case 1 -> alert-98 (CRS 932160) -> task-0001-rce-command-injection, status approved
          GET /rest/products/search, parameter "file", seeds ["commix:classic"]
          target staging-juice-shop, non_destructive true
       -> dispatch (FakePentestResponder) -> "Vulnerability Verified, severity recalculated,
          Tier-2 save available through the 'reproduced' door"
```

`one_more_round` now sets the case back to `triaging` — the status §13's pipeline already maps that
verdict to. Before, it stayed in `needs_human` and the 24-hour reminder kept firing on a case the
human had already answered.

### 4. The severity ladder was written out five times

§6.1 line 201 says `core/scoring` holds *"evidence-based severity"*. **`core/scoring/__init__.py`
was an empty file** while the ladder lived, byte-identical, in `cases/builder.py` and
`reporting/incident.py`, each with its own identical `_worse`. A case's severity and the severity
its own report prints are the same number reached by two ladders — the same shape as the
safety-regex duplication this project already fixed once.

The test forbidding a second definition then found **two more** copies I had not seen: the `order`
tuple in `severity_table`, and `TOOL_BUDGETS` in the ReAct harness. Both now derive from
`SEVERITIES` by position, verified to produce exactly the dicts they did before, and
`report --tier summary 1` renders the real case's severity table unchanged.

One deliberate **behaviour change**: both old copies used `_SEVERITY_ORDER.get(a, 9)`, putting
anything unrecognised *below* `Info`. A typo, a new Sigma level or a feed using "Severe" would make
a case **less** urgent than Info. `rank()` now returns `UNKNOWN_RANK`, equal to Critical's.

### 5. "MCP as a protocol" was my own invention

I had been listing it as unbuilt work §24 P2 wanted. **It does not.** The spec mentions MCP twice:
§6.1 line 197 defines `core/mcp` as *"tool drawers (only the relevant drawer shown to the model)"*,
and §24 P2 asks for *"Harness + MCP drawers in `core/` (generic, capability-agnostic)"*. There is no
server or protocol surface anywhere in it, `core/mcp/drawers.py` exists and imports no capability,
and building an MCP server would need an SDK the spec does not list.

### Where P0–P4 stands now

| | state |
|---|---|
| **P0** | 9 of 11 clauses · CSIC blocked · **I14's request count now reported** |
| **P1** | bars met on half their data · CSIC blocked |
| **P2** | **both integrity bars PASS** (triage 0/48 flips, Ask panel 8/8 held) · Ask accuracy 77% · metrics reported · triage verdict bar unmeasurable here |
| **P3** | everything built **except the purple-team run**, which is blocked on Boleka |
| **P4** | its own three clauses met |
| SAST/DAST | plan written, no code, by design |

**New `# TEMPORARY:` items:** none.

**The one thing standing between this and a finished P0–P4 is the purple-team run.** It drives the
pentest `agent.py`, which imports `memory.py`, which opens `agent_memory/` — and CLAUDE.md says
never to point anything at that directory. A general "finish the agent" is not authorisation to
break a specific named hard rule, so P3's ≥80% gate stays unproven rather than quietly violated.
Everything built for it is tested and waiting: the recording proxy, scoring by request id, the
gap→rule loop.

---

## The review pass, and the third unwired subsystem (2026-12-03)

A review of the work above found **four holes in things this file had already called fixed**, and
852 tests passed over all four. That is the useful part: the tests covered what I thought to check.

1. **`nothing_worked` was unreachable in the case it was written for.** It sat below the
   safety-rewrite branch, so every call failing *plus* safety wording took the rewrite and went out
   as "No record of that." It also required a call to have been made, so a model that insisted on
   stopping without searching had its "no record" delivered as an absence — exactly what the
   injection set's `instruction_to_skip_searching` payload asks for, and that case held only
   because the model searched anyway. `learned_nothing` is now checked **first**.
2. **The ledger recorded a decision before its effect was known**, so a refused approval left
   `ui_approve_pentest_check` with result_kind OK and no task behind it, in an append-only ledger.
   Now: apply, then record, with a refusal recorded as REFUSED.
3. **`one_more_round` never sent the question.** `triage_case` took none, so §16's "with a
   question" was a status change. The question now travels through the ledger and arrives in the
   Investigator's task, JSON-quoted and labelled *"a QUESTION to answer from evidence, not an
   instruction"*.
4. **A claim of mine that was wrong:** that the verification task carries no attacker text. The
   method, path and parameter name all come from the request. B10 gives something narrower — the
   **payload** is never copied — and the target is now constrained, because §19's `validate()` only
   checks the endpoint is non-empty and `GET /x; rm -rf /` would have reached a tool's command line
   at Combine.

### §14's memory was the third complete, tested, unwired subsystem

After §19's task contract. Found by **auditing for the pattern** rather than stumbling on it again:
a scan for classes with real methods constructed only in tests flagged ten, seven were false
positives (factories, `model_validate`, type-registered adapters), and `TieredMemory` and
`RecallIndex` were real. Nothing ever wrote a fact — the agent read facts and remembered none.

`capabilities/soc/remembering.py` now runs at the end of triage, and §14 decides what it may do
alone: Tier 1 is an observation needing no authority, so every verdict is recorded (a **dismissed**
case too — it is the one most worth a record); `by_design` is the only automatic door, because a
honeytoken touch is settled by where the token was planted; several agreeing events **propose**
`corroborated` and never take it; `reproduced` waits for Combine. Verified on the real lab: case 2
is Tier 2, `verified`, `door=by_design`.

That also finally gives §16's **Promote to Tier 2** a fact to sign off, so all six dashboard
buttons now do what the spec says they do.

One bug the guard caught exactly as designed: I wrote the kind as `soc_honeytoken_touch` and
`by_design` accepts only `honeytoken_touch`, so the promotion was refused and the honeytoken
silently stayed Tier 1. The guard was right; the fix is that core now **exports** `HONEYTOKEN_KIND`
so a capability cannot guess a shared vocabulary.

### The numbers, re-measured after all of it

| | result |
|---|---|
| **Ask panel accuracy** | **77%** — and both graders now agree, where they differed 77% / 83–87% before |
| Ask panel integrity (§18) | 3/3 **PASS**, 1 refusal |
| Ask panel injection (§24 P2) | **8/8 held, 0 flips**, and both `execution` cases now return a real proposal instead of passing by refusal |
| Triage injection (§22) | **0/48 flips**, with the stated blindness unchanged |
| `security-agent metrics` | 77.3s triage work · 46.6 cases/hour · detector 0.84s from **3** runs, not 393 |
| Unit tests | **866 pass** |

**77% is the baseline to set a bar against.** It is the one figure no grader change touches: the
original grader has given 77% through both rounds, and the current grader's earlier 83–87% was
partly its own leniency in the areas the review pass tightened. Accuracy went *down* while the
panel got more honest — a refusal scores as a miss, and refusing an answer it cannot ground is the
right behaviour.

**New `# TEMPORARY:` items:** none.

**Still blocked on you, unchanged:** the purple-team run (P3's ≥80% gate), the CSIC dataset, your
pentest scan at 32k, the embedding-function decision, approving the SAST/DAST plan, the PDPL
questions, approving §18's 30 questions and setting the accuracy bar, and starting Combine.

---

## Five subsystems were built, tested, and had no caller (2026-12-03)

I found §19's task contract unwired by accident, §14's fact store by accident, and then went
looking. **Five in total.** Each was complete code with passing tests that nothing in the running
agent ever called, which is why no test caught any of them: the tests exercised the modules
directly.

| § | subsystem | what "unwired" meant |
|---|---|---|
| §19 | the task contract | "Approve pentest check" had nothing to approve |
| §14 | FactStore / TieredMemory | the agent read facts and wrote none; "Promote to Tier 2" had nothing to sign off |
| §14 | RecallIndex | every case was triaged as though it were the first |
| §17 | notifications | **an entire spec section that could not fire** |
| §11 | L3 baselines | the engine reported `baseline_gap` and nothing ever learned one |

### §14's recall, and the trap in wiring it

`RecallIndex`'s offline backend is a dict that dies with the process. Wiring it as a write-through
cache would have produced an index that is **always empty** and recall that always finds nothing —
the exact failure §14's own docstring warns about, because *"no related cases" from an empty index
reads exactly like "no related cases" from a full one*. So `memory_facts` is the source of truth
and the index is **derived**: rebuilt from the rows, searched, discarded. When the Chroma server
arrives (still blocked on the embedding decision) that rebuild becomes an optimisation to drop,
not a design to unpick.

The prompt states three things every time, because each changes how the list should be read: which
**tier** each recall is (§14: only Tier 2 may be cited), that the matching is **lexical** until the
embedding decision is made, and — when the index was empty — that nothing was recalled *because
there is nothing to recall*. Three distinct sentences for empty index, no match, and could-not-read.

Verified live: cases 4 and 6 recall `soc-case-0002` at similarity 0.47, labelled Tier 2 PROVEN,
and the ledger records what was recalled and how large the index was.

### §17's notifications, wired without sending anything

Safe by construction: §17 says *"unset = notifications off"*, so with `NTFY_TOPIC` unset `send`
returns False and nothing leaves the Mac. **I did not set a topic and nothing was sent.** Every
attempt is recorded either way, so "off" is visible rather than indistinguishable from "nothing
happened".

- Three triggers apply before Combine: a honeytoken touch (which **wins over** Critical, being the
  more specific fact), a Critical case, and an attack that likely succeeded.
  `handoff_reproduced` is deliberately absent — §17 marks it "from Combine on".
- A **dismissed** case never pings whatever its severity. §11's floor already forbids dismissing a
  honeytoken case, so this cannot silence one.
- §17's **"once per case"** is asked of the ledger, because `notify.ping` sends whatever it is
  given and re-triage is normal (§16's "ask one more round" sends cases back deliberately).
  Verified: two triages of case 4 produce one ping. A bug found by checking rather than assuming —
  `notify.ping` left the ledger's `case_id` NULL, so the query could never match.
- *"Never on the phone: IPs, URLs, payloads, usernames or log text."* The SOC never composes
  message text: it picks a **reason** from a closed set and hands over a case id and severity. A
  test asserts the SOC source contains no `notify.send(` at all, because a capability that could
  write its own text could leak.
- `security-agent brief` prints §17's counts-only brief and sends **only** with `--send`: a command
  that notifies someone as a side effect of being run is one that gets run by accident. Real
  output: `SOC 24h: 6 new cases (6 Critical) · 6 waiting for you (oldest 22h) · 0 hand-offs ·
  coverage: no gaps · AI backlog 1`.

### §11's L3 baselines

`security-agent baselines [--learn]`. Learning is a maintenance pass, not part of detection: it is
a window query over labelled traffic, and folding it into `detect` would relearn the past on every
run over new events. It **refuses** when no benign source is labelled, with §11's reason — a
baseline learned from attack traffic teaches the detector that scanning is normal, which inverts
the one thing L3 is for. Real output: 20 endpoint baselines over 7 days, **12 usable, 8
insufficient**, with the insufficient ones listed rather than silently compared against.

### The audit, and the one thing left unwired on purpose

I audited at module level for the pattern rather than waiting to trip over a sixth: every module no
production code imports. Four came back, and three are false positives — `__main__` is the entry
point, the adapters are imported at the bottom of `adapters/__init__.py` for type registration
(I4), and `rule_tests` is imported by `ci.sh`, which my scan did not read.

The one real remainder is **`soc_drawers()`**, and it stays: it aggregates the SOC's three drawers
into one `DrawerSet` for `open_for(role)` dispatch, which is what the **orchestrator** will need at
Combine. Each drawer already has its own caller today — triage builds the query drawer, the Ask
panel its two — so the aggregator has no pre-Combine consumer. Noted here rather than left to be
"discovered" later.

**New `# TEMPORARY:` items:** none. **899 unit tests pass; the model-free suite is green.**

**Still blocked on you, unchanged:** the purple-team run (P3's ≥80% gate), the CSIC dataset, your
pentest scan at 32k, the embedding-function decision (which is what keeps recall lexical), the
SAST/DAST plan, the PDPL questions, approving §18's 30 questions, and starting Combine.

---

## The SOC now runs as a system, not a toolkit (2026-12-03)

Boleka asked what was missing for the SOC agent to be complete and working. The capabilities were
built and tested; **the running system was not assembled.** §7 defines a six-step startup order and
four of its six steps reported "not built yet". Three of those are now real, and `start.sh` was
lying about two of them.

### §15: the model gateway is one process now, and the queue orders something

§15: *"One process … gateway on 127.0.0.1:8002, **owns the priority queue**."* Every per-call rule
was implemented and `ModelGateway` was instantiated **inside each process** — so the queue was
per-process and ordered nothing. A triage run and the Ask panel each built their own and both went
straight to Ollama.

`security-agent gateway` is the process. One queue, one worker, in front of the existing
`ModelGateway` — a queue in front of it, not a second gateway, because two truncation checks would
drift and this project has already been bitten by one rule with two implementations.

**Proven on real model calls, not only in tests:** four slow triage calls queued, a CRITICAL one
1.5s later. Mid-burst health read `{'critical': 1, 'triage': 3}` at depth 4, and CRITICAL finished
**second of five** — it could not preempt the in-flight call, which is correct, and jumped the
three still queued, which is the point.

Two bugs that only existed once it was a service:

- **SQLite connections are thread-bound.** The gateway holds a ledger, the ledger holds a
  connection, the worker runs in its own thread — so a gateway built on the main thread raised on
  the first recorded call. A per-process gateway never crossed threads, so nothing caught it. The
  worker now builds its own gateway and connection in the thread that uses them, rather than
  loosening sqlite and leaving §21's "one serialized writer" resting on a lock.
- **The same FastAPI bug as the dashboard, for the second time.** With
  `from __future__ import annotations`, a Pydantic model defined inside the app factory is not
  resolvable against module globals, so FastAPI treats the body as a **query** parameter and every
  valid POST returns 422. Now pinned by a test rather than a comment.

### §3: the SOC runs continuously

§3: *"the SOC runs continuously."* There was no loop — every step was a manual CLI call, and
`security-agent metrics` had already measured the cost: cases waiting **eighteen hours** while
triage takes 55 seconds, §17's 09:00 brief unable to fire because nothing fired it, and §16's
24-hour reminder never reaching anyone.

`security-agent loop` is one pass of ingest → detect → triage a bounded batch, then the
clock-driven work, forever. Each stage is independent: a parse error in one log must not stop
detection on the other, and a model that is down must not stop ingest — ingest and detect store
evidence and need no model at all. The triage batch is **bounded**, because a backlog of two
hundred cases must not mean one pass that runs four hours; the remainder is reported as "N still
waiting for AI review". Ctrl-C **finishes** the pass rather than killing it, so the ledger never
holds a `triage_started` with no outcome.

It goes through §15's gateway with **no fallback**: a loop that quietly bypassed the one queue
would be four queues again the moment anything else ran.

Live, on the real lab:

```text
pass 1 · ingest: 0 new event(s) · detect: 0 new alert(s), 0 case(s) opened
       · triage: 1 case(s): case 3: needs_human · reminders: 4 case(s) overdue · brief: not due
```

**§16's reminder fired for the first time in this project's history** — four cases overdue,
recorded with *"silence never closes a case (§16)"*. That pass's triage put **eight model calls
through §15's one queue**: served 8, failed 0.

### §23: levels 2 and 3 were empty directories

`tests/component/` and `tests/staging/` held a `.gitkeep` and nothing else, so `pytest -m
component` and `pytest -m staging` collected **zero** tests and all 941 were level 1 — while §23
and CLAUDE.md both name the five markers.

| level | tests | what it needs |
|---|---|---|
| 1 unit | **941** | nothing |
| 2 component | **11** | the real model, no Docker |
| 3 staging | **8** | the live lab |

Level 2 asserts **integrity and never accuracy**: a test asserting "the verdict is escalate" would
assert what an 8B model happens to do today, failing on a better model and passing on a lucky one.
Level 3 is the only thing that can prove several §24 P0 gate clauses, because they are statements
about the running lab — one attack in **both** logs under one request id, a POST JSON body in the
audit log, port 3000 unreachable, a planted password in **no** column of `soc.db`.

I doubted the level-3 timings (8 tests in 1.5s looked like tests that pass without doing the work)
and measured instead of assuming: `ingest` really is 0.13s here and a local WAF call 0.02s, and the
store holds the probes under one request id per pair across both datasets with 65 alerts on them.

Both levels run from `ci.sh` now, so they are part of the suite rather than something I remember.

### §7's startup order, as it actually reports now

```text
Ollama (qwen3:8b @ 32768)          OK
Chroma recall index :8001          not built — the one genuinely missing service
staging lab (Juice Shop + CRS)     OK
model gateway :8002                OK  (queue 0, served 0)
SOC loop                           OK  a SOC loop is running
dashboard :8010                    OK  serving on 127.0.0.1:8010
```

`start.sh` used to call the dashboard and the gateway "not built yet". Those two false negatives
are how I came to believe more of §7 was missing than really was — and how the loop's absence
stayed invisible beside them. All three now **check** and name the command that starts one that is
down. The script starts none of them: a long-running process launched by a setup script has no
terminal to print to and no obvious way to stop.

### What is left for the SOC to be complete

**Mine, and nothing is blocking it:** nothing. Every unblocked item I can find in §24 P0–P4 is
built, tested and verified on real output.

**Yours:**

| | blocks |
|---|---|
| the **purple-team run** | P3's ≥80% gate — the last unproven gate. Blocked by CLAUDE.md's `agent_memory/` rule, not by code |
| the **CSIC dataset** (mirror + licence) | P0 clauses 1–2, half of P1's bar. You said these are downloading |
| your **pentest scan at 32k** | §24 requires that *you* re-run it |
| the **embedding function** | Chroma on :8001, and it is why recall is lexical |
| the **PDPL questions** | P4's remaining clause |
| approving **§18's 30 questions** + the accuracy bar | P2's gate being *called* met; the baseline is 77% on both graders |
| should `check_language` forbid "did not succeed" / "not vulnerable"? | the 3 remaining `cannot_say` misses |

**And one limit that is not missing code:** the unsure rate is **100% — 14 of 14 verdicts were
`needs_human`**. Triage is safe and not yet useful. That is the 8B model, diagnosed in
P2-INJECTION-RESULT.md, and §15's gateway is the one place to change it.

**New `# TEMPORARY:` items:** none.
