# STATUS — ADS-TEK Security Agent

**Updated:** 2026-12-02 · **Phase:** S0 done · **P0 near-complete, NOT passed** — the lab runs and
9 of 11 gate clauses are proven against real WAF traffic; **2 clauses are unmet and both need
Boleka** · **`pytest -m unit`: 416 passed**

## Where we are

S0 is complete and its gate passed ([PHASE-S0-REPORT.md](PHASE-S0-REPORT.md)). Boleka said to
start P0 on 2026-12-01.

**The staging lab now runs.** Docker Desktop was restarted (Boleka's go-ahead, 2026-12-02), which
cleared the wedged container. Real traffic has been through the WAF, both logs ingested, and the
whole pipeline proven end to end — see [PHASE-P0-REPORT.md](PHASE-P0-REPORT.md).

**P0 is NOT passed.** 9 of the 11 gate clauses are proven with real output. Two are unmet, and both
are Boleka's:

1. **CSIC ingested twice** — no dataset. Not started on purpose: CLAUDE.md says to stop and ask
   when a dataset licence is unclear. Needs a mirror Boleka is happy with and his go-ahead.
2. **`ollama ps` shows one `qwen3:8b` at 32768** — `OLLAMA_CONTEXT_LENGTH` is unset. The spec's own
   step ends with *Boleka re-runs one pentest scan*, and restarting Ollama affects whatever else is
   running. Nothing in P0 is blocked on it: no SOC code calls the model until the P2 gateway.

**What the real traffic cost in corrections.** Running it found **four secret leaks** (all B9 gate
violations), **two masking bugs that corrupted the stored JSON** — one of them also destroyed the
nanosecond timestamp — **five wrong field paths** in the Coraza adapter, a **`blocking` profile
that wrote into the log the SOC ingests**, and, the serious one, that **the join I reported as
solved last session was impossible**.

Two of those I found only because I was pushed to check further after already marking B9 met:
cookie values leaked unless the cookie's *name* was a sensitive word, and CRS echoes the whole
field value it matched inside, so a password reached the store through `messages[].data.data`.
**I had marked gate clause 7 met before it was** — the first check looked only at the `events`
table. It now covers every table, the raw database bytes, the WAL and the head file, via
`scripts/check_b9.py`, which is demonstrated to fail when it should.

Details in the phase report §3 and §5. No pentest file was touched.

Local commits on `main`, nothing pushed (most recent first): `0b8267d`, `9c4a9f1`, `6e68c54`, `685e481`, `1b86fbc`, `83b6656`, `7b4b418`, `af5943d`, `cb06487`, `db8373c`, `0b70921`, `7b97ca9`.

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
2. **The Ollama context change**, when convenient. Not blocking: nothing built so far touches the
   model. The §7 conflict stands — Ollama is a Homebrew LaunchAgent, not `/Applications/Ollama.app`:

   ```bash
   launchctl setenv OLLAMA_CONTEXT_LENGTH 32768
   ```

   ```bash
   brew services restart ollama
   ```

   Then one pentest scan (non-sabotage rule). Proof needed: `ollama ps` at 32768 after the restart
   **and** again after a re-login, since `launchctl setenv` durability here is untested.
3. **A CSIC 2010 mirror.** I will quote its own stated terms and ask before downloading anything.
4. Still open from S0: the gate-deviation form, the token counter (suggest P2), the commit policy.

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
| SigmaHQ web-rule field names for the processing pipeline | Not started (P1) |
| A working CSIC 2010 mirror and its file layout | Not started; needs item 3 |
| `ollama pull qwen3:8b` reuses the existing files; `ollama ps` shows one model | **Half verified** (2026-12-01): `ollama list` shows both tags at ID `500a1f067a9f`. "One loaded model" not verified: `ollama ps` is empty, nothing loaded |
| Memory at 32k stays 100% GPU with the staging stack + Chroma running | Not started. The estimate predates `OLLAMA_KV_CACHE_TYPE=q8_0`, found 2026-12-01 |
| That the context setting survives `brew services restart` **and** a re-login | Open, needs item 2 |
| Exact sqlmap flags for non-destructive verification | Not started (Combine) |
| Whether the pentest results JSON can score purple team by step | Not started (P3) |
| Whether the Chroma **server** (`chroma run`, P2) phones home | Open, P2. In chromadb 1.5.9 the Python client's posthog `capture()` is a no-op (`pass`); the `chroma run` server is unchecked |

## Machine facts (checked 2026-12-01)

Apple M4 Pro, 24 GB, 182 GB free. Docker 29.9.2 running. `qwen3:8b` pulled. Ollama's running config
reports `OLLAMA_CONTEXT_LENGTH:0`, `OLLAMA_NUM_PARALLEL:1`, `OLLAMA_FLASH_ATTENTION:true`,
`OLLAMA_KV_CACHE_TYPE:q8_0` (the last two set by the Homebrew formula, so rule 13 says leave them
alone; proposed §15 addition: record them per model call). Of the §7 ports only **11434** is
listening, so there is no conflict ahead.
