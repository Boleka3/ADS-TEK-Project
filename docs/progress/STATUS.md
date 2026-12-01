# STATUS — ADS-TEK Security Agent

**Updated:** 2026-12-01 · **Phase:** S0 done · **P0 in progress** — the local pipeline runs and the
capability boundaries are enforced; the staging lab is **blocked on a wedged Docker container** ·
**`pytest -m unit`: 364 passed**

## Where we are

S0 is complete and its gate passed ([PHASE-S0-REPORT.md](PHASE-S0-REPORT.md)). Boleka said to
start P0 on 2026-12-01.

**P0 split in two.** Everything that runs locally is built, tested and verified by hand. Everything
that needs a Docker pull, the Ollama context change, or a real Coraza audit entry is written but
**unverified**, and waits for Boleka at the Mac. No pentest file was touched.

Local commits on `main`, nothing pushed: `ce5baea`, `af03957`, `663dde4`, `5322b48`, `7b97ca9`,
`0b70921`, `db8373c`, `cb06487`, `af5943d`.

## P0 — done and verified (§24)

| Task | Where |
| --- | --- |
| Event schema (pydantic, ECS-style), UTC + original time, `http.request.id` | `soc/events.py` |
| Masking: hash the original first, then mask, then store (B9) | `soc/masking.py` |
| SQLite store: WAL + busy timeout, `REGEXP` registered (I5) | `core/store.py` |
| Idempotent ingest: unique `(source, offset, sha256)` (I5) | `soc/event_store.py` |
| Metrics: access line + audit entry = one request (I14) | `event_store.count_requests()` |
| Adapters registered by type (I4) | `soc/adapters/` — but see **"written but not verified"**: the golden lines are ones I wrote, not real log output |
| Rotation-aware tailing | `soc/tailer.py` |
| Heartbeat + synthetic canary; "source silent" | `soc/ingest.py` |
| Retention: purge by ingest time, keep cited, exempt datasets (I13) | `soc/retention.py` |
| Ledger: one serialized writer, hash chain, UPDATE/DELETE triggers, `data/ledger.head`, `verify_ledger` (I5, I14) | `core/ledger/`, `security-agent verify-ledger` |
| A runnable, config-driven ingest command | `security-agent ingest [--purge]` |

Proven by running it, not by tests passing alone:

- re-reading both logs from the start inserts **0** and reports **2 duplicates**; 2 events join to
  **1 request**; a malformed line is rejected with its offset and reason
- `security-agent ingest` against the real `config/default.yaml`, one line in each log: 2 stored,
  **1 distinct request** (the two logs joined on one id, I14), the bad line rejected at its byte
  offset, a second run reported 0 new, `verify-ledger` said 7 entries and chain intact
- all **23 columns** of the resulting `soc.db` checked for a planted password, a JWT, a card number
  and a Basic credential: **none present**, while `' OR 1=1--`, `user=admin`, CRS rules
  942100/942110 and the sqlmap user agent all survive as evidence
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

## P0 — written but NOT verified (needs Boleka at the Mac)

`staging/compose.yaml`, `staging/nginx/soc-logging.conf`, `staging/locust/`, `staging/reset.sh`,
`staging/README.md`. The compose file resolves correctly (Juice Shop publishes nothing, the WAF is
bound to `host_ip 127.0.0.1` only, DetectionOnly, parts ABCFHKZ), `reset.sh` and the locustfile
parse. **Nothing has been run**, because it needs an image pull.

`staging/README.md` holds the §26 checklist. **Four of its items are now settled by inspecting the
pulled image** (see the table below); the rest need the stack running.

**The adapters are in this category too, not in "verified".** Their golden lines are ones I wrote
from the documented Coraza v3 JSON shape. A real audit entry may differ in field names, in where
rule ids live, and in whether it carries the `X-Request-ID` header the join depends on. The join
shown working above proves the *code*, not the *format*.

One thing was checked without a download: Juice Shop's image is **distroless** — exporting the
local copy shows `/nodejs/bin/node` is the only executable, with no shell, `wget` or `curl`. My
first healthcheck used `wget`, so it would never have passed, the WAF waits for `service_healthy`,
and `reset.sh` would have failed every time. It now uses node.

## P0 — not started

- **Logs `0600`** (B9). The agent does not set or check the permissions; the compose stack has to
  create them that way. When I created the sample logs by hand they happened to be `0600`, which
  proves nothing about how the WAF container will create them.
- Locust answer file proven end to end (needs the stack running)
- `scripts/start.sh` with health checks (I3)
- Dataset loaders: CSIC template split + hand-labeled subset procedure; BOTS web sourcetypes
  (B4–B6). Needs a mirror and Boleka's go-ahead on its terms
- The §26 fallback join on (time, client IP, method, URI) with a recorded join confidence, needed
  only if the real audit entry carries no shared id

## What I need from Boleka, in order

1. **Restart Docker Desktop.** The WAF container wedged in `created` while starting, and the
   daemon can no longer start or remove it — `docker rm -f staging-waf` times out. Read-only
   docker calls still work and Juice Shop is still healthy, so only that container is stuck.
   Nothing else can be verified until it is cleared, and a restart is your call because it affects
   anything else you have running. The likely cause is already fixed: a **single-file** bind mount
   into `/config/nginx`, whose parent directories do not exist in the image, which is a known
   Docker Desktop trap. It is now a directory mount.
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

Item 1 above blocks the P0 gate. Everything else in P0 that does not need Docker is done.

## Honest limits found while building (for the report footers)

- **Masking hides a payload injected into a secret-named field.** sqlmap tests `password` as well
  as `email`, and the value of a `password` field is always redacted. So an injection in that one
  field is invisible to Sigma rules reading our stored text, and only the **CRS hit** from the
  audit log can detect it. This is the right trade — we never store a real password — but it is a
  detection blind spot that §22's recall numbers will have to account for.
- An over-long line is skipped and counted, so its content is never available as evidence.
- A plain nginx combined line carries no request id, so for a client without a custom log format
  the join needs the §26 fallback and its confidence, not an exact match.

## `# TEMPORARY:` items

None. No shortcut was taken, and no `# TEMPORARY:` marker exists in the code.

## Notes worth keeping

- `staging/.env.example` could not be created: the repo's own
  `Read(./.env.*)` deny rule in `.claude/settings.json` blocks it. That rule is doing its job, so
  the guidance lives in `staging/README.md` instead and Boleka creates `staging/.env` himself.
- Spec-silent choices made: `core/store.py` as a module beside `core/config.py` (§6.1 lists core
  folders plus `config.py`); core tests in `security_agent/core/tests/unit/`; dataset events marked
  by an `ingest.source` of `dataset:<name>`, which is how retention's `datasets` exemption finds
  them.

## §26 verification items

| Item | State |
| --- | --- |
| coraza-crs env var names and listen port | ✅ **CONFIRMED** on `4.31.0-nginx-202611300811`. All seven names appear in the image's own `/templates/coraza.conf` and `/templates/nginx.conf`; `PORT=8080` and it exposes 8080/8443. Also confirmed §8's warning: the shipped defaults are `SecRuleEngine On`, `SecAuditEngine RelevantOnly`, parts `ABIJDEFHZ` (**no part C**) and both logs to stdout — all now overridden |
| That `/etc/nginx/conf.d/*.conf` is read | ❌ **FAILED, and it mattered.** The image's template has **no conf.d include**, so my snippet would have been silently ignored and the access log would have kept the default format with no host and no request id. Replaced with a complete `nginx.conf` mounted at `/config/nginx`, which the entrypoint copies over the template |
| One shared request ID across the access line and the audit entry | ✅ **Solved by inspection.** The Coraza module binary exports `coraza_transaction_id`, so the access line now logs **Coraza's own transaction id** — the same value the audit entry carries as `transaction.id`. That is §26's preferred option and needs no guessing about which audit part carries a header. Still to confirm at runtime that the two values actually match |
| Where matched rule IDs live in Coraza's JSON audit entry | Still **assumed** `transaction.messages[].details.ruleId`, as a class attribute so correcting it is one line. Needs a real entry |
| That an audit entry contains the POST JSON body (part C) | **Reachable:** `CORAZA_REQ_BODY_ACCESS=On` and rule 200001 sets `ctl:requestBodyProcessor=JSON` for `application/json`, which is what I4 needs. Parts set to ABCFHKZ. Needs a real entry to confirm |
| Log files `0600` (B9) | ❌ **Will not happen by itself.** The WAF runs as uid 101 with umask 0022, so it creates logs `0644`. Needs the files pre-created `0600` (truncation in `reset.sh` preserves permissions) or another fix |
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
