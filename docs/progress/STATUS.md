# STATUS — ADS-TEK Security Agent

**Updated:** 2026-12-01 · **Phase:** S0 done · **P0 in progress** — local pipeline built and
tested; the staging lab needs Boleka at the Mac · **`pytest -m unit`: 332 passed**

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
| Adapters registered by type: `nginx_access`, `coraza_audit` with JSON bodies (I4) | `soc/adapters/` |
| Rotation-aware tailing | `soc/tailer.py` |
| Heartbeat + synthetic canary; "source silent" | `soc/ingest.py` |
| Retention: purge by ingest time, keep cited, exempt datasets (I13) | `soc/retention.py` |
| Ledger: one serialized writer, hash chain, UPDATE/DELETE triggers, `data/ledger.head`, `verify_ledger` (I5, I14) | `core/ledger/`, `security-agent verify-ledger` |

Proven by running it, not by tests passing alone:

- re-reading both logs from the start inserts **0** and reports **2 duplicates**; 2 events join to
  **1 request**; a malformed line is rejected with its offset and reason
- a planted password (`hunter2`) appears in **no** field of the event and **nowhere** in `soc.db`,
  while the SQLi payload survives as evidence and the masked line is still valid JSON
- editing or deleting a ledger row is **refused** by the database; dropping the trigger and editing
  anyway **breaks** `verify_ledger` with `seq 2: contents do not match the stored hash`
- recording an empty result as `"benign"` is **refused** with a message naming the rule
- silence is reported at 3.3h as a **coverage gap**, recorded as `empty`, never "0 incidents"

### Three real bugs found by running it

1. **A password leaked into the stored line.** Coraza carries the request body as an *escaped*
   JSON string, so its delimiter is `\"` and the masker's field pattern never saw it. Fixed with a
   nested-escaped-JSON pass and four regression tests.
2. **A source that never sent an event was never reported silent.** Silence was measured from the
   latest run, which each quiet pass reset. Added `first_run_at`, never updated.
3. **Two ingest runs inside the same clock second produced one canary.** The payload hashed
   identically and idempotent ingest dropped the second. Added an `ingest_runs` table whose id goes
   into the payload; it also lets a report state a coverage gap from when runs actually happened.

Also hardened: reads now hide the agent's own synthetic events by default. A canary counted as a
request would inflate every metric and make a silent source look busy.

## P0 — written but NOT verified (needs Boleka at the Mac)

`staging/compose.yaml`, `staging/nginx/soc-logging.conf`, `staging/locust/`, `staging/reset.sh`,
`staging/README.md`. The compose file resolves correctly (Juice Shop publishes nothing, the WAF is
bound to `host_ip 127.0.0.1` only, DetectionOnly, parts ABCFHKZ), `reset.sh` and the locustfile
parse. **Nothing has been run**, because it needs an image pull.

`staging/README.md` holds the six-item §26 checklist. None of it is confirmed.

## P0 — not started

- Locust answer file proven end to end (needs the stack running)
- `scripts/start.sh` with health checks (I3)
- Dataset loaders: CSIC template split + hand-labeled subset procedure; BOTS web sourcetypes
  (B4–B6). Needs a mirror and Boleka's go-ahead on its terms

## What I need from Boleka, in order

1. **Pin the WAF image** and let me pull it: `ghcr.io/coreruleset/coraza-crs`, **nginx** variant.
   Nothing in the lab can be verified until it is on the Mac. Put the tag in `staging/.env`
   (gitignored); `staging/README.md` has the command.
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
| coraza-crs env var names and listen port for the pinned tag | **Blocked**: needs the image (item 1) |
| That `/etc/nginx/conf.d/*.conf` is read, so the SOC log format applies | **Blocked**: needs the image |
| One shared request ID across the access line and the audit entry | **Code ready, unverified.** nginx's `$request_id` is logged, returned as `X-Request-ID` and sent upstream; the adapter prefers that header over Coraza's `transaction.id`, which nginx cannot log. If neither appears, §26's (time, client IP, method, URI) fallback with a recorded join confidence is still to build |
| Where matched rule IDs live in Coraza's JSON audit entry | **Assumed** `transaction.messages[].details.ruleId`, as a class attribute so correcting it is one line. Unconfirmed |
| That an audit entry contains the POST JSON body (part C) | **Blocked.** §25 scenario 1 is unreachable without it |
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
