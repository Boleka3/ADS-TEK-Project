# Phase P0 — Foundations — report

**Date:** 2026-12-01/02 · **Spec:** BUILD-SPEC §24 (P0), §8–§10, §26 · **Tests:** 404 unit, green

> **Verdict: P0 is NOT complete.** Everything that does not need a dataset or an Ollama restart is
> built, run and proven below with real output. **Two gate clauses are unmet** and both need you:
> the CSIC dataset and the Ollama 32k context. They are listed under *Gate* with nothing dressed
> up — a pass bar is not mine to redefine.

---

## 1. The gate, clause by clause

BUILD-SPEC §24's P0 gate, verbatim, each clause marked against real output.

| # | Gate clause | Result |
|---|---|---|
| 1 | CSIC ingested **twice**, zero duplicates, parse failures counted and explained | ❌ **NOT MET** — no dataset. See §6 |
| 2 | One test attack on Juice Shop shows up in **both** logs | ✅ proven, §2 |
| 3 | ≥ 1 audit entry contains a **POST JSON body** | ✅ proven, §2 |
| 4 | Access line + audit entry join on one request ID | ✅ **16/16**, §3 |
| 5 | Port 3000 unreachable from the Mac | ✅ proven, §4 |
| 6 | 8088 listens on 127.0.0.1 only | ✅ proven, §4 |
| 7 | A planted password never appears unmasked in `soc.db` | ✅ **23 columns × 6 secrets, no leaks**, §5 |
| 8 | Editing a ledger row is refused | ✅ proven, §5 |
| 9 | Tampering breaks `verify_ledger` | ✅ proven, §5 |
| 10 | A stopped source raises "source silent" | ✅ proven, §5 |
| 11 | `ollama ps` shows one `qwen3:8b` at 32768 | ❌ **NOT MET** — `OLLAMA_CONTEXT_LENGTH` is unset. See §6 |

Clause 1 is substantively exercised against **real WAF traffic** instead of CSIC — ingested twice,
zero duplicates, parse failures counted — but that is not the clause as written, so it is marked
unmet, not partially met.

## 2. The lab runs, and both logs see the same attack

Reproducible from a clean lab. `staging/probe.sh` sends one request per shape the pipeline must
survive; everything below is its real output.

```text
$ ./staging/reset.sh --logs && ./staging/probe.sh
probing http://127.0.0.1:8088
  benign root                        http=200
  xss in query                       http=200
  sqli in query                      http=200
  lfi in query                       http=200
  rce in query                       http=200
  scanner user-agent                 http=200
  password in JSON body              http=401
  password in form body              http=401
  password in query                  http=200
  percent-encoded key                http=200
  authorization basic                http=200
  authorization bearer               http=200
  cookie with token                  http=200
  card number in body                http=401
  elicit set-cookie                  http=200
done. access=16 audit=16

$ security-agent ingest
coraza_audit: 16 new, 0 already stored, 0 malformed
nginx_access: 16 new, 0 already stored, 0 malformed
stored: 32 events, 16 distinct requests (synthetic canaries excluded)

$ security-agent ingest   # again — idempotency
coraza_audit: 0 new, 0 already stored, 0 malformed
nginx_access: 0 new, 0 already stored, 0 malformed
stored: 32 events, 16 distinct requests (synthetic canaries excluded)

$ security-agent verify-ledger
ledger OK: 6 entries, chain intact
```

16 requests → 16 access lines → 16 audit entries → **32 events, 16 distinct requests**. The second
run inserts nothing: 0 duplicates.

**Clause 3, the POST JSON body (audit part C).** The login payload is captured in full:

```text
transaction.request.body = '{"email":"admin@juice-sh.op","password":"hunter2"}'
```

This is the §25 scenario-1 route — a Sigma URL rule can never see it.

**Clause 2, CRS matches stored from part K**, as the SOC stored them:

```text
/search   ["920350", "941100", "941110", "941160", "941390", "949110"]
/         ["920350", "942100", "942190", "942360", "949110"]
/         ["920350", "930100", "930110", "930120", "932160", "949110"]
/         ["920350", "930120", "932160", "949110"]
/         ["913100", "920350", "949110"]
```

XSS via libinjection, SQLi, LFI, RCE, and the sqlmap User-Agent, each with 949110 (anomaly score
exceeded).

## 3. §26 settled by measurement, and the planned join was wrong

§26 asked which shared id joins the access line to the audit entry. **The answer is not the one in
the plan, and not the one I claimed last session.**

| Candidate | Measured on 16 real requests | Verdict |
|---|---|---|
| `$coraza_transaction_id` in the access log | nginx refuses to start: `[emerg] unknown "coraza_transaction_id" variable` | **impossible** |
| Coraza `transaction.id` | **9 distinct values for 16 requests** | **unusable** |
| Request-header `X-Request-ID` | absent unless the client sends it | **unsafe** (spoofable) |
| **Response-header `x-request-id`** | **16/16 present, 16/16 distinct, 16/16 joined** | **the join** |

Three corrections I had to make to my own earlier work:

1. **I claimed the join was solved by inspection.** I read `coraza_transaction_id` out of the
   module binary's symbols and called it an nginx variable. It is a **C function** (the libcoraza
   getter). The module registers **no nginx variables at all**, so referencing it is a hard startup
   failure. Commit `9c4a9f1` and STATUS recorded this as solved; both are now corrected.
2. **`transaction.id` collides.** The ids are sliding windows of one string
   (`pIqHHpYcPOrIIXrhldw`, `IqHHpYcPOrIIXrhldwP`, …). Using it as `http.request.id` would have
   merged unrelated requests into one case — silently, and only under load. There is now **no
   fallback**: absent means `None`, because no join is better than a wrong one.
3. **A request-header fallback is spoofable** — the same error as trusting `X-Real-IP` for
   `$remote_addr`, which I caught last session. Removed.

The audit shape itself was wrong in **five** places versus the documented ModSecurity v3 JSON
shape the adapter was written against:

| what | assumed | actually |
|---|---|---|
| matched rules | `transaction.messages[]` | top-level `messages[]` |
| rule id | `…details.ruleId` (string) | `…data.id` (**int**) |
| response status | `response.http_code` | `response.status` |
| timestamp | ISO 8601 | `2026/12/01 23:29:12` — naive, no zone, no fraction |
| header values | strings | **lists** of strings |

The adapter now reads `transaction.unix_timestamp` (nanoseconds) for the clock, because the text
timestamp cannot order two requests in the same second and the store compares timestamps as text.

**This mattered:** before the fix the adapter **rejected all 16 real entries**. That it rejected
them rather than storing wrong data is the one thing that went right — the schema's strictness
caught my bad assumptions, exactly as §10 intends.

Real entries are now committed as fixtures
(`security_agent/capabilities/soc/tests/fixtures/*.jsonl`, regenerable with `staging/probe.sh`), so
these paths are pinned by tests against real bytes rather than by documentation.

## 4. Ports (clauses 5 and 6)

```text
$ curl -m 4 http://127.0.0.1:3000/
curl exit=7 (connection refused)            <- Juice Shop is not published

$ docker port staging-waf
8080/tcp -> 127.0.0.1:8088

$ lsof -nP -iTCP:8088 -sTCP:LISTEN
com.docke 79302 boleka 149u IPv4 TCP 127.0.0.1:8088 (LISTEN)

$ curl -m 4 http://192.168.1.7:8088/      # the Mac's LAN address
http=000 (refused)                          <- not reachable off loopback
```

## 5. Secrets, the ledger, and silence

**Clause 7 — B9, masking.** `staging/probe.sh` plants six fake secrets in the shapes that actually
occur. After ingest, every column of `events` is searched for every one:

```text
23 columns x 6 secrets -> no leaks
```

...while the evidence survives: `sqlmap` 2 events, `script` 3, `UNION` 2, `etc/passwd` 4.

Getting there required fixing **three more leaks**, none of which a hand-made sample could have
shown:

1. **Coraza JSON-escapes `&` as `&`** (Go escapes `&`, `<`, `>` by default). One parameter's
   value therefore ran to the end of the query string and the `password=` after it was never seen
   as a key. Leaked on 3 of 16 entries.
2. **Header values are JSON lists.** `"authorization":["Basic …"]` did not match the header rule,
   and the scalar field rule matched only `["Basic` and left the credential in place.
3. **Masking produced invalid JSON.** The card rule ate
   `"unix_timestamp":1796167752785286755` — a 19-digit nanosecond value that happens to pass Luhn
   — destroying the most precise timestamp in the entry *and* leaving `"unix_timestamp":***`,
   which does not parse. Luhn alone has a 1-in-10 false-positive rate; the rule now also requires a
   real issuer prefix and a length that issuer uses.

A fourth, smaller one: masking a `password=hunter2\"]` inside Coraza's doubly-escaped
`error_message` removed the backslash and closed the JSON string early. A parameter value now stops
at a backslash.

**Clauses 8 and 9 — the ledger.**

```text
$ UPDATE ledger SET result='benign' WHERE seq=1
  refused: ledger is append-only: UPDATE is forbidden
$ DELETE FROM ledger WHERE seq=1
  refused: ledger is append-only: DELETE is forbidden

# on a COPY, with the trigger dropped and a row forced to say "benign":
$ security-agent verify-ledger --config-dir <tampered>
ledger FAILED: 6 entries checked
  - seq 2: contents do not match the stored hash (tampered)
[exit 1]
```

**Clause 10 — a stopped source.**

```text
$ security-agent ingest --silent-after-minutes 0
coraza_audit: 0 new, 0 already stored, 0 malformed
nginx_access: 0 new, 0 already stored, 0 malformed
source silent: coraza_audit, 0.0h — coverage gap, not an absence of incidents
source silent: nginx_access, 0.0h — coverage gap, not an absence of incidents
```

...written to the ledger with `result_kind=empty`:

```text
seq 13 | soc/ingest | source_silent | coraza_audit
    kind=empty  result=no data from coraza_audit for 0.0h (since 2026-12-01T23:43:40Z):
                       coverage gap, not an absence of incidents
```

**B9, log permissions.** The WAF runs as uid 101 with umask 0022, so every file *it* creates is
`0644`. `staging/ensure-logs.sh` therefore pre-creates the logs at `0600` in `0700` directories
**before** the containers start; nginx opens an existing file and appends without changing its
mode. Verified: a request arrived, both logs grew, the mode stayed `0600`.

> Recorded, not assumed away: this works because Docker Desktop on macOS maps bind-mounted files to
> the mounting user, so the container's uid 101 is not enforced against the host mode. On a Linux
> host with a real uid mapping the container's user would need to own the files. That is a
> deployment difference, written down in `staging/ensure-logs.sh`.

## 6. The two unmet clauses — both need you

**Clause 1, the CSIC dataset.** Not built, and deliberately not started: §24 lists the loaders, but
CLAUDE.md says to stop and ask when a dataset licence is unclear. I need a mirror you are happy
with and your go-ahead on its terms before downloading anything. The loader is a day's work once
the source is settled; the ingest path it feeds is finished and proven above.

**Clause 11, Ollama at 32768.** `scripts/start.sh` reports it:

```text
==> Ollama (model qwen3:8b, context 32768)
    OK      Ollama is up ({"version":"0.40.14"})
    OK      model qwen3:8b is pulled
    WARN    OLLAMA_CONTEXT_LENGTH is 'unset', not 32768
```

The spec's own step is `launchctl setenv OLLAMA_CONTEXT_LENGTH 32768`, `OLLAMA_NUM_PARALLEL 1`,
restart Ollama — **and then you re-run one pentest scan** to confirm it still works at 32k. I have
not run it: restarting Ollama affects whatever else you have going, and the confirming scan is
yours by the spec. §24 also asks that it survive a restart *and* a re-login, which only you can
prove.

Nothing in P0 is blocked on this. No SOC code calls the model yet — the gateway is P2.

## 7. Also built, beyond the two gate items above

- `scripts/start.sh` (I3), health-checked, in §7's order. Steps whose code does not exist yet
  (Chroma, gateway, SOC loop, dashboard) print `PENDING` and start nothing, so it can never report
  a service as up when nothing ran.
- `staging/reset.sh` fixed: it required a `CORAZA_IMAGE` variable and a `staging/.env` that the
  digest-pinned compose file no longer uses, so **it would have refused to run at all**.
- `staging/probe.sh`: the §26 traffic set, one request per shape, reproducible.
- Both images pinned **by digest**, not by tag.
- `staging/nginx/detection/nginx.conf`: a complete config, because the image includes no
  `conf.d`. It deliberately omits the image's `real_ip` settings, which would let a visitor choose
  their own `$remote_addr` — half of §12's correlation key.

## 8. An operational failure mode, found by hitting it

Truncating a live log without making nginx reopen it leaves a **sparse** file: nginx keeps writing
at its old offset, so the file begins with NUL padding. A `: > access.log` without restarting the
WAF produced a 9470-byte file whose first 96 bytes were `\0`, and ingest reported `1 malformed` per
source.

Being rejected **and counted** is correct. What must not happen is storing it as an event, so
that is now a regression test. `staging/reset.sh` restarts the WAF after truncating for this
reason; ad-hoc truncation does not.

## 9. For P1, recorded now

**CRS rule 920350 fires on every single host-originated request** ("Host header is a numeric IP
address"), because the Mac reaches the WAF as `127.0.0.1:8088`. Locust's Host is `waf:8080` and
should not trip it. So a naive "has a CRS match" signal would separate pentest traffic from benign
traffic **for the wrong reason** and look far more accurate than it is. P1 must either exclude
920350 from its L1 signal or give the WAF a server name the host also uses.

## 10. Not done, and not claimed

- Dataset loaders (CSIC, BOTS) — §6.
- The Locust answer file end to end: the generator and its compose profile exist and the
  `X-Request-ID` is read from the **response** so the benign label never enters an ingested log,
  but no run has been made. The Locust image is pinned by tag, not digest.
- Ollama 32k and the confirming pentest scan — §6.
- §26's fallback join on (time, client IP, method, URI) with a recorded confidence: **not needed**,
  since the response-header join is 16/16. Left unbuilt rather than built unused.
- Still open from S0: the gate-deviation form, the token-counter choice (I suggest P2), and the
  commit policy.

## 11. How to reproduce all of it

```bash
./scripts/start.sh                  # lab up, B9 perms, health checks
./staging/reset.sh --logs           # clean app state + empty logs (restarts the WAF: see §8)
cd staging && ./probe.sh && cd ..   # the §26 traffic set
security-agent ingest               # 32 events, 16 distinct requests
security-agent ingest               # 0 new — idempotent
security-agent verify-ledger        # chain intact
.venv/bin/python -m pytest -m unit -q   # 404 passed
```
