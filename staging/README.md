# Staging lab

The **only** authorized target for attack traffic and verification (BUILD-SPEC §8, rule 6).
Nothing here may point at confira.adstek.co or any other external host.

```text
  pentest code (host, --target http://127.0.0.1:8088) ─┐
  Locust benign generator (own container, edge) ───────┼─► waf (coraza-crs/nginx) ──lab──► juice-shop:3000
  Boleka's browser via 127.0.0.1:8088 ────────────────┘    DetectionOnly, audits every request + body
                                                            │
                                   staging/logs/nginx/access.log  (+ host, request id)
                                   staging/logs/coraza/audit.log  (JSON, parts ABCFHKZ)  ──► SOC ingest
```

- Juice Shop is on an **internal** network. Port 3000 is **not published** and it has no internet.
- The WAF is published **only** on `127.0.0.1:8088` (8088 because the pentest code's
  `PENTEST_ZAP_API` already owns 8080).
- `staging/logs/` and `staging/answers/` are gitignored.

## Before the first run

**Nothing to set up.** Both images are pinned **by digest** directly in `compose.yaml`, so there
is no `CORAZA_IMAGE` variable and no `staging/.env` to create (an earlier version of this file told
you to make one, and `reset.sh` refused to run without it — both are fixed):

- `ghcr.io/coreruleset/coraza-crs@sha256:5f67cad0…` = **4.31.0-nginx-202611300811** (CRS 4.31.0,
  nginx 1.30.6, Apache-2.0, linux/arm64)
- `bkimminich/juice-shop@sha256:e68144772eba…` = **v20.1.1** (MIT, linux/arm64)

Just start it:

```bash
./scripts/start.sh
```

That pre-creates the logs `0600` in `0700` directories **before** the containers start (B9 — the
WAF runs as uid 101 with umask 0022, so anything *it* creates is `0644`), brings the stack up, and
then health-checks it by actually sending a request through the WAF and confirming port 3000 is
unreachable.

**2. Start it.**

```bash
docker compose -f staging/compose.yaml up -d
```

```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8088/
```

**3. Benign traffic** (its own profile, so it never runs by accident):

```bash
docker compose -f staging/compose.yaml --profile traffic up --build traffic
```

**4. Reset between hand-off tasks:**

```bash
./staging/reset.sh
```

## The shared request ID (§26, the P0 gate)

One request must be **one** request in the metrics, so the nginx access line and the Coraza audit
entry have to carry the same id (I14).

`staging/nginx/detection/nginx.conf` — a **complete** nginx.conf, because the image includes no
`conf.d` — uses nginx's own `$request_id` three ways:

1. written into the JSON access line, which the `nginx_access` adapter reads;
2. returned as the `X-Request-ID` response header, so the Locust generator can record it in its
   answer file — the label travels in the *response*, so it never appears in a log line the SOC
   ingests;
3. sent upstream as a request header.

The `coraza_audit` adapter reads `X-Request-ID` from the audit entry's **response** headers
(part F) and nowhere else. There is deliberately no fallback — see the measurements below.

## §26 verification checklist — MEASURED

Run `./probe.sh` against a running lab to reproduce any of this; it sends one request per shape and
regenerates the committed test fixtures. Full output in
[../docs/progress/PHASE-P0-REPORT.md](../docs/progress/PHASE-P0-REPORT.md).

| # | Item | Result |
| --- | --- | --- |
| 1 | The env var names in `compose.yaml` and that it listens on 8080 | ✅ all seven names appear in the image's own templates; `PORT=8080`. §8 was right that the shipped defaults are wrong for us (`SecRuleEngine On`, `RelevantOnly`, parts `ABIJDEFHZ` with **no part C**, both logs to stdout) — all overridden |
| 2 | That `/etc/nginx/conf.d/*.conf` is read | ❌ **it is not.** The image has no `conf.d` include, so a dropped-in snippet is **silently ignored**. Replaced with a complete `nginx.conf` at `/config/nginx`, which the entrypoint copies over the template |
| 3 | Whether the audit entry carries nginx's `X-Request-ID` | ✅ **yes, in the response headers: 16/16 present, 16/16 distinct, 16/16 joined.** This is the join. Note the value is a **list**, `["…"]`, as all Coraza header values are |
| 4 | Where matched rule ids live | ✅ **top-level `messages[].data.id`, an int** — not `transaction.messages[].details.ruleId`. There is no `details` key, and `messages` is a sibling of `transaction` |
| 5 | That an audit entry contains the POST JSON body (part C) | ✅ **yes**: `{"email":"admin@juice-sh.op","password":"hunter2"}` |
| 6 | That `add_header`/`proxy_set_header` apply | ✅ moot — we supply the whole config. `proxy_set_header` sits in `location /` and `add_header … always` in the server block; the `X-Request-ID` response header is confirmed present |
| 7 | The Locust base image digest | ❌ **still a tag**, not a digest. The generator has not been run |

Two more things the real image settled, which §26 did not ask about:

- **`$coraza_transaction_id` does not exist.** The module exports a C function of that name but
  registers **no nginx variables**, so referencing one is a hard startup failure. An earlier
  version of this lab logged it and the WAF would not boot.
- **Coraza's `transaction.id` is not unique**: 16 real requests produced **9 distinct values**, so
  it must never be used as a request id.
- **`transaction.timestamp` is naive local text** (`2026/12/01 23:29:12`). The usable clock is
  `transaction.unix_timestamp`, in nanoseconds.

```bash
docker compose -f staging/compose.yaml exec waf nginx -T
```

Juice Shop's own image needed no verification pass: exporting the local copy shows it is
**distroless** — the only executable is `/nodejs/bin/node`, with no shell, `wget` or `curl` — so
the healthcheck uses node. A `wget` healthcheck would never have passed, the WAF waits for
`service_healthy`, and `reset.sh` would have failed every time.

> **Truncating the logs:** always use `./reset.sh --logs`, never a bare `: > access.log`. nginx
> keeps writing at its old offset, so truncating without making it reopen leaves a **sparse** file
> that begins with NUL padding. Ingest rejects and counts that line, which is correct, but the data
> is lost.

## Scope reminders

- `CORAZA_RULE_ENGINE=DetectionOnly` by default: the WAF logs and scores, never blocks. The
  `blocking` profile exists for **one** separate comparison run (decision 1) on port 8089.
- The generator and the pentest code have **different source IPs** (container vs the Docker
  gateway), so they never merge into one case (§12, B8).
- The answer file in `staging/answers/` is the truth key. **The SOC never reads it** (§8).
