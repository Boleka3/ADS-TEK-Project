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

**1. Pin the WAF image.** `CORAZA_IMAGE` has **no default** in `compose.yaml` on purpose: an
unpinned `:latest` would make every run unreproducible, so compose fails with a message instead of
pulling something new. Create `staging/.env` (gitignored) with the **nginx** variant at a real,
immutable tag:

```bash
printf 'CORAZA_IMAGE=ghcr.io/coreruleset/coraza-crs:<pinned-nginx-tag>\n' > staging/.env
```

Once pulled, prefer pinning the digest:

```bash
docker image inspect ghcr.io/coreruleset/coraza-crs:<tag> --format '{{index .RepoDigests 0}}'
```

Juice Shop is already pinned by digest in `compose.yaml`
(`sha256:e68144772eba…` = **v20.1.1**, MIT, linux/arm64), which is the image already on this Mac,
so it needs no download.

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

`staging/nginx/soc-logging.conf` uses nginx's own `$request_id` three ways:

1. written into the JSON access line, which the `nginx_access` adapter reads;
2. returned as the `X-Request-ID` response header, so the Locust generator can record it in its
   answer file — the label travels in the *response*, so it never appears in a log line the SOC
   ingests;
3. sent upstream as a request header.

The `coraza_audit` adapter therefore looks for `X-Request-ID` in the audit entry's response
headers (part F), then its request headers (part B), and only then falls back to Coraza's own
`transaction.id` — which nginx cannot log, so it would look like a successful join while producing
none.

## §26 verification checklist — none of this is confirmed yet

These need a real entry from the tag you pin. **Nothing below has been checked**, because it needs
the image pulled, and an unverified assumption is not a result.

| # | To confirm | Where it matters |
| --- | --- | --- |
| 1 | The env var names in `compose.yaml` (`CORAZA_RULE_ENGINE`, `CORAZA_AUDIT_ENGINE`, `CORAZA_AUDIT_LOG_PARTS`, `CORAZA_AUDIT_LOG`, `CORAZA_AUDIT_LOG_FORMAT`, `ACCESSLOG`, `BACKEND`) and that it listens on 8080 | the whole lab |
| 2 | That `/etc/nginx/conf.d/*.conf` is read, so `soc-logging.conf` takes effect | the access log format, the host, the request id |
| 3 | Whether the audit entry carries nginx's `X-Request-ID` | the join; if not, §26's fallback on (time, client IP, method, URI) with a recorded join confidence |
| 4 | Where matched rule ids live in a real JSON audit entry (assumed `transaction.messages[].details.ruleId`) | §11's second L1 alert source |
| 5 | That an audit entry really contains the POST JSON body (part C) | §25 scenario 1 is unreachable without it |
| 6 | That `add_header`/`proxy_set_header` in a `conf.d` snippet apply at all. nginx inherits these, and a **more specific** directive wins regardless of file order: an `access_log` in the image's own `server` block, or an `add_header` in any `location`, replaces ours. Read `nginx -T` first | items 2 and 3 |
| 7 | The Locust base image tag `locustio/locust:2.32.4`, and its digest once pulled | the benign baseline |

```bash
docker compose -f staging/compose.yaml exec waf nginx -T
```

Juice Shop's own image needed no verification pass: exporting the local copy shows it is
**distroless** — the only executable is `/nodejs/bin/node`, with no shell, `wget` or `curl` — so
the healthcheck uses node. A `wget` healthcheck would never have passed, the WAF waits for
`service_healthy`, and `reset.sh` would have failed every time.

Report which join was used, as §26 requires. If item 2 fails, the log format has to move into the
image's own template instead of a `conf.d` snippet.

## Scope reminders

- `CORAZA_RULE_ENGINE=DetectionOnly` by default: the WAF logs and scores, never blocks. The
  `blocking` profile exists for **one** separate comparison run (decision 1) on port 8089.
- The generator and the pentest code have **different source IPs** (container vs the Docker
  gateway), so they never merge into one case (§12, B8).
- The answer file in `staging/answers/` is the truth key. **The SOC never reads it** (§8).
