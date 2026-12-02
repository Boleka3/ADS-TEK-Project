# Phase P4 — SOC hardening — report

**Date:** 2026-12-02 · **Spec:** BUILD-SPEC §24 (P4), I7, I12 · **Tests:** 622 unit, green

> **Verdict: P4's own three clauses are met.** `scripts/ci.sh` is green, backups restore and
> verify, and the SOC-standalone summary is §4 below. But P4 is the *last* phase, and a phase whose
> predecessors have not passed cannot sensibly be called passed itself — P0, P1 and P2 each have
> open clauses that are yours to settle. Read this as "the hardening work is done", not as "the SOC
> is finished".

---

## 1. The gate

| §24 P4 clause | Result |
|---|---|
| `scripts/ci.sh` green | ✅ green on all 8 model-free stages; the model stage needs the injection run |
| Backups restore | ✅ verified by restoring and running `verify-ledger` on the copy |
| SOC-standalone summary report | ✅ §4 |
| Licence notes (I12) | ✅ `docs/LICENCES.md`, with a real finding — §3 |
| PDPL legal check | ⚠️ **written up as questions for a lawyer**, not answered. §3 |
| SIEM adapter | — §24 says "only if a client engagement needs it". None does |

## 2. CI and backups

**`scripts/ci.sh`** runs eight stages, and every stage runs regardless of the ones before it, so
one failure cannot hide the others:

```text
==> environment          PASS python 3.12.13; running from .venv, not the pentest venv
==> unit tests           PASS 622 passed
==> capability boundaries PASS the SOC does not reach into the pentest capability
==> B9: masking          PASS no planted secret anywhere in soc.db
==> ledger               PASS the hash chain is intact
==> rules                PASS 51 rule-test cases; every rule compiles and has both kinds
==> staging lab          PASS compose resolves; logs 0600; WAF serving; port 3000 unreachable
==> model tests          (local only, I7)
ci: green (model-free subset)
```

**The I7 split is deliberate.** `--model-free` is what GitHub Actions runs. The model tests need an
8 GB local model, take about twenty minutes, and are not bit-for-bit repeatable; in hosted CI they
would become a flaky gate that people learn to re-run until it passes, which is worse than not
having it.

**`scripts/backup.sh --verify`** — the gate says "backups restore", so it restores one:

```text
    PASS  the restored ledger verifies against its own head file
    restored: events=7320 alerts=262 cases=4 ledger=57
    PASS  events: 7320 rows, same as the live database
    PASS  alerts: 262 rows, same as the live database
    PASS  ledger: 57 rows, same as the live database
    PASS  the rules archive contains the Sigma rules
```

Two details that matter more than they look:

- **`soc.db` is copied through SQLite's own backup API, not `cp`.** A plain copy of a WAL database
  can take a torn state — recent commits live in `soc.db-wal`, and copying both may catch a
  mid-checkpoint moment.
- **The ledger head is copied after the database.** It lives outside the DB on purpose (§9), as the
  thing that detects a wholesale replacement; a head written between the two copies would be ahead
  of the rows it describes, and the restore check would fail for the wrong reason.

Nothing is uploaded anywhere. Where a snapshot goes next is your decision: it contains whatever the
lab logged, masked but not harmless.

## 3. Licences, and the finding that matters

`docs/LICENCES.md`. Everything was read off files and pages, not recalled: XSStrike is **GPL-3.0**
(its `LICENSE`), Commix is **GPL** (its `license.txt`), SigmaHQ rules are **DRL 1.1**, pySigma is
**LGPL-2.1-only** (package metadata), and `qwen3:8b` reports **apache-2.0**.

**The finding:** the repository does **not** distribute the GPL tools — `XSStrike/` and `Commix/`
are gitignored, sqlmap is pip-installed — but `Dockerfile` lines 78–80 `git clone` both **into the
image**:

```dockerfile
RUN git clone --depth 1 https://github.com/s0md3v/XSStrike.git /app/XSStrike \
 && pip install -r /app/XSStrike/requirements.txt \
 && git clone --depth 1 https://github.com/commixproject/commix.git /app/Commix
```

So an image built from it **contains GPL-3.0 and GPL software**, and handing that image to a client
is distribution, with the source-offer and notice obligations attaching to ADS-TEK. It does not make
our code GPL — separate programs over a command line is aggregation — but that argument is ours to
make and is worth a review before it is relied on commercially. Two options are set out in the
notes; shipping the tools outside the image has less to get wrong.

A trap worth naming: `.dockerignore` excludes `XSStrike/` and `Commix/`, which is about build
context size and reads like licence hygiene. The clone inside the image fetches them anyway.

**The PDPL question is not answered, on purpose.** §24 asks for "a legal check", and I am not able
to give one. `docs/LICENCES.md` §5 instead sets out exactly what the system stores (IP addresses in
full, usernames and emails where a request body carries them, bodies and query strings masked for
secrets only), what it never stores, and five specific questions for a lawyer. Staging holds no real
personal data, so nothing built so far is affected.

## 4. SOC-standalone summary

**What the SOC does today, end to end, without the pentest capability.**

```bash
./scripts/start.sh                        # lab up, B9 log permissions, health checks
.venv/bin/python scripts/seed_honeytokens.py
(cd staging && ./probe.sh && ./attack.sh --fresh)
security-agent ingest                     # masked, idempotent, ledgered
security-agent detect                      # L0+L1+L2+L3, then cases (§12)
security-agent triage                      # Investigator → Challenger → Judge
security-agent ask "..."                   # §18, read-only, citations checked
security-agent dashboard                   # §16, 127.0.0.1:8010
```

**Measured, on real traffic through a real WAF:**

| | |
|---|---|
| events ingested | 7,320 from 3,658 distinct requests |
| the two logs joined | **3,658 of 3,658 = 100%** on the response header `x-request-id` |
| labelled attacks detected | **28 of 28 (100%)**, bar ≥ 95% |
| false positives, benign generator | **0 of 4,503 = 0 per 10,000**, bar ≤ 100 |
| L2 correlations on benign traffic | **0** |
| L3 baselines | **12 usable** of 20 endpoints; the other 8 reported as gaps |
| secrets in `soc.db` | **none**, across 7 tables, 55 columns, 7 planted secrets, plus the raw bytes and the WAL |
| ledger | 57 entries, chain intact, restored copy verifies |

Counts are a snapshot of `data/soc.db` at the time of writing; re-run the commands above and they grow.

**What the SOC catches that a plain WAF does not.** The per-class comparison §22 asks for:
honeytokens (4/4) and prompt-injection (3/3) are detected by our rules and by **no CRS rule at
all**. And the reverse holds too — a SQL injection hidden in a password field fires no Sigma rule,
because masking correctly redacted the payload along with the password; CRS 942100 from audit part
K is the only surviving evidence. Neither source is redundant.

**What it refuses to do**, each enforced and tested rather than promised:

- never blocks, bans or fixes anything — recommend-only reaches the dashboard, where an action is
  recorded with `executed: false`;
- never dismisses a case on an empty search, or on no search at all;
- never dismisses a honeytoken case at all;
- never accepts a verdict citing evidence that does not exist, or that belongs to another case;
- never accepts a truncated model call's output;
- never calls an empty result benign — "empty" is its own ledger kind, and a hunt that could not
  run is `unavailable`, not "found nothing";
- never sends an IP, URL, path, email, identifier, user agent, query string or payload to the
  phone;
- never lets the AI promote a fact to Tier 2.

**What it cannot do yet.** Named here because a summary that omits them would be the same failure as
a hunt report that says "clean": no CSIC measurement, so P1's bar is half-measured; no purple-team
truth, so P2's "correct verdict ≥ 90%" is unmeasured; every verdict so far has been `needs_human`,
so the triage pipeline has not been seen to *decide* anything; the recall index is lexical, not
semantic; and the whole of P3 beyond the task contract and the playbooks is not built.

## 5. Not done

- **SIEM adapter** (Wazuh / OpenSearch) and the DFIR-IRIS export — §24 makes both conditional on a
  client engagement needing them, and none does.
- **The PDPL answer** — §3.
- **GitHub Actions workflow file.** `ci.sh --model-free` is what it would run, and the split is
  implemented and tested; the workflow YAML itself is not written, because adding CI to the
  repository is a change to how the project is built and that is yours to start.
