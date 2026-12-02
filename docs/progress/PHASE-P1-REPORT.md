# Phase P1 — Detection core — report

**Date:** 2026-12-02 · **Spec:** BUILD-SPEC §11, §22, §24 (P1) · **Tests:** 577 unit, green

> **Verdict: P1 is NOT passed.** Every task is built and every measurable bar is met with real
> numbers, but **the bar is measured on half its data**: §22's P1 row names CSIC for both the
> recall and the false-positive sets, and the dataset is not here. Half a set is not a pass. The
> missing half is the same blocker as P0 clause 1 — the licence is unclear and the official page is
> unreachable — and it is yours to settle.

---

## 1. The gate

§24's P1 gate: *"the P1 bars (section 22) with real numbers; per-class CSIC recall published next
to a plain-CRS baseline, misses included."*

| § 22 requirement | Measured | Bar | Result |
|---|---|---|---|
| Recall on labelled attack requests | **28/28 = 100%** | ≥ 95% | ✅ on the Juice Shop half |
| Recall on hand-labelled clear CSIC attacks | — | ≥ 95% | ❌ **no dataset** |
| False positives, generator traffic | **0 of 4,503 = 0 per 10,000** | ≤ 100 per 10,000 | ✅ on this half |
| False positives, CSIC normal test file | — | ≤ 100 per 10,000 | ❌ **no dataset** |
| Per-class recall vs plain CRS | **published, §3** | reported | ✅ |
| 100% of findings link to a real log line | **enforced, §5** | pass/fail | ✅ |
| Misses included | **named, not summarised** | — | ✅ |

Reproduce with:

```bash
./scripts/start.sh && ./staging/reset.sh --logs
.venv/bin/python scripts/seed_honeytokens.py
(cd staging && ./probe.sh && ./attack.sh --fresh)
security-agent ingest && security-agent detect --full
.venv/bin/python scripts/measure_p1.py
```

## 2. What was built

| §24 P1 task | Where | State |
|---|---|---|
| Sigma via pySigma SQLite + W3C→schema pipeline (I6) | `soc/detection/pipeline.py` | done, field names **confirmed** |
| Rules on raw **and** decoded text (I6) | same — one mapping to both columns | done |
| CRS hits as an alert source (I6) | `soc/detection/crs.py` | done, and it earns its place (§4) |
| L0 honeytokens seeded + inventory | `config/honeytokens.yaml`, `scripts/seed_honeytokens.py` | done, 4 planted |
| L2 correlations (§11) | `soc/detection/correlations.py` | all five |
| L3 per-endpoint baselines, benign only | `soc/detection/baselines.py` | done, **12 usable baselines learned**; see §6 |
| Rule tests, must-match / must-not-match | `rules/tests/` | 51 cases, every rule |
| Allow-list in the Tier-2 fact table (I10) | `core/memory/facts.py` | done, exact keys only |
| Rule version on every alert | `alerts.rule_version`, `rule_sha256` | done |
| Prompt-injection rule | `rules/sigma/web_prompt_injection_in_log_field.yml` | done |

**Field names were confirmed, not assumed** (I6). Three real SigmaHQ web rules were read:
`cs-uri-query`, `cs-method`, `sc-status`, `logsource: category: webserver`, and fieldless
**keyword** lists — which is why the full-text column is not optional. SigmaHQ rules are DRL 1.1;
`rules/README.md` records that, and that the licence text itself still needs reading (a §24 P4
task) before any rule is copied.

**A field we have no column for is deliberately not mapped.** A near-miss is worse than nothing:
mapping `sc-bytes` to `status_code` because both are numbers would turn `sc-bytes: 0` into
`status_code = 0` — a rule that matches the wrong thing and reports it as a detection. Unmapped
means the SQL names a column that does not exist, SQLite rejects it, and the rule is reported
**broken**. `validate_rules` runs every pass, not once at startup, because a detector whose rules
silently failed to load looks exactly like a quiet night.

## 3. Per class, with the plain-CRS comparison

Real output from `scripts/measure_p1.py`:

```text
  class                n  detected   recall   CRS  Sigma
  honeytoken           4         4    100%     0      4
  prompt_injection     3         3    100%     0      3
  rce                  4         4    100%     4      4
  scanner              3         3    100%     3      3
  sqli                 5         5    100%     5      5
  traversal            4         4    100%     4      4
  xss                  5         5    100%     5      5
```

`CRS` is how many of each class a plain WAF would also have flagged. **The two classes where CRS
is zero are the whole argument for this system existing**: honeytokens and prompt-injection are
ours, and a bare CRS deployment sees neither.

> **The honest caveat on 100%.** I wrote both the rules and the attack set, so this measures
> implementation correctness, not generalisation. The CSIC half exists precisely to test
> generalisation against attacks nobody here authored — which is another reason its absence is not
> a formality. §22 also requires that the hand-labelling be done **without** the rules being
> tested, and that you review the labels.

## 4. The CRS source earns its place, measured

A login with `password = hunter2' OR 1=1--` fires **no Sigma rule at all**. Masking (B9) redacted
the payload along with the password it was hiding in, so the stored body reads:

```text
{"email":"admin@juice-sh.op","password":"***"}
```

CRS `942100` from audit part K is the only surviving evidence. Sigma alone found 5 of 6 attack
requests in that first probe set; with CRS it was 6 of 6. §11 calls CRS "a second L1 source"; this
is the request that shows it is not redundancy.

**CRS 920350 is excluded as a non-signal**, with the reason recorded in code. It fires on every
request that reaches the lab as `127.0.0.1:8088` — i.e. every request from the Mac, including
every pentest request — while the generator's Host is `waf:8080` and never trips it. A naive
"has a CRS match" signal would therefore separate host traffic from generator traffic rather than
attacks from benign requests, and would have scored far better than it deserved.

## 5. L0: the trap, and the trap catching us first

Four honeytokens planted through the WAF and verified: two honey accounts, a honey API key in a
product description, and a honey endpoint referenced from it. Tests assert the inventory and the
rule agree in **both** directions — a planted token nobody watches is a trap that catches nothing,
and a watched string with no inventory entry cannot be investigated.

**The seeding run fired 15 Critical alerts on our own traffic.** That is how the allow-list earned
its keep. It is §11's Tier-2 fact table with **exact keys only** — no prefix, no CIDR, no glob
anywhere, because a CIDR entry is how one over-broad approval silently disables detection for a
whole subnet. The seeding run is suppressed by `(honeytoken rule, exact request id)` pairs and
nothing wider, so a real attack on the same ids still alerts, and the suppression is **stored with
the reason** and written to the ledger as *"suppressed is NOT benign"*.

Verified live: `suppressed: 4 by the allow-list`, `allow-list: 5 entries awaiting review (I10)`.

## 6. L2 and L3, and the false positive that mattered

**L2** — all five §11 patterns, each threshold a named constant with its reason. Every query counts
`DISTINCT request_id`, never rows: each request produces two events, so counting rows would double
every number and make a threshold of 8 fire at 4 real attempts. Proven on real traffic — 10 failed
logins produced `brute_force: attempts 10`, not 20.

**`injection_then_success` says "then a success response", never "successful injection"**, and
carries that caveat in its own evidence. A 200 after an attempt does not prove the injection
worked; it raises the priority of looking.

**L3** — per endpoint, 7-day window, learned **only** from the generator's own client address. If
baselines learned from whatever arrived, an attacker who scanned for an hour would teach the system
that scanning is normal. It **refuses** to learn when it cannot identify the benign source, and an
under-learned baseline is `insufficient`: never compared against, and reported as a coverage gap
rather than counted as "within baseline".

### The final numbers, after the generator was fixed

```text
  labelled attack requests : 28      detected: 28     recall 100.0%   (bar >= 95%)
  labelled benign requests : 4503    alerted on: 0    0 per 10,000    (bar <= 100)
  L2 correlations on the benign source: none, against 172.18.0.3
```

**12 of 20 endpoints now have a usable baseline**, learned only from the generator's own address.
The other 8 are reported as coverage gaps, not as normal.

### The false positive, and why the generator was fixed instead of the threshold

The first measurement reported **0 false positives** — and was wrong, because it counted only the
`alerts` table while **five L2 correlations were firing on the benign generator**. A correlation is
a detection an operator sees; leaving it out made the number meaningless. The measurement now
reports L2 separately, keyed by address.

Investigating first (§22: *"a missed bar is investigated first"*) showed the cause was **the
generator, not the thresholds**. Each Locust visitor had an uncapped wrong-password task, so one
account produced **14 failures in a single 10-minute window** — brute force by any reasonable
definition. Raising the threshold above 14 would have blunted a real signal to fit unrealistic test
data, and an attacker doing 10 attempts would then pass unseen. A visitor now mistypes 0–2 times
and gets it right, which is what a person does. The measured numbers and the reasoning sit in the
locustfile beside the cap.

## 7. Found by hitting it

- **A stale answer file silently halved recall.** After clearing `soc.db` but not
  `answers/attack.jsonl`, 28 labels pointed at events that no longer existed, and the measurement
  reported **50%**. Those attacks were never ingested, which is an operator error — a stale answer
  file, a cleared database, an ingest that did not run — and counting them as misses understates
  recall for a reason that has nothing to do with detection. The script now separates **"not in
  the database"** from **"missed"** and says which it found. It is the same distinction as the
  hunts' "could not run" versus "found nothing", and it was worth building: a measurement that
  reports a tooling mistake as a detection failure will eventually be believed.

- **Juice Shop's `/ftp` route closes the connection** without replying, even for a benign query.
  The request still reaches both logs, but with no response there is no header to carry the label,
  so four traversal probes arrived **unlabelled** and would have counted as misses through no fault
  of the detector. The payloads moved to a route that answers, and the answer file now records
  `scorable: false` rather than an empty id that silently becomes a miss.
- **Truncating a live log without restarting the WAF** leaves a sparse file beginning with NUL
  padding. Ingest rejected and counted it, which is correct; it is now a regression test.

## 8. Not done, and not claimed

- **CSIC** — the gate's other half. Not downloaded: the licence is unclear ("Data files © Original
  Authors", IMPACT records *Commercial Allowed: Unknown* with no Data Use Terms) and
  `isi.csic.es/dataset` refuses connections. CLAUDE.md says to stop and ask when a dataset licence
  is unclear, and "commercial use unknown" matters for ADS-TEK specifically.
- **BOTS v1 web sourcetypes** — §24 lists them for P1, used in P3. Same blocker class.
- **Precision and F1** — reported-not-gated in §22, and they need a labelled corpus of the same
  shape, which is the CSIC half.
- **Time-to-detect** — reported-not-gated; not yet measured.
- ~~L3 usable baselines.~~ **Done.** A 45-minute generator run spanning two clock hours produced
  **4,503 labelled benign requests** and **12 usable baselines** of 20 endpoints; the other 8 are
  correctly reported as `insufficient` coverage gaps. Before the run, all 16 were `insufficient`,
  which is the refusal working rather than a failure.

## 9. For P2 and P3, recorded now

- CRS 920350 (see §4) must stay out of any "has a CRS match" signal.
- The masking blind spot is now **measured, not assumed**: a login with
  `password = hunter2' OR 1=1--` fires CRS 942100/949110 and the matched value is redacted in
  `messages[].data.data`. So that attack is detectable **by rule id and by nothing else we store**,
  and §22's recall numbers have to account for it.
- The join depends on **our own** nginx config, not on anything Coraza provides. A client WAF we do
  not configure may give us no exact join at all.
