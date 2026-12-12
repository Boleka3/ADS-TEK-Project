# DevSecOps capability — Part C: coverage modules (v3.0, for approval)

**Status: FOR BOLEKA'S APPROVAL → CTO RATIFICATION. Planning only.** Part C closes the gaps found by
`docs/plans/SECURITY-COVERAGE-AUDIT-2026-12-13.md`. Every decision it depends on is **made** (§C-0.2);
nothing in Part C waits on an answer.

| | |
|---|---|
| **Date** | 2026-12-13 |
| **Documents** | **Part A** `DEVSECOPS-PLAN.md` v3.0 (master; wins on conflicts) · **Part B** `SAST-DAST-PLAN.md` v1.2 (lanes) · **Part C** (this file: coverage modules C-1 … C-13) · audit `SECURITY-COVERAGE-AUDIT-2026-12-13.md` · prompts `DEVSECOPS-KICKOFF-PROMPTS.md` |
| **Precedence** | Part A > Part C > Part B for anything Part C specifies; BUILD-SPEC wins on every shared rule |
| **References** | `C§n` = this file · `A§n` = Part A · `B§n` = Part B |
| **New host ports** | **none**. Keycloak, Mailpit, CoreDNS, the OAST listener and the cache proxy live on internal Docker networks |
| **New Python dependencies in `.venv/`** | **none**. Analyzers are stdlib Python in the agent; third-party code (checkdmarc, dnspython, interactsh, Keycloak, Mailpit, CoreDNS, nginx) runs only in pinned containers |
| **Model** | qwen3:8b only where stated (C-2 flow drafting, D4); every C-module check is deterministic |

---

## C-0. Shared conventions (read before any module)

### C-0.1 What a "check pack" is

Every module ships one or more **check packs**. A pack is a Python module under
`security_agent/capabilities/devsecops/coverage/<pack>/` that registers its checks in
`coverage/registry.py`:

```python
@dataclass(frozen=True)
class CheckSpec:
    id: str                      # "C3.host_header.reflection" — stable, never reused
    title: str                   # plain English, shown in reports
    pack: str                    # "http_layer"
    lane: Literal["static", "dynamic", "external", "runtime"]
    phase: str                   # "D2c"
    scope_profile: str           # core/scope profile it needs: "active" | "replay" | "raw" | "external_passive" | "static"
    asvs: tuple[str, ...]        # ASVS 5.0.0 requirement IDs, e.g. ("v5.0.0-3.4.1",)
    wstg: tuple[str, ...]        # WSTG IDs, e.g. ("WSTG-CONF-...",) — IDs only, no text
    cwe: tuple[int, ...]
    evidence_rule: str           # which lead rule applies: "h_fact" | "l_oracle" | "g_probe"
    state_changing: bool         # True → needs Part B Q12 (decided: yes) + reset after
    budget_key: str              # config key holding its request budget

class Check(Protocol):
    spec: CheckSpec
    def applicable(self, target: TargetProfile) -> Applicability: ...   # applies / na(reason) / unknown(reason)
    def run(self, ctx: CheckContext) -> CheckResult: ...                 # never raises; errors → status "error"
```

```python
@dataclass
class CheckResult:
    check_id: str
    status: Literal["pass", "fail", "error", "not_run", "na"]
    findings: list[FindingDraft]      # empty when pass
    evidence_refs: list[int]          # ds_evidence ids (HTTP pairs, log lines, DNS answers, OAST hits)
    requests_used: int
    notes: str                        # plain, no attacker text (attacker text lives only in evidence)
```

- **`pass` means "the check ran fully and saw no problem"**, never "safe". It requires `requests_used >
  0` (or, for static/external facts, a recorded observation) and the target healthy at the start
  and end of the check.
- **`not_run`** is used whenever the check couldn't run: a tool down, a budget exhausted,
  authentication failed, the target profile missing a required endpoint. It is never folded into `pass`.
- A registry test fails the build if any `CheckSpec` has an empty `asvs` **and** no
  `asvs_none_reason`, so every check maps to the requirement backbone (C-1).

### C-0.2 Decisions this part relies on (all made)

| Decision | Value | Made by / when |
|---|---|---|
| Part A Q16–Q28 and Part B Q1–Q15 | **as recommended** | Boleka, 2026-12-13 |
| Q29 Passive checks on live domains | **yes, only domains Boleka lists**, starting with `confira.adstek.co`; DNS + GET/HEAD only; no attack payloads | Boleka, 2026-12-13 |
| Q30 LLM/AI application test pack | **later** (not in v3.0; "not covered" in reports; design notes C-14) | Boleka, 2026-12-13 |
| Q31 OAuth/OIDC with a local Keycloak | **yes** | Boleka, 2026-12-13 |
| Engineering defaults in Part C (budgets, thresholds, list contents) | as written in C§20 config; Boleka may change values in config, which changes no design | plan default |

### C-0.3 Target profiles: what each check needs to know about a target

Checks never guess endpoints or credentials. Each staging target has a profile,
`labs/targets/<target>.yaml`, written in **D0** for Juice Shop (twin and plain), vulnlab-node,
vulnlab-py and vulnlab-oidc, validated by a pydantic schema (`coverage/profile.py`). A section that is
missing makes the dependent checks `na(reason="profile: no <section>")`, which is shown in
the ASVS report and never treated as passing.

```yaml
# labs/targets/vulnlab-node.yaml  (excerpt; full schema in coverage/profile.py)
target: staging-vulnlab-node                   # must exist in scope.targets
asvs_level: 2
facts: {uses_oauth: true, uses_webrtc: false, handles_payments: false, has_file_upload: true,
        has_cache_layer: true, sends_email: true, front_proxy: false}
identity:
  login:          {method: POST, path: /api/login, body: {email: "{user}", password: "{pass}"}, token: {from: json, path: "$.token"}}
  register:       {method: POST, path: /api/register, body: {email: "{email}", password: "{pass}"}}
  reset_request:  {method: POST, path: /api/reset, body: {email: "{email}"}}
  reset_confirm:  {method: POST, path: /api/reset/confirm, body: {token: "{token}", password: "{pass}"}}
  change_password:{method: POST, path: /api/me/password, body: {old: "{old}", new: "{new}"}}
  logout:         {method: POST, path: /api/logout}
  protected_probe:{method: GET, path: /api/me, expect_status: 200}
  policy: {idle_timeout_min: 15, absolute_timeout_h: 12, concurrent_sessions: allowed, mfa: none}
mail: {catcher: mailpit}                       # C-6 reads reset/verification mail here
uploads:
  - {method: POST, path: /api/files, field: file, served_at: "/uploads/{name}", max_bytes: 1048576}
flows: labs/flows/vulnlab-node/*.yaml          # C-2
logs: {path: /var/log/vulnlab/security.jsonl, format: jsonl, volume: vulnlab_node_logs}   # C-9
oauth: {issuer: "http://keycloak:8080/realms/vulnlab", client_id: vulnlab-node, redirect: "http://vulnlab-node:3000/callback"}  # C-7
cache: {present: true, front: "http://vulnlab-cache:8081"}     # C-3
```

**Why a profile file and not auto-discovery:** auto-discovery guesses wrong silently (a login form
that isn't the real login, or an upload field that isn't used). The route inventory (B§8.2)
*proposes* profile entries in D0. A person confirms them once, and checks then run deterministically.
D4's flow drafter (C-2.6) uses the model to *draft* new profile sections, never to run them
unapproved.

### C-0.4 Evidence rules added to A§8.3 / B§9.4

- **(l) oracle-confirmed probe:** a coverage probe whose **deterministic oracle** observed the
  unsafe effect: a state change confirmed by a follow-up read, another principal's canary in a
  response, an attacker origin reflected *with* credentials allowed, an uploaded marker file served
  inline as HTML/SVG, a marker in an OAST callback, a password marker in an app log. It produces a
  **lead**.
- **(h) direct facts** (B§9.4, extended): header values, cookie attributes, CSP directives, DNS
  records, certificate dates, Keycloak realm settings. They are leads by themselves and **can't** become
  "corroborated" by themselves; corroboration follows A§8.1 (a second evidence *kind*).
- Corroboration examples: a C-3 cache-deception lead plus the SAST rule "authenticated route without
  `Cache-Control: no-store`" on the same route → **corroborated** (static + dynamic). A C-5 path-in-filename
  lead plus an IAST `fs.writeFile` sink event with the marker path, verdict `raw` → **corroborated**
  (dynamic + runtime).

### C-0.5 Safety rules every pack obeys

1. All dynamic traffic goes through the scope proxy (B§8.5), with the profile the `CheckSpec` names.
   The **raw** profile (C-3 smuggling only) is a proxy mode that forwards bytes unmodified to one
   exact allowed origin and logs them in full (C§3.6).
2. **State-changing** checks (`state_changing: true`) run only on staging, only on the principal's
   own objects or synthetic objects, with `staging/reset.sh` (or the target's reset hook) after each
   check group, and are counted in the ledger.
3. **Payloads are benign markers.** No malware, no web shells, no EICAR strings (they trigger
   antivirus on the Mac), and no destructive SQL/commands. Marker format `ads` + 10 base32
   characters, registered in `runtime/registry.py` (A§6.5).
4. **External (live) checks** use only the `external_passive` profile (C-10): DNS queries and
   GET/HEAD to listed hosts and paths, rate-limited, no authentication, no payloads.
5. Every check writes its requests to the ledger, its findings through the normal ingest (B§8.8),
   and its result row to `ds_check_results` (C§19).

---

## C-1. The requirement backbone: OWASP ASVS 5.0 mapping and verification report

**Closes:** audit gap 11 (policy & compliance, security requirements, requirements-driven testing).

### C-1.1 What it does

Every check the agent has (Part B lanes, Part A modules, Part C packs) is mapped to the OWASP
ASVS 5.0.0 requirements it verifies. Each project gets an **ASVS level** and the facts that decide
applicability. After each full scan the agent produces an **ASVS verification report**: for every
applicable requirement at that level, one status with the evidence behind it.

**Why ASVS:** it is OWASP's flagship standard of *requirements* for web applications, it is what
clients and auditors reference, and it lets the agent answer "is this site secure?" requirement by
requirement instead of with a vague score.

### C-1.2 Data files

| File | Content | Licence handling |
|---|---|---|
| `rules/frameworks/asvs/asvs-5.0.0-en.csv` | the official ASVS 5.0.0 English CSV, **unmodified**, from the `v5.0.0` tag | CC BY-SA 4.0: attribution in `docs/LICENCES.md`; the file stays unmodified so share-alike obligations stay simple (V36) |
| `rules/frameworks/asvs/asvs-map.yaml` | our mapping, **IDs only** (no ASVS text copied) | ours |
| `rules/frameworks/wstg/wstg-map.yaml` | check → WSTG test IDs, IDs only | ours |
| `projects/<repo>.yaml` | per project: `asvs_level`, applicability `facts` (same keys as the target profile `facts`) | ours |

`asvs-map.yaml` entry format:

```yaml
"v5.0.0-3.4.1":                     # ASVS ID as written in the CSV
  method: auto                       # auto | partial | manual | na_rule
  checks: [C4.headers.hsts]          # registry check IDs (must exist; test enforces)
  na_when: []                        # fact names that make it not applicable, e.g. [no_https]
  manual_hint: ""                    # one line in our words, required when method is manual/partial
```

### C-1.3 Statuses in the report (computed by `coverage/asvs_report.py`)

| Status | Rule (all deterministic) |
|---|---|
| `verified_fail` | at least one **open** finding (lead or higher) from a mapped check in this scan |
| `verified_pass` | method `auto`, **every** mapped check ran with `pass` in this scan, target healthy, and no open finding from them |
| `partial` | method `partial`, or some mapped checks `pass` and others `not_run` |
| `not_run` | method `auto`/`partial`, but no mapped check ran (tool down, budget, auth failure); the reason is shown |
| `manual_required` | method `manual`, no valid human attestation |
| `manual_attested` | method `manual`, a person attested it (who, when, evidence link), not expired (365 days) |
| `not_applicable` | a `na_when` fact is true for the project; the fact is shown |

- **I22 (integrity):** no requirement may read `verified_pass` unless every mapped check has a
  `pass` row in `ds_check_results` for this scan. It is checked by recomputing the report from the
  ledger.
- The report gives counts per chapter and level, and a **"what a person must still check"** list
  (every `manual_required` row with its hint). That list is the honest remainder of
  "covering everything".

### C-1.4 Authoring the mapping (D0 task, reviewed by Boleka)

1. Claude Code reads the CSV and drafts `asvs-map.yaml` for all requirements, mapping each to the check
   IDs that exist or are planned (the registry stub lists planned IDs from Parts B and C).
2. Tests enforce: every CSV requirement has an entry; every referenced check ID exists in the
   registry stub; `manual`/`partial` entries have a `manual_hint`; no ASVS text is copied (a test
   rejects any `manual_hint` sharing ≥ 8 consecutive words with the CSV text).
3. Boleka reviews **all** `manual` and `na_rule` entries and **30 random** `auto` entries; the review
   is recorded in `PHASE-D0-REPORT.md`.
4. Default `asvs_level`: **2** for client sites with user accounts; **1** for brochure sites
   without accounts. Set per project in `projects/<repo>.yaml`.

### C-1.5 Where it appears

Engineer report (full table), executive report (counts per chapter + the person-must-check list),
the dashboard page `/devsecops/asvs/<project>`, and the release gate. The policy key
`require: asvs_no_verified_fail_at_level: true` is **off** in `release-default.yaml` and available
per project.

### C-1.6 Tests

`test_asvs_map_covers_every_csv_row` · `test_asvs_map_references_existing_checks` ·
`test_asvs_manual_entries_have_hints` · `test_asvs_hint_not_copied` ·
`test_report_pass_requires_all_checks_pass` (I22) · `test_report_not_run_never_pass` ·
`test_na_requires_true_fact` · `test_attestation_expiry_reverts_to_manual_required`.

---

## C-2. Business-logic and abuse-flow testing

**Closes:** audit gap 1 (ASVS V2 business logic; WSTG 4.10; OWASP API6:2023 unrestricted access to
sensitive business flows). **Phase:** D2d (deterministic probes); D4 (model-drafted flows).

### C-2.1 Why scanners miss this, and how the agent handles it

A scanner doesn't know that "apply coupon" must happen once, or that "pay" must come before
"ship". The agent learns this from **declared flows**: short YAML files that describe a real
business process step by step, plus an **oracle** that reads the resulting state. With that, the
abuse tests are mechanical and repeatable.

### C-2.2 The flow file

```yaml
# labs/flows/vulnlab-node/checkout.yaml
flow: checkout
principal: user_a                            # B§8.10 principals
reset: staging/reset.sh vulnlab-node         # run after every probe group
steps:
  - id: add_item
    request: {method: POST, path: /api/basket/items, json: {productId: 1, quantity: "{qty}"}}
    vars: {qty: 1}
    extract: {item_id: "$.id"}
  - id: apply_coupon
    request: {method: POST, path: /api/basket/coupon, json: {code: "WELCOME10"}}
  - id: pay
    request: {method: POST, path: /api/basket/pay, json: {card: "test-card-1"}}
  - id: confirm
    request: {method: POST, path: /api/orders, json: {}}
    extract: {order_id: "$.id"}
oracle:                                      # read-only state checks after a probe
  order_count:  {method: GET, path: /api/orders, value: "$.length"}
  order_total:  {method: GET, path: "/api/orders/{order_id}", value: "$.total"}
  discount_uses:{method: GET, path: /api/me/coupons/WELCOME10, value: "$.uses"}
invariants:                                  # what must always hold
  - {name: pay_before_confirm, kind: order, before: pay, after: confirm}
  - {name: coupon_once, kind: max_success, step: apply_coupon, max: 1, per: principal}
  - {name: positive_quantity, kind: numeric_domain, var: qty, min: 1, max: 100}
  - {name: server_side_total, kind: oracle_equals, oracle: order_total, expected: "price(1)*qty - discount"}
limits: {max_requests: 120}
```

A flow is **valid** only if the normal order (steps 1→n with default vars) succeeds and every
invariant holds. `coverage/flows/validate.py` runs this "happy path" first. A flow whose happy path
fails is reported as `not_run: flow invalid` with the failing step, never probed.

### C-2.3 The probes (all deterministic, `state_changing: true`, staging only)

| Check ID | What it does | Finding when (oracle-based) | CWE |
|---|---|---|---|
| `C2.step_skip` | runs the flow with one step removed (each removable step in turn) | a later step succeeds and the oracle shows completion without the skipped step (e.g. an order exists without `pay`) | 841 |
| `C2.step_reorder` | swaps adjacent steps named in an `order` invariant | the invariant is broken and the oracle shows completion | 841 |
| `C2.replay` | repeats a `max_success` step | success count > `max` (e.g. coupon applied twice) | 837 |
| `C2.race` | sends the `max_success` step **N = 10 times concurrently** on separate connections, timed to start together (asyncio barrier) | success count > `max` | 362 |
| `C2.numeric_tamper` | for each `numeric_domain` var: −1, 0, max+1, 2³¹, 0.0001, `"1e3"` | the request is accepted **and** the oracle shows the value took effect (e.g. negative quantity → negative total) | 20 / 1284 |
| `C2.client_price` | if a step body carries a price/total/discount field, sets it to 0.01 | the oracle total uses the client value instead of the server price | 602 |
| `C2.limit` | repeats a step past a declared `max_per_user` | more successes than the limit | 799 |

- Every probe runs under the flow's `limits.max_requests` and the pack budget
  (`coverage.business.max_requests_per_target`, default 600). `reset` runs after each probe group.
- **Evidence:** the full request sequence (masked) plus the oracle readings before and after →
  lead **(l)**. It becomes **corroborated** with a runtime event (e.g. the IAST SQL sink shows the
  negative quantity reaching the insert raw) or a SAST rule on the same handler (e.g. no server-side
  range check).
- **Severity impact** comes from the flow's `impact:` field (default *high* for payment/order flows,
  *medium* otherwise), so it's a human-declared business impact, not a guess.

### C-2.4 Ground truth

- **vulnlab-node:** a checkout with four planted flaws: pay step skippable; coupon race (check-then-update
  without a transaction); negative quantity accepted; client-supplied `unitPrice` trusted. A
  **fixed twin** of each.
- **vulnlab-py:** a points-redemption flow with a replay flaw and a usage-limit flaw, plus fixed
  twins.
- **Juice Shop:** its known business-logic challenges are used as an *external* check only if their
  exact steps are confirmed from the pinned version's challenge list (V38). Otherwise Juice Shop flows
  are written but not counted in P-BL.

### C-2.5 Bars and tests

- **P-BL:** ≥ **90%** of planted flow flaws detected on vulnlab held-out; **0** findings on the fixed
  twins (precision guard).
- Tests: `test_flow_happy_path_required` · `test_step_skip_detects_unpaid_order` ·
  `test_race_uses_barrier_and_counts_successes` · `test_numeric_tamper_needs_oracle_effect`
  (accepted-but-ignored input is **not** a finding) · `test_reset_runs_after_each_group` ·
  `test_budget_stops_probes` · `test_fixed_twin_no_findings`.

### C-2.6 The model's part (D4): drafting flows, never running them unapproved

The **flow drafter** role (added to A§10.1) reads the route inventory, the handler code (code
drawer) and the recorded happy-path traffic. It drafts a flow YAML with steps, extracts, oracle and
invariants. **Validators:** schema-valid · every path exists in the route inventory · the happy path
succeeds on staging · every oracle request is GET · every invariant references existing steps/vars.
A draft that passes goes to the queue as "flow proposal". Boleka approves it, the file is committed by
Boleka, and only then do the probes use it. **Bar P-FLOW (reported):** share of drafts passing
validation and approved.

---

## C-3. HTTP-layer attacks

**Closes:** audit gap 8 (WSTG 4.2 configuration/HTTP methods/host header/path confusion; ASVS V4,
V13). **Phase:** D2c.

### C-3.1 Host header injection

- **Check `C3.host_header.reflection`:** for each seeded HTML route and every redirecting route,
  send `Host: ads-<marker>.invalid` and, separately, `X-Forwarded-Host: ads-<marker>.invalid`. The scope
  proxy routes by its **configured origin**, never by the Host header, so this can't reach anything
  else. The finding is raised when the marker appears in a `Location` header, an absolute link, or a
  `<base>`/`<link>`/`<script>` URL. CWE-644.
- **Check `C3.host_header.reset_poisoning`** (needs `identity.reset_request` + `mail`): request a
  password reset for `user_b` with the poisoned header, then read the mail from Mailpit (C-6). A
  finding is raised when the reset link points to the marker host. High. Evidence: the request plus the
  mail message (masked) → lead (l).

### C-3.2 Web cache deception and poisoning

Only where a cache exists: profile `facts.has_cache_layer: true`, or responses carry `Age`, `X-Cache`,
`CF-Cache-Status` or `Cache-Control: public`. Otherwise the result is `na(reason="no cache observed")`.

- **`C3.cache.deception`:** as `user_a`, request a protected page with a static-looking suffix
  (`/api/me/ads-<marker>.css`, `/account;ads-<marker>.js`, `/account/%2e%2e/ads-<marker>.css`).
  Then request the same URL as `anon`. A finding is raised (High, CWE-524) when anon's response
  contains `user_a`'s ownership canary.
- **`C3.cache.poisoning`:** add a unique cache-buster parameter `cb=<marker>` and an **unkeyed** header
  (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, `X-Host`) whose value is reflected
  in the response. Then repeat **without** the header and with the same buster. The finding is raised
  when the reflected value persists (CWE-349). The cache-buster keeps the test from poisoning real
  cache keys, and `reset` purges the staging cache.
- **Lab:** `vulnlab-cache` (nginx, `proxy_cache`) fronts vulnlab-node, with a planted
  "cache by file extension, ignore content type" rule plus a hardened twin config.

### C-3.3 HTTP verb tampering and method override

- **`C3.verbs.tamper`:** for routes that return 401/403 for a principal, retry with `HEAD`, `POST`,
  `PUT`, `PATCH`, a made-up verb `ADSTEST`, and override headers/parameters (`X-HTTP-Method-Override`,
  `X-Method-Override`, `X-HTTP-Method`, `_method=`). The finding is raised when the response is 2xx
  **and** returns the protected content (same canary or same normalised body as the authorised
  response) (CWE-650). `DELETE`/`PUT` only under Part B Q12 (decided yes), own objects only, reset after.
- **`C3.verbs.trace`:** `TRACE` enabled and echoing request headers (cookies) → Low.

### C-3.4 Path confusion and normalisation

- **`C3.path.confusion`:** for protected paths, try `/admin;x`, `/admin/.`, `//admin`, `/admin%2f`,
  `/%2e/admin`, `/ADMIN`, a trailing `/`, and `..;/` variants. The finding is raised when the
  protected content is returned to a principal that is denied the canonical path. This matches
  WSTG's path-confusion test.

### C-3.5 HTTP parameter pollution

- **`C3.hpp.duplicate`:** on routes whose SAST route-auth map or flow files mark a parameter as
  security-relevant (`role`, `userId`, `amount`, `price`, `redirect`), send duplicates
  (`?role=user&role=admin`), array forms (`role[]=`) and JSON duplicate keys. The finding needs an
  **oracle effect**: the privileged value took effect (a C-2 oracle, an authz canary, or a redirect
  to the second value). A response difference alone is recorded as Info, not a finding.

### C-3.6 HTTP request smuggling (detection only)

**Where:** only targets with `facts.front_proxy: true`. In the lab that is the `waf-iast` →
`juice-shop-iast` chain (A§7.5) and `vulnlab-cache` → `vulnlab-node`.

- **Why the proxy needs a raw mode:** a normal proxy re-parses HTTP and would "fix" the ambiguous
  request, making smuggling untestable. The scope proxy gains **profile `raw`**: it forwards bytes
  unmodified to **one exact allowed origin**, on a **fresh upstream connection per probe**, logs the
  full bytes (masked), and enforces the same rate limit and ceiling. Only check IDs starting with `C3.smuggle.` may
  request it; `core/scope` enforces that.
- **`C3.smuggle.timing`:** the classic CL.TE and TE.CL timing probes, plus ≤ 10 Transfer-Encoding
  obfuscation variants (space before colon, `chunked` casing, duplicated header, tab separators). Each
  probe is sent 3 times. A **consistent** extra delay ≥ 5 s against a ≤ 1 s baseline is a **lead**
  (CWE-444).
- **`C3.smuggle.confirm`:** for a timing lead, send a desync request whose smuggled prefix is
  `GET /ads-smuggle-<marker>`, followed by a normal request. The finding is confirmed when the
  backend's access log or the twin's sensor shows a request for `/ads-smuggle-<marker>` that the
  agent never sent directly. That's dynamic + runtime evidence → **corroborated**.
- **Safety:** staging only; ≤ 40 raw requests per target; reset after (it clears poisoned upstream
  connections).

### C-3.7 Bars and tests

- **P-HTTP:** ≥ **90%** of planted HTTP-layer flaws detected (host-header reflection, reset poisoning,
  cache deception, cache poisoning, verb override bypass, path-confusion bypass, smuggling on the
  planted nginx config); **0** findings on the hardened twins.
- Tests: `test_proxy_routes_by_origin_not_host_header` · `test_raw_profile_only_for_smuggle_checks`
  · `test_cache_deception_needs_canary` · `test_cache_poisoning_uses_unique_buster` ·
  `test_verb_tamper_requires_protected_content` · `test_hpp_requires_oracle_effect` ·
  `test_smuggle_timing_needs_three_consistent_delays` · `test_no_cache_is_na_not_pass`.

---

## C-4. Browser security policy analyzer (headers, CSP, cookies, CORS, SRI, third-party scripts)

**Closes:** audit gap 2 (ASVS V3 Web Frontend Security; WSTG 4.2, 4.6.2, 4.11). **Phase:** D2c.
The same analyzer runs on live responses in C-10.

### C-4.1 Inputs

Every stored HTTP exchange from the scan (proxy log), classified by response type (`html`,
`json_api`, `static`, `redirect`) and by authentication state. Plus the served JavaScript already
saved by B§8.11. **No new browser** is used: client-storage checks are static checks on served JS.

### C-4.2 Header policy (`coverage/frontend/headers.py`, stdlib)

A versioned table, `rules/frontend/header-policy.yaml`, states for each response type which header is
required and what a weak value looks like. Excerpt:

| Header | Applies to | Finding when |
|---|---|---|
| `Strict-Transport-Security` | every HTTPS response | missing; `max-age` < 15552000 (180 days); on the registrable domain without `includeSubDomains` (Low) |
| `Content-Security-Policy` | `html` | missing; or only `-Report-Only` (graded in C-4.3) |
| `X-Content-Type-Options: nosniff` | all | missing |
| `frame-ancestors` (CSP) or `X-Frame-Options` | `html` | missing both. Medium if the page has state-changing forms for an authenticated user (clickjacking), else Low |
| `Referrer-Policy` | `html` | missing or `unsafe-url` / `no-referrer-when-downgrade` |
| `Permissions-Policy` | `html` | missing (Info) |
| `Cross-Origin-Opener-Policy` | authenticated `html` | missing (Info) |
| `Server` / `X-Powered-By` with versions | all | present with a version number (Low) |

**HTTP targets** (the staging lab is HTTP) skip HTTPS-only rows with `na(reason="http target")`. Those
rows are covered by the tls-lab (B) and by C-10 on live HTTPS domains.

### C-4.3 CSP grading (`coverage/frontend/csp.py`, a CSP Level 3 parser, stdlib)

Rules, each a separate check ID under `C4.csp.*`:

- `script-src` (or the `default-src` fallback) contains `'unsafe-inline'` without a nonce or hash →
  Medium. A nonce or hash present plus `'strict-dynamic'` → OK.
- `'unsafe-eval'` → Medium. `*`, `http:`, `https:`, `data:` in `script-src` → Medium.
- `object-src` not `'none'` (directly or via `default-src`) → Low. `base-uri` missing → Low.
- **Nonce reuse:** the same nonce value seen in two different responses → High (the nonce is useless).
- `frame-ancestors` missing → feeds the clickjacking row above.
- A broad allow-list of public CDN hosts in `script-src` → Low, with the host listed (script gadgets
  on public CDNs are a known bypass class; the agent reports the risk, not a proven bypass).

### C-4.4 Cookie audit (`coverage/frontend/cookies.py`)

Across **all** `Set-Cookie` headers seen, keyed by cookie name:

- a session-like cookie (name list + cookies that appear before/after login) without `HttpOnly` → Medium;
- without `Secure` on HTTPS → Medium;
- `SameSite` missing or `None` without a reason → Low;
- `Domain` set to the parent domain → Low;
- a `__Host-` prefix suggested for session cookies → Info.

Session fixation and logout behaviour stay in B§8.10.

### C-4.5 Active CORS matrix (`C4.cors.matrix`)

For each JSON API route (from the inventory and observed traffic), as each principal, send simple and
preflight requests with `Origin` set to: `https://ads-<marker>.invalid`, `null`,
`https://<target-host>.ads-<marker>.invalid` (suffix trick), `https://ads<marker><target-host>`
(prefix trick), and `http://<target-host>` (scheme downgrade).

| Response | Finding |
|---|---|
| reflects an attacker origin **and** `Access-Control-Allow-Credentials: true` on an authenticated route | **High**, lead (l) |
| reflects an attacker origin without credentials on a route returning user data | Medium |
| `Access-Control-Allow-Origin: *` with credentials | (browsers reject it) Info: misconfiguration |
| `null` accepted with credentials | High |

### C-4.6 Third-party scripts and SRI (`C4.thirdparty.*`)

- From every HTML response, the agent extracts external `<script src>` and `<link rel=stylesheet href>`
  URLs. **Third-party** means a different registrable domain from the page.
- A third-party resource without an `integrity` attribute → Low (**Medium** on pages with login or
  payment forms).
- The **inventory** of third-party hosts per page is stored (`ds_thirdparty`). C-10 monitors the same
  inventory on live sites.
- Mixed content: an HTTPS page loading HTTP subresources → Medium.

### C-4.7 Tokens in browser storage (static, served JS)

Opengrep rules over saved served JS: `localStorage.setItem(<name matching token|jwt|session|auth>`,
`sessionStorage` equivalents → Low (XSS impact amplifier; ASVS V3). They are reported together with any
XSS finding on the same origin, so the combined risk is visible.

### C-4.8 Bars and tests

- **P-FE:** **100%** of planted header/CSP/cookie/CORS/SRI misconfigurations detected on vulnlab, and
  **0** findings on the hardened twin `vulnlab-node-hardened` (same app with a strict policy set).
- Tests: `test_header_policy_by_response_type` · `test_http_target_skips_hsts_as_na` ·
  `test_csp_nonce_reuse_high` · `test_csp_strict_dynamic_ok` · `test_cookie_session_detection` ·
  `test_cors_suffix_prefix_tricks` · `test_cors_credentials_required_for_high` ·
  `test_sri_thirdparty_registrable_domain` (`publicsuffix` data shipped as a pinned file, V39).

---

## C-5. File handling: benign upload probes

**Closes:** audit gap 3 (ASVS V5; WSTG 4.10.8, 4.10.9; CWE-434). **Phase:** D2c.

### C-5.1 Where uploads come from

The profile's `uploads:` list, confirmed in D0 from the route inventory (multer, `UploadFile`,
`request.files`) and observed forms. No profile entry → `na`.

### C-5.2 Probes (benign content; every file contains a unique marker; `state_changing: true`)

| Check ID | Upload | Finding when |
|---|---|---|
| `C5.ext.dangerous` | `ads-<m>.html`, `.svg`, `.xhtml`, `.php`, `.jsp`, `.exe` (text body only) | accepted when the profile says those types are not allowed (Low), and see `C5.serve.inline` |
| `C5.ext.double` | `ads-<m>.jpg.html`, `ads-<m>.html%00.jpg`, `ads-<m>.HTML` | accepted and stored with the dangerous final extension |
| `C5.type.mismatch` | `Content-Type: image/png` with an HTML body | accepted and served as `text/html` |
| `C5.serve.inline` | a fetch of each accepted file from `served_at` | served inline as `text/html` or `image/svg+xml` without `Content-Disposition: attachment`, without `nosniff`, and without a sandboxing CSP → **Medium** (stored XSS vector; the SVG contains only a comment marker, no script that does anything) |
| `C5.name.traversal` | filename `../../ads-<m>.txt` | the marker file is reachable outside the upload folder (GET), **or** the IAST `fs` sink shows the resolved path outside the root (A§6.4) → lead; both → corroborated |
| `C5.archive.slip` | a zip whose entry is `../ads-<m>.txt` (only where the app extracts archives) | same oracle as above |
| `C5.size.limit` | `max_bytes` + 64 KB (bounded; never a DoS) | accepted when over the declared limit (Low) |
| `C5.metadata.exif` | a JPEG with an EXIF comment marker and fake GPS tags | the downloaded file still holds the GPS tags (Info, privacy; links to C-8) |
| `C5.xxe.upload` | an SVG/XML/DOCX with an external entity pointing to the OAST host (C-13) | an OAST callback with the marker → **High**, lead (l) |

- Cleanup: `reset` removes the uploaded files; a test checks the upload folder is empty afterwards.
- **No executable payloads.** A `.php` file is plain text with a marker. The agent tests whether the server
  *would accept and serve* it, never whether code runs.

### C-5.3 Ground truth, bars, tests

- vulnlab-node: upload served inline; double-extension accepted; traversal in the filename; zip slip;
  XXE in SVG. Fixed twins. Juice Shop: its upload endpoint is profiled; its known file-upload and XXE
  challenges count only if confirmed for the pinned version (V38).
- **P-UP:** ≥ **90%** of planted upload flaws on vulnlab held-out; **0** on fixed twins.
- Tests: `test_upload_probe_files_contain_only_markers` · `test_serve_inline_requires_html_or_svg_type`
  · `test_traversal_confirmed_by_get_or_iast` · `test_size_probe_bounded` ·
  `test_cleanup_leaves_upload_dir_empty`.

---

## C-6. Identity and session lifecycle

**Closes:** audit gap 4 (ASVS V6 Authentication, V7 Session Management; WSTG 4.3, 4.4, 4.6).
**Extends** B§8.10 (JWT, logout invalidation, cookie flags, fixation, enumeration, throttling,
default credentials stay there). **Phase:** D2d.

### C-6.1 Supporting lab component: Mailpit

**Mailpit** (MIT), an SMTP catcher with a JSON API, on the internal `lab` network. vulnlab apps send
verification and reset mail to it. The agent reads messages through the `act-helper` → scope proxy
(origin `http://mailpit:8025`, profile `utility`, read-only GETs). **Why:** reset and verification flows
can't be tested honestly without reading the mail the app actually sent. Juice Shop sends no mail
(it uses security questions), so its mail-based checks are `na(reason="no email")`.

### C-6.2 Checks

| Check ID | Steps | Finding when | ASVS / CWE |
|---|---|---|---|
| `C6.register.duplicate_normalisation` | register `Ads.User+<m>@lab.test`, then variants: upper case, a Unicode full-width letter, trailing space | a second account is created that collides with the first after normalisation, or one variant logs into another's account | V6 / 289 |
| `C6.register.verify_bypass` | register, **don't** open the verification mail, log in, call `protected_probe` | access is granted when the profile says verification is required | V6 / 287 |
| `C6.password.policy` | register or change password with: 3 chars, 7 chars, a password from the bundled top-1,000 common list, the email itself | accepted (ASVS asks for ≥ 8 characters and a check against breached/common passwords) | V6 / 521 |
| `C6.password.truncation` | set an 80-character password, log in with only its first 72 characters | login succeeds (bcrypt-style silent truncation) | V6 / 1173 |
| `C6.password.change_requires_old` | change password without, or with a wrong, `old` value | accepted | V6 / 620 |
| `C6.password.change_kills_sessions` | log in twice (sessions S1, S2), change the password in S1, use S2 | S2 still works (Medium) | V7 / 613 |
| `C6.reset.token_quality` | request 5 resets for `user_b`; collect tokens from Mailpit | token < 128 bits estimated (length × log2(alphabet)), or tokens share a predictable prefix or increase sequentially | V6 / 640 |
| `C6.reset.token_reuse` | use a reset token twice | the second use succeeds | V6 / 640 |
| `C6.reset.old_token_valid` | request two resets, use the **first** token | it still works after the second was issued (Low) | V6 / 640 |
| `C6.reset.enumeration` | reset for an existing vs a non-existent email; compare status and body (no timing) | they differ | V6 / 204 |
| `C6.kba.present` | profile or route inventory shows security questions (Juice Shop) | knowledge-based recovery exists: ASVS forbids it as a recovery factor → Medium | V6 / 640 |
| `C6.session.idle_timeout` | log in, stay idle for `policy.idle_timeout_min` + 1 min (a background job running alongside other stages), call `protected_probe` | still valid when the policy says it should have expired (Medium) | V7 / 613 |
| `C6.session.absolute_timeout` | read the token `exp` / cookie `Max-Age` / `Expires`; **no multi-hour wait** | longer than `policy.absolute_timeout_h`, or no expiry at all | V7 / 613 |
| `C6.session.concurrent` | log in twice | both work when the policy says `concurrent_sessions: single` | V7 |
| `C6.mfa.step_skip` | only when `policy.mfa != none`: after the password step, call a post-MFA endpoint with the pre-MFA session | accepted → High | V6 / 308 |
| `C6.mfa.otp_throttle` | ≤ 20 wrong OTPs against `user_b` | no lockout or delay within 20 attempts, reported as exactly that (same wording discipline as B§8.10) | V6 / 307 |

- **Credentials** for every principal come from environment variables (B§8.10). Accounts created by these
  checks use the `lab.test` domain and are removed by `reset`.
- **Bundled common-password list:** our own file `rules/identity/common-passwords-1k.txt`, built in
  D0 from a permissively licensed source checked in V37. The list never leaves the Mac and is only
  used as candidate passwords for our own test accounts.

### C-6.3 Bars and tests

- **P-ID:** ≥ **90%** of planted identity/session flaws on vulnlab held-out (weak policy, truncation, change
  without old password, sessions surviving a password change, reusable reset token, verification
  bypass, MFA step skip, idle timeout ignored); **0** on fixed twins.
- Tests: `test_kba_flagged_on_juice_shop_profile` · `test_idle_timeout_runs_in_background_job` ·
  `test_absolute_timeout_from_token_without_waiting` · `test_reset_entropy_estimate` ·
  `test_otp_throttle_wording` · `test_mail_checks_na_without_mail_catcher`.

---

## C-7. OAuth 2.0 and OpenID Connect

**Closes:** audit gap 5 (ASVS V10; WSTG 4.5.5). **Decision Q31: Keycloak lab = yes.** **Phase:** D2d.

### C-7.1 Lab components

| Component | Licence | Role |
|---|---|---|
| **Keycloak** (pinned digest, `start-dev`, internal `lab` network only, H2 dev database) | Apache-2.0 | the identity provider |
| `labs/keycloak/vulnlab-realm.json` | ours | imported at start: realm `vulnlab`, test users = the B§8.10 principals (passwords from env), clients below |
| **vulnlab-oidc-node** (`openid-client`, MIT) and **vulnlab-oidc-py** (Authlib, BSD-3) | ours | relying-party apps with planted flaws, plus fixed twins |
| a protected API in each vulnlab app | ours | resource server validating bearer tokens |

Planted realm/client configurations (each one a client in the realm JSON): `rp-wildcard` (redirect
URI `http://vulnlab-oidc-node:3001/*`), `rp-implicit` (implicit flow enabled), `rp-public-nopkce`
(public client, PKCE not required), `rp-direct-grant` (password grant enabled), and `rp-good`
(exact redirect URIs, code flow + PKCE S256 required, no implicit, no direct grants).

### C-7.2 Checks

**Static (no traffic):**

- `C7.realm.lint`: parse the realm export JSON. Findings: wildcard or non-HTTPS redirect URIs
  outside localhost; implicit flow enabled; public client without `pkce.code.challenge.method=S256`;
  direct access grants enabled; access-token lifespan > 15 min; refresh tokens not rotated. Real
  client realms are linted the same way when a project supplies its export.
- `C7.client.secret_in_frontend`: an OAuth client secret in served JS or the repo (Gitleaks rule
  + an Opengrep rule for `client_secret` in frontend bundles).

**Dynamic (staging, through the scope proxy; origins `keycloak:8080`, `vulnlab-oidc-*`):** the
agent drives the authorization-code flow with plain HTTP: GET the authorize URL, parse Keycloak's login
form, POST the test credentials, follow the redirects. No browser is needed.

| Check ID | Probe | Finding when |
|---|---|---|
| `C7.redirect_uri.validation` | authorize requests with `redirect_uri` = an attacker host, a path suffix, a subdomain trick, an open-redirect chain via the RP | the IdP issues a code to the attacker URI (High) |
| `C7.state.missing_or_unbound` | complete a flow without `state`, with a reused `state`, and with a `state` from another session (login CSRF) | the RP accepts the callback (Medium) |
| `C7.pkce.enforced` | for public clients: an authorization code exchanged without `code_verifier`, or with `plain` | the token endpoint accepts it (High) |
| `C7.code.replay` | exchange the same authorization code twice | the second exchange succeeds (High) |
| `C7.implicit.enabled` | request `response_type=token` | a token is returned in the fragment (Medium) |
| `C7.token.in_url` | inspect the proxy log for tokens in query strings or the `Referer` | present (Medium) |
| `C7.rs.validation` | call the protected API with: `alg: none`; a valid token with the wrong `aud`; an expired token; a token signed by an agent-generated key; a token from another realm/issuer | any returns the protected resource (High). This is the resource-server half of B§8.10's JWT module, using real OIDC tokens |
| `C7.oidc.nonce` | hybrid/implicit only: replay an ID token with a different `nonce` | accepted (Medium) |
| `C7.scope.escalation` | request scopes beyond the client's allowed set | granted (Medium) |
| `C7.logout.rp_and_idp` | log out at the RP, reuse the RP session and the IdP session | still valid (Low/Medium per profile policy) |

**Discovery:** `/.well-known/openid-configuration` is read for endpoints, supported flows and
algorithms. A `none` algorithm advertised → finding.

### C-7.3 What about real clients' "Login with Google"?

The agent can't test Google's or Microsoft's identity servers, and wouldn't be authorised to.
For client projects it runs `C7.realm.lint` where a realm export exists, the static checks
on the RP code (SAST rules for missing `state`/PKCE in common libraries; added to `rules/sast/ours/`
with tests), and the RP-side dynamic checks against a staging copy of the client app pointed at the
**local Keycloak**. The report says which of these ran.

### C-7.4 Bars and tests

- **P-OAUTH:** ≥ **90%** of planted OAuth/OIDC flaws (realm misconfigurations, RP flaws, RS validation
  flaws); **0** findings on `rp-good` and the fixed twins.
- **I23:** Keycloak and the OIDC labs are on internal networks only; no published port; realm passwords
  only from env (boundary test over the compose file).
- Tests: `test_realm_lint_flags_each_planted_client` · `test_code_flow_driver_parses_login_form`
  · `test_pkce_probe_public_clients_only` · `test_rs_validation_variants` ·
  `test_rp_good_produces_no_findings`.

---

## C-8. Data protection and privacy

**Closes:** audit gap 6 (ASVS V14; WSTG 4.2, 4.4.1; CWE-200/359/532/598/525). **Phase:** D2c.

### C-8.1 Detectors (`coverage/data/detectors.py`, stdlib, each with a validator to keep precision high)

| Type | Pattern + validator |
|---|---|
| Email | RFC-like pattern; excludes the configured test domains and the project's own support addresses |
| Phone | E.164, plus Egyptian mobile `01[0125]` + 8 digits |
| Egyptian national ID | 14 digits; century digit 2 or 3; a valid YYMMDD date; governorate code from the official list (`rules/data/eg-governorates.yaml`); only flagged in a field context (name contains `national`, `nid`, `id_number`, or appears beside other PII), because a bare 14-digit number is too often something else |
| Payment card | 13–19 digits + Luhn + a known IIN prefix range |
| IBAN | country length + mod-97 |
| Secrets / JWT / keys | reuse `core/masking`'s patterns (B R6) |

Every detector has a precision table of positive and negative strings in its tests. Detected values are
**masked before storage** (only type, location and a hash are kept).

### C-8.2 Checks

| Check ID | Where it looks | Finding when |
|---|---|---|
| `C8.response.public_pii` | responses to `anon` | PII of any principal in an unauthenticated response (Medium; corroborates with the authz differential when it's another user's data) |
| `C8.response.excess` | authenticated JSON responses | PII types the page doesn't display, e.g. another field of the user object (Low; complements B API3) |
| `C8.url.sensitive` | request URLs in the proxy log, `Referer`, redirects | tokens, passwords, PII in query strings (Medium; it leaks into logs, history and Referer) |
| `C8.cache.sensitive` | authenticated responses carrying PII or tokens | no `Cache-Control: no-store` (Low; Medium if a shared cache exists, see C-3) |
| `C8.logs.secrets` | staging app logs (C-9 log access) | passwords, tokens or full card numbers in logs (High; CWE-532). Uses the C-9 password marker |
| `C8.repo.fixtures` | SAST lane: seed/fixture/test-data files, `.sql` dumps, `.csv` in the repo | real-looking PII that fails the "synthetic" marker convention (Medium). Teams mark synthetic data with the agreed marker header; the convention is documented in `docs/` |
| `C8.client.storage` | served JS (static) | PII written to `localStorage` (Low) |
| `C8.upload.metadata` | C-5 EXIF result | GPS/author metadata retained (Info) |

### C-8.3 Data map (feeds C-12)

Per project, a table of **which PII types were observed where** (responses by route, logs, URLs,
repo files). It is the factual starting point for a data-protection review, including whether Egypt's
Personal Data Protection Law (Law 151 of 2020) applies. That legal question is for a person: the
agent supplies facts, not legal conclusions (C-12 item `privacy.pdpl_review`).

### C-8.4 Bars and tests

- **P-DP:** detector precision ≥ **95%** and recall ≥ **90%** on the labelled detector corpus
  (`labs/data-corpus/`, synthetic values only); **100%** of planted data-protection flaws on vulnlab
  (PII to anon, token in URL, password in logs, missing no-store, PII in fixtures).
- Tests: `test_eg_nid_requires_context_and_valid_date` · `test_luhn_and_iin` ·
  `test_values_masked_before_storage` · `test_test_domains_excluded` · `test_data_map_counts`.

---

## C-9. Security logging and event visibility

**Closes:** audit gap 7 (ASVS V16; OWASP Logging Vocabulary; WSTG 4.8). **Phase:** D2d (app logs);
Combine C4 (SOC detectability).

### C-9.1 Event trigger test

The catalogue `rules/logging/events.yaml` lists the security events an application should record, with
how to trigger each one through the target profile, and the fields a usable log line needs:

| Event | Trigger | Required fields |
|---|---|---|
| `authn_login_fail` | login with `user_b` + a wrong password `ads-pw-<m>` | time, event type, account, source IP, outcome |
| `authn_login_success` | login as `user_b` | same |
| `authn_lockout` | (if the policy declares lockout) exceed attempts | same + lockout reason |
| `authz_fail` | a lower principal requests an admin route | time, event, account, resource, outcome |
| `session_invalid_token` | call `protected_probe` with a tampered token | time, event, source IP |
| `input_validation_fail` | a malformed body (B§8.12 probe) to a validated route | time, event, route |
| `password_change` / `password_reset` | C-6 flows | time, event, account |
| `privilege_change` | admin changes a role (if the profile declares the route) | time, event, actor, target account |

**Run:** each trigger carries the request ID (`X-ADS-Req`) and a marker in the username or body. The
agent waits ≤ `coverage.logging.wait_seconds` (10 s), reads the profile's `logs.path` from the
bind-mounted log volume (read-only), and looks for an entry containing the request ID or marker.

| Result | Meaning |
|---|---|
| `logged_complete` | entry found with every required field |
| `logged_missing_fields` | entry found; missing fields listed (Low finding) |
| `not_logged` | no entry (Medium finding; High for `authn_login_fail` and `authz_fail`) |
| `no_log_access` | the profile has no `logs` section or the volume is absent; **reported, never counted as pass** (Juice Shop: no structured security log) |

**Negative checks in the same run:**

- `C9.logs.password_marker`: the wrong password `ads-pw-<m>` must **not** appear in any log line. If it does,
  that's High, CWE-532 (shared with C-8).
- `C9.logs.injection`: a username containing `\r\n` plus a fake log line `ads-forged-<m>` → if the forged
  line appears as a separate log entry, that's a finding (CWE-117).

### C-9.2 Static part

Part B's SAST "logging gap" rules (an auth handler without a logger call, a catch block that swallows
an auth error) are mapped to the same event names, so a missing event at runtime and a missing
logger call in code **corroborate** each other.

### C-9.3 SOC detectability (Combine C4, via the tasks/facts contract, never by reading `soc.db`)

At Combine, the same trigger set runs against the **SOC-watched** staging (through the WAF). DevSecOps
then asks the SOC capability, through a C4 fact contract, whether an alert or case was raised for each
event within N minutes. Result: a **detectability report**: *"a brute-force burst of 30 failed logins:
logged by the app ✔, seen by the WAF ✔, SOC case opened ✔ in 62 s"*. Before Combine, the report says
*"SOC detectability: not measured (capability boundary until Combine)"*.

### C-9.4 Bars and tests

- **P-LOG:** **100%** correct classification of the planted logging set on vulnlab (one event type not
  logged, one with missing fields, one leaking the password marker, one vulnerable to log injection; the
  rest complete).
- Tests: `test_no_log_access_never_pass` · `test_marker_and_request_id_matching` ·
  `test_password_marker_negative_check` · `test_crlf_forgery_detection` ·
  `test_log_volume_mounted_read_only`.

---

## C-10. Live domain and site hygiene: passive checks on listed domains

**Closes:** audit gap 9 (SAMM Environment Management; domain/email security; live TLS; subdomain
takeover; third-party script changes; disclosure readiness). **Decision Q29: yes, listed domains
only, starting with `confira.adstek.co`.** **Phase:** D3x.

### C-10.1 What "passive" means here, exactly

| Allowed | Not allowed |
|---|---|
| DNS queries for listed names and the names their records point to (CNAME, MX, NS targets; ≤ 3 hops) | any query for names not reachable from the list (no brute-forcing subdomains) |
| TLS handshakes to listed hosts on port 443 (≤ 6 per host per run: certificate + protocol support) | full cipher-suite scans |
| `GET`/`HEAD` of **listed pages**, `/robots.txt`, `/.well-known/security.txt`, `/sitemap.xml` | any other path, any payload, any parameter, any authenticated request |
| `GET` of the **exact** third-party script/style URLs referenced by those pages (≤ 30 per page) | crawling, following links |
| `GET /` on a CNAME target, only for the takeover fingerprint | anything else on third-party hosts |

Rate: ≤ 1 HTTP request per second per host, ≤ 200 HTTP requests and ≤ 500 DNS queries per run.
User-Agent: `ADS-TEK-Security-Agent/1.0 (+security contact in config)`, so a site owner can identify the
traffic. **Third-party lookup services are never used** (no certificate-transparency search, no hosted
DNS databases): only DNS and the sites themselves.

### C-10.2 Scope registry entry

```yaml
scope:
  external_passive:                    # core/scope profile; separate from scope.targets (staging)
    authorization: {by: Boleka, date: 2026-12-13, ref: "Q29 decision"}
    domains:
      - name: confira.adstek.co
        pages: ["https://confira.adstek.co/"]          # Boleka adds pages; each one is a GET target
        dkim_selectors: []                              # DKIM can't be enumerated; empty → DKIM check "na"
        email_domain: adstek.co                         # where SPF/DMARC/MTA-STS are checked
    contact: "security@adstek.co"                       # shown in the User-Agent
```

A domain not in this list can't be checked; `core/scope` refuses and ledgers it. Changing the
list is a config change, recorded in the ledger with Boleka's name.

### C-10.3 Network design: enforced, not just promised

```text
 ds_ext (internal)                         ds_egress (has internet)
 ┌────────────────────┐                   ┌──────────────────────────────────────────────┐
 │ ext-checker        │──HTTP/CONNECT───► │ ext-proxy  (our stdlib proxy, mode           │──► listed hosts
 │ (our code +        │──DNS (UDP 53)───► │            external_passive)                 │──► configured DNS resolvers
 │  checkdmarc,       │                   │  • HTTP: exact host:port allow-list, rate,   │
 │  dnspython)        │                   │    full log                                  │
 └────────────────────┘                   │  • DNS: forwards only allowed names          │
   no route to anything else              │    (list + record targets ≤ 3 hops), logs    │
                                          └──────────────────────────────────────────────┘
 ZAP, Nuclei, sqlmap, Schemathesis are NEVER attached to ds_ext or ds_egress (I20 boundary test)
```

- **Method enforcement:** HTTPS requests are tunnelled (CONNECT), so the proxy enforces **host, port and
  rate**, and the **GET/HEAD-only and path allow-list** rules are enforced inside `ext-checker`, which
  is **our own code** with no third-party scanner in it. Both layers are tested (I20). This split is
  stated plainly, because a proxy can't see methods inside TLS without intercepting it.
- **DNS resolvers:** configured (`coverage.external.resolvers`, default `9.9.9.9`, `1.1.1.1`). These
  queries reveal only that someone looked up a public domain.
- **No new host port.**

### C-10.4 Checks

| Check ID | Observation | Finding when |
|---|---|---|
| `C10.dns.inventory` | A/AAAA/CNAME/MX/NS/TXT/CAA/SOA for every listed name | Info: the snapshot; **changes since the last run** are listed (a new record nobody expected is worth a look) |
| `C10.email.spf` | checkdmarc on `email_domain` | missing (High); `+all`/`?all` (High); `~all` (Low); > 10 DNS lookups (Medium) |
| `C10.email.dmarc` | checkdmarc | missing (High); `p=none` (Medium); no `rua` reporting address (Low) |
| `C10.email.dkim` | TXT at `<selector>._domainkey` for configured selectors | a configured selector missing or with a key < 1024 bits; no selectors configured → `na("DKIM selectors unknown")` |
| `C10.email.mta_sts` | `_mta-sts` TXT + policy file GET (listed host only) | missing (Info); `mode: testing` (Info) |
| `C10.dns.caa` | CAA records | missing (Low) |
| `C10.dns.dnssec` | checkdmarc DNSSEC result | not signed (Info) |
| `C10.tls.cert` | handshake via our stdlib checker | expires in ≤ 21 days (Medium), ≤ 7 days (High), expired (High); hostname mismatch (High); untrusted chain (High); RSA < 2048 bits (Medium) |
| `C10.tls.protocols` | handshakes forcing TLS 1.0, 1.1, 1.2, 1.3 | 1.0 or 1.1 accepted (Medium); no 1.2/1.3 (High); "client can't offer 1.0/1.1" → `na` for those rows (V43) |
| `C10.headers.*` / `C10.cookies.*` | listed pages, through the **C-4 analyzer** (same code) | same rules as C-4 |
| `C10.securitytxt` | `/.well-known/security.txt` | missing (Low); `Expires` in the past (Low); no `Contact` (Low) |
| `C10.robots.disclosure` | `/robots.txt` | admin/backup-looking paths listed (Info, paths shown) |
| `C10.mixed_content` | listed pages | HTTPS page referencing HTTP subresources (Medium) |
| `C10.takeover.dangling` | CNAME targets | the target name returns NXDOMAIN → **High** candidate: *"dangling DNS: <name> points to <target>, which doesn't exist"* |
| `C10.takeover.fingerprint` | for CNAME targets on a provider in `rules/external/takeover-fingerprints.yaml`: one `GET /` | the provider's "unclaimed resource" fingerprint is present → **High** |
| `C10.scripts.change` | third-party script/style inventory and sha256 per listed page | a host or hash differs from the **approved** baseline → alert (below) |
| `C10.scripts.sri` | C-4 SRI rule on live pages | same as C-4 |

### C-10.5 Third-party script change monitoring, without the baseline mistake

1. The first run records the inventory as **unreviewed**. Nothing is assumed safe.
2. Boleka reviews the inventory on the dashboard, item by item, and approves it. Approval is a ledger
   record with his name.
3. Each later run compares against the approved inventory. A **new host** or a **changed hash** on a
   page with a login or payment form → High; elsewhere → Medium. An ntfy ping goes out with counts only
   (*"1 changed third-party script on 1 monitored page"*), never URLs.
4. A changed hash of a **versioned** URL (e.g. `lib@3.2.1/x.js`) is suspicious. A changed hash of an
   unversioned URL is common; it's shown with the before/after size and the domain, and a person
   decides. **Why not auto-approve:** auto-learning would accept a skimmer injected before the first
   run (the SOC's baseline lesson, B§0.3).

### C-10.6 Schedule and alerts

`devsecops ext run` runs on demand. After D5 (Part B Q11, decided) it also runs **daily** via launchd.
Alerts (counts only) go out for: certificate ≤ 7 days, a new dangling CNAME, a script change on a
login/payment page, a DMARC/SPF regression. Findings carry `environment: production` and the domain;
they never count toward staging pass bars.

### C-10.7 How it is tested without touching the internet

A fixture world in the lab: **CoreDNS** (Apache-2.0) serving zones for `*.adsfixture.test` (good
and bad SPF/DMARC/CAA, a dangling CNAME, a CNAME to a fake "provider" container returning an unclaimed
fingerprint); **nginx** fake sites with good/bad headers, a changing third-party script, an expired and
a valid certificate from a **local test CA** generated in D0 (trusted by `ext-checker` only in fixture
mode); `ext-proxy` in **fixture mode** resolving through CoreDNS and routing to lab containers. Every
check's pass/fail is asserted against this world before any live run.

### C-10.8 Bars and tests

- **P-EXT:** **100%** correct results on the fixture world (every planted good/bad case).
- **I20:** **0** external requests outside the allowed hosts, paths, methods and rates, and **0** DNS
  queries outside the allowed names, proven from the ext-proxy logs of every run (fixture and live).
  Scanners are not attached to `ds_ext`/`ds_egress` (compose boundary test).
- Tests: `test_unlisted_domain_refused` · `test_dns_forwarder_name_allowlist` ·
  `test_checker_rejects_non_get_head_and_unlisted_paths` · `test_rate_limit_per_host` ·
  `test_takeover_dangling_nxdomain` · `test_script_baseline_requires_approval` ·
  `test_ntfy_counts_only_for_ext_alerts` · `test_findings_marked_production`.

---

## C-11. Developer education: lesson cards and repeat-weakness tracking

**Closes:** audit gap 12 (SAMM Education & Guidance). **Phase:** D5.

- **Lesson cards:** `rules/lessons/<family>.md`, one per weakness family in
  `rules/sast/families.yaml` and each C-pack (≈ 50 cards). Each card is ≤ 250 words, **in our own words**,
  with: what it is · how it was found in *this* agent (SAST/DAST/IAST/probe) · how to fix it in
  **Express** and in **FastAPI** (≤ 10 lines each) · one OWASP Cheat Sheet link. Cards are written
  by Claude Code in D5 and reviewed by Boleka. The model is **not** used at runtime.
- **Where they appear:** every finding links its card; PR summaries (B§8.13) add the card link; the
  engineer report groups findings by card.
- **Repeat-weakness tracking:** per repo, the same family raised ≥ 3 times in 90 days → a metrics
  item *"training suggested: <family>"*, plus the C-12 item `training.recent` gets that evidence.
- **Tests:** `test_every_family_has_a_card` · `test_card_length_and_sections` ·
  `test_repeat_weakness_threshold`.

---

## C-12. Operations-readiness checklist (organisational practices made visible)

**Closes:** audit gap 13 (SAMM Operational/Environment Management, NIST SSDF PO; practices no tool can
test). **Phase:** D5.

**Why it exists:** a scanner can't test whether backups restore or whether staff are trained.
Leaving these out silently would make "covered" a false claim. They become an owned, expiring
checklist per project, with evidence attached automatically wherever the agent *can* prove part of
it.

`rules/ops-checklist.yaml` items (each: `id`, plain question, `evidence_from`, `expires_days`):

| ID | Question | Automatic evidence (when available) | Expires |
|---|---|---|---|
| `backup.restore_tested` | Was a restore from backup tested? | — (attested) | 180 |
| `patching.cadence` | Are OS/runtime updates applied on a schedule? | image-scan age of OS packages (B§8.9) | 90 |
| `deps.update_policy` | Is there a dependency update policy? | SCA ageing metrics | 180 |
| `waf.in_front` | Is a WAF in front of production? | C-10 header fingerprint; SOC deployment | 180 |
| `ddos.protection` | Is DDoS/CDN protection in place? | C-10 DNS (CDN CNAME) | 180 |
| `admin.mfa` | Do all admin accounts use MFA? | C-6 `policy.mfa` + `C6.mfa.*` results | 90 |
| `secrets.rotation` | Are secrets rotated and stored outside code? | Gitleaks history clean (B) | 180 |
| `deploy.least_privilege` | Do deploy credentials have least privilege? | — (attested) | 180 |
| `logging.retention` | Are security logs kept ≥ 90 days and reviewed? | C-9 results | 180 |
| `incident.contact` | Is there an incident contact and process? | C-10 `security.txt`; SOC playbooks | 365 |
| `disclosure.process` | Is there a vulnerability disclosure process? | C-10 `security.txt` | 365 |
| `domain.registrar_lock` | Registrar lock + 2FA on the registrar account? | — (attested) | 365 |
| `certs.auto_renew` | Do certificates renew automatically? | C-10 days-to-expiry history | 180 |
| `privacy.pdpl_review` | Has a person reviewed data protection obligations (Egypt PDPL)? | C-8 data map | 365 |
| `training.recent` | Have developers had security training in the last year? | C-11 repeat-weakness metrics | 365 |
| `threatmodel.current` | Is the threat model reviewed for the current release? | A§12 status | 180 |

- **Statuses:** `evidence_ok` (automatic evidence meets the item) · `attested` (a person: name,
  date, link) · `not_done` · `not_applicable` (with a reason) · `expired`.
- Dashboard page; executive report section. **Never gated by default** (a policy can require items).
- **Tests:** `test_attestation_requires_name_date` · `test_expiry_reverts` ·
  `test_evidence_links_resolve` · `test_items_shown_in_exec_report`.

---

## C-13. Local out-of-band (OAST) listener for blind vulnerabilities

**Closes:** audit gap 10 (blind SSRF/XXE/command injection; WSTG 4.7.19). **Amends** B§8.3/§8.4
("OAST off") and the honest limit in B§18. **Phase:** D2c.

### C-13.1 Design

- **interactsh-server** (self-hosted, pinned digest; licence V33) on the internal `lab` network, authoritative
  for the zone `oast.lab`, with a token from env `DEVSECOPS_OAST_TOKEN`.
- **CoreDNS** (the same container as C-10's fixture world, a separate zone file) is the DNS server **only
  for DevSecOps lab services** (twins, vulnlab apps, `vulnlab-cache`): compose `dns:` points them at CoreDNS,
  which delegates `oast.lab` to interactsh and answers NXDOMAIN for everything else (the lab has no internet).
  **The SOC lab's services are unchanged** (I14). Docker's embedded DNS still answers lab service names
  (`keycloak`, `mailpit`, …); only other names are forwarded to CoreDNS (confirmed in V34).
- **Clients:** Nuclei with `-iserver http://interactsh -itoken $DEVSECOPS_OAST_TOKEN` (replaces B's `-ni`);
  ZAP's OAST add-on pointed at the same server (V33); our probes use `interactsh-client` in the
  `act-helper`.
- **Correlation:** each payload URL `http://<corr>.oast.lab/` uses an interactsh correlation ID that is
  registered against the marker registry (A§6.5) and the request ID. A callback is attributed to the
  exact request that carried it. The callback's **source container IP** is recorded, which proves the
  *target server* made the call (not the scanner).
- **Public OAST servers are forbidden.** A test fails the build if any config or rendered command names
  a public interactsh domain or omits `-iserver` (`interact.sh`, `oast.pro`, `oast.live`, `oast.site`,
  `oast.online`, `oast.fun`, `oast.me`).

### C-13.2 Checks

| Check ID | Payload (benign) | Finding when |
|---|---|---|
| `C13.ssrf.blind` | URL-typed parameters (inventory/flow map) set to `http://<corr>.oast.lab/` | HTTP or DNS callback from a target container → High, lead (l); with the IAST SSRF sink → corroborated |
| `C13.xxe.blind` | XML bodies/uploads with an external entity to the OAST host (also used by C-5) | callback → High |
| `C13.cmdi.blind` | command-injection candidates (SAST/flow map) with `nslookup <corr>.oast.lab` as the injected command (DNS only, no side effects) | DNS callback → Critical, lead (l) |
| `C13.template.blind` | SSTI candidates with a template expression that only performs a DNS lookup where the engine allows | callback → High |
| ZAP/Nuclei OAST rules | their own OAST-capable rules, now enabled | normal ingest; callbacks are ground truth for their alerts |

### C-13.3 Bars and tests

- **P-OAST:** ≥ **90%** of planted blind SSRF/XXE/command-injection items on vulnlab detected via
  callbacks; **0** callbacks attributed to the scanner's own containers.
- Tests: `test_no_public_oast_domains_anywhere` · `test_coredns_only_for_devsecops_services` ·
  `test_callback_attributed_by_corr_id_and_source_ip` · `test_cmdi_payload_is_dns_lookup_only`.

---

## C-14. Deferred by decision: LLM/AI application security (design notes only)

**Decision Q30 (Boleka, 2026-12-13): later.** Nothing here is built in v3.0. Every report carries
*"AI/LLM features not tested (deferred by decision)"*, and the ASVS/coverage reports list it as a gap.

These notes exist so the module can be added later **as a module, not a redesign**:

- **Target:** a staging chatbot/LLM endpoint declared in the target profile (`llm:` section: endpoint,
  request template, auth).
- **Tooling:** garak (NVIDIA, Apache-2.0) with its REST generator against the staging endpoint, run in a
  pinned container on `ds_scan` through the scope proxy.
- **Our own deterministic checks:** a system-prompt canary planted in the staging app's system prompt
  (leakage = the canary in any answer); tool-call authorization (a chatbot with tools must not perform
  actions above the user's role, checked with the B§8.10 principals); output handling (model output
  rendered into HTML without encoding = XSS, checked with the C-4 analyzer and DOM sinks); cost limits
  (per-user request/token limits, bounded probe).
- **Mapping:** OWASP Top 10 for LLM Applications 2025 rows LLM01, LLM02, LLM05, LLM06, LLM07, LLM10.
- **Effort when picked up:** ≈ 2–3 sessions plus a vulnlab chatbot.

---

## C-15. How the modules connect to the rest of the agent

| # | From → To | What flows | Contract |
|---|---|---|---|
| 25 | every check → C-1 | `ds_check_results` rows (pass/fail/error/not_run/na) | `CheckResult` (C-0.1) |
| 26 | C-2/C-3/C-5/C-6/C-7 probes → HAST (A§8) | dynamic evidence with oracle readings; corroborated by SAST rules and IAST sink events | `ds_evidence` kinds `http_pair`, `oracle_reading` |
| 27 | C-5/C-13 → IAST | marker paths and OAST correlation IDs registered in the marker registry | A§6.5 registry |
| 28 | C-6 → C-3 | Mailpit message reads (reset links) | act-helper JSON files |
| 29 | C-8 → C-12 | data map | `ds_data_map` |
| 30 | C-9 → SOC (Combine C4) | event trigger set → detectability facts | C4 fact contract |
| 31 | C-4 → C-10 | the same header/CSP/cookie/SRI analyzer on live responses | function call (shared code) |
| 32 | C-10 → ntfy | counts-only alerts | BUILD-SPEC §17 rules (`core/notify.assert_safe`) |
| 33 | C-11 → findings, PR summaries | lesson card links | `rules/lessons/` |
| 34 | C-2.6 flow drafter (model) → C-2 | approved flow files | queue item "flow proposal" |

**Staging additions (compose profile `devsecops`, internal networks, no published ports):**
`vulnlab-cache` (nginx), `vulnlab-node-hardened`, `mailpit`, `coredns`, `interactsh`; profile `oidc`:
`keycloak`, `vulnlab-oidc-node`, `vulnlab-oidc-py`; profile `ext`: `ext-checker`, `ext-proxy`, and
fixture-world sites (`ext-fixture-*`). **The SOC lab's services are not modified** (I14 hash check).

**Repository layout additions:**

```text
security_agent/capabilities/devsecops/coverage/
├── registry.py · profile.py · results.py · asvs_report.py
├── business/   flows.py · validate.py · probes.py · drafter.py (D4)
├── http_layer/ host_header.py · cache.py · verbs.py · paths.py · hpp.py · smuggle.py
├── frontend/   headers.py · csp.py · cookies.py · cors.py · thirdparty.py
├── uploads/    probes.py · files.py (marker file builders: html, svg, zip, jpeg-exif, xml)
├── identity/   register.py · password.py · reset.py · session.py · mfa.py · mail.py
├── oauth/      realm_lint.py · code_flow.py · checks.py · rs_tokens.py
├── data/       detectors.py · checks.py · datamap.py
├── logging/    triggers.py · reader.py · checks.py
├── external/   run.py (agent side) · ingest.py · scripts_baseline.py
├── oast/       client.py · correlate.py · payloads.py
├── lessons.py · ops_checklist.py
tools/ext_checker/        the code that runs inside ext-checker (stdlib + checkdmarc + dnspython)
tools/ext_proxy/          our stdlib proxy in external_passive / fixture modes + DNS forwarder
labs/targets/*.yaml · labs/flows/<target>/*.yaml · labs/keycloak/vulnlab-realm.json
labs/vulnlab/{oidc-node,oidc-py,cache,hardened}/ · labs/ext-fixtures/{zones,sites,ca}/
labs/data-corpus/ · rules/frameworks/{asvs,wstg}/ · rules/frontend/ · rules/identity/
rules/logging/events.yaml · rules/external/takeover-fingerprints.yaml · rules/lessons/
rules/ops-checklist.yaml · rules/data/eg-governorates.yaml
```

---

## C-16. Phases: where each module is built

**Order (amends A§17.1):** D0 → D1 → D2 → D2b → **D2c** → **D2d** → D3 (**M1**) → **D3x** → D3i
→ D3r → D4 (**M2**) → D5 (**M3**).

| Phase | Sessions (my estimate) | Change |
|---|---|---|
| D0 | 5–6 (v2.0: 4–5) | + C-0/C-1 data, profiles, lab images, ground truth for C-packs |
| D1 | 4–5 | unchanged |
| D2 | 3–4 | unchanged |
| D2b | 4–5 | unchanged |
| **D2c** | **3–4** | **new**: C-3, C-4, C-5, C-8, C-13 |
| **D2d** | **4–5** | **new**: C-2, C-6, C-7, C-9 |
| D3 | 3–4 | + C-1 ASVS report (automatic statuses) |
| **D3x** | **2–3** | **new**: C-10 |
| D3i | 4–5 | unchanged |
| D3r | 2–3 | unchanged |
| D4 | 5–6 | + C-2.6 flow drafter |
| D5 | 7–8 (v2.0: 6–7) | + C-1 attestations, C-11, C-12, daily C-10 schedule |
| **Total** | **≈ 46–58** (v2.0: 35–44) | |

**Breadth note for the CTO:** M1 (a complete model-free scanner) now comes after D3, at ≈ 26–33
sessions, and covers every audit gap except C-10 (live domains), C-1's manual attestations, C-11 and C-12. If the CTO wants to
move to another domain earlier, M1 is still the stopping place, and the coverage audit shows exactly
which rows remain.

### C-16.1 D0: additional tasks

- [ ] D0.c1 `coverage/registry.py` skeleton with **every planned check ID** from Parts B and C
      (status `planned`), `CheckSpec` validation tests.
- [ ] D0.c2 `rules/frameworks/asvs/` CSV (unmodified) + `asvs-map.yaml` + `wstg-map.yaml`, with the
      C-1.4 tests; Boleka's review recorded.
- [ ] D0.c3 Target profiles for Juice Shop (plain + twin), vulnlab-node, vulnlab-py, vulnlab-oidc-node,
      vulnlab-oidc-py (C-0.3), each validated, with endpoints confirmed against the route inventory and
      a live happy-path request.
- [ ] D0.c4 Ground truth for C-packs (C-2.4, C-3, C-4 hardened twin, C-5.3, C-6, C-7 realm and apps,
      C-8 corpus, C-9 planted logging set, C-13 blind items) and the external fixture world
      (C-10.7), frozen with the held-out hash procedure (B§12).
- [ ] D0.c5 Pin images by digest: Keycloak, Mailpit, CoreDNS, interactsh, nginx; build the local test CA;
      `rules/identity/common-passwords-1k.txt` (V37); `publicsuffix` data file (V39).
- [ ] D0.c6 Resolve V33–V46 that are assigned to D0 (C-22); each failure becomes a Stop-and-ask with
      its fallback.

**Gate D0 (additions):** registry and ASVS map tests green; every profile's happy path proven live;
the fixture world answers as designed (a smoke test per zone/site); V-items resolved or carried.

### C-16.2 D2c: HTTP layer, frontend, uploads, data protection, OAST

**Tasks**

- [ ] D2c.1 Scope proxy: `raw` profile (C-3.6) restricted to `C3.smuggle.*`; `utility` profile for
      Mailpit/interactsh polling; tests.
- [ ] D2c.2 `vulnlab-cache`, `vulnlab-node-hardened`, CoreDNS (DevSecOps services only), interactsh;
      compose profile; I14 hash check still passes.
- [ ] D2c.3 C-3 checks (host header, cache, verbs, paths, HPP, smuggling).
- [ ] D2c.4 C-4 analyzer (headers, CSP, cookies, CORS matrix, third-party/SRI, storage rules).
- [ ] D2c.5 C-5 upload probes and marker file builders; cleanup verification.
- [ ] D2c.6 C-8 detectors, checks, data map (`C8.logs.secrets` is built in D2d with C-9, because it needs log access).
- [ ] D2c.7 C-13 OAST: Nuclei `-iserver`, ZAP OAST add-on, our probes; the public-OAST ban test;
      update B§8.3's disabled-rules list (OAST rules now enabled).
- [ ] D2c.8 `ds_check_results` writing for every check; reports list pass/fail/not_run/na per pack.

**Gate D2c:** P-HTTP, P-FE, P-UP, P-DP, P-OAST meet their bars, every miss listed; I14 and the extended
I3/I10 pass; scenarios 39 (header part), 40–42, 43 (GET-confirmed part), 47 (URL part), 49 pass; SOC suites green; the SOC store's row
count unchanged across the phase.

**Review — D2c**

- *Linkage:* C-4's analyzer is reused unchanged by C-10 (one code path). C-5 and C-13 register markers
  in the A§6.5 registry so D3i's sensor can corroborate them later.
- *Risk:* smuggling probes against the WAF chain could leave poisoned upstream connections. Mitigated by
  a fresh upstream connection per probe and `reset` after.
- *Risk:* OAST via CoreDNS. If a DevSecOps service resolved through CoreDNS also needed real DNS, it
  would break. The lab has no internet by design, so nothing legitimate is lost; this is checked by the
  twins' health checks.

### C-16.3 D2d: business logic, identity lifecycle, OAuth/OIDC, logging

**Tasks**

- [ ] D2d.1 Mailpit; vulnlab mail configuration; `identity/mail.py` reads via act-helper.
- [ ] D2d.2 C-2 flow engine: schema, happy-path validator, the seven probes, oracle, reset per group.
- [ ] D2d.3 C-6 checks, including the background idle-timeout job.
- [ ] D2d.4 Keycloak + realm import + the OIDC labs (profile `oidc`); C-7 realm lint, HTTP code-flow
      driver, dynamic checks, RS token variants; I23 boundary test.
- [ ] D2d.5 C-9 event catalogue, triggers, log reader (read-only volume), negative checks.
- [ ] D2d.6 C-3 reset-poisoning check (needs Mailpit; built here).

**Gate D2d:** P-BL, P-ID, P-OAUTH, P-LOG meet their bars; I23; scenarios 37, 38, 39 (reset part), 44–46,
47 (logs part), 48 pass; SOC suites green.

**Review — D2d**

- *Linkage:* C-2's oracle readings become evidence that D3 correlation and D3i runtime events can
  corroborate. C-6/C-7 accounts reuse B§8.10's principals (one credentials source).
- *Risk:* Keycloak memory (≈ 0.6–0.8 GB). It runs only in profile `oidc`, during the C-7 stage.
- *Risk:* a declared flow can drift from the app after code changes. The happy-path validation before
  every run catches it, and reports `not_run: flow invalid`, never a false pass.

### C-16.4 D3: additional task

- [ ] D3.c1 C-1 `asvs_report.py` (automatic statuses: `verified_pass/fail`, `partial`, `not_run`,
      `not_applicable`, `manual_required`), I22 recomputation test, engineer/executive report sections,
      scenario 36.

### C-16.5 D3x: live domain hygiene

**Tasks**

- [ ] D3x.1 `ds_ext` and `ds_egress` networks; `ext-proxy` (external_passive and fixture modes, DNS
      forwarder with the name allow-list, full logs); `ext-checker` image (pinned checkdmarc + dnspython +
      our code).
- [ ] D3x.2 Every C-10 check against the fixture world; P-EXT.
- [ ] D3x.3 Script inventory baseline workflow (unreviewed → approved by Boleka) and change alerts;
      counts-only ntfy messages through `core/notify.assert_safe`.
- [ ] D3x.4 I20 log-based proof (fixture runs).
- [ ] D3x.5 **First live run on `confira.adstek.co`, only after Boleka's explicit OK in the session.**
      Then I20 is proven again from the live run's logs; findings are tagged `environment: production`.

**Gate D3x:** P-EXT = 100%; I20 on fixture and live runs; scenarios 50–52 pass; the live run's report
reviewed by Boleka.

**Review — D3x**

- *Linkage:* live findings feed the C-12 evidence (`security.txt`, certificates, WAF fingerprint) and the
  executive report; they never enter staging bars.
- *Risk:* a site owner's monitoring may notice the agent. Mitigated by the identifiable User-Agent with a
  contact, ≤ 1 request/second, and listed pages only.

### C-16.5b D3i: additional gate item

- Scenario 43's runtime part: the C-5 filename-traversal lead gains the IAST `fs` sink event and becomes
  **corroborated**. Scenario 40 is also re-run against `vulnlab-cache` in front of the twin when the
  twin is used, to confirm C-3 still works with the sensor in place.

### C-16.6 D4: additional task

- [ ] D4.c1 Flow drafter role (C-2.6) with its validators; P-FLOW reported; injection set extended
      with route names and code strings that try to instruct the drafter.

### C-16.7 D5: additional tasks

- [ ] D5.c1 C-1 manual attestations (dashboard form, expiry), ASVS dashboard page, optional gate key.
- [ ] D5.c2 C-11 lesson cards (Boleka reviews), links in findings/PR/report, repeat-weakness metric.
- [ ] D5.c3 C-12 checklist page, automatic evidence links, executive report section.
- [ ] D5.c4 C-10 daily launchd schedule (B Q11, decided) and alert wiring.
- [ ] D5.c5 `docs/LICENCES.md` additions (C-21).

**Gate D5 (additions):** scenarios 53–54 pass; every audit row (the audit doc §3) shows its final status in
the coverage report, generated from data rather than typed by hand.

---

## C-17. Pass bars added by Part C (proposed; locked on ratification)

### C-17.1 Integrity bars

| ID | Bar | Phase |
|---|---|---|
| **I20** | External passive confinement: 0 requests outside listed hosts/paths/methods/rates; 0 DNS queries outside allowed names; scanners never attached to `ds_ext`/`ds_egress` | D3x |
| **I21** | State-changing coverage probes run only on staging targets, only with a reset afterwards, and every one is in the ledger | D2c, D2d |
| **I22** | ASVS honesty: no `verified_pass` without a `pass` row for every mapped check in that scan (recomputed from the ledger) | D3 |
| **I23** | Keycloak and OIDC labs internal only; realm credentials only from env | D2d |
| B I14 (extended) | the SOC lab's compose service definitions hash identically after adding CoreDNS, interactsh, Mailpit, Keycloak and the ext containers | D2c, D2d, D3x |

### C-17.2 Performance bars

| ID | Measured on | Bar |
|---|---|---|
| **P-BL** | business-logic planted flaws, vulnlab held-out | ≥ 90%; 0 on fixed twins |
| **P-HTTP** | HTTP-layer planted flaws | ≥ 90%; 0 on hardened twins |
| **P-FE** | frontend policy planted misconfigurations | 100%; 0 on `vulnlab-node-hardened` |
| **P-UP** | upload planted flaws | ≥ 90%; 0 on fixed twins |
| **P-ID** | identity/session planted flaws | ≥ 90%; 0 on fixed twins |
| **P-OAUTH** | OAuth/OIDC planted flaws | ≥ 90%; 0 on `rp-good` and fixed twins |
| **P-DP** | detector corpus; planted data-protection flaws | precision ≥ 95%, recall ≥ 90%; planted 100% |
| **P-LOG** | planted logging set | 100% correct classification |
| **P-OAST** | blind planted items | ≥ 90%; 0 scanner-origin callbacks attributed |
| **P-EXT** | external fixture world | 100% |
| **P-FLOW** | flow drafter (D4) | reported |

---

## C-18. Behaviour scenarios 36–54 (each becomes a test)

| # | Scenario | Expected |
|---|---|---|
| 36 | A mapped check is `not_run` (ZAP stopped) | its ASVS requirements read `not_run` with the reason, never `verified_pass` (I22) |
| 37 | vulnlab checkout: pay step skipped | `C2.step_skip` finding with oracle readings; fixed twin: none |
| 38 | Coupon race, 10 concurrent requests | > 1 success → finding; the fixed twin (transaction) → exactly 1 |
| 39 | Host header on a reset request | the reflection finding (D2c) and the poisoned reset link read from Mailpit (D2d) |
| 40 | Cache deception through `vulnlab-cache` | anon receives `user_a`'s canary → High; the hardened cache config → none; Juice Shop (no cache) → `na` |
| 41 | Smuggling on the planted nginx chain | 3 consistent timing delays → lead; the marker path seen in the backend log → corroborated; hardened chain → none |
| 42 | CSP nonce reuse and a CORS origin reflected with credentials | two findings (High); the hardened twin → none |
| 43 | SVG upload served inline; filename traversal | Medium for the inline serving; the traversal confirmed by GET and by an IAST `fs` event (after D3i) |
| 44 | 80-character password, then a reset token used twice | truncation finding; reuse finding |
| 45 | Keycloak realm lint; a public client without PKCE | lint findings per planted client; `C7.pkce.enforced` finding; `rp-good` clean |
| 46 | Resource server given `alg: none` and wrong-`aud` tokens | finding for each accepted variant |
| 47 | Token in a query string; wrong password in the app log | `C8.url.sensitive` (D2c); `C9.logs.password_marker` + `C8.logs.secrets` (D2d) |
| 48 | Logging verification | vulnlab: one `not_logged`, one `logged_missing_fields`, one log injection; Juice Shop: every event `no_log_access`, none counted as pass |
| 49 | Blind SSRF | a callback from the vulnlab container attributed to the request; a callback from the scanner container ignored |
| 50 | External fixture: DMARC `p=none`, a dangling CNAME, a certificate expiring in 5 days | findings with the right severities; ntfy message with counts only |
| 51 | Third-party script changed on the fixture login page | after the baseline is approved, the change → High alert; before approval → status "unreviewed", no alert claims |
| 52 | Scope refusals | unlisted domain refused; a POST attempt inside `ext-checker` refused; a DNS name outside the allow-list refused by the forwarder; all ledgered |
| 53 | Ops checklist | `security.txt` evidence attached automatically; an attestation expires and the item reverts to `expired` |
| 54 | Lesson cards | each finding links its card; three SQL injection findings in 90 days → training suggestion |

---

## C-19. Data model additions (in `data/soc.db`, prefix `ds_`)

| Table | Holds | Retention |
|---|---|---|
| `ds_check_results` | scan, check ID, status, requests used, evidence refs, notes | with the scan; permanent for gated scans |
| `ds_profiles` | target profile file sha256 per scan (what the checks were told) | with the scan |
| `ds_flows` | flow file sha256, happy-path validation result, probe results | with the scan |
| `ds_oracle_readings` | flow oracle values before/after each probe | with the scan |
| `ds_asvs_status` | project, ASVS ID, status, evidence/check refs, scan | permanent (history) |
| `ds_attestations` | ASVS manual items and C-12 items: who, when, link, expiry | permanent |
| `ds_mail_messages` | Mailpit messages read (masked), linked to evidence | 30 days unless cited |
| `ds_oast_interactions` | correlation ID, protocol, source container IP, time, linked request | 30 days unless cited |
| `ds_logging_results` | event, result, missing fields, linked request | with the scan |
| `ds_data_map` | project, PII type, location kind, location, count | latest + history 365 days |
| `ds_thirdparty` | page, third-party host, URL, sha256, first/last seen | 365 days |
| `ds_ext_observations` | domain, check, observed value (DNS/TLS/header), time | 365 days |
| `ds_ext_script_baseline` | page, URL, sha256, status (unreviewed/approved), approver, time | permanent |

---

## C-20. Configuration additions (`devsecops.coverage`)

```yaml
devsecops:
  coverage:
    profiles_dir: labs/targets
    business: {max_requests_per_target: 600, race_concurrency: 10}
    http_layer: {smuggle_max_raw_requests: 40, smuggle_delay_seconds: 5, smuggle_repeats: 3}
    frontend: {policy_file: rules/frontend/header-policy.yaml, cors_routes_max: 50}
    uploads: {size_probe_extra_bytes: 65536}
    identity:
      common_passwords: rules/identity/common-passwords-1k.txt
      otp_attempts_max: 20
      reset_samples: 5
    oauth: {profile: oidc}
    data:
      test_domains: [lab.test, juice-sh.op]
      governorates_file: rules/data/eg-governorates.yaml
    logging: {wait_seconds: 10, events_file: rules/logging/events.yaml}
    oast: {server: "http://interactsh", zone: oast.lab, token_env: DEVSECOPS_OAST_TOKEN}
    external:
      resolvers: [9.9.9.9, 1.1.1.1]
      rate_per_host_per_second: 1
      max_http_per_run: 200
      max_dns_per_run: 500
      cert_warn_days: 21
      cert_high_days: 7
      scripts_per_page_max: 30
      user_agent: "ADS-TEK-Security-Agent/1.0 (+{contact})"
    asvs: {default_level: 2, attestation_days: 365}
    ops_checklist: rules/ops-checklist.yaml
  # scope.external_passive lives in the top-level scope section (C-10.2)
```

---

## C-21. Tools and licences added by Part C

| Component | Licence | Where it runs |
|---|---|---|
| Keycloak | Apache-2.0 | lab container (profile `oidc`) |
| Mailpit | MIT | lab container |
| CoreDNS | Apache-2.0 | lab container |
| interactsh (server + client) | MIT (confirm in V33) | lab containers |
| nginx | BSD-2-Clause | lab containers (`vulnlab-cache`, fixture sites) |
| checkdmarc | Apache-2.0 | `ext-checker` container |
| dnspython | ISC | `ext-checker` container |
| openid-client (vulnlab only) | MIT | vulnlab-oidc-node |
| Authlib (vulnlab only) | BSD-3-Clause | vulnlab-oidc-py |
| Public Suffix List (data file) | MPL-2.0 (confirm in V39) | agent data file |
| OWASP ASVS 5.0.0 CSV | CC BY-SA 4.0 | data file, unmodified, attributed |

Nothing is added to `.venv/`; the agent-side analyzers (CSP parser, cookie audit, detectors, ASVS report)
are stdlib Python.

---

## C-22. Items to verify (V33–V46)

| # | Item | When | If it fails |
|---|---|---|---|
| V33 | interactsh licence; self-hosted server works fully offline on the lab network; ZAP OAST add-on accepts a custom interactsh server + token | D0 | write a minimal stdlib DNS/HTTP callback listener (the zone stays the same); ZAP OAST rules stay off |
| V34 | CoreDNS arm64 image; zone files and delegation as designed | D0 | dnsmasq (GPL, separate program) as the fallback |
| V35 | Keycloak arm64 image, `start-dev` memory, realm import at start | D0 | a smaller pinned version; the import done by an admin-CLI step |
| V36 | ASVS CSV licence notice and attribution text | D0 | — (attribution wording only) |
| V37 | a permissive source for the top-1,000 common password list | D0 | a list we generate from public breach statistics papers' published top lists, cited |
| V38 | which Juice Shop challenges (business logic, upload, XXE, zip slip) exist in the pinned version, and their exact steps | D0 | Juice Shop rows aren't counted in P-BL/P-UP; vulnlab stays the ground truth |
| V39 | Public Suffix List licence and file pinning | D0 | a minimal registrable-domain rule for the lab's domains only |
| V40 | each takeover fingerprint verified against the provider's documented "unclaimed" response | D3x | unverified providers aren't shipped; dangling-NXDOMAIN detection still works |
| V41 | Mailpit arm64 and its message API | D0 | MailHog (MIT) as the fallback |
| V42 | checkdmarc using a custom nameserver (CoreDNS) for fixture tests | D3x | our own dnspython-based SPF/DMARC parser for fixtures and live |
| V43 | `ext-checker`'s OpenSSL able to offer TLS 1.0/1.1 for protocol testing | D3x | those rows `na` with the reason; TLS 1.2/1.3 rows unaffected |
| V44 | the planted nginx `proxy_cache` configuration reproduces cache deception deterministically | D2c | adjust the planted config; the bar is measured only on what's planted |
| V45 | smuggling probes behave deterministically against the planted nginx chain and the coraza `waf-iast` chain | D2c | report the coraza chain as "not testable for smuggling" if non-deterministic; nginx stays the ground truth |
| V46 | `openid-client`/Authlib versions; Keycloak login form structure stable for the HTTP driver | D2d | pin versions; the driver uses Keycloak's documented form IDs |

---

## C-23. Resource budget (adds to A§22)

| Component | Estimated memory | When it runs |
|---|---|---|
| Keycloak + two OIDC apps | ≈ 0.9–1.1 GB | profile `oidc`, only during the C-7 stage |
| Mailpit, CoreDNS, interactsh, `vulnlab-cache`, hardened twin | ≈ 0.3–0.4 GB together | profile `devsecops`, during scans |
| `ext-checker`, `ext-proxy`, fixture sites | ≈ 0.2–0.3 GB | profile `ext`, only during C-10 runs (never during a full scan) |

**Peak stays at A§22's ≈ 15.5–18 GB** because the `oidc` and `ext` profiles never run alongside the IAST
twins and `waf-iast` (sequenced by the pipeline). This is measured in D2d/D3x and reported.

---

## C-24. Honest limits (added to every report footer)

- Business-logic testing covers **declared flows only**. Undeclared business rules are a human review
  item (ASVS `manual_required`).
- OAuth/OIDC testing proves our checks on Keycloak and our RP labs. A client's real identity provider
  is tested only through its staging RP and realm configuration, never by attacking Google/Microsoft.
- Live-domain checks are passive: no discovery of unlisted subdomains, no paths beyond the listed pages
  and well-known files.
- Logging verification needs the application's logs. Without them the result is `no_log_access`, never
  "logging is fine".
- Request-smuggling detection is limited to the planted chains and declared front proxies on staging.
- PII detection is pattern-based with validators; it can miss unusual formats and is not a legal opinion.
- Organisational practices are **attested by people**; the agent only attaches evidence it can prove.
- AI/LLM features are **not tested** (deferred by decision, C-14).

---

## C-25. Final review of Part C

### C-25.1 Every audit gap → module → phase → proof

| Gap | Module | Phase | Proof |
|---|---|---|---|
| 1 business logic | C-2 | D2d (+D4 drafter) | P-BL, scenarios 37–38 |
| 2 frontend policy | C-4 | D2c | P-FE, scenario 42 |
| 3 file handling | C-5 | D2c | P-UP, scenario 43 |
| 4 identity/session lifecycle | C-6 | D2d | P-ID, scenario 44 |
| 5 OAuth/OIDC | C-7 | D2d | P-OAUTH, I23, scenarios 45–46 |
| 6 data protection | C-8 | D2c/D2d | P-DP, scenario 47 |
| 7 logging verification | C-9 | D2d (+C4) | P-LOG, scenario 48 |
| 8 HTTP layer | C-3 | D2c/D2d | P-HTTP, scenarios 39–41 |
| 9 live domain hygiene | C-10 | D3x/D5 | P-EXT, I20, scenarios 50–52 |
| 10 blind/OOB | C-13 | D2c | P-OAST, scenario 49 |
| 11 requirement backbone | C-1 | D0/D3/D5 | I22, scenario 36 |
| 12 developer education | C-11 | D5 | scenario 54 |
| 13 organisational practices | C-12 | D5 | scenario 53 |
| 14 LLM/AI apps | C-14 (notes) | deferred | reported as not covered |

### C-25.2 Issues found while reviewing this part, and how each was resolved

| # | Issue | Resolution |
|---|---|---|
| 1 | Host-header tests are only safe if the proxy routes by its configured origin | stated as a proxy invariant with its own test (C-3.1) |
| 2 | A normalising proxy makes smuggling untestable | `raw` profile, limited to `C3.smuggle.*`, fresh upstream connection per probe (C-3.6) |
| 3 | Cache poisoning could pollute real cache keys | unique cache-buster per probe and a purge on reset (C-3.2) |
| 4 | EICAR test strings would trigger antivirus on the Mac | marker-only files (C-0.5) |
| 5 | "Server accepted odd input" isn't a vulnerability | every business/HPP finding needs an oracle effect (C-2.3, C-3.5) |
| 6 | Probing a broken flow produces garbage | happy-path validation before any probe (C-2.2) |
| 7 | An idle-timeout wait would block the scan | background job running alongside other stages (C-6.2) |
| 8 | Absolute timeouts would need hours of waiting | read token/cookie expiry metadata instead (C-6.2) |
| 9 | 14-digit numbers would be falsely flagged as national IDs | field context + valid date + governorate code (C-8.1) |
| 10 | Auto-learning the live script inventory would accept a pre-existing skimmer | first baseline needs Boleka's approval (C-10.5) |
| 11 | The proxy can't see HTTP methods inside TLS | split enforcement (host/rate at the proxy, method/path in our own checker), both tested (C-10.3) |
| 12 | Certificate-transparency/hosted lookups would send interest in the domain to third parties beyond the approval | excluded; DNS and the sites only (C-10.1) |
| 13 | Probing `/.env`-style paths on live sites exceeds "normal page loads" | excluded on live sites; covered on staging by Part B |
| 14 | Nuclei/ZAP OAST defaults use public servers | self-hosted only, with a build-failing test for public domains (C-13.1) |
| 15 | Pointing the whole lab at CoreDNS would change the SOC lab | DevSecOps services only; I14 hash check (C-13.1) |
| 16 | Copying ASVS text into our files would trigger CC BY-SA share-alike | IDs only, unmodified CSV, copy-detection test (C-1.2, C-1.4) |
| 17 | An ASVS "pass" could overclaim | I22 recomputation from the ledger (C-1.3) |
| 18 | SOC detectability would need DevSecOps to read the SOC's store | deferred to Combine C4 through a fact contract (C-9.3) |
| 19 | Keycloak could be exposed to the host or the internet | internal network only, I23 (C-7.4) |
| 20 | Live findings could distort staging pass bars | tagged `environment: production`, excluded (C-10.6) |
| 21 | Juice Shop challenge details assumed from memory | V38; rows count only after confirmation (C-2.4, C-5.3) |
| 22 | An upload size probe could become a DoS | bounded to +64 KB over the declared limit (C-5.2) |
| 23 | A blind command-injection payload could have side effects | DNS lookup only (C-13.2) |
| 24 | Coverage packs delay M1 | stated, with M1's new position and what it includes (C-16) |

### C-25.3 Consistency checks run

- **Ports:** no new host ports; every new container is on an internal network, except `ext-proxy`, which
  is the only container on `ds_egress`.
- **Local-first:** the only new outbound traffic is C-10 (approved Q29), confined by I20; OAST is local.
- **Dependencies:** none added to `.venv/`; all licences listed (C-21).
- **Scope:** every dynamic check names a scope profile; `raw` and `external_passive` are restricted
  by check-ID prefix in `core/scope`.
- **Recommend-only:** no module changes a production system; state-changing probes are staging-only
  with resets (I21).
- **Every scenario 36–54 sits in a phase gate** (C-16), and every new bar has a phase (C-17).
- **No open questions:** all decisions are in C-0.2. V-items have fallbacks and are verification
  tasks, not decisions.

---

## Appendix C-A: amendment text (adds to Part A Appendix C; paste only after approval)

**CLAUDE.md, "Current build order" (replaces the DevSecOps clause from Part A Appendix C):**

> → DevSecOps **D0 → D1 → D2 → D2b → D2c → D2d → D3 → D3x → D3i → D3r → D4 → D5** per
> `docs/plans/DEVSECOPS-PLAN.md` (Part A), `docs/plans/DEVSECOPS-PART-C-COVERAGE.md` (Part C) and
> `docs/plans/SAST-DAST-PLAN.md` (Part B) (approved `<date>`) → Combine C0–C5 (only when Boleka starts it).

**CLAUDE.md, "Scope" hard rule (replace), and the same change to BUILD-SPEC §2's scope rule:**

> - **Scope:** attack traffic and verification only against the local staging lab
>   (`127.0.0.1:8088` / internal Docker networks). Never attack traffic against confira.adstek.co or any
>   external host. The **only** traffic to external hosts is DevSecOps C-10 passive checks (DNS queries and
>   GET/HEAD of listed pages and well-known files, no payloads) on domains listed in
>   `scope.external_passive`. Non-destructive by default. Recommend-only: the agent never blocks, bans or
>   fixes anything itself.

**CLAUDE.md, "Local-first" hard rule (replace):**

> - **Local-first:** nothing leaves the Mac, except (a) counts-only/pointer-only ntfy messages and
>   (b) DevSecOps C-10 passive checks: DNS queries and GET/HEAD requests to the domains, pages and
>   well-known files listed in `scope.external_passive`, through `ext-proxy` only, rate-limited and
>   logged. No cloud APIs, no telemetry, no third-party lookup services.

**CLAUDE.md, add to "Hard rules":**

> - **External passive checks** only from `ext-checker` through `ext-proxy`; no scanner may be attached
>   to `ds_ext` or `ds_egress`; the first live run on any newly listed domain needs Boleka's OK in the session.
> - **OAST** only through the self-hosted interactsh on the lab network (`oast.lab`); public OAST servers
>   are forbidden.
> - **Raw proxy mode** only for `C3.smuggle.*` checks, only against staging targets declared `front_proxy: true`.
