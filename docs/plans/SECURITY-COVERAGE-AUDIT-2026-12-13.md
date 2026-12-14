# Security coverage audit: pentest + SOC + DevSecOps (2026-12-13)

**Question (Boleka, 2026-12-12):** once the three capabilities are finished, does the ADS-TEK Security
Agent cover all the main and general fields of security handling for software websites? If not,
extend DevSecOps to cover the basic required ones.

**Short answer:** **No, not with DevSecOps v2.0.** The three capabilities together covered the core
of web application testing very well (injection, access control, authentication basics, supply
chain, secrets, configuration, TLS, runtime evidence, SOC monitoring). But **14 basic fields** were
missing or only touched in passing. **DevSecOps v3.0 closes 12 of them** (Part C,
`docs/plans/DEVSECOPS-PART-C-COVERAGE.md`). **2 stay deliberately out of scope**: one deferred by
Boleka (LLM/AI applications), and one that no testing tool can honestly do (organisational
practices). The organisational practices are still made **visible**: they become a tracked checklist
instead of a silent hole. The remaining "out" rows are listed with reasons in §5.

---

## 1. Method: how "all main fields" was defined

Inventing a personal list would be unverifiable, so the audit uses five public, maintained
references and checks every chapter or category of each:

| Reference | What it covers | Used for |
|---|---|---|
| **OWASP ASVS 5.0.0** (May 2025; 17 chapters, ≈ 345 requirements) | what a secure web application must *be* | the application-level fields (V1–V17) |
| **OWASP WSTG** (latest; 12 testing categories) | how a web application is *tested* | the testing fields |
| **OWASP Top 10:2025, API Top 10:2023, CWE Top 25:2025** | the most common weaknesses | already audited in Part B §23 (v1.1) |
| **OWASP SAMM 2** (5 business functions, 15 practices) | what a software security *programme* does | the process/programme fields |
| **NIST SSDF SP 800-218 v1.1** (groups PO, PS, PW, RV) | secure development lifecycle practices | cross-check of the programme fields |
| **Operations view** (asset/attack surface, monitoring, incident response, domain/email security) | what keeps a *live website* safe | the fields outside the code |

For each field, the evidence is what the code or plan **actually does**, read from the repo on
2026-12-13: the pentest code (`tools_registry.py`: 20 tool wrappers; `agent.py` 6 phases), the SOC
(`BUILD-SPEC.md` §10–§19, `STATUS.md`), and DevSecOps (Part A v2.0 + Part B v1.2).

**Status labels**

- **✔ covered**: a real check exists or is planned, with a pass bar that proves it.
- **◐ partial**: some of the field is checked; the rest is missing or only heuristic.
- **✖ gap**: nothing checks it.
- **— out**: deliberately out of scope, with a reason.

---

## 2. What each capability already does (facts, not plans)

| Capability | State | What it really covers |
|---|---|---|
| **Pentest** (repo root, working) | built | recon (subfinder, amass, assetfinder, naabu, nmap) · crawl (katana, hakrawler) · parameters/paths (arjun, ffuf, gobuster) · vulnerability scan (nuclei, nikto) · ZAP spider + AJAX + active · exploit confirmation (sqlmap, ghauri, dalfox, xsstrike, commix, built-in LFI/SSTI); non-destructive; CVSS/DREAD; human verification gate |
| **SOC** (`security_agent/capabilities/soc`, P0–P2 built, P3 in progress) | built / building | WAF + nginx log ingest · honeytokens · Sigma + CRS signatures · correlations (brute force, stuffing, scanning, kill chain) · baselines from benign traffic · per-technique cases · AI triage · ntfy · purple team · IR playbooks · ATT&CK map |
| **DevSecOps** (Part A v2.0 + Part B v1.2, planned) | planned | SAST (Opengrep, Bandit), secrets (Gitleaks), SCA + SBOM + licences (OSV-Scanner), IaC/CI (Checkov, zizmor), DAST (ZAP AF, Nuclei, Schemathesis), access-control differential, JWT/logout/cookies/enumeration/throttling, CSRF, mass assignment, API inventory, client-side JS, TLS lab, robustness, IAST/RASP sensor, HAST, VEX, AI triage and confirmer, gates, signing, threat modelling |

---

## 3. The audit matrix

Columns: **P** = pentest · **S** = SOC · **D2** = DevSecOps v2.0 · **v3.0** = after this change.
"C-n" points to the Part C module that closes the gap.

### 3.1 Application security: OWASP ASVS 5.0 chapters

| ASVS chapter | P | S | D2 | v3.0 | Notes |
|---|---|---|---|---|---|
| V1 Encoding & Sanitization (injection, XSS, deserialisation) | ✔ | ✔ detect | ✔ | ✔ | SAST taint + DAST + IAST + pentest exploit confirmation |
| V2 Validation & **Business Logic** | ◐ | — | ◐ | **✔ C-2** | Business flows (step skipping, replay, races, quantity/price tampering, usage limits) were "human only". **Gap 1** |
| V3 Web Frontend Security (CSP, headers, cookies, CORS, SRI, clickjacking) | ◐ nikto/nuclei/ZAP passive | — | ◐ | **✔ C-4** | No CSP quality analysis, no active CORS matrix, no third-party-script / SRI inventory. **Gap 2** |
| V4 API & Web Service | ◐ | — | ✔ | ✔ | OpenAPI/GraphQL, Schemathesis, inventory diff (B§8.11) |
| V5 **File Handling** (upload, download, storage) | ◐ LFI | — | ◐ SAST rule only | **✔ C-5** | No dynamic upload tests (type bypass, SVG/HTML XSS, zip slip, size). **Gap 3** |
| V6 Authentication | ◐ | ✔ detect brute force | ◐ | **✔ C-6** | Enumeration, throttling, default creds exist; **registration, password policy, password reset, MFA** missing. **Gap 4** |
| V7 Session Management | ◐ | — | ◐ | **✔ C-6** | Cookies, fixation, logout exist; **idle/absolute timeout, concurrent sessions** missing (part of Gap 4) |
| V8 Authorization | ◐ | ✔ detect | ✔ | ✔ | Differential with ownership canaries (B§8.10) |
| V9 Self-contained Tokens (JWT) | ◐ | — | ✔ | ✔ | B§8.10 JWT module |
| V10 **OAuth & OIDC** | ✖ | — | ✖ | **✔ C-7** | Nothing tested "Login with Google/SSO" flows. **Gap 5** (Boleka: Keycloak lab = yes) |
| V11 Cryptography | ◐ | — | ✔ | ✔ | SAST weak crypto/randomness, JWT secrets |
| V12 Secure Communication (TLS) | ◐ nmap/nuclei | — | ✔ staging tls-lab | **✔ + C-10** | Live certificate expiry / protocol checks on real domains were missing (part of Gap 9) |
| V13 Configuration | ✔ | — | ✔ | ✔ | Checkov, compose/nginx rules, Nuclei exposures |
| V14 **Data Protection** (PII, caching, data in URLs/logs) | ✖ | — | ◐ API3 field names | **✔ C-8** | No PII detection in responses/logs/fixtures, no cache-control audit on authenticated pages, no tokens-in-URL check. **Gap 6** |
| V15 Secure Coding & Architecture | ◐ | — | ✔ | ✔ | SAST, SCA, threat model (A§12) |
| V16 **Security Logging** & Error Handling | — | ◐ consumes logs | ◐ SAST "logging gap" rules | **✔ C-9** | Nobody verified that the *application itself* records security events (failed login, access denied). **Gap 7** |
| V17 WebRTC | ✖ | — | ✖ | **— out** | No ADS-TEK product uses WebRTC; revisit when one does |

### 3.2 Testing categories: OWASP WSTG (12)

| WSTG category | P | S | D2 | v3.0 | Notes |
|---|---|---|---|---|---|
| 4.1 Information Gathering | ✔ | — | ✔ | ✔ | |
| 4.2 Configuration & Deployment (incl. HTTP methods, host header, path confusion) | ◐ | — | ◐ | **✔ C-3** | **HTTP-layer attacks** (host header poisoning, web cache deception/poisoning, verb tampering/override headers, request smuggling, parameter pollution) missing. **Gap 8** |
| 4.3 Identity Management (roles, registration, provisioning) | ✖ | — | ◐ roles | **✔ C-6** | |
| 4.4 Authentication | ◐ | ✔ | ◐ | **✔ C-6** | |
| 4.5 Authorization (incl. OAuth) | ◐ | ✔ | ✔ | **✔ + C-7** | |
| 4.6 Session Management | ◐ | — | ◐ | **✔ C-6** | |
| 4.7 Input Validation (incl. SSRF, blind injection) | ✔ | ✔ | ◐ no out-of-band | **✔ C-13** | Blind SSRF/XXE/SQLi needed an out-of-band listener; v2.0 turned OAST off for local-first. **Gap 10** (closed with a *local* listener) |
| 4.8 Error Handling | ◐ | — | ✔ | ✔ | Robustness probes (B§8.12) |
| 4.9 Weak Cryptography | ◐ | — | ✔ | ✔ | |
| 4.10 Business Logic (incl. file upload) | ✖ | — | ✖ | **✔ C-2, C-5** | Gap 1, Gap 3 |
| 4.11 Client-side | ◐ dalfox | — | ✔ | **✔ + C-4** | |
| 4.12 API | ◐ | — | ✔ | ✔ | |

### 3.3 Programme / lifecycle: OWASP SAMM 2 (15 practices), cross-checked with NIST SSDF

| SAMM practice | D2 | v3.0 | Notes |
|---|---|---|---|
| Governance: Strategy & Metrics | ✔ metrics, DSOMM map | ✔ | A§11.6 |
| Governance: **Policy & Compliance** | ◐ gates | **✔ C-1** | No requirement baseline per project. **Gap 11**: ASVS becomes the requirement backbone with a per-project level and a verification report |
| Governance: **Education & Guidance** | ✖ | **✔ C-11** | Developers got findings, never lessons. **Gap 12**: lesson cards per weakness + repeat-weakness tracking |
| Design: Threat Assessment | ✔ | ✔ | A§12 |
| Design: Security Requirements | ◐ | **✔ C-1** | ASVS level per project |
| Design: Security Architecture | ◐ | ◐ | human design review; threat model supports it (honest limit) |
| Implementation: Secure Build | ✔ | ✔ | pipeline, SBOM, signing |
| Implementation: Secure Deployment | ◐ | **✔ C-10, C-12** | post-deploy staging check exists; **live-site checks** were missing |
| Implementation: Defect Management | ✔ | ✔ | queue, SLAs, exceptions |
| Verification: Architecture Assessment | ◐ | ◐ | human, supported by threat model + ASVS report |
| Verification: Requirements-driven Testing | ◐ | **✔ C-1** | every check mapped to ASVS IDs |
| Verification: Security Testing | ✔ | ✔ | |
| Operations: Incident Management | ✔ SOC | ✔ | SOC playbooks; C-9 checks that incidents would be *visible* |
| Operations: **Environment Management** (live hardening, patching, domain hygiene) | ◐ image scan | **✔ C-10 / C-12** | **Gap 9** (below) |
| Operations: Operational Management (data lifecycle, decommissioning) | ✖ | **◐ C-12** | organisational: checklist with owner and expiry, evidence attached where the agent can prove it |

### 3.4 Live-website operations

| Field | P | S | D2 | v3.0 | Notes |
|---|---|---|---|---|---|
| Attack-surface inventory (hosts, ports, subdomains) | ✔ per scan | — | — | ✔ | pentest recon |
| **Domain & email security** (SPF, DKIM, DMARC, MTA-STS, CAA, DNSSEC) | ✖ | — | ✖ | **✔ C-10** | **Gap 9**: email spoofing of a client's domain is one of the most common real attacks |
| **Certificate expiry / live TLS posture** | ◐ | — | ◐ staging | **✔ C-10** | |
| **Subdomain takeover** (dangling DNS) | ◐ nuclei templates | — | ✖ | **✔ C-10** | |
| **Third-party script change monitoring** (client-side supply chain / skimming) | ✖ | — | ✖ | **✔ C-10** | new or changed external scripts on a live page raise an alert |
| `security.txt` / vulnerability disclosure readiness | ✖ | — | ✖ | **✔ C-10** | RFC 9116 |
| Web attack monitoring | — | ✔ | ✔ RASP (staging) | ✔ | |
| Incident response | — | ✔ | — | ✔ | |
| WAF effectiveness | — | ✔ purple | ✔ purple loop | ✔ | |
| Blind / out-of-band vulnerabilities | ◐ | — | ✖ | **✔ C-13** | Gap 10 |
| **Security event visibility** (would an attack even be logged?) | — | ◐ | ◐ | **✔ C-9** | Gap 7 |
| Backups / disaster recovery, DDoS provider, admin MFA, patch cadence, secrets rotation, staff training | — | — | ✖ | **◐ C-12** | **Gap 13**: organisational; tracked as an owned checklist with evidence where possible |
| Host / server intrusion detection, file integrity monitoring | — | ✖ | — | **— out** | the agent has no access to client servers; a per-client SOC deployment item |
| Cloud posture (AWS/Azure/GCP), Kubernetes | — | — | — out | **— out** | no cloud accounts or clusters today |
| Load / DoS testing | — | — | — out | **— out** | destructive by nature; only bounded robustness and rate-limit checks |

### 3.5 AI applications (ADS-TEK builds AI solutions)

| Field | P | S | D2 | v3.0 | Notes |
|---|---|---|---|---|---|
| LLM app security (OWASP Top 10 for LLM Applications 2025: prompt injection, sensitive information disclosure, system-prompt leakage, improper output handling, excessive agency, unbounded consumption) | ✖ | ◐ flags injection strings in logs | ✖ | **— deferred (Boleka, 2026-12-13: "Later")** | **Gap 14**. Recorded as *not covered* in every report; design notes for the later module are in Part C §C-14 so it can be added as a module without redesign |

---

## 4. The 14 gaps and what v3.0 does about each

| # | Gap | v3.0 module | Phase |
|---|---|---|---|
| 1 | Business-logic abuse (workflow, races, tampering, limits) | **C-2** declared business flows + deterministic abuse probes | D2d |
| 2 | Browser security policy (CSP quality, CORS matrix, SRI, third-party scripts, storage of tokens) | **C-4** frontend policy analyzer | D2c |
| 3 | File upload / handling | **C-5** benign upload probe pack | D2c |
| 4 | Identity lifecycle (registration, password policy, reset, MFA, timeouts, concurrency) | **C-6** identity & session lifecycle | D2d |
| 5 | OAuth 2.0 / OIDC | **C-7** Keycloak lab + flow and token-validation checks | D2d |
| 6 | Data protection / privacy | **C-8** PII and sensitive-data detectors, cache and URL checks | D2c |
| 7 | Security logging verification | **C-9** event-trigger test + logging rules | D2d (SOC part at Combine C4) |
| 8 | HTTP-layer attacks | **C-3** host header, cache, verb, smuggling, parameter pollution | D2c |
| 9 | Live domain & site hygiene | **C-10** passive checks on listed live domains (Boleka: yes, listed domains only) | D3x |
| 10 | Blind / out-of-band detection | **C-13** local OAST listener on the lab network (no internet) | D2c |
| 11 | Requirement baseline / compliance mapping | **C-1** ASVS 5.0 backbone + verification report | D0 (data), D3, D5 |
| 12 | Developer education | **C-11** lesson cards + repeat-weakness tracking | D5 |
| 13 | Organisational practices | **C-12** operations-readiness checklist (owned, expiring, evidence-linked) | D5 |
| 14 | LLM / AI application security | **deferred** by Boleka; design notes in Part C §C-14 | after M3 |

---

## 5. What stays out after v3.0, and why

| Field | Why it is out | What the reports say |
|---|---|---|
| LLM/AI application security | deferred by Boleka (2026-12-13) | *"AI features not tested (deferred)"* |
| WebRTC (ASVS V17) | no ADS-TEK product uses it | *"Not applicable: no WebRTC"* |
| WebSockets / gRPC depth | not used by current targets; next breadth item | *"Not covered"* |
| Mobile apps | not web | *"Out of scope"* |
| Cloud posture, Kubernetes | no cloud accounts/clusters | *"Out of scope"* |
| Host intrusion detection / file integrity on client servers | no access; per-client SOC deployment | *"Out of scope (no server access)"* |
| Load / DoS testing | destructive | *"Out of scope; rate-limit checks only"* |
| Social engineering, physical security | not software | *"Out of scope"* |
| Architecture review, business-rule correctness beyond declared flows | human judgement | *"Human review required"* (listed as `manual_required` in the ASVS report) |

---

## 6. Answer to the question, in one paragraph for the CTO

With v3.0, the Security Agent covers every chapter of OWASP ASVS 5.0 that applies to ADS-TEK's
web products (16 of 17; WebRTC isn't used), all 12 WSTG testing categories, and the SAMM practices
a tool can carry out. The SAMM practices a tool can't carry out (architecture review, training
delivery, backups) become an owned checklist with evidence. Live domains get passive hygiene checks
(email spoofing protection, certificates, takeover, script changes). Every ASVS requirement is
labelled in a per-project report as *verified automatically*, *partially*, *needs a person*, or *not
applicable*. "Covered" therefore always means proven, never assumed. The one deliberate business gap is AI/LLM
features, deferred by decision.

## Sources

- OWASP ASVS 5.0.0 (17 chapters; CC BY-SA 4.0): https://github.com/OWASP/ASVS · https://owasp.org/projects/asvs
- OWASP WSTG (12 categories): https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/00-Introduction_and_Objectives/README
- OWASP SAMM 2 (5 functions, 15 practices): https://owaspsamm.org/about/ · https://owaspsamm.org/model/
- NIST SSDF SP 800-218 (v1.1 final; v1.2 draft adds PO.6 and PS.4): https://csrc.nist.gov/projects/ssdf
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llmrisk/llm01-prompt-injection/
- Part B §23 (OWASP Top 10:2025, API Top 10:2023, CWE Top 25:2025 audit, v1.1)
