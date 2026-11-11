# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Static frontend — hand-authored HTML/CSS/vanilla JS, no framework or build step —
served by the existing FastAPI app via `StaticFiles`. Chosen by the user to keep the
single-container deployment and avoid adding a Node toolchain to the image. The API
(`/scans`, `/health`, `/tools`, `/cvss-assessments`, …) is unchanged and consumed over `fetch`.

## Users

Primary user: an internal Sheen **security engineer / pentester** running authorized
scans against the company's own products from their desk, then reviewing, verifying,
and reporting findings. Comfortable with CVSS/DREAD, severities, and scanner output.
Occasional secondary readers (DevOps/QC) open reports but do not operate scans.

## Product Purpose

An autonomous penetration-testing / SOC agent. A local LLM (Qwen3 via Ollama) drives a
constrained ReAct loop that selects pre-validated security tools against one confirmed
target; results are scored (CVSS v3.1 / DREAD), stored in two-tier memory (observed vs
human-verified), and compiled into three reports. The dashboard is the operator's cockpit:
launch and watch scans, triage and verify findings, read reports, and see tool readiness.

## Positioning

Not a scanner front-end and not a generic SIEM. The differentiator is the **autonomous,
constrained agent loop with a human-verification gate**: scanner output is always a *lead*
(observed), never a confirmed vulnerability, until a human reproduces it and promotes it to
verified memory. Scores are never fabricated — CVSS only from a real vector, DREAD only from
analyst ratings. Every run is locked to a single explicitly-authorized target.

## Operating Context

- Two scan modes: **agent** (LLM chooses each step, `max_steps`) and **full** (deterministic
  6-phase sweep, `max_actions`). Scans run minutes to 20+ minutes.
- Jobs are **serialized** (one at a time): a single ZAP and single Ollama instance back the run.
- External services the agent depends on: Ollama (LLM), OWASP ZAP (deep scan), and the scan
  target (e.g. a local OWASP Juice Shop). Health/readiness of ~18 tools + ZAP + Ollama matters.
- Findings carry: severity (critical→info), tool, URL, parameter, evidence, confidence,
  verification status, CVSS vector/score + source, DREAD, occurrences, a 32-char finding ID.
- Authorization gate: non-loopback targets require explicit `authorized=true`.

## Capabilities and Constraints

- API endpoints: `GET /health`, `GET /tools`, `POST /scans`, `GET /scans`, `GET /scans/{id}`,
  `GET /scans/{id}/results`, `GET /scans/{id}/reports/{engineer|summary|remediation}`,
  `GET /scans/{id}/log`, `POST /scans/{id}/findings/{finding_id}/verify`,
  `POST /scans/{id}/reports:regenerate`, `POST /cvss-assessments`, `DELETE /scans/{id}`.
- Job status: `queued | running | completed | failed`. Progress is observed by polling
  (`GET /scans/{id}`) and tailing `GET /scans/{id}/log`; there is no websocket/SSE.
- Reports are Markdown (one of which embeds a Mermaid pie); the client renders them readable.
- No authentication on the API — single-user tool, not for untrusted networks.

## Brand Commitments

Name: **ADS-TEK** (project `ADS-TEK-Project`), an internal Sheen tool. No existing logo,
palette, or brand assets. No binding visual constraints were provided.

## Evidence on Hand

Real, working REST API (FastAPI, Swagger at `/docs`). A real results schema (`agent-results.json`)
and three generated Markdown reports per run. OWASP Juice Shop is the canonical demo target.
No real customer data, benchmarks, or prior scan corpus to show — demo/empty states must not
fabricate findings; use clearly-synthetic or genuinely-empty states.

## Product Principles

1. **A finding is a lead until a human says otherwise.** The observed/verified distinction is
   load-bearing and must be unmistakable in the UI; never present a scanner hit as confirmed.
2. **Never fabricate certainty.** No invented scores, no fake progress, no "all clear" implied
   by absence of findings. Show what is known and what is not.
3. **The scan is long and serial — respect the wait.** Status, phase, and live log must make a
   20-minute run legible and trustworthy, not a frozen spinner.
4. **Authorization is explicit and visible.** The target scope and its authorization are always
   in view; the gate is a feature, not a nuisance to hide.
5. **Operator speed over spectacle.** This is a working tool: scanability, dense legible data,
   and keyboard-reachable actions outrank decoration.

## Accessibility & Inclusion

No formal standard was mandated. Target WCAG AA contrast, full keyboard operability for all
actions, and `prefers-reduced-motion` support, given sustained daily operator use.
