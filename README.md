# ADS-TEK Pentest Agent

An autonomous web-application penetration-testing tool. You point it at an
**authorized** target; a local LLM (Qwen3 via Ollama) drives a toolkit of ~20
security scanners through the target, confirms real vulnerabilities, stores them
in a two-tier memory, and generates graded reports. Everything runs on one
machine — nothing about the target leaves it — and a human stays in the loop for
anything serious (a finding is only "verified" after a person reproduces it).

Two ways to run it:

- **Dashboard + HTTP API** (recommended) — a FastAPI server with a web dashboard:
  launch scans, watch them live, review/verify findings, read reports.
- **CLI** — `python agent.py …` for scripted or headless runs.

---

## 1. Quickstart (zero → running)

> Tested on macOS (Apple Silicon) and Debian/Ubuntu. You need **Python 3.12**,
> **git**, and either **Homebrew** or **apt**. Docker is optional (only for the
> Juice Shop practice target).

```bash
# 1. Get the code
git clone <your-repo-url> ADS-TEK-Project
cd ADS-TEK-Project

# 2. Install every scanning tool in one shot (Go tools, nmap/nikto, sqlmap/arjun/ghauri,
#    and the vendored XSStrike/Commix). Takes a few minutes the first time.
./install_tools.sh

# 3. Python environment for the agent itself
python3.12 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Install the **three services** the agent talks to (once):

```bash
# macOS (Homebrew). On Linux use your package manager or the official installers.
brew install ollama          # local LLM runtime        (or https://ollama.com)
brew install --cask zap      # OWASP ZAP deep scanner    (or https://www.zaproxy.org/download/)
brew install --cask docker   # Docker, for Juice Shop    (or https://www.docker.com)
```

Then start those **three services** (each in its own terminal):

```bash
# a) Ollama — the local LLM brain
ollama serve            # if not already running
ollama pull qwen3:8b    # one-time: download the model
```

```bash
# b) OWASP ZAP — the deep-scan engine (keyless API on :8080)
#    macOS app bundle path shown; adjust if installed elsewhere.
/Applications/ZAP.app/Contents/Java/zap.sh -daemon -host 127.0.0.1 -port 8080 -config api.disablekey=true
```

```bash
# c) A target to scan — OWASP Juice Shop is the built-in practice target
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

Finally, start the dashboard:

```bash
source venv/bin/activate
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** → the **Health** page should show your tools,
ZAP, and Ollama as available. You're ready to scan.

> **Shortcut:** you don't strictly need ZAP running — the agent skips the
> deep-scan phase gracefully if ZAP is offline. But you'll get far more findings
> with it on.

---

## 2. Using the dashboard

1. **New scan** — pick a target, a **mode**, and (for the default Juice Shop
   target) leave *Juice Shop auto-login* ticked so the tools test the logged-in
   surface. One scan runs at a time.
   - **Full** mode = the deterministic, exhaustive sweep (every tool on every
     discovered parameter + the ZAP deep scan). Use this for real coverage.
   - **Agent** mode = the LLM picks one tool per step (`max steps`). Faster, more
     exploratory; it now guarantees it at least touches every essential phase
     before the budget runs out.
2. **Watch it run** — the live trace and log show each phase and tool. Results
   are saved after every step, so stopping early never loses completed work.
3. **Findings** — listed worst-first, each with its evidence. Expand one to see
   the full detail; **Promote** it after you reproduce it, or **Assess CVSS** to
   attach a score.
4. **Reports** — three auto-generated reports (engineer, executive summary,
   remediation plan). Click **Regenerate** after assessing a CVSS to refresh them.

**Search** — a dedicated console in the left rail: paste any 32-character ID and
it jumps to the matching **scan** (opening its detail) or **finding** (opening
and expanding it in whichever scan contains it), across every stored scan.

---

## 3. Using the CLI

```bash
source venv/bin/activate
python agent.py --help
python agent.py --juiceshop-auto-login                 # LLM (agent) loop vs local Juice Shop
python agent.py --full-scan --juiceshop-auto-login     # deterministic full sweep
python agent.py --report-only                          # rebuild reports from the last results
python agent.py --assess-cvss                          # assign a type-level CVSS v3.1 vector
python agent.py --promote-finding <FINDING_ID>         # verify a finding after manual reproduction
```

Results and reports land in `output/` (or `output/jobs/<id>/` for API runs).

---

## 4. What's covered — the scanning pipeline

A full scan runs six phases in order; each phase's output feeds the next.

| Phase | Category | Tools |
|------|----------|-------|
| 1 | Recon & ports | subfinder, amass, assetfinder, naabu, nmap |
| 2 | Crawl | katana, hakrawler |
| 3 | Parameters & paths | arjun, ffuf, gobuster |
| 4 | Vulnerability scan | nuclei, nikto |
| 5 | Deep scan | OWASP ZAP (spider + AJAX spider + active scan) |
| 6 | Exploit confirmation | sqlmap, ghauri (SQLi) · dalfox, xsstrike (XSS) · commix (command injection) · built-in LFI · built-in SSTI |

A finding is only labelled **High/Critical** when a Phase-6 tool *proves* it with
an unambiguous marker — not on suspicion — which keeps false positives low.
Detection is tuned high (sqlmap `--level=5`, ghauri `--level 3`, ZAP HIGH
strength / LOW threshold, full nuclei template set) while the exploit tools stay
**non-destructive** (sqlmap `--risk=1`, no data dumping, no shell).

---

## 5. Architecture

| File | Role |
|------|------|
| `agent.py` | Orchestrator + CLI: the decision loop, the deterministic full scan, job entry points. |
| `tools_registry.py` | 20 tool wrappers + the safety layer (argument schemas, same-origin scope lock, `shell=False` exec). |
| `memory.py` | Two-tier ChromaDB memory: `observed` (auto) vs `verified` (human-reproduced), semantic recall. |
| `scoring.py` | CVSS v3.1 base-score calculator + DREAD (never fabricated). |
| `reporting.py` | Turns one `agent-results.json` into 3 Markdown reports (duplicates collapsed by type). |
| `api/` | FastAPI app (`main.py`), background job manager (`jobs.py`), request/response schemas (`schemas.py`). |
| `api/static/` | The dashboard (single-page app + CSS design system). |
| `export_memory.py` | Export the memory DB to readable files (see §7). |

---

## 6. Services & environment variables

| Service | Default | Env var | Notes |
|---------|---------|---------|-------|
| Ollama (LLM) | `http://127.0.0.1:11434` | `OLLAMA_HOST` | `ollama pull qwen3:8b` first; model via `PENTEST_AGENT_MODEL`. |
| OWASP ZAP | `http://127.0.0.1:8080` | `PENTEST_ZAP_API` | Only for the deep-scan phase; start keyless (`-config api.disablekey=true`). |
| Scan target | `http://127.0.0.1:3000` | per request / `--target` | e.g. a local OWASP Juice Shop. |

Other env vars:

| Variable | Default | Purpose |
|----------|---------|---------|
| `PENTEST_AGENT_OUTPUT_DIR` | `./output` | Results, reports, and per-job directories. |
| `PENTEST_AGENT_MEMORY_DIR` | `./agent_memory` | The ChromaDB memory store. |
| `PENTEST_MEMORY_MAX_DISTANCE` | `0.45` | Semantic-recall cutoff (lower = stricter). |
| `PENTEST_REQUEST_TIMEOUT` | `15` | Per-HTTP-request timeout (seconds). |
| `PENTEST_ZAP_SPIDER_TIMEOUT` | `300` | ZAP spider budget. |
| `PENTEST_ZAP_AJAX_SPIDER_TIMEOUT` | `300` | ZAP AJAX spider budget. |
| `PENTEST_ZAP_ACTIVE_SCAN_TIMEOUT` | `1800` | ZAP active-scan budget. On a big target, raise this. |
| `PENTEST_ZAP_RESULT_TIMEOUT` | `120` | Budget for downloading ZAP's alerts at the end of a scan. |
| `PENTEST_TOOL_TIMEOUT_DEFAULT` | `600` | Default subprocess timeout for any tool. |
| `PENTEST_TOOL_TIMEOUT_<NAME>` | per-tool | Override one tool's timeout, e.g. `PENTEST_TOOL_TIMEOUT_SQLMAP=1200`, `..._NUCLEI`, `..._NIKTO`. Heavy tools (sqlmap/ghauri/nuclei/nikto/commix) default to 900s so they finish rather than being killed mid-scan. |

If a scan's report says **"ZAP active scan stopped at N% (partial)"**, ZAP hit its
time budget — raise `PENTEST_ZAP_ACTIVE_SCAN_TIMEOUT` for a complete scan. The
findings collected so far are always kept.

---

## 7. Reading the memory database

The agent remembers every finding across runs in ChromaDB (a vector store, not a
plain table). To read it, export it to readable files:

```bash
source venv/bin/activate
python export_memory.py
```

This writes, next to the project:

- `memory_verified.csv` — human-reproduced findings only.
- `memory_observed.csv` — scanner-detected (not yet verified) findings.
- `memory_findings.html` — both tiers as a browsable, grouped table.

Each row includes a **`source_run`** column — the scan (job id + date) that
produced the finding — so you can trace any record back to its scan. Findings
stored before this was added show `source_run = unknown`.

(The CSVs and HTML are gitignored — regenerate them anytime.)

---

## 8. HTTP API reference

Interactive docs at `http://127.0.0.1:8000/docs`.

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/health` | Liveness, tool availability, ZAP/Ollama status |
| GET | `/tools` | Categories, tool descriptions, availability |
| POST | `/scans` | Start a scan (returns 202 + job id) |
| GET | `/scans` | List jobs |
| GET | `/scans/{id}` | Job status + summary |
| GET | `/scans/{id}/results` | The run's findings (with CVSS applied) |
| GET | `/scans/{id}/reports/{engineer\|summary\|remediation}` | A Markdown report |
| GET | `/scans/{id}/log` | Progress log |
| POST | `/scans/{id}/cancel` | Stop a running scan (keeps completed work) |
| POST | `/scans/{id}/findings/{finding_id}/verify` | Promote to verified memory |
| POST | `/scans/{id}/reports:regenerate` | Rebuild reports after a CVSS assessment |
| POST | `/cvss-assessments` | Record a type-level CVSS v3.1 vector |
| DELETE | `/scans/{id}` | Remove a stored job |

Example:

```bash
curl -X POST localhost:8000/scans -H 'content-type: application/json' \
  -d '{"target":"http://127.0.0.1:3000","mode":"full","juiceshop_auto_login":true}'
```

Jobs are **serialized** (one at a time — they share the single ZAP/Ollama
instance) and each persists to `output/jobs/<id>/`, so the job list survives a
restart.

---

## 9. Running with Docker

The image bundles the app + all scanning tools; Ollama and ZAP stay external.

```bash
docker build -t ads-tek .
docker run --rm -p 8000:8000 \
  -e PENTEST_ZAP_API=http://host.docker.internal:8080 \
  -e OLLAMA_HOST=http://host.docker.internal:11434 \
  -v "$PWD/output:/data/output" \
  -v "$PWD/agent_memory:/data/agent_memory" \
  ads-tek
```

On Linux, add `--add-host=host.docker.internal:host-gateway`. `nmap`/`naabu`
need raw sockets, so the container runs as root.

---

## 10. Troubleshooting

- **A tool shows as missing on the Health page** → it isn't on your `PATH`.
  Re-run `./install_tools.sh` and make sure the Go bin dir and `~/.local/bin`
  are on your `PATH` (the script prints the exact line to add).
- **ZAP won't start / hangs on boot (macOS)** → the *Client Spider* add-on can
  hang the daemon on macOS. Remove the `client-*.zap` files from ZAP's `plugin/`
  folder, or start ZAP with that add-on disabled. The agent doesn't use it.
- **ZAP scan "times out" on a big target** → it no longer fails the scan; it
  keeps the alerts found so far. To let it run longer, raise
  `PENTEST_ZAP_ACTIVE_SCAN_TIMEOUT` (seconds).
- **Auto-login says it failed** → start the scan only after Juice Shop has fully
  booted ("Server listening on port 3000"); launching too early makes login fail.
- **Agent mode found very little** → that's expected for a short run; it's
  LLM-guided and shallow. Use **Full** mode for coverage.

---

## 11. Security notes

- The API has **no authentication** — it's a single-user tool. Don't expose it to
  untrusted networks; put it behind a reverse proxy / network ACL if needed.
- Non-loopback targets require `authorized=true` (API) or `--authorized` / the
  typed confirmation (CLI). Only test hosts you own or are explicitly permitted
  to test.
- Scores are never invented: CVSS comes only from a real v3.1 vector (a baseline
  reference is applied to Low/Info only, and labelled as such); DREAD only from
  analyst ratings.
