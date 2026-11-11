# ADS-TEK-Project

An automated penetration-testing / SOC agent that tests the security and integrity
of the company's products. A local LLM (Qwen3 via Ollama) drives a ReAct-style loop:
it chooses a category → tool → arguments from a **constrained, pre-validated** candidate
list, a wrapper runs the real security tool, and the structured output feeds the next
decision. Every run is locked to a single, explicitly-confirmed target; non-loopback
targets require explicit authorization.

It can be driven two ways:

- **CLI** — `python agent.py ...` (unchanged; see below).
- **HTTP API** — a FastAPI layer (`api/`) that runs scans as background jobs and
  exposes results/reports; interactive steps (authorization, verification, CVSS/DREAD)
  become request fields/endpoints. Ships with a Dockerfile.

## Architecture

| File | Role |
|------|------|
| `agent.py` | Orchestrator + CLI: the decision loop, deterministic full scan, job entry points. |
| `tools_registry.py` | 18 tool wrappers + the safety layer (arg schemas, same-origin scope lock, subprocess exec). |
| `memory.py` | Two-tier ChromaDB memory: `observed` (auto) vs `verified` (human-reproduced). |
| `scoring.py` | CVSS v3.1 base-score calculator + DREAD ratings (never fabricated). |
| `reporting.py` | Turns one `agent-results.json` into 3 Markdown reports. |
| `api/` | FastAPI app (`main.py`), background job manager (`jobs.py`), schemas (`schemas.py`). |

## Scan modes

- **agent** — LLM chooses one action per step (`--max-steps`, default 10).
- **full** — deterministic 6-phase exhaustive sweep, no model (`--max-actions`, default 500).

Scanner output is auto-stored as **observed** (a lead, not a confirmed vuln). A finding
is only promoted to **verified** memory after a human reproduces it (CLI `--promote-finding`,
or the API verify endpoint).

## External services

The agent needs these running and reachable:

| Service | Default | Env var | Notes |
|---------|---------|---------|-------|
| Ollama (LLM) | `http://127.0.0.1:11434` | `OLLAMA_HOST` | `ollama pull qwen3:8b` first. Model via `PENTEST_AGENT_MODEL`. |
| OWASP ZAP | `http://127.0.0.1:8080` | `PENTEST_ZAP_API` | Only needed for the `deep_scan` (ZAP) tool. |
| Scan target | `http://127.0.0.1:3000` | per request / `--target` | e.g. a local OWASP Juice Shop. |

Other env vars: `PENTEST_AGENT_OUTPUT_DIR` (results + reports + jobs), `PENTEST_AGENT_MEMORY_DIR`
(ChromaDB), `PENTEST_MEMORY_MAX_DISTANCE` (recall threshold).

## Running — CLI

```bash
pip install -r requirements.txt            # plus the scanning tools on PATH (see Dockerfile)
python agent.py --help
python agent.py --juiceshop-auto-login                 # LLM loop vs local Juice Shop
python agent.py --full-scan --juiceshop-auto-login     # deterministic sweep
python agent.py --report-only                          # rebuild reports from last results
python agent.py --assess-cvss                          # assign a type-level CVSS vector
python agent.py --promote-finding <FINDING_ID>         # verify after manual reproduction
```

## Running — API

```bash
pip install -r requirements.txt
uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
# interactive docs at http://127.0.0.1:8000/docs
```

Example flow:

```bash
# Health + tool availability
curl localhost:8000/health

# Start a scan -> returns {"job_id": "..."}
curl -X POST localhost:8000/scans -H 'content-type: application/json' \
  -d '{"target":"http://127.0.0.1:3000","mode":"full","juiceshop_auto_login":true}'

# Poll status until "completed"
curl localhost:8000/scans/<job_id>

# Fetch results + reports
curl localhost:8000/scans/<job_id>/results
curl localhost:8000/scans/<job_id>/reports/summary
curl localhost:8000/scans/<job_id>/log

# Promote a finding after reproducing it (optionally with DREAD ratings)
curl -X POST localhost:8000/scans/<job_id>/findings/<finding_id>/verify \
  -H 'content-type: application/json' \
  -d '{"confirm":true,"dread":{"damage":8,"reproducibility":9,"exploitability":7,"affected_users":6,"discoverability":5}}'

# Record a type-level CVSS vector, then regenerate that job's reports
curl -X POST localhost:8000/cvss-assessments -H 'content-type: application/json' \
  -d '{"tool":"zap","name":"SQL Injection","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}'
curl -X POST 'localhost:8000/scans/<job_id>/reports:regenerate'
```

### Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/health` | Liveness, tool availability, ZAP/Ollama status |
| GET | `/tools` | Categories, tool descriptions, availability |
| POST | `/scans` | Start a scan (202 + job id) |
| GET | `/scans` | List jobs |
| GET | `/scans/{id}` | Job status + summary |
| GET | `/scans/{id}/results` | The run's `agent-results.json` |
| GET | `/scans/{id}/reports/{engineer\|summary\|remediation}` | A Markdown report |
| GET | `/scans/{id}/log` | Progress log |
| POST | `/scans/{id}/findings/{finding_id}/verify` | Promote to verified memory |
| POST | `/scans/{id}/reports:regenerate` | Rebuild reports (after a CVSS assessment) |
| POST | `/cvss-assessments` | Record a type-level CVSS v3.1 vector |
| DELETE | `/scans/{id}` | Remove a stored job |

**Jobs are serialized** (one scan at a time): there is a single ZAP/Ollama instance,
and ZAP refuses a concurrent AJAX spider. Each job writes to its own
`output/jobs/<id>/` directory and persists its state, so the job list survives a restart.

## Running — Docker

The image bundles the app + all scanning tools; Ollama and ZAP stay external.

```bash
docker build -t ads-tek .

docker run --rm -p 8000:8000 \
  -e PENTEST_ZAP_API=http://host.docker.internal:8080 \
  -e OLLAMA_HOST=http://host.docker.internal:11434 \
  -v "$PWD/output:/data/output" \
  -v "$PWD/agent_memory:/data/agent_memory" \
  ads-tek

curl localhost:8000/health
```

On Linux, add `--add-host=host.docker.internal:host-gateway` (or point the env vars at
reachable host/service addresses). `nmap`/`naabu` need raw sockets, so the container
runs as root.

## Security notes

- The API has **no authentication** — it is a single-user tool. Do not expose it to
  untrusted networks. Put it behind a reverse proxy / network ACL if needed.
- Non-loopback targets require `authorized=true` (API) / the typed confirmation or
  `--authorized` (CLI). Only test hosts you own or are explicitly permitted to test.
- Scores are never invented: CVSS only from a real v3.1 vector (baseline reference
  applied only to Low/Info and labeled as such); DREAD only from analyst ratings.
