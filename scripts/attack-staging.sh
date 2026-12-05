#!/usr/bin/env bash
# Run the pentest agent against the staging WAF — the logged front door the SOC monitors.
#
# Why :8088 and not :3000:
#   The Juice Shop container's port 3000 is NOT published to the host; the app is reachable only
#   through the WAF at 127.0.0.1:8088, which proxies to it AND writes the logs the SOC ingests.
#   agent.py's built-in DEFAULT_TARGET is http://127.0.0.1:3000 (nothing is there now). This
#   wrapper overrides it with --target so attacks hit the WAF and show up as SOC alerts.
#
# This does NOT modify the pentest code: agent.py is unchanged and run as-is. Extra arguments pass
# straight through, e.g.:
#   scripts/attack-staging.sh                 # LLM reasoning loop (needs Ollama)
#   scripts/attack-staging.sh --full-scan     # deterministic sweep (needs Ollama + ZAP on :8080)
#   scripts/attack-staging.sh --max-steps 20
set -euo pipefail
cd "$(dirname "$0")/.."
exec venv/bin/python agent.py --target http://127.0.0.1:8088 "$@"
