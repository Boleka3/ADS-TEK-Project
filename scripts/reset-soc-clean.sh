#!/usr/bin/env bash
# Reset the SOC to a CLEAN, demonstrable state and generate fresh, real findings.
#
# Why this exists: a long run (plus the Locust benign generator and a crawler that hit a redirect
# loop CRS reads as path-traversal) left the store with ~1.8M events and >160k mostly-noise alerts,
# which floods LLM triage and starves detection. This wipes that, keeps a backup, and runs ONE
# bounded scan so the queue fills with a small set of REAL cases.
#
# It does NOT touch the pentest code, and it never deletes anything without first moving it to a
# timestamped backup under backups/.
#
#   ./scripts/reset-soc-clean.sh
#
# After it finishes, restart your dashboard in its own terminal (it needs YOUR UI password, which
# this script does not know) to pick up both the fresh store and the new case-detail UI:
#
#   SECURITY_AGENT_UI_USER=boleka \
#   SECURITY_AGENT_UI_PASSWORD=$(printf '%s' 'YOUR-PASSWORD' | shasum -a 256 | awk '{print $1}') \
#   .venv/bin/security-agent dashboard
#
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BK="backups/reset-$TS"

echo "==> 1/7  stopping the loop and gateway (so the store can be moved)"
pkill -f "security-agent loop"    2>/dev/null || true
pkill -f "security-agent gateway" 2>/dev/null || true
sleep 2
pkill -9 -f "security-agent loop"    2>/dev/null || true
pkill -9 -f "security-agent gateway" 2>/dev/null || true

echo "==> 2/7  backing up the current store + ledger to $BK  (a move, not a copy)"
mkdir -p "$BK"
[ -f data/soc.db ]     && mv data/soc.db     "$BK/soc.db"
[ -f data/ledger.head ] && mv data/ledger.head "$BK/ledger.head"
echo "    backed up:"; ls -lah "$BK" | awk 'NR>1 {print "      "$5"  "$9}'

echo "==> 3/7  resetting the staging lab + truncating its logs (recreates Juice Shop, restarts WAF)"
./staging/reset.sh --logs

echo "==> 4/7  starting a fresh gateway and loop (background; logs in data/)"
nohup .venv/bin/security-agent gateway > data/gateway.out 2>&1 &
# wait for the model gateway to answer before the loop (and triage) need it
for _ in $(seq 1 30); do
  curl -sf -o /dev/null http://127.0.0.1:8002/health && break || sleep 1
done
nohup .venv/bin/security-agent loop > data/loop.out 2>&1 &
sleep 3   # let the loop create the fresh schema on its first pass

echo "==> 5/7  re-planting honeytokens (they live in the store we just reset)"
.venv/bin/python scripts/seed_honeytokens.py

echo "==> 6/7  one BOUNDED attack run against the WAF (:8088) so the SOC sees real attacks"
# Bounded reasoning loop, NOT --full-scan: avoids the slow ZAP phase and the crawl redirect-loop
# that produced the noise in the first place. Raise --max-steps for a longer run.
./scripts/attack-staging.sh --max-steps 25 || echo "    (scan ended; any completed steps were saved)"

echo "==> 7/7  letting the loop ingest + detect the new traffic"
sleep 65
echo
echo "RESULT:"
sqlite3 data/soc.db "SELECT 'events', count(*) FROM events
  UNION ALL SELECT 'alerts', count(*) FROM alerts
  UNION ALL SELECT 'cases',  count(*) FROM cases;" 2>/dev/null || true
echo
echo "Done. The loop and gateway are running in the background (data/loop.out, data/gateway.out)."
echo "Now restart your DASHBOARD in its terminal to see the fresh queue + the new case pages:"
echo "  SECURITY_AGENT_UI_USER=boleka \\"
echo "  SECURITY_AGENT_UI_PASSWORD=\$(printf '%s' 'YOUR-PASSWORD' | shasum -a 256 | awk '{print \$1}') \\"
echo "  .venv/bin/security-agent dashboard"
echo "Then open http://127.0.0.1:8010 and click any case id to see its full journey."
