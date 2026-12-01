#!/usr/bin/env bash
# Reset the staging lab to a clean Juice Shop (BUILD-SPEC §8, §19, blocker B10).
#
# Run after every hand-off task, so one task's changes never affect the next. Recreating the
# container is the reset: Juice Shop keeps its state in the container, so a fresh one is a clean
# copy of the pinned image.
#
# Scope: touches ONLY this compose project. It never stops anything else on the Mac, and never
# touches the pentest code's own containers or output.
#
#   ./staging/reset.sh            # recreate Juice Shop, keep the logs
#   ./staging/reset.sh --logs     # also truncate the staging logs (ingest positions are stored
#                                 # in soc.db, so truncation looks like rotation and is handled)
#
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
compose_file="$here/compose.yaml"
truncate_logs=false

for arg in "$@"; do
  case "$arg" in
    --logs) truncate_logs=true ;;
    -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [[ ! -f "$compose_file" ]]; then
  echo "compose file not found: $compose_file" >&2
  exit 1
fi

# Both images are now pinned BY DIGEST directly in compose.yaml, so there is no CORAZA_IMAGE
# variable to set and no staging/.env to copy. The earlier check for them is gone: it would have
# refused to run at all.

# B9 before anything starts, so nginx opens log files that are already 0600 (see ensure-logs.sh).
"$here/ensure-logs.sh"

echo "==> recreating staging-juice-shop from the pinned image"
docker compose -f "$compose_file" rm --stop --force --volumes juice-shop
docker compose -f "$compose_file" up -d juice-shop

echo "==> waiting for Juice Shop to report healthy"
for _ in $(seq 1 60); do
  status="$(docker inspect -f '{{.State.Health.Status}}' staging-juice-shop 2>/dev/null || echo missing)"
  if [[ "$status" == "healthy" ]]; then
    echo "    healthy"
    break
  fi
  sleep 2
done
if [[ "${status:-}" != "healthy" ]]; then
  echo "Juice Shop did not become healthy (last status: ${status:-unknown})" >&2
  echo "Logs: docker compose -f $compose_file logs juice-shop" >&2
  exit 1
fi

if [[ "$truncate_logs" == true ]]; then
  echo "==> truncating staging logs"
  for log in "$here"/logs/nginx/access.log "$here"/logs/coraza/audit.log; do
    if [[ -f "$log" ]]; then
      : > "$log"
      echo "    truncated $log"
    fi
  done
  # Truncation keeps the inode and so the mode, but re-assert it rather than rely on that.
  "$here/ensure-logs.sh" --verify
fi

echo "==> restarting the WAF so it reopens its log files"
docker compose -f "$compose_file" restart waf >/dev/null

echo
echo "staging lab reset. WAF on http://127.0.0.1:8088 (DetectionOnly)."
echo "Juice Shop is reachable ONLY through it: port 3000 is not published."
