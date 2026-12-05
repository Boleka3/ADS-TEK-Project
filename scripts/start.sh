#!/usr/bin/env bash
# Bring up the ADS-TEK Security Agent's local services, in order, each health-checked (I3).
#
# BUILD-SPEC §7 gives the order:
#   Ollama check (name, context) -> Chroma server -> staging stack -> model gateway -> SOC loop
#   -> dashboard
#
# Only the steps whose code EXISTS are run. The rest print what they are waiting on and are
# skipped, so this script never reports a service as started when nothing was started. As each
# phase lands, its step here changes from `pending` to a real check.
#
#   ./scripts/start.sh                 # everything that exists
#   ./scripts/start.sh --staging-only  # just the lab (no Ollama check)
#   ./scripts/start.sh --check         # check, start nothing
#
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose_file="$repo_root/staging/compose.yaml"

staging_only=false
check_only=false
for arg in "$@"; do
    case "$arg" in
        --staging-only) staging_only=true ;;
        --check) check_only=true ;;
        -h|--help) sed -n '2,18p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

failures=0
step() { printf '\n==> %s\n' "$1"; }
ok()   { printf '    OK      %s\n' "$1"; }
warn() { printf '    WARN    %s\n' "$1"; }
bad()  { printf '    FAILED  %s\n' "$1"; failures=$((failures + 1)); }
skip() { printf '    PENDING %s\n' "$1"; }

# --- 1. Ollama: the right model, with the right context (§3, §15) ----------------------------
if [[ "$staging_only" == false ]]; then
    step "Ollama (model qwen3:8b, context 32768)"
    if ! curl -fsS -m 5 http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
        bad "Ollama is not answering on 127.0.0.1:11434 — start it with: brew services start ollama"
    else
        ok "Ollama is up ($(curl -fsS -m 5 http://127.0.0.1:11434/api/version 2>/dev/null))"
        if curl -fsS -m 10 http://127.0.0.1:11434/api/tags 2>/dev/null | grep -q '"qwen3:8b"'; then
            ok "model qwen3:8b is pulled"
        else
            bad "model qwen3:8b is not pulled — run: ollama pull qwen3:8b"
        fi
        # OLLAMA_CONTEXT_LENGTH is a server-wide setting; the agent also sends num_ctx per call,
        # so this is a warning, not a failure.
        ctx="$(launchctl getenv OLLAMA_CONTEXT_LENGTH 2>/dev/null || true)"
        if [[ "$ctx" == "32768" ]]; then
            ok "OLLAMA_CONTEXT_LENGTH=32768"
        else
            warn "OLLAMA_CONTEXT_LENGTH is '${ctx:-unset}', not 32768 (the agent still sends num_ctx per call)"
        fi
    fi
fi

# --- 2. Chroma server (§14) -------------------------------------------------------------------
#
# A long-running service, so (like the gateway/loop/dashboard below) this CHECKS it and prints the
# command to start it rather than backgrounding it with no terminal. Recall still works when it is
# down — RecallIndex falls back to an in-process index — so this is a warning, not a failure.
step "Chroma recall index (127.0.0.1:8001)"
if [[ "$staging_only" == false ]]; then
    onnx_model="$HOME/.cache/chroma/onnx_models/all-MiniLM-L6-v2/onnx/model.onnx"
    if curl -fsS -m 5 http://127.0.0.1:8001/api/v2/heartbeat >/dev/null 2>&1; then
        ok "Chroma is up on 127.0.0.1:8001"
    else
        warn "not running. §14: the recall index. Without it recall falls back to an in-process"
        printf '            index (still works, not shared across processes). Start it with:\n'
        printf '              ANONYMIZED_TELEMETRY=False .venv/bin/chroma run --path ./data/chroma --host 127.0.0.1 --port 8001\n'
    fi
    # §14: all capabilities use the SAME embedding function (ONNX MiniLM, matching the pentest).
    # Cached -> recall is semantic; absent -> it falls back to lexical rather than downloading.
    if [[ -f "$onnx_model" ]]; then
        ok "embedding model cached — recall is semantic (ONNX all-MiniLM-L6-v2)"
    else
        warn "embedding model not cached — recall falls back to LEXICAL (no download from the loop)"
    fi
fi

# --- 3. the staging lab (§8) ------------------------------------------------------------------
step "staging lab (Juice Shop behind coraza-crs)"
if [[ ! -f "$compose_file" ]]; then
    bad "compose file not found: $compose_file"
else
    # B9 before the containers, so nginx opens files that are already 0600.
    if "$repo_root/staging/ensure-logs.sh"; then
        ok "log files pre-created at 0600 in 0700 directories (B9)"
    else
        bad "could not prepare the staging log files"
    fi

    if [[ "$check_only" == true ]]; then
        state="$(docker inspect -f '{{.State.Status}}' staging-waf 2>/dev/null || echo missing)"
        [[ "$state" == "running" ]] && ok "staging-waf is running" || warn "staging-waf is $state"
    elif docker compose -f "$compose_file" up -d; then
        ok "compose up returned 0"
    else
        bad "docker compose up failed"
    fi

    # Health, measured rather than assumed: a request has to come back through the WAF.
    if [[ "$failures" -eq 0 ]]; then
        for _ in $(seq 1 30); do
            code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8088/ 2>/dev/null)"
            [[ "$code" == "200" ]] && break
            sleep 2
        done
        if [[ "${code:-}" == "200" ]]; then
            ok "http://127.0.0.1:8088/ serves 200 through the WAF"
        else
            bad "the WAF did not serve a request (last status: ${code:-none})"
        fi

        # §8: Juice Shop must NOT be reachable except through the WAF.
        if curl -s -m 3 -o /dev/null http://127.0.0.1:3000/ 2>/dev/null; then
            bad "port 3000 is reachable from the host — Juice Shop must only be reachable via the WAF"
        else
            ok "port 3000 is not reachable from the host"
        fi

        if "$repo_root/staging/ensure-logs.sh" --verify; then
            ok "log permissions are still 0600 after start (B9)"
        else
            bad "log permissions drifted from 0600"
        fi
    fi
fi

# --- 4-6. the rest of §7's order --------------------------------------------------------------
#
# These three are SERVICES: this script CHECKS them and tells you how to start one that is down.
# It does not start them itself, because a long-running process started by a setup script has no
# terminal to print to and no obvious way to stop — and the SOC loop in particular should be
# somewhere you can watch it and press Ctrl-C.
step "model gateway (127.0.0.1:8002)"
health="$(curl -fsS -m 5 http://127.0.0.1:8002/health 2>/dev/null || true)"
if [[ -n "$health" ]]; then
    # Pulled out with sed rather than a Python one-liner: this script must work before the venv
    # is usable, and the numbers are the only part worth reading here.
    depth="$(printf '%s' "$health" | sed -n 's/.*"queue_depth": *\([0-9]*\).*/\1/p')"
    served="$(printf '%s' "$health" | sed -n 's/.*"served": *\([0-9]*\).*/\1/p')"
    ok "the gateway is up (queue ${depth:-?}, served ${served:-?})"
else
    warn "not running. §15 wants ONE process owning the priority queue; without it every caller"
    printf '            builds its own and the queue orders nothing. Start it with:\n'
    printf '              security-agent gateway\n'
fi

step "SOC loop"
if pgrep -f "security_agent.* loop" >/dev/null 2>&1; then
    ok "a SOC loop is running"
else
    warn "not running. §3: \"the SOC runs continuously\". Without it nothing ingests, detects or"
    printf '            triages on its own, §17'"'"'s 09:00 brief cannot fire and §16'"'"'s 24h reminders\n'
    printf '            never reach anyone. Start it with:\n'
    printf '              security-agent loop\n'
fi

step "dashboard (127.0.0.1:8010)"
if curl -fsS -m 5 -o /dev/null http://127.0.0.1:8010/login 2>/dev/null; then
    ok "the dashboard is serving on 127.0.0.1:8010"
else
    warn "not running. Start it with:"
    printf '              SECURITY_AGENT_UI_PASSWORD=<sha256 of your password> security-agent dashboard\n'
fi

printf '\n'
if [[ "$failures" -eq 0 ]]; then
    echo "start: every checked step is OK. Any service reported as not running is named above"
    echo "       with the command that starts it — this script starts no long-running process."
    exit 0
fi
echo "start: $failures step(s) FAILED (see above)." >&2
exit 1
