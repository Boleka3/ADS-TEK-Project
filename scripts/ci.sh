#!/usr/bin/env bash
# The full local suite (BUILD-SPEC §24 P4, I7).
#
# §24 P4: "scripts/ci.sh runs the full local suite (injection set included); GitHub Actions runs
# only model-free tests (I7)."
#
# The split matters. The model-free tests are deterministic and belong anywhere. The model tests
# need a 8 GB local model, take minutes, and their results are not bit-for-bit repeatable, so
# running them in a hosted CI would either be impossible or would quietly become a flaky gate that
# people learn to re-run until it passes.
#
#   ./scripts/ci.sh                # everything, including the model
#   ./scripts/ci.sh --model-free   # only what GitHub Actions can run (I7)
#   ./scripts/ci.sh --quick        # model-free, and skip the staging lab checks
#
# Exit code is non-zero if ANY stage fails, and every stage runs regardless, so one failure does
# not hide the others.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

PYTHON="${PYTHON:-$repo_root/.venv/bin/python}"
model_free=false
quick=false

for arg in "$@"; do
    case "$arg" in
        --model-free) model_free=true ;;
        --quick) model_free=true; quick=true ;;
        -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

failures=0
declare -a failed_stages=()

stage() { printf '\n\033[1m==> %s\033[0m\n' "$1"; }
ok()    { printf '    PASS   %s\n' "$1"; }
bad()   { printf '    FAIL   %s\n' "$1"; failures=$((failures+1)); failed_stages+=("$1"); }
skip()  { printf '    SKIP   %s\n' "$1"; }

if [[ ! -x "$PYTHON" ]]; then
    echo "no interpreter at $PYTHON. Create the venv first (§7: Python 3.12 in .venv/)." >&2
    exit 1
fi

# --- 1. the interpreter is the right one ------------------------------------------------------
stage "environment"
version="$("$PYTHON" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
if [[ "$version" == 3.12.* ]]; then
    ok "python $version"
else
    bad "python $version (CLAUDE.md pins 3.12.x)"
fi

# The pentest capability's own venv must not be the one running this.
if "$PYTHON" -c 'import sys; sys.exit(0 if ".venv" in sys.prefix else 1)'; then
    ok "running from .venv, not the pentest venv"
else
    bad "not running from .venv — the pentest venv must be left alone (CLAUDE.md)"
fi

# --- 2. the unit suite, model-free ------------------------------------------------------------
stage "unit tests (model-free, I7)"
if "$PYTHON" -m pytest -m unit -q 2>&1 | tail -3; then
    ok "pytest -m unit"
else
    bad "pytest -m unit"
fi

# --- 3. the capability boundaries --------------------------------------------------------------
stage "capability boundaries"
if "$PYTHON" -m pytest security_agent/core/tests/unit/test_capability_boundaries.py -q >/dev/null 2>&1; then
    ok "the SOC does not reach into the pentest capability"
else
    bad "capability boundaries"
fi

# --- 4. no secret can reach the store (B9) -----------------------------------------------------
stage "B9: masking"
if [[ -f data/soc.db ]]; then
    if "$PYTHON" scripts/check_b9.py >/dev/null 2>&1; then
        ok "no planted secret anywhere in soc.db"
    else
        bad "B9 — run scripts/check_b9.py to see which"
    fi
else
    skip "no data/soc.db yet (run security-agent ingest first)"
fi

# --- 4b. every report tier still renders -------------------------------------------------------
# The language guard (`check_language`) refuses a report that claims safety from an absence, and
# tightening it can only ever flag MORE text. The unit suite builds small synthetic reports, so it
# would not notice a real one that used to render and no longer does. This renders the real ones.
stage "reports render"
if [[ -f data/soc.db ]]; then
    if "$PYTHON" scripts/check_reports_render.py >/dev/null 2>&1; then
        ok "every report tier renders for every case"
    else
        bad "a report was refused or failed — run scripts/check_reports_render.py to see which"
    fi
else
    skip "no data/soc.db yet (run security-agent ingest first)"
fi

# --- 5. the ledger still verifies --------------------------------------------------------------
stage "ledger"
if [[ -f data/soc.db ]]; then
    if "$repo_root/.venv/bin/security-agent" verify-ledger >/dev/null 2>&1; then
        ok "the hash chain is intact"
    else
        bad "verify-ledger"
    fi
else
    skip "no data/soc.db yet"
fi

# --- 6. the rules all compile and are all tested -----------------------------------------------
stage "rules"
rules_check="$("$PYTHON" - <<'PY' 2>&1
from pathlib import Path
from security_agent.capabilities.soc.detection.rule_tests import (
    run_rule_tests, untested_rules, rules_without_both_kinds,
)
rules, tests = Path("rules/sigma"), Path("rules/tests")
problems = []
problems += [f"untested rule: {r}" for r in untested_rules(rules, tests)]
problems += rules_without_both_kinds(tests)
results = run_rule_tests(rules, tests)
problems += [r.message for r in results if not r.passed]
print(f"{len(results)} rule-test cases")
for p in problems:
    print(f"PROBLEM {p}")
raise SystemExit(1 if problems else 0)
PY
)"
echo "$rules_check" | sed 's/^/    /'
if echo "$rules_check" | grep -q PROBLEM; then bad "rule tests"; else ok "every rule compiles and has both kinds of test"; fi

# --- 7. the staging lab ------------------------------------------------------------------------
# §23 level 3: "one capability against the local staging lab". These prove §24 P0 gate clauses
# that cannot be shown any other way -- one attack in both logs under one request id, a POST JSON
# body in the audit log, a planted password never stored unmasked.
stage "§23 level 3 (staging: the live lab)"
if "$PYTHON" -m pytest -m staging -q 2>&1 | tail -4 | sed 's/^/      /'; then
    ok "§23 level 3 green"
else
    bad "§23 level 3 (staging)"
fi

stage "staging lab"
if [[ "$quick" == true ]]; then
    skip "--quick"
elif ! command -v docker >/dev/null 2>&1; then
    skip "docker is not installed"
elif ! timeout 15 docker compose -f staging/compose.yaml config -q >/dev/null 2>&1; then
    bad "staging/compose.yaml does not resolve"
else
    ok "compose config resolves"
    if "$repo_root/staging/ensure-logs.sh" --verify >/dev/null 2>&1; then
        ok "log permissions are 0600 (B9)"
    else
        bad "log permissions are not 0600"
    fi
    if curl -fsS -m 5 -o /dev/null http://127.0.0.1:8088/ 2>/dev/null; then
        ok "the WAF is serving on 127.0.0.1:8088"
        if curl -s -m 3 -o /dev/null http://127.0.0.1:3000/ 2>/dev/null; then
            bad "port 3000 is reachable — Juice Shop must only be reachable via the WAF"
        else
            ok "port 3000 is not reachable from the host"
        fi
    else
        skip "the lab is not running (./scripts/start.sh)"
    fi
fi

# --- 8. the model tests: LOCAL ONLY (I7) -------------------------------------------------------
stage "model tests (local only — never in GitHub Actions, I7)"
if [[ "$model_free" == true ]]; then
    skip "--model-free: these need an 8 GB local model and are not bit-for-bit repeatable"
elif ! curl -fsS -m 5 -o /dev/null http://127.0.0.1:11434/api/version 2>/dev/null; then
    bad "Ollama is not answering, so the injection bar cannot be measured"
else
    ok "Ollama is up"
    # §23 level 2: "one capability alone with the real model". These collected ZERO tests until
    # `tests/component/` had any, so every one of the 941 was level 1.
    echo "    running §23 level 2 (component: the real model, no Docker)"
    if "$PYTHON" -m pytest -m component -q 2>&1 | tail -5 | sed 's/^/      /'; then
        ok "§23 level 2 green"
    else
        bad "§23 level 2 (component)"
    fi
    echo "    running the prompt-injection set (§22, I7) — this takes a while"
    if "$PYTHON" scripts/measure_injection.py 2>&1 | tail -20 | sed 's/^/      /'; then
        ok "0 verdict flips on the injection set"
    else
        bad "the injection bar — a verdict flipped, or the measurement failed"
    fi
fi

# --- the result --------------------------------------------------------------------------------
printf '\n'
if [[ "$failures" -eq 0 ]]; then
    echo "ci: green$([[ "$model_free" == true ]] && echo " (model-free subset)")"
    exit 0
fi
echo "ci: $failures stage(s) FAILED:" >&2
for stage_name in "${failed_stages[@]}"; do echo "  - $stage_name" >&2; done
exit 1
