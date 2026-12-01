#!/usr/bin/env bash
# Create the staging log files with the permissions B9 requires, BEFORE the WAF starts.
#
# BUILD-SPEC §9 (B9): "Source log files stay on disk with 0600 for 30 days, so integrity is
# provable."
#
# Why pre-create them rather than fix them afterwards: the WAF container runs as uid 101 with
# umask 0022, so every file IT creates is 0644 — verified on the pinned image. nginx opens an
# existing log file and appends to it without changing its mode, so a file created here at 0600
# stays 0600. Fixing the mode after the fact would leave a window where the file is world-readable,
# and the next rotation would undo it.
#
# The directories are 0700 as well, which is belt and braces: even if some future rotation creates
# a 0644 file, nothing outside this account can traverse into it.
#
# Docker Desktop on macOS maps bind-mounted files to the mounting user, so a 0600 host file is
# still writable by the container's uid 101. Verified by sending a request and watching both logs
# grow while the mode stayed 0600. On a Linux host with a real uid mapping this would need the
# container's user to own the files instead; that is a deployment difference, not a code one, and
# it is recorded here rather than assumed away.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

LOG_FILES=(
    "$here/logs/nginx/access.log"
    "$here/logs/coraza/audit.log"
    # The `blocking` profile's own files. Separate paths on purpose: the blocking run must never
    # append to the files the SOC ingests, or one dataset would hold two engines' output.
    "$here/logs/nginx-blocking/access.log"
    "$here/logs/coraza-blocking/audit.log"
)

for log in "${LOG_FILES[@]}"; do
    dir="$(dirname "$log")"
    mkdir -p "$dir"
    chmod 700 "$dir"
    [[ -e "$log" ]] || : > "$log"
    chmod 600 "$log"
done

# The answer file the SOC must never read (§8) is not a log, but it is no less sensitive.
mkdir -p "$here/answers"
chmod 700 "$here/answers"

if [[ "${1:-}" == "--verify" ]]; then
    bad=0
    for log in "${LOG_FILES[@]}"; do
        mode="$(stat -f '%Lp' "$log" 2>/dev/null || stat -c '%a' "$log")"
        if [[ "$mode" != "600" ]]; then
            echo "B9: $log is $mode, expected 600" >&2
            bad=1
        fi
    done
    exit "$bad"
fi
