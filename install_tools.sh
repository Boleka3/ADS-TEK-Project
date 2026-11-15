#!/usr/bin/env bash
#
# install_tools.sh — one-shot installer for every external tool the agent drives.
#
# Installs: the Go-based scanners (subfinder, naabu, katana, nuclei, ffuf,
# gobuster, dalfox, hakrawler, assetfinder, amass), the apt/brew scanners
# (nmap, nikto), the Python tools (sqlmap, arjun, ghauri), and the two vendored
# tools (XSStrike, Commix) cloned into this project folder.
#
# It does NOT install the three services (Ollama, OWASP ZAP, Docker/Juice Shop) —
# those are one-liners printed at the end, because they are large and you may
# already have them. See README.md.
#
# Usage:   ./install_tools.sh
# Re-runnable: skips what is already present.
#
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

say()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
# 1. Detect the platform's package manager.
# ---------------------------------------------------------------------------
if have brew; then
  PKG="brew"
elif have apt-get; then
  PKG="apt"
  SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
else
  echo "Need Homebrew (macOS/Linux) or apt (Debian/Ubuntu). Install one and re-run." >&2
  exit 1
fi
say "Package manager: $PKG"

# ---------------------------------------------------------------------------
# 2. System packages: Go toolchain, git, nmap, nikto, libpcap (naabu needs it).
# ---------------------------------------------------------------------------
say "Installing system packages (go, git, nmap, nikto, libpcap)…"
if [ "$PKG" = "brew" ]; then
  brew install go git nmap nikto libpcap || true
else
  $SUDO apt-get update
  $SUDO apt-get install -y golang-go git nmap nikto libpcap-dev ca-certificates
fi

# ---------------------------------------------------------------------------
# 3. Go-based scanners — one `go install` line each. Lands in $(go env GOBIN)
#    or $(go env GOPATH)/bin; make sure that is on your PATH (printed below).
# ---------------------------------------------------------------------------
say "Installing Go-based scanners (this downloads + compiles; give it a few minutes)…"
GOBIN_DIR="$(go env GOBIN)"; [ -z "$GOBIN_DIR" ] && GOBIN_DIR="$(go env GOPATH)/bin"
export GOFLAGS=-buildvcs=false
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/OJ/gobuster/v3@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/owasp-amass/amass/v4/...@master

# ---------------------------------------------------------------------------
# 4. Python-based tools. pipx keeps them isolated; falls back to pip --user.
# ---------------------------------------------------------------------------
say "Installing Python-based tools (sqlmap, arjun, ghauri)…"
if have pipx; then
  pipx install sqlmap || true; pipx install arjun || true; pipx install ghauri || true
else
  python3 -m pip install --user sqlmap arjun ghauri
fi

# ---------------------------------------------------------------------------
# 5. Vendored tools the agent runs by path (gitignored, so fetch them here).
# ---------------------------------------------------------------------------
say "Fetching vendored tools (XSStrike, Commix) into the project folder…"
[ -d "$HERE/XSStrike" ] || git clone --depth 1 https://github.com/s0md3v/XSStrike.git "$HERE/XSStrike"
python3 -m pip install -r "$HERE/XSStrike/requirements.txt" || true
[ -d "$HERE/Commix" ] || git clone --depth 1 https://github.com/commixproject/commix.git "$HERE/Commix"

# ---------------------------------------------------------------------------
# 6. Done — PATH reminder and the three services you still need.
# ---------------------------------------------------------------------------
say "Tools installed."
cat <<EOF

Make sure the Go bin directory is on your PATH (add to ~/.zshrc or ~/.bashrc):
    export PATH="\$PATH:$GOBIN_DIR:\$HOME/.local/bin"

Still needed — the three services (see README.md):
  • Ollama + model:   brew install ollama   (or https://ollama.com)  then:  ollama pull qwen3:8b
  • OWASP ZAP:        brew install --cask zap   (or https://www.zaproxy.org/download/)
  • Juice Shop target: docker run --rm -p 3000:3000 bkimminich/juice-shop

Verify everything the agent can see:   curl localhost:8000/health   (after starting the API)
EOF
