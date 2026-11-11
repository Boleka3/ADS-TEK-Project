# syntax=docker/dockerfile:1

# =============================================================================
# ADS-TEK Pentest Agent — application image (FastAPI + bundled pentest binaries)
#
# This image bundles the agent, the FastAPI layer, and the ~13 scanning tools.
# It does NOT bundle Ollama (the LLM) or OWASP ZAP — those are external services,
# reached via OLLAMA_HOST and PENTEST_ZAP_API. The scan target is supplied per
# request. See README.md for how to wire them up.
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 1: build the Go-based ProjectDiscovery / tomnomnom / hahwul tools.
# -----------------------------------------------------------------------------
FROM golang:1.23-bookworm AS gotools

# naabu links against libpcap at build time.
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

ENV GOFLAGS=-buildvcs=false
ENV GOBIN=/out
RUN mkdir -p /out

# NOTE: pinned to @latest for a reproducible-enough build that will not break on
# a stale tag. For a locked build, replace each @latest with a specific version
# (e.g. subfinder/v2/cmd/subfinder@v2.6.6) and rebuild.
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
 && go install github.com/projectdiscovery/katana/cmd/katana@latest \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install github.com/ffuf/ffuf/v2@latest \
 && go install github.com/OJ/gobuster/v3@latest \
 && go install github.com/hahwul/dalfox/v2@latest \
 && go install github.com/hakluke/hakrawler@latest \
 && go install github.com/tomnomnom/assetfinder@latest

# amass is large; keep it in its own layer so it can be dropped if unneeded
# (recon tools are disabled for loopback targets anyway).
RUN go install github.com/owasp-amass/amass/v4/...@master

# -----------------------------------------------------------------------------
# Stage 2: Python runtime with the app, apt-provided scanners, and Python tools.
# -----------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PENTEST_AGENT_OUTPUT_DIR=/data/output \
    PENTEST_AGENT_MEMORY_DIR=/data/agent_memory \
    PENTEST_ZAP_API=http://host.docker.internal:8080 \
    OLLAMA_HOST=http://host.docker.internal:11434 \
    PENTEST_AGENT_MODEL=qwen3:8b

# Runtime deps: nmap + nikto (apt scanners), libpcap for naabu, git for the
# vendored tools, ca-certificates for TLS to the services.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        nikto \
        git \
        libpcap0.8 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Go tool binaries from stage 1.
COPY --from=gotools /out/ /usr/local/bin/

WORKDIR /app

# Python runtime deps first (better layer caching), then the Python-based tools.
COPY requirements.txt ./
RUN pip install -r requirements.txt \
 && pip install sqlmap arjun ghauri

# Vendored tools the code invokes by path: PROJECT_DIR/XSStrike/xsstrike.py and
# PROJECT_DIR/Commix/commix.py (PROJECT_DIR == /app). Pin with --branch/commit
# for a locked build.
RUN git clone --depth 1 https://github.com/s0md3v/XSStrike.git /app/XSStrike \
 && pip install -r /app/XSStrike/requirements.txt \
 && git clone --depth 1 https://github.com/commixproject/commix.git /app/Commix

# Application source.
COPY . /app

# Persistent volumes: scan outputs/jobs and the ChromaDB memory.
RUN mkdir -p /data/output /data/agent_memory
VOLUME ["/data/output", "/data/agent_memory"]

EXPOSE 8000

# nmap/naabu need raw sockets (CAP_NET_RAW); the container runs as root so those
# work out of the box. Do not expose this API to untrusted networks (no auth).
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
