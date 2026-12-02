#!/usr/bin/env python3
"""The recording proxy: labels attack requests without touching the pentest code (§24 P3, B8).

§24 P3 asked for a decision between a recording proxy and a stripped step header, and the decision
(recorded in `soc/hunting/purple_scoring.py`) is the proxy. This is it.

    ./staging/recording_proxy.py                 # listen on 127.0.0.1:8099 -> WAF on 8088
    ./staging/recording_proxy.py --port 8099 --answers answers/steps.jsonl

Then point the attacker at the proxy instead of the WAF:

    python agent.py --target http://127.0.0.1:8099 ...

What it does, and why each part is the way it is
------------------------------------------------
**It forwards, and it records the RESPONSE's `X-Request-ID`.** That header is nginx's own request
id, which is also what the access log and the Coraza audit entry carry (verified: 18/18 join). So
the proxy learns the exact id the SOC will see, without adding anything to the request. Nothing the
proxy does reaches the SOC's logs — the label lives only in the answer file, which the SOC never
reads (§8).

**It labels requests, not semantic "steps".** A "step" in a pentest tool is a higher-level thing
the tool knows and the network does not. §22 scores *"attack steps detected (by request ID)"*, so
what has to be labelled is each request, and the sequence number plus the tool's own User-Agent is
what the proxy can honestly observe. Guessing at semantic step boundaries would be inventing data.

**It never modifies a request or a response.** Not the headers, not the body, not the method. A
proxy that rewrote anything would change what the WAF sees and therefore what the SOC is being
measured on, which would make the measurement about the proxy.

**Scope.** It refuses any upstream but the staging WAF on loopback. A recording proxy pointed at a
real site would be a traffic interceptor, and that is not what this is for.

No new dependency: `http.server` and `urllib` from the standard library.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

#: The only upstream this proxy will forward to (CLAUDE.md scope, §8).
ALLOWED_UPSTREAM_HOSTS = frozenset({"127.0.0.1", "localhost"})
DEFAULT_UPSTREAM = "http://127.0.0.1:8088"
DEFAULT_PORT = 8099

#: Headers the proxy must not copy upstream: they describe the proxy hop, not the request.
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)

_lock = threading.Lock()
_counter = {"n": 0}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _tool_from(user_agent: str) -> str:
    """Which tool sent this, from its own User-Agent. Observed, never inferred from the payload."""
    lowered = (user_agent or "").lower()
    for name in (
        "sqlmap", "commix", "xsstrike", "nikto", "nmap", "zap", "ghauri", "arjun",
        "gobuster", "ffuf", "nuclei", "curl", "python-requests", "locust",
    ):
        if name in lowered:
            return name
    return "unknown"


class RecordingHandler(BaseHTTPRequestHandler):
    # Set by `serve`.
    upstream = DEFAULT_UPSTREAM
    answers_path: Path = Path("answers/steps.jsonl")
    verbose = True

    protocol_version = "HTTP/1.1"
    server_version = "adstek-recording-proxy"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - BaseHTTPRequestHandler's name
        """Silence the default stderr logging; the proxy prints its own line per request."""

    # -- every method goes through one path ----------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._forward("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._forward("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._forward("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._forward("DELETE")

    def do_HEAD(self) -> None:  # noqa: N802
        self._forward("HEAD")

    def do_PATCH(self) -> None:  # noqa: N802
        self._forward("PATCH")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._forward("OPTIONS")

    def _forward(self, method: str) -> None:
        with _lock:
            _counter["n"] += 1
            step = _counter["n"]

        body = b""
        length = self.headers.get("Content-Length")
        if length:
            try:
                body = self.rfile.read(int(length))
            except (ValueError, OSError):
                body = b""

        # Copied verbatim except the hop-by-hop ones. A proxy that rewrote a header would change
        # what the WAF sees, and the measurement would become about the proxy.
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in _HOP_BY_HOP
        }

        target = f"{self.upstream}{self.path}"
        request = urllib.request.Request(target, data=body or None, headers=headers, method=method)

        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                status = response.status
                response_headers = list(response.headers.items())
                payload = response.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            response_headers = list(exc.headers.items())
            payload = exc.read()
        except (urllib.error.URLError, OSError) as exc:
            # The upstream failed. The step is recorded WITHOUT an id, because it has none -- and
            # the scorer treats an unlabelled step as excluded, not as a miss.
            self._record(step, method, None, note=f"upstream error: {exc}")
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        duration_ms = int((time.monotonic() - started) * 1000)

        request_id = next(
            (v for k, v in response_headers if k.lower() == "x-request-id"), None
        )
        self._record(step, method, request_id, status=status, duration_ms=duration_ms)

        self.send_response(status)
        for name, value in response_headers:
            if name.lower() in _HOP_BY_HOP:
                continue
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(payload)

    # -- the answer file -----------------------------------------------------------------------

    def _record(
        self,
        step: int,
        method: str,
        request_id: str | None,
        *,
        status: int | None = None,
        duration_ms: int | None = None,
        note: str | None = None,
    ) -> None:
        split = urlsplit(self.path)
        entry = {
            "step": step,
            "tool": _tool_from(self.headers.get("User-Agent", "")),
            "technique": "unknown",
            "method": method,
            "path": split.path or "/",
            "query": split.query or None,
            "at": _utc_now(),
            "request_id": request_id,
            "status": status,
            "duration_ms": duration_ms,
            "scorable": bool(request_id),
        }
        if note:
            entry["note"] = note

        line = json.dumps(entry)
        with _lock:
            self.answers_path.parent.mkdir(parents=True, exist_ok=True)
            with self.answers_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            try:
                self.answers_path.chmod(0o600)
            except OSError:
                pass

        if self.verbose:
            mark = "ok" if request_id else "NO ID"
            print(
                f"  {step:>4} {entry['tool']:<14} {method:<6} {entry['path'][:40]:<42} "
                f"{status if status is not None else '---':>4}  {mark} "
                f"{(request_id or '')[:12]}",
                flush=True,
            )


def _check_upstream(upstream: str) -> None:
    host = urlsplit(upstream).hostname or ""
    if host not in ALLOWED_UPSTREAM_HOSTS:
        raise SystemExit(
            f"refusing to proxy to {upstream!r}: the upstream must be the local staging WAF "
            f"({', '.join(sorted(ALLOWED_UPSTREAM_HOSTS))}). A recording proxy pointed at a real "
            "site is a traffic interceptor, which is not what this is for."
        )


def serve(
    *,
    port: int = DEFAULT_PORT,
    upstream: str = DEFAULT_UPSTREAM,
    answers: Path | None = None,
    verbose: bool = True,
) -> ThreadingHTTPServer:
    """Start the proxy. Returns the server so a caller (or a test) can shut it down."""
    _check_upstream(upstream)

    handler = type(
        "BoundRecordingHandler",
        (RecordingHandler,),
        {
            "upstream": upstream.rstrip("/"),
            "answers_path": answers or Path(__file__).resolve().parent / "answers" / "steps.jsonl",
            "verbose": verbose,
        },
    )
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--upstream", default=DEFAULT_UPSTREAM)
    parser.add_argument(
        "--answers",
        type=Path,
        default=Path(__file__).resolve().parent / "answers" / "steps.jsonl",
    )
    parser.add_argument("--fresh", action="store_true", help="truncate the answer file first")
    args = parser.parse_args()

    if args.fresh and args.answers.is_file():
        args.answers.write_text("", encoding="utf-8")

    # Is the WAF actually there? Starting a proxy to nothing wastes a whole attack run.
    try:
        with urllib.request.urlopen(f"{args.upstream.rstrip('/')}/", timeout=5):
            pass
    except Exception as exc:  # noqa: BLE001
        print(f"the upstream {args.upstream} is not serving ({exc}).", file=sys.stderr)
        print("start the lab with ./scripts/start.sh", file=sys.stderr)
        return 1

    server = serve(port=args.port, upstream=args.upstream, answers=args.answers)
    print(f"recording proxy on http://127.0.0.1:{args.port} -> {args.upstream}")
    print(f"labels -> {args.answers}  (the SOC never reads this file, §8)")
    print("point the attacker at the proxy, then score with scripts/measure_purple.py")
    print()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.shutdown()
        server.server_close()
    total = sum(1 for _ in args.answers.open(encoding="utf-8")) if args.answers.is_file() else 0
    print(f"{total} labelled request(s) in {args.answers}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
