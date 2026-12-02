"""The recording proxy (BUILD-SPEC §24 P3, B8).

Tested against a stub upstream rather than the staging WAF, so the suite stays model-free and
lab-free (I7). The one thing a stub cannot prove — that the recorded id is the same one the SOC
sees — was verified against the real lab: 28 of 28 requests labelled exactly, 0 without an id.
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "staging"))
import recording_proxy  # noqa: E402

pytestmark = pytest.mark.unit


class _Upstream(BaseHTTPRequestHandler):
    """A stub that behaves like the WAF: it returns an X-Request-ID on every response."""

    seen: list[tuple[str, str, bytes, dict]] = []
    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:  # noqa: A003
        pass

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        type(self).seen.append((method, self.path, body, dict(self.headers)))

        payload = b'{"ok": true}'
        self.send_response(200)
        self.send_header("X-Request-ID", f"stub-{len(type(self).seen):04d}")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")


@pytest.fixture()
def lab(tmp_path):
    _Upstream.seen = []
    recording_proxy._counter["n"] = 0

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    upstream_url = f"http://127.0.0.1:{upstream.server_address[1]}"

    answers = tmp_path / "steps.jsonl"
    proxy = recording_proxy.serve(
        port=0, upstream=upstream_url, answers=answers, verbose=False
    )
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"

    yield proxy_url, answers, upstream_url

    proxy.shutdown()
    proxy.server_close()
    upstream.shutdown()
    upstream.server_close()


def _rows(answers: Path) -> list[dict]:
    if not answers.is_file():
        return []
    return [json.loads(l) for l in answers.read_text(encoding="utf-8").splitlines() if l.strip()]


def _get(url: str, **headers) -> int:
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status


# --- scope: it refuses anything but the local staging WAF ---------------------------------------


@pytest.mark.parametrize(
    "upstream",
    ["https://confira.adstek.co", "http://example.com:8088", "http://10.0.0.5:8088"],
)
def test_a_non_local_upstream_is_refused(upstream: str) -> None:
    """A recording proxy pointed at a real site is a traffic interceptor, which is not what this
    is for (CLAUDE.md scope, §8)."""
    with pytest.raises(SystemExit, match="refusing to proxy"):
        recording_proxy.serve(port=0, upstream=upstream)


# --- it records the id the SOC will see ----------------------------------------------------------


def test_every_request_is_recorded_with_the_response_request_id(lab) -> None:
    proxy_url, answers, _upstream = lab
    for path in ("/", "/rest/products/search?q=x", "/admin"):
        assert _get(proxy_url + path) == 200

    rows = _rows(answers)
    assert len(rows) == 3
    assert [r["step"] for r in rows] == [1, 2, 3]
    assert all(r["request_id"].startswith("stub-") for r in rows)
    assert all(r["scorable"] for r in rows)


def test_the_recorded_path_and_query_are_separated(lab) -> None:
    proxy_url, answers, _upstream = lab
    _get(proxy_url + "/rest/products/search?q=1%20UNION%20SELECT")
    row = _rows(answers)[0]
    assert row["path"] == "/rest/products/search"
    assert "UNION" in row["query"]


def test_the_tool_is_read_from_its_own_user_agent(lab) -> None:
    """Observed, never inferred from the payload."""
    proxy_url, answers, _upstream = lab
    _get(proxy_url + "/", **{"User-Agent": "sqlmap/1.8#stable (https://sqlmap.org)"})
    _get(proxy_url + "/", **{"User-Agent": "Mozilla/5.00 (Nikto/2.5.0)"})
    _get(proxy_url + "/", **{"User-Agent": "something-nobody-has-heard-of/1"})
    assert [r["tool"] for r in _rows(answers)] == ["sqlmap", "nikto", "unknown"]


# --- it must not change what the WAF sees -------------------------------------------------------


def test_the_request_reaches_the_upstream_unmodified(lab) -> None:
    """A proxy that rewrote a header would change what the WAF sees, and the measurement would
    become about the proxy."""
    proxy_url, _answers, _upstream = lab
    # Percent-encoded, because Python's http.client refuses a raw space in a request line --
    # which is also how a real tool sends it.
    payload = "q=1%27%20UNION%20SELECT%20NULL--"
    _get(proxy_url + "/rest/products/search?" + payload,
         **{"User-Agent": "sqlmap/1.8", "X-Custom": "kept"})

    method, path, _body, headers = _Upstream.seen[0]
    assert method == "GET"
    assert payload in path, "the payload must arrive byte-for-byte"
    assert headers.get("User-Agent") == "sqlmap/1.8"
    assert headers.get("X-Custom") == "kept"


def test_the_proxy_adds_no_label_to_the_request(lab) -> None:
    """§8: the label must never enter a log the SOC ingests. It lives only in the answer file."""
    proxy_url, _answers, _upstream = lab
    _get(proxy_url + "/")
    _method, path, _body, headers = _Upstream.seen[0]

    forbidden = [h for h in headers if "step" in h.lower() or "pentest" in h.lower()]
    assert forbidden == [], f"the proxy added {forbidden} to the request"
    assert "step" not in path.lower()


def test_a_post_body_is_forwarded_intact(lab) -> None:
    proxy_url, _answers, _upstream = lab
    body = json.dumps({"email": "admin@juice-sh.op", "password": "hunter2' OR 1=1--"}).encode()
    request = urllib.request.Request(
        proxy_url + "/rest/user/login", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        assert response.status == 200

    method, _path, sent, _headers = _Upstream.seen[0]
    assert method == "POST"
    assert sent == body, "the body must reach the WAF byte-for-byte"


# --- failure is recorded, not hidden -------------------------------------------------------------


def test_an_unreachable_upstream_records_the_step_without_an_id(tmp_path) -> None:
    """The step has no id because it has none. The scorer excludes an unlabelled step rather than
    counting it as a miss."""
    recording_proxy._counter["n"] = 0
    answers = tmp_path / "steps.jsonl"
    # A port nothing is listening on, still on loopback so the scope check passes.
    proxy = recording_proxy.serve(
        port=0, upstream="http://127.0.0.1:1", answers=answers, verbose=False
    )
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{proxy.server_address[1]}/"
    try:
        try:
            urllib.request.urlopen(url, timeout=10)
        except urllib.error.HTTPError as exc:
            assert exc.code == 502
    finally:
        proxy.shutdown()
        proxy.server_close()

    rows = _rows(answers)
    assert len(rows) == 1
    assert rows[0]["request_id"] is None
    assert rows[0]["scorable"] is False
    assert "upstream error" in rows[0]["note"]


def test_the_answer_file_is_written_0600(lab) -> None:
    """It is the answer key. B9's reasoning applies to it even though it is not a log."""
    proxy_url, answers, _upstream = lab
    _get(proxy_url + "/")
    assert oct(answers.stat().st_mode)[-3:] == "600"


# --- the answer file feeds the scorer ------------------------------------------------------------


def test_the_recorded_file_loads_into_the_scorer(lab) -> None:
    proxy_url, answers, _upstream = lab
    _get(proxy_url + "/rest/products/search?q=x", **{"User-Agent": "sqlmap/1.8"})

    steps = recording_proxy  # keep the import used
    from security_agent.capabilities.soc.hunting.purple_scoring import load_steps

    loaded = load_steps(answers)
    assert len(loaded) == 1
    assert loaded[0].tool == "sqlmap"
    assert loaded[0].request_id is not None
    assert loaded[0].method == "GET"
    assert loaded[0].path == "/rest/products/search"
