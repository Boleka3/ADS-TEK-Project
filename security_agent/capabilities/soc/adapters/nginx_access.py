"""The ``nginx_access`` adapter (BUILD-SPEC §10, B1).

Two formats, both strict:

1. **Our staging format** — JSON, written by the ``log_format`` in ``staging/nginx/``. JSON because
   it is unambiguous to parse and because it carries the two fields §26 needs: the **host** and a
   per-request **id** shared with the Coraza audit entry.
2. **The classic combined format** — for a client whose nginx we do not configure. It has no
   request id, so the field stays ``None`` and the join falls back to §26's
   (time, client IP, method, URI) with a recorded confidence. It is never invented.

A line matching neither is rejected and counted.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Mapping

from security_agent.capabilities.soc.adapters import (
    Adapter,
    LineFormatError,
    clean,
    decode_text,
    register,
)

#: `remote_addr - remote_user [time_local] "request" status bytes "referer" "user_agent"`
_COMBINED_RE = re.compile(
    r"""\A
    (?P<remote_addr>\S+)\s+
    (?P<ident>\S+)\s+
    (?P<remote_user>\S+)\s+
    \[(?P<time_local>[^\]]+)\]\s+
    "(?P<request>(?:[^"\\]|\\.)*)"\s+
    (?P<status>\d{3})\s+
    (?P<bytes_sent>\d+|-)
    (?:\s+"(?P<referer>(?:[^"\\]|\\.)*)")?
    (?:\s+"(?P<user_agent>(?:[^"\\]|\\.)*)")?
    (?P<extra>.*)
    \Z""",
    re.VERBOSE,
)

_REQUEST_RE = re.compile(r"\A(?P<method>[A-Z]+)\s+(?P<target>\S+)(?:\s+(?P<protocol>HTTP/[\d.]+))?\Z")

#: `24/Nov/2026:12:02:31 +0000`
_TIME_LOCAL_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

#: Extra `key=value` pairs a custom combined log_format may append.
_EXTRA_RE = re.compile(r"(\w+)=(\S+)")


@register
class NginxAccessAdapter(Adapter):
    type = "nginx_access"
    dataset = "nginx.access"

    def parse_fields(self, line: str) -> Mapping[str, Any]:
        text = line.strip()
        if not text:
            raise LineFormatError("empty line")
        if text.startswith("{"):
            return self._parse_json(text)
        return self._parse_combined(text)

    # -- our staging JSON format ---------------------------------------------------------------

    def _parse_json(self, text: str) -> dict[str, Any]:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LineFormatError(f"not a JSON access line: {exc}") from exc
        if not isinstance(data, dict):
            raise LineFormatError("a JSON access line must be an object")

        original_time = clean(data.get("time"))
        if original_time is None:
            raise LineFormatError("missing 'time'")

        query = clean(data.get("query"))
        path = clean(data.get("uri"))
        status = clean(data.get("status"))

        return {
            "@timestamp": str(original_time),
            "event.original_time": str(original_time),
            "http.request.id": clean(data.get("request_id")),
            "source.ip": clean(data.get("remote_addr")),
            "destination.domain": clean(data.get("host")),
            "http.request.method": clean(data.get("method")),
            "url.path": path,
            "url.query": query,
            "http.response.status_code": int(status) if status is not None else None,
            "user_agent.original": clean(data.get("user_agent")),
            "event.decoded": self._decoded(path, query),
        }

    # -- the classic combined format -----------------------------------------------------------

    def _parse_combined(self, text: str) -> dict[str, Any]:
        match = _COMBINED_RE.match(text)
        if not match:
            raise LineFormatError("does not match the nginx combined format")

        time_local = match.group("time_local")
        try:
            parsed_time = datetime.strptime(time_local, _TIME_LOCAL_FORMAT)
        except ValueError as exc:
            raise LineFormatError(f"unparseable time_local {time_local!r}: {exc}") from exc

        request = match.group("request")
        request_match = _REQUEST_RE.match(request.strip())
        if not request_match:
            raise LineFormatError(f"unparseable request line {request!r}")

        target = request_match.group("target")
        path, _, query = target.partition("?")
        extra = dict(_EXTRA_RE.findall(match.group("extra") or ""))

        return {
            "@timestamp": parsed_time.isoformat(),
            "event.original_time": time_local,
            # A plain combined line has no request id. The §26 fallback join handles it; we never
            # invent one. A custom log_format may append `rid=` / `host=`.
            "http.request.id": clean(extra.get("rid") or extra.get("request_id")),
            "source.ip": clean(match.group("remote_addr")),
            "destination.domain": clean(extra.get("host")),
            "http.request.method": request_match.group("method"),
            "url.path": clean(path),
            "url.query": clean(query),
            "http.response.status_code": int(match.group("status")),
            "user_agent.original": clean(match.group("user_agent")),
            "event.decoded": self._decoded(path, query),
        }

    # -- the prepare step ----------------------------------------------------------------------

    @staticmethod
    def _decoded(path: str | None, query: str | None) -> str | None:
        """URL-decoded text for §11's rules, kept beside the raw values rather than replacing
        them: a rule may need either."""
        parts = [decode_text(path), decode_text(query)]
        joined = "\n".join(p for p in parts if p)
        if not joined or joined == "\n".join(p for p in [path, query] if p):
            return joined or None  # nothing was encoded; still searchable
        return joined
