"""The ``json_lines`` adapter: one JSON object per line, key names from config.

**This is the adapter §10 deferred.** §10 says *"The JSON app-log adapter waits for a client that
has such logs (Juice Shop has no structured auth log)"*, and sets the standard it has to meet:
*"a client's WAF later = a new adapter, not a rewrite"*. For any producer that writes one JSON
object per line, a new vendor is a **config block, not a new Python file** -- a CDN or load
balancer's access log, a commercial WAF's JSON output, an application's own request log. They
disagree only about what the keys are called, which is what ``field_map`` is for.

Masking (B9), hash-before-mask, decoding and schema validation come from :class:`Adapter`; the
field mapping, the required timestamp and the prepare step come from :class:`MappedAdapter`. This
file is only "how do I get a flat dict out of one line".
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from security_agent.capabilities.soc.adapters import LineFormatError, register
from security_agent.capabilities.soc.adapters.mapped import MappedAdapter

#: Key names seen often enough to be worth trying when config does not say. A convenience for a
#: first look at an unknown log, NOT a claim to understand any vendor's format: a real deployment
#: pins `field_map` so a vendor renaming a key shows up as rejections rather than an empty column.
DEFAULT_FIELD_MAP: dict[str, str] = {
    # timestamp
    "time": "@timestamp",
    "timestamp": "@timestamp",
    "@timestamp": "@timestamp",
    "time_iso8601": "@timestamp",
    "EdgeStartTimestamp": "@timestamp",
    # request id
    "request_id": "http.request.id",
    "RayID": "http.request.id",
    "trace_id": "http.request.id",
    # client
    "remote_addr": "source.ip",
    "client_ip": "source.ip",
    "ClientIP": "source.ip",
    "c_ip": "source.ip",
    "src_ip": "source.ip",
    # host
    "host": "destination.domain",
    "ClientRequestHost": "destination.domain",
    "domain": "destination.domain",
    # request
    "method": "http.request.method",
    "request_method": "http.request.method",
    "ClientRequestMethod": "http.request.method",
    "uri": "url.path",
    "path": "url.path",
    "url": "url.path",
    "request_uri": "url.path",
    "ClientRequestURI": "url.path",
    "query": "url.query",
    "query_string": "url.query",
    "args": "url.query",
    # response
    "status": "http.response.status_code",
    "status_code": "http.response.status_code",
    "EdgeResponseStatus": "http.response.status_code",
    # agent and body
    "user_agent": "user_agent.original",
    "http_user_agent": "user_agent.original",
    "ClientRequestUserAgent": "user_agent.original",
    "body": "http.request.body",
    "request_body": "http.request.body",
}


@register
class JsonLinesAdapter(MappedAdapter):
    type = "json_lines"
    dataset = "json.access"
    defaults = DEFAULT_FIELD_MAP

    def read_line(self, line: str) -> Mapping[str, Any]:
        text = line.strip()
        if not text:
            raise LineFormatError("empty line")
        if not text.startswith("{"):
            raise LineFormatError("not a JSON object line")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LineFormatError(f"not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise LineFormatError("a JSON log line must be an object")
        return data

    def lookup(self, data: Mapping[str, Any], key: str) -> Any:
        """Dots walk into nested objects: AWS, Cloudflare and most app frameworks nest the request
        under its own object, so ``request.uri`` has to be addressable from config."""
        if key in data:
            return data[key]
        current: Any = data
        for part in key.split("."):
            if not isinstance(current, Mapping) or part not in current:
                return None
            current = current[part]
        return current
