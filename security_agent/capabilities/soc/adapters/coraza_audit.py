"""The ``coraza_audit`` adapter (BUILD-SPEC §10, §11, I4).

Coraza writes one JSON object per transaction with audit parts ``ABCFHKZ``. The two things only
this log can give us:

- **part C, the request body**, which is where a POST login payload lives. Sigma URL rules never
  see it, so this is the only route to the Juice Shop login attack in §25 scenario 1.
- **part K, the matched rules**, which §11 uses as a **second L1 alert source** alongside Sigma.

**§26, verified** against real entries from the pinned image
``ghcr.io/coreruleset/coraza-crs@sha256:5f67cad0…`` (see
``capabilities/soc/tests/fixtures/coraza_audit_real.jsonl``, produced by ``staging/probe.sh``).
The documented ModSecurity v3 shape this adapter was first written against was wrong in five
places; every path below is now what the image actually emits:

- ``messages`` is **top level**, not ``transaction.messages``.
- a rule id is ``messages[].data.id``, an **int**; there is no ``details`` key.
- the status is ``response.status``, not ``response.http_code``.
- ``transaction.timestamp`` is naive local text (``2026/12/01 23:29:12``); the usable clock is
  ``transaction.unix_timestamp``, in **nanoseconds**.
- every HTTP header value is a **list of strings**, not a string.

The join (§26) is the response header ``x-request-id``, which carries nginx's ``$request_id``.
Coraza's own ``transaction.id`` is **not usable**: 16 real entries carried only 9 distinct values,
so joining on it would merge unrelated requests into one case. There is deliberately no fallback.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Mapping

from security_agent.capabilities.soc.adapters import (
    Adapter,
    LineFormatError,
    clean,
    decode_text,
    register,
)


def _get_ci(mapping: Mapping[str, Any] | None, key: str) -> Any:
    """One header value, case-insensitively, with Coraza's list wrapper removed.

    Coraza writes every header value as a LIST: ``"user-agent":["curl/8.7.1"]``. Returning the
    list unchanged put the text ``['curl/8.7.1']`` into the event, which the schema rejected for
    ``user_agent.original`` and which would never have matched the access log's request id. Only
    the first value is taken: a repeated header is an anomaly, and the full list stays in the
    masked raw line for anyone who needs it.
    """
    if not isinstance(mapping, Mapping):
        return None
    lowered = key.lower()
    for name, value in mapping.items():
        if str(name).lower() == lowered:
            if isinstance(value, (list, tuple)):
                return value[0] if value else None
            return value
    return None


@register
class CorazaAuditAdapter(Adapter):
    type = "coraza_audit"
    dataset = "coraza.audit"

    #: §26, measured on real entries. ``messages`` sits beside ``transaction``, not inside it.
    TRANSACTION_KEY = "transaction"
    MESSAGES_KEY = "messages"
    #: ``data`` is where the rule's own fields are. ``details`` does not exist in this image; it is
    #: kept as a second candidate only so another Coraza build does not silently yield no rules.
    MESSAGE_DETAIL_KEYS = ("data", "details")
    RULE_ID_KEYS = ("id", "ruleId", "rule_id")

    #: §26, the join key, measured. nginx owns ``$request_id``; ``staging/nginx/detection/
    #: nginx.conf`` logs it and returns it as this header, and it arrives in the audit entry's
    #: RESPONSE headers (audit part F). On 16 real entries it was present and distinct 16/16, and
    #: joined 16/16 to the access log.
    REQUEST_ID_HEADER = "X-Request-ID"

    def parse_fields(self, line: str) -> Mapping[str, Any]:
        text = line.strip()
        if not text:
            raise LineFormatError("empty line")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LineFormatError(f"not a JSON audit entry: {exc}") from exc
        if not isinstance(data, dict):
            raise LineFormatError("an audit entry must be a JSON object")

        transaction = data.get(self.TRANSACTION_KEY, data)
        if not isinstance(transaction, dict):
            raise LineFormatError(
                f"{self.TRANSACTION_KEY!r} is not an object "
                "(see BUILD-SPEC §26: the audit shape is unconfirmed)"
            )

        original_time = clean(transaction.get("timestamp"))
        timestamp = self._timestamp(transaction)

        request = transaction.get("request") or {}
        response = transaction.get("response") or {}
        if not isinstance(request, Mapping):
            raise LineFormatError("'request' is not an object")

        headers = request.get("headers") or {}
        uri = clean(request.get("uri")) or ""
        path, _, query = str(uri).partition("?")

        body = clean(request.get("body"))
        # `response.status`, not `response.http_code`: the documented name is absent in this image,
        # so every status silently parsed as None.
        status = clean(response.get("status") if isinstance(response, Mapping) else None)

        return {
            "@timestamp": timestamp,
            "event.original_time": str(original_time) if original_time else timestamp,
            "http.request.id": self._request_id(response),
            "source.ip": clean(transaction.get("client_ip")),
            "destination.domain": self._host(_get_ci(headers, "host")),
            "http.request.method": clean(request.get("method")),
            "url.path": clean(path),
            "url.query": clean(query),
            "http.response.status_code": int(status) if status is not None else None,
            "user_agent.original": clean(_get_ci(headers, "user-agent")),
            # Masked separately, because it is stored as its own field (B9).
            "http.request.body": self.mask(body),
            "crs.matched_rules": self._rule_ids(data),
            "event.decoded": self._decoded(path, query, body),
        }

    # -- the clock (§26) -------------------------------------------------------------------------

    @staticmethod
    def _timestamp(transaction: Mapping[str, Any]) -> str:
        """UTC, microsecond-precise, from ``unix_timestamp`` (nanoseconds).

        ``transaction.timestamp`` is ``2026/12/01 23:29:12``: not ISO 8601, no zone, no fraction.
        Using it meant the schema rejected every real entry, and even repaired it could not order
        two requests in the same second. The store compares timestamps as TEXT, so the output
        always carries exactly six fractional digits (see ``events._iso_utc``).
        """
        nanos = transaction.get("unix_timestamp")
        if isinstance(nanos, bool) or not isinstance(nanos, int):
            raise LineFormatError(
                "missing integer 'unix_timestamp' (nanoseconds); "
                "'timestamp' alone is naive local text and cannot be used"
            )
        # divmod, not `nanos / 1e9`: a float loses roughly 0.2 us at today's magnitudes, and the
        # whole point of using this field is that it can order two requests in the same second.
        seconds, remainder = divmod(nanos, 1_000_000_000)
        moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
        return f"{moment.strftime('%Y-%m-%dT%H:%M:%S')}.{remainder // 1000:06d}Z"

    @staticmethod
    def _host(value: Any) -> str | None:
        """Drop the port. Coraza reports the Host header verbatim (``127.0.0.1:8088``) while
        nginx's ``$host`` logs ``127.0.0.1``; §12 correlates on this, so they must agree."""
        host = clean(value)
        if host is None:
            return None
        text = str(host)
        if text.startswith("["):  # a bracketed IPv6 literal, with or without a port
            closing = text.find("]")
            return text[: closing + 1] if closing != -1 else text
        return text.rsplit(":", 1)[0] if text.count(":") == 1 else text

    # -- the join key (§26) ----------------------------------------------------------------------

    def _request_id(self, response: Any) -> str | None:
        """nginx's ``$request_id``, taken ONLY from the response headers.

        There is no fallback, by measurement rather than by taste:

        - the **request** headers carry this name only if the client sent it, so it is
          attacker-chosen — the same mistake as trusting ``X-Real-IP`` for ``$remote_addr``;
        - ``transaction.id`` is **not unique** (16 real entries, 9 distinct values), so it would
          merge unrelated requests into one case.

        Absent means no join. ``None`` says so; a wrong id would not.
        """
        if not isinstance(response, Mapping):
            return None
        value = _get_ci(response.get("headers"), self.REQUEST_ID_HEADER)
        return None if value in (None, "", "-") else str(value)

    # -- part K: the matched CRS rules ----------------------------------------------------------

    def _rule_ids(self, entry: Mapping[str, Any]) -> list[str]:
        """Rule ids in document order, de-duplicated. Absent is an empty list, never a guess.

        Takes the WHOLE entry, not the transaction: ``messages`` is a sibling of ``transaction``,
        and reading it from inside the transaction returned nothing for every real entry — an XSS
        probe that matched five CRS rules recorded none of them.
        """
        messages = entry.get(self.MESSAGES_KEY) or []
        if not isinstance(messages, (list, tuple)):
            return []

        ids: list[str] = []
        for message in messages:
            if not isinstance(message, Mapping):
                continue
            source: Mapping[str, Any] = message
            for detail_key in self.MESSAGE_DETAIL_KEYS:
                candidate = message.get(detail_key)
                if isinstance(candidate, Mapping):
                    source = candidate
                    break
            for key in self.RULE_ID_KEYS:
                value = source.get(key)
                # Coraza writes the id as an int; everything downstream compares strings.
                if value not in (None, "") and not isinstance(value, bool):
                    rule_id = str(value)
                    if rule_id not in ids:
                        ids.append(rule_id)
                    break
        return ids

    # -- the prepare step (I4): decode the body, including JSON ---------------------------------

    def _decoded(self, path: str, query: str, body: str | None) -> str | None:
        """Decoded text for §11's rules: the URL, plus the body with JSON values pulled out.

        The body is **masked first**, so no secret can reach the decoded column either.
        """
        parts = [decode_text(path), decode_text(query)]

        masked_body = self.mask(body)
        if masked_body:
            parts.append(decode_text(masked_body))
            parts.extend(self._json_values(masked_body))

        joined = "\n".join(p for p in parts if p)
        return joined or None

    @staticmethod
    def _json_values(body: str) -> list[str]:
        """Flatten a JSON body's values, so a rule can match a payload inside a nested field."""
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return []

        found: list[str] = []

        def walk(node: Any) -> None:
            if isinstance(node, Mapping):
                for key, value in node.items():
                    found.append(str(key))
                    walk(value)
            elif isinstance(node, (list, tuple)):
                for value in node:
                    walk(value)
            elif node is not None:
                found.append(str(node))

        walk(parsed)
        return found
