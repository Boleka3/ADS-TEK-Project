"""The ``coraza_audit`` adapter (BUILD-SPEC §10, §11, I4).

Coraza writes one JSON object per transaction with audit parts ``ABCFHKZ``. The two things only
this log can give us:

- **part C, the request body**, which is where a POST login payload lives. Sigma URL rules never
  see it, so this is the only route to the Juice Shop login attack in §25 scenario 1.
- **part K, the matched rules**, which §11 uses as a **second L1 alert source** alongside Sigma.

.. warning::
   **§26, unverified.** The field paths below follow the documented Coraza/ModSecurity v3 JSON
   audit shape (``transaction.messages[].details.ruleId`` for rule ids). They have **not** been
   confirmed against a real entry from the pinned image, because that needs the image pulled.
   The paths are class attributes so confirming or correcting them is a one-line change, and a
   shape that does not match is **rejected and counted**, never guessed at.
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from security_agent.capabilities.soc.adapters import (
    Adapter,
    LineFormatError,
    clean,
    decode_text,
    register,
)


def _get_ci(mapping: Mapping[str, Any] | None, key: str) -> Any:
    """HTTP header names are case-insensitive, and Coraza preserves the client's casing."""
    if not isinstance(mapping, Mapping):
        return None
    lowered = key.lower()
    for name, value in mapping.items():
        if str(name).lower() == lowered:
            return value
    return None


@register
class CorazaAuditAdapter(Adapter):
    type = "coraza_audit"
    dataset = "coraza.audit"

    #: §26: confirm these against a real audit entry from the pinned image.
    TRANSACTION_KEY = "transaction"
    MESSAGES_KEY = "messages"
    RULE_ID_KEYS = ("ruleId", "rule_id", "id")

    #: §26, the join key. nginx owns ``$request_id``; ``staging/nginx/soc-logging.conf`` both logs
    #: it and returns it as this header, so the audit entry should carry the SAME value in its
    #: response headers (audit part F). Preferred over Coraza's own ``transaction.id``, which
    #: nginx cannot log. Which of the two actually appears must be confirmed on a real entry; if
    #: neither does, §26's fallback join on (time, client IP, method, URI) applies, with a
    #: recorded join confidence.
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

        timestamp = clean(transaction.get("timestamp"))
        if timestamp is None:
            raise LineFormatError("missing 'timestamp'")

        request = transaction.get("request") or {}
        response = transaction.get("response") or {}
        if not isinstance(request, Mapping):
            raise LineFormatError("'request' is not an object")

        headers = request.get("headers") or {}
        uri = clean(request.get("uri")) or ""
        path, _, query = str(uri).partition("?")

        body = clean(request.get("body"))
        status = clean(response.get("http_code") if isinstance(response, Mapping) else None)

        return {
            "@timestamp": str(timestamp),
            "event.original_time": str(timestamp),
            "http.request.id": self._request_id(transaction, request, response),
            "source.ip": clean(transaction.get("client_ip")),
            "destination.domain": clean(_get_ci(headers, "host")),
            "http.request.method": clean(request.get("method")),
            "url.path": clean(path),
            "url.query": clean(query),
            "http.response.status_code": int(status) if status is not None else None,
            "user_agent.original": clean(_get_ci(headers, "user-agent")),
            # Masked separately, because it is stored as its own field (B9).
            "http.request.body": self.mask(body),
            "crs.matched_rules": self._rule_ids(transaction),
            "event.decoded": self._decoded(path, query, body),
        }

    # -- the join key (§26) ----------------------------------------------------------------------

    def _request_id(
        self,
        transaction: Mapping[str, Any],
        request: Mapping[str, Any],
        response: Any,
    ) -> str | None:
        """nginx's ``$request_id`` if it reached the audit entry, else Coraza's transaction id.

        Order matters: only the first is a value nginx also writes to the access log, so only it
        joins the two logs. Returning Coraza's own id instead would look like a successful join
        while producing none.
        """
        for container in (
            response if isinstance(response, Mapping) else None,
            request,
        ):
            if container is None:
                continue
            value = _get_ci(container.get("headers"), self.REQUEST_ID_HEADER)
            if value not in (None, "", "-"):
                return str(value)
        return clean(transaction.get("id"))

    # -- part K: the matched CRS rules ----------------------------------------------------------

    def _rule_ids(self, transaction: Mapping[str, Any]) -> list[str]:
        """Rule ids in document order, de-duplicated. Absent is an empty list, never a guess."""
        messages = transaction.get(self.MESSAGES_KEY) or []
        if not isinstance(messages, (list, tuple)):
            return []

        ids: list[str] = []
        for message in messages:
            if not isinstance(message, Mapping):
                continue
            details = message.get("details")
            source = details if isinstance(details, Mapping) else message
            for key in self.RULE_ID_KEYS:
                value = source.get(key)
                if value not in (None, ""):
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
