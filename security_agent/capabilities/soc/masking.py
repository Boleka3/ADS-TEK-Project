"""Masking for ingested log lines (BUILD-SPEC §9, blocker B9).

The order is the point: compute ``sha256`` of the **original** line first, then mask, then store
**only** the masked line. The source log files stay on disk at ``0600`` for 30 days, so the hash
makes integrity provable even though the stored text is redacted.

What goes: passwords, tokens, keys, session cookies, card numbers.
What stays: everything that is evidence — IPs, endpoints, parameters, status codes, user agents,
usernames and e-mail addresses (honeytoken accounts are detected by name), and **attack payloads**.
A masker that ate the payload would destroy the case.

The sensitive-field list is data, not code: a client whose logs carry another secret field is a
config change (``extra_sensitive_fields``), not a rewrite.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable, Pattern
from urllib.parse import unquote_plus

PLACEHOLDER = "***"

#: Field names whose VALUE is a secret. Compared normalized: lowercased, with ``-``, ``_`` and
#: spaces removed, so ``current-password``, ``new_password`` and ``Password`` all match.
DEFAULT_SENSITIVE_FIELDS: tuple[str, ...] = (
    "password", "passwd", "pass", "currentpassword", "newpassword", "oldpassword",
    "passwordconfirm", "confirmpassword",
    "token", "accesstoken", "refreshtoken", "idtoken", "bearer", "jwt",
    "secret", "clientsecret", "apikey", "apisecret", "appkey",
    "authorization", "auth", "credentials",
    "session", "sessionid", "sessionkey", "cookie", "csrf", "csrftoken", "xsrftoken",
    "privatekey", "secretkey", "signature",
    "creditcard", "cardnumber", "cardno", "cvv", "cvc", "pin", "otp", "mfa", "totp",
)

#: Auth schemes worth keeping: which scheme was offered is evidence.
_AUTH_SCHEMES = "Bearer|Basic|Digest|Token|Negotiate|NTLM|AWS4-HMAC-SHA256"

#: Set-Cookie attributes are not the secret; only the first name=value pair is.
_COOKIE_ATTRS = frozenset(
    {"expires", "maxage", "domain", "path", "secure", "httponly", "samesite", "priority",
     "partitioned", "version", "comment"}
)

_QUOTED_FIELD_RE = re.compile(
    r"""(?P<q>["'])(?P<key>[A-Za-z0-9_\-. ]{1,64})(?P=q)\s*:\s*"""
    r"""(?P<val>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,\}\]\s]+)""",
)
#: A JSON document carried **inside** a JSON string, as Coraza's audit entry carries the request
#: body: there the delimiter is ``\"``, not ``"``, so the pattern above does not see the field at
#: all. Without this a password in a POST body would be stored unmasked.
_ESCAPED_FIELD_RE = re.compile(
    r"""\\"(?P<key>[A-Za-z0-9_\-. ]{1,64})\\"\s*:\s*"""
    r"""(?P<val>\\"(?:\\\\.|(?!\\").)*\\"|[^,\}\]\s\\]+)""",
)
_SET_COOKIE_RE = re.compile(r"(?i)\bSet-Cookie\s*:\s*(?P<body>[^\r\n\"]*)")
_COOKIE_RE = re.compile(r"(?i)(?<!Set-)\bCookie\s*:\s*(?P<body>[^\r\n\"]*)")
_AUTH_HEADER_RE = re.compile(
    rf"""(?i)(?<!["'])\bAuthorization\s*:\s*"""
    rf"""(?P<scheme>(?:{_AUTH_SCHEMES})\s+)?(?P<val>[^\s,;"']+)""",
)
_QUERY_PARAM_RE = re.compile(r"(?P<key>[A-Za-z0-9_\-.\[\]%]{1,64})=(?P<val>[^&\s\"';]*)")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_CARD_RE = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")
_COOKIE_PAIR_RE = re.compile(r"(?P<key>[^=;,\s]+)=(?P<val>[^;]*)")


def _normalize(field: str) -> str:
    return re.sub(r"[-_\s.]", "", field).lower()


def _luhn_ok(digits: str) -> bool:
    total, double = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


@dataclass(frozen=True)
class MaskResult:
    """``sha256`` is of the ORIGINAL line; ``masked`` is the only text that may be stored."""

    sha256: str
    masked: str
    masked_any: bool


class Masker:
    def __init__(
        self,
        *,
        extra_sensitive_fields: Iterable[str] | None = None,
        placeholder: str = PLACEHOLDER,
    ) -> None:
        fields = list(DEFAULT_SENSITIVE_FIELDS) + list(extra_sensitive_fields or ())
        self._sensitive = frozenset(_normalize(f) for f in fields)
        self._placeholder = placeholder

    def is_sensitive(self, field: str) -> bool:
        return _normalize(field) in self._sensitive

    # -- individual rules ---------------------------------------------------------------------

    def _mask_quoted_fields(self, line: str) -> str:
        def repl(m: re.Match[str]) -> str:
            if not self.is_sensitive(m.group("key")):
                return m.group(0)
            value, quote = m.group("val"), m.group("q")
            # Keep the original quoting style; an unquoted value is replaced bare.
            if value[:1] in ("\"", "'"):
                replacement = f"{value[0]}{self._placeholder}{value[0]}"
            else:
                replacement = self._placeholder
            return m.group(0)[: m.start("val") - m.start(0)] + replacement

        return _QUOTED_FIELD_RE.sub(repl, line)

    def _mask_escaped_fields(self, line: str) -> str:
        r"""Mask ``\"password\":\"secret\"`` — a JSON body nested inside a JSON log line."""

        def repl(m: re.Match[str]) -> str:
            if not self.is_sensitive(m.group("key")):
                return m.group(0)
            value = m.group("val")
            replacement = (
                f'\\"{self._placeholder}\\"' if value.startswith('\\"') else self._placeholder
            )
            return m.group(0)[: m.start("val") - m.start(0)] + replacement

        return _ESCAPED_FIELD_RE.sub(repl, line)

    def _mask_cookie_header(self, line: str, *, set_cookie: bool) -> str:
        pattern = _SET_COOKIE_RE if set_cookie else _COOKIE_RE

        def repl(m: re.Match[str]) -> str:
            body = m.group("body")
            seen_first = False

            def pair(pm: re.Match[str]) -> str:
                nonlocal seen_first
                key = pm.group("key")
                if set_cookie:
                    # Only the first pair is the cookie; the rest are attributes.
                    if seen_first or _normalize(key) in _COOKIE_ATTRS:
                        return pm.group(0)
                    seen_first = True
                return f"{key}={self._placeholder}"

            return m.group(0).replace(body, _COOKIE_PAIR_RE.sub(pair, body), 1)

        return pattern.sub(repl, line)

    def _mask_auth_header(self, line: str) -> str:
        def repl(m: re.Match[str]) -> str:
            scheme = m.group("scheme") or ""
            return m.group(0)[: m.start("scheme" if m.group("scheme") else "val") - m.start(0)] + (
                scheme + self._placeholder if scheme else self._placeholder
            )

        return _AUTH_HEADER_RE.sub(repl, line)

    def _mask_query_params(self, line: str) -> str:
        def repl(m: re.Match[str]) -> str:
            key = m.group("key")
            # Decode the key before judging it: `p%61ssword=secret` is a password field, and the
            # raw line keeps its encoding, so only the decoded name reveals that. The value is
            # replaced where it sits, so the line stays the original text minus the secret.
            if not (self.is_sensitive(key) or self.is_sensitive(unquote_plus(key))):
                return m.group(0)
            return f"{key}={self._placeholder}"

        return _QUERY_PARAM_RE.sub(repl, line)

    def _mask_cards(self, line: str) -> str:
        def repl(m: re.Match[str]) -> str:
            raw = m.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if not (13 <= len(digits) <= 19) or not _luhn_ok(digits):
                return raw
            return self._placeholder

        return _CARD_RE.sub(repl, line)

    # -- public API ---------------------------------------------------------------------------

    def mask_line(self, line: str) -> MaskResult:
        """Hash the original, then mask. Never reorder these two steps."""
        sha256 = hashlib.sha256(line.encode("utf-8")).hexdigest()

        masked = self._mask_quoted_fields(line)
        masked = self._mask_escaped_fields(masked)
        masked = self._mask_cookie_header(masked, set_cookie=True)
        masked = self._mask_cookie_header(masked, set_cookie=False)
        masked = self._mask_auth_header(masked)
        masked = self._mask_query_params(masked)
        masked = _JWT_RE.sub(self._placeholder, masked)
        masked = self._mask_cards(masked)

        return MaskResult(sha256=sha256, masked=masked, masked_any=masked != line)


#: The default masker, used by the module-level helper.
DEFAULT_MASKER = Masker()


def mask_line(line: str) -> MaskResult:
    """Hash the original line, then mask it with the default rules."""
    return DEFAULT_MASKER.mask_line(line)
