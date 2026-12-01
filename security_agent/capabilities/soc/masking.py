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
    "creditcard", "cardnumber", "cardno", "cardnum", "cvv", "cvc", "pin", "otp", "mfa", "totp",
)

#: Issuer prefixes of the major card brands, with the lengths each one uses. Luhn alone is not a
#: card test: it passes for 1 in 10 arbitrary digit runs, and Coraza's `unix_timestamp` is a
#: 19-digit nanosecond value that really did pass it — masking destroyed the most precise
#: timestamp in the entry AND left `"unix_timestamp":***`, which is not parseable JSON. Found on a
#: real audit entry from the pinned image, not in a hand-made sample.
_CARD_PREFIXES: tuple[tuple[tuple[str, ...], frozenset[int]], ...] = (
    (("4",), frozenset({13, 16, 19})),                                    # Visa
    (tuple(str(n) for n in range(51, 56)), frozenset({16})),              # Mastercard
    (tuple(str(n) for n in range(2221, 2721)), frozenset({16})),          # Mastercard 2-series
    (("34", "37"), frozenset({15})),                                      # American Express
    (("6011", "65"), frozenset({16, 19})),                                # Discover
    (tuple(str(n) for n in range(644, 650)), frozenset({16, 19})),        # Discover
    (tuple(str(n) for n in range(3528, 3590)), frozenset({16, 17, 18, 19})),  # JCB
    (("36", "38", "39"), frozenset({14, 15, 16, 17, 18, 19})),            # Diners
    (tuple(str(n) for n in range(300, 306)), frozenset({14})),            # Diners
    (("62", "81"), frozenset({16, 17, 18, 19})),                          # UnionPay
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
    # The bare alternative deliberately excludes `[` and `{`: a list or object value is NOT a
    # scalar, and matching its first token (`["Basic`) replaced only the opening bracket and left
    # the credential behind it in place. Those shapes belong to `_LIST_FIELD_RE` and to recursion.
    r"""(?P<val>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,\}\]\s\[\{]+)""",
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
#: A JSON field whose value is a **list**, which is how Coraza reports every HTTP header:
#: ``"authorization":["Basic …"]``. The scalar pattern above matches `["Basic` and stops at the
#: space, so the credential survived. Found on a real audit entry.
_LIST_FIELD_RE = re.compile(
    r"""(?P<q>["'])(?P<key>[A-Za-z0-9_\-. ]{1,64})(?P=q)\s*:\s*"""
    r"""\[(?P<items>(?:[^\[\]\\]|\\.)*)\]""",
)
_LIST_ITEM_RE = re.compile(r"""(?P<q>["'])(?P<val>(?:[^"'\\]|\\.)*)(?P=q)""")
_SCHEME_PREFIX_RE = re.compile(rf"(?i)^(?P<scheme>(?:{_AUTH_SCHEMES})\s+)")

#: ``sep`` matters. Coraza's JSON encoder escapes ``&`` as ``&`` (Go escapes ``&``, ``<`` and
#: ``>`` by default), so without it one parameter's value ran to the end of the query string and
#: the sensitive key after it was never seen as a key — a real leak on a real entry. Capturing the
#: separator also stops ``u0026password`` being read as the key name.
_QUERY_PARAM_RE = re.compile(
    r"""(?P<sep>\A|\\u0026|[?&;,"'\s{\[])"""
    r"""(?P<key>[A-Za-z0-9_\-.\[\]%]{1,64})="""
    # A backslash ends the value. That is what stops it at `&`, and it also keeps masking from
    # eating the escape in `password=hunter2\"]` inside Coraza's `error_message`, where the text is
    # escaped twice: removing that backslash closed the JSON string early and the stored line no
    # longer parsed. A real query value never contains a bare backslash; it would be %5C.
    r"""(?P<val>[^&\s"';\\]*)""",
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_CARD_RE = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")
_COOKIE_PAIR_RE = re.compile(r"(?P<key>[^=;,\s]+)=(?P<val>[^;]*)")

#: CRS reports BOTH what it matched and the whole field value it matched inside. Real output from
#: rule 942100 on a login whose password carried a payload:
#:
#:     Matched Data: s&1c found within ARGS:json.password: hunter2' OR 1=1--
#:
#: So a password reaches the store through ``messages[].data.data`` and ``error_message``, in a
#: shape no field, header or query rule looks at. The value runs to the end of the JSON string, so
#: it stops at a quote or at an escaped quote.
_MATCH_DATA_RE = re.compile(
    r"""(?P<head>found\s+within\s+[A-Z_]+:)(?P<name>[^\s:]+)(?P<mid>:\s*)"""
    r"""(?P<val>(?:[^"\\]|\\u[0-9a-fA-F]{4}|\\[^"u])*)""",
)


def _normalize(field: str) -> str:
    return re.sub(r"[-_\s.]", "", field).lower()


def _name_variants(field: str) -> tuple[str, ...]:
    """A field name, plus the forms a WAF reports it in.

    ``ARGS:json.password`` names the ``password`` member of a JSON body, but ``_normalize`` strips
    the dot and yields ``jsonpassword``, which matches nothing. The last dotted segment and the
    percent-decoded form are both checked, so ``json.password``, ``user[password]`` and
    ``p%61ssword`` are all recognised.
    """
    candidates = {field, field.rsplit(".", 1)[-1]}
    for candidate in tuple(candidates):
        try:
            candidates.add(unquote_plus(candidate))
        except Exception:  # pragma: no cover - unquote_plus is forgiving
            pass
        if "[" in candidate and candidate.endswith("]"):
            candidates.add(candidate[candidate.rindex("[") + 1 : -1])
    return tuple(candidates)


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


def _is_card_number(digits: str) -> bool:
    """A card number: a known issuer prefix, a length that issuer uses, and a valid Luhn.

    All three are required. Luhn alone has a 1-in-10 false-positive rate on arbitrary digit runs,
    which is how a nanosecond timestamp came to be masked as a card.
    """
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if not any(
        digits.startswith(prefix) and len(digits) in lengths
        for prefixes, lengths in _CARD_PREFIXES
        for prefix in prefixes
    ):
        return False
    return _luhn_ok(digits)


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
        return any(_normalize(name) in self._sensitive for name in _name_variants(field))

    # -- individual rules ---------------------------------------------------------------------

    def _mask_quoted_fields(self, line: str) -> str:
        def repl(m: re.Match[str]) -> str:
            if not self.is_sensitive(m.group("key")):
                return m.group(0)
            value, quote = m.group("val"), m.group("q")
            # Keep the original quoting style. An UNQUOTED value (a JSON number or bare token) is
            # replaced with a QUOTED placeholder: `"pin":1234` -> `"pin":"***"` keeps the stored
            # line parseable, where a bare `***` would not be valid JSON.
            if value[:1] in ("\"", "'"):
                replacement = f"{value[0]}{self._placeholder}{value[0]}"
            else:
                replacement = f'"{self._placeholder}"'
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

    def _mask_list_fields(self, line: str) -> str:
        """Mask a sensitive field whose value is a JSON **list** of strings.

        Coraza reports every HTTP header this way. ``cookie`` and ``set-cookie`` are left to the
        cookie rules, which keep the cookie NAMES as evidence; here the whole element goes, except
        an auth scheme prefix, because which scheme was offered is evidence too.
        """

        def repl(m: re.Match[str]) -> str:
            key = m.group("key")
            normalized = _normalize(key)
            is_cookie = normalized in ("cookie", "setcookie")
            if not (is_cookie or self.is_sensitive(key)):
                return m.group(0)

            def item(im: re.Match[str]) -> str:
                quote, value = im.group("q"), im.group("val")
                if is_cookie:
                    # A cookie's VALUE is the secret whatever the cookie is called; its name and
                    # its attributes are evidence. The header rules cannot reach this shape --
                    # `_COOKIE_RE` needs `Cookie:` and here a quote sits between the name and the
                    # colon -- so the pair logic is applied to each list element directly. Leaving
                    # it to them meant `PHPSESSID=…` and `connect.sid=…` were stored in full.
                    return f"{quote}{self._mask_cookie_pairs(value, set_cookie=normalized == 'setcookie')}{quote}"
                scheme = _SCHEME_PREFIX_RE.match(value)
                kept = scheme.group("scheme") if scheme else ""
                return f"{quote}{kept}{self._placeholder}{quote}"

            items = _LIST_ITEM_RE.sub(item, m.group("items"))
            return m.group(0)[: m.start("items") - m.start(0)] + items + "]"

        return _LIST_FIELD_RE.sub(repl, line)

    def _mask_cookie_pairs(self, body: str, *, set_cookie: bool) -> str:
        """Replace each cookie value in a `name=value; name=value` string, keeping the names."""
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

        return _COOKIE_PAIR_RE.sub(pair, body)

    def _mask_cookie_header(self, line: str, *, set_cookie: bool) -> str:
        pattern = _SET_COOKIE_RE if set_cookie else _COOKIE_RE

        def repl(m: re.Match[str]) -> str:
            body = m.group("body")
            return m.group(0).replace(
                body, self._mask_cookie_pairs(body, set_cookie=set_cookie), 1
            )

        return pattern.sub(repl, line)

    def _mask_match_data(self, line: str) -> str:
        """Mask the field value a CRS message echoes, when that field is itself a secret.

        ``Matched Data: X found within ARGS:json.password: <the whole password>``.

        Only the trailing VALUE goes, and only when the field name is sensitive: for every other
        field the payload is the evidence the whole pipeline exists to keep. The rule id stays
        either way, so an injection into a password field is still detected by its CRS hit -- which
        is the blind spot already recorded in STATUS, now made explicit rather than accidental.
        """

        def repl(m: re.Match[str]) -> str:
            if not self.is_sensitive(m.group("name")):
                return m.group(0)
            return m.group("head") + m.group("name") + m.group("mid") + self._placeholder

        return _MATCH_DATA_RE.sub(repl, line)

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
            # `sep` is re-emitted unchanged: it is part of the surrounding text, not the parameter.
            return f"{m.group('sep')}{key}={self._placeholder}"

        return _QUERY_PARAM_RE.sub(repl, line)

    def _mask_cards(self, line: str) -> str:
        def repl(m: re.Match[str]) -> str:
            raw = m.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if not _is_card_number(digits):
                return raw
            # In a JSON numeric position (`"cardNum":4242…`) a bare `***` would not be parseable,
            # so the placeholder is quoted there.
            before = line[: m.start(0)].rstrip()
            if before.endswith(":"):
                return f'"{self._placeholder}"'
            return self._placeholder

        return _CARD_RE.sub(repl, line)

    # -- public API ---------------------------------------------------------------------------

    def mask_line(self, line: str) -> MaskResult:
        """Hash the original, then mask. Never reorder these two steps."""
        sha256 = hashlib.sha256(line.encode("utf-8")).hexdigest()

        masked = self._mask_quoted_fields(line)
        masked = self._mask_escaped_fields(masked)
        masked = self._mask_list_fields(masked)
        masked = self._mask_cookie_header(masked, set_cookie=True)
        masked = self._mask_cookie_header(masked, set_cookie=False)
        masked = self._mask_auth_header(masked)
        # Before the query-parameter rule: that rule would otherwise mask only up to the first
        # space of the echoed value and leave the rest of it in place.
        masked = self._mask_match_data(masked)
        masked = self._mask_query_params(masked)
        masked = _JWT_RE.sub(self._placeholder, masked)
        masked = self._mask_cards(masked)

        return MaskResult(sha256=sha256, masked=masked, masked_any=masked != line)


#: The default masker, used by the module-level helper.
DEFAULT_MASKER = Masker()


def mask_line(line: str) -> MaskResult:
    """Hash the original line, then mask it with the default rules."""
    return DEFAULT_MASKER.mask_line(line)
