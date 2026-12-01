"""Masking (B9) against REAL log entries from the pinned WAF image, not hand-made samples.

The fixtures in ``tests/fixtures/`` were produced by ``staging/probe.sh`` against
``ghcr.io/coreruleset/coraza-crs@sha256:5f67cad0…`` and
``bkimminich/juice-shop@sha256:e6814477…``, one request per shape the pipeline must survive.

Every "secret" in them is a fake value invented for the probe script: ``hunter2`` and ``admin123``
are not credentials for anything, and ``4242424242424242`` is Stripe's published test number.
They are in the repository on purpose — they are the only way to prove B9 against real bytes.

Two real leaks were found this way, each invisible to a hand-made sample:

1. Coraza's JSON encoder escapes ``&`` as ``\\u0026`` (Go escapes ``&``, ``<`` and ``>`` by
   default), so one query parameter's value swallowed the rest of the query string and the
   ``password`` key after it was never seen as a key at all.
2. Coraza reports header values as JSON **lists** — ``"authorization":["Basic …"]`` — which the
   header rules, written for ``Authorization: …`` syntax, did not match.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from security_agent.capabilities.soc.masking import Masker

pytestmark = pytest.mark.unit

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures"

#: Fake secrets planted by ``staging/probe.sh``, with where each one really appears.
PLANTED = {
    "hunter2": "password, in a JSON body, a form body and a query string",
    "admin123": "password, in a JSON body",
    "YWRtaW46aHVudGVyMg==": "base64 of admin:hunter2, in an Authorization: Basic header",
    "c29jLXRlc3Qtc2lnbmF0dXJl": "the signature segment of a fake JWT",
    "4242424242424242": "a Luhn-valid test card number, in a JSON body",
    "sid-hunter2-abc": "a session id, in a Cookie header",
    # A cookie whose NAME is not a sensitive word, and a payload inside a password field. Both
    # were leaking until the probe set was extended to include them.
    "abc123xyz-not-a-real-session": "a session id under the ordinary cookie name PHPSESSID",
}


def audit_lines() -> list[str]:
    path = FIXTURES / "coraza_audit_real.jsonl"
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert lines, f"{path} is empty; regenerate it with staging/probe.sh"
    return lines


def access_lines() -> list[str]:
    path = FIXTURES / "nginx_access_real.jsonl"
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert lines, f"{path} is empty; regenerate it with staging/probe.sh"
    return lines


# --- the fixtures are what we think they are ---------------------------------------------------


def test_the_fixtures_actually_contain_every_planted_secret() -> None:
    """Guard against the masking tests below passing because the input is harmless."""
    blob = "\n".join(audit_lines())
    missing = [secret for secret in PLANTED if secret not in blob]
    assert missing == [], (
        "the fixture no longer carries these planted secrets, so it cannot prove B9: "
        f"{missing} — regenerate it with staging/probe.sh"
    )


def test_the_fixtures_are_one_audit_entry_per_access_line() -> None:
    assert len(audit_lines()) == len(access_lines())


# --- B9: no secret survives masking ------------------------------------------------------------


@pytest.mark.parametrize("secret", sorted(PLANTED), ids=lambda s: s[:18])
def test_no_planted_secret_survives_masking_a_real_audit_line(secret: str) -> None:
    masker = Masker()
    leaking = [
        n
        for n, line in enumerate(audit_lines(), 1)
        if secret in line and secret in masker.mask_line(line).masked
    ]
    assert leaking == [], (
        f"B9: {PLANTED[secret]} survived masking on audit line(s) {leaking}"
    )


@pytest.mark.parametrize("secret", sorted(PLANTED), ids=lambda s: s[:18])
def test_no_planted_secret_survives_masking_a_real_access_line(secret: str) -> None:
    masker = Masker()
    leaking = [
        n
        for n, line in enumerate(access_lines(), 1)
        if secret in line and secret in masker.mask_line(line).masked
    ]
    assert leaking == [], f"B9: {PLANTED[secret]} survived masking on access line(s) {leaking}"


# --- the two shapes that caused the real leaks -------------------------------------------------


def test_a_json_escaped_ampersand_does_not_hide_the_next_parameter() -> None:
    r"""Coraza writes `?user=admin&password=hunter2`, not `&`."""
    masker = Masker()
    line = r'{"uri":"/login?user=admin&password=hunter2"}'
    masked = masker.mask_line(line).masked
    assert "hunter2" not in masked
    # The parameter NAME is evidence and must stay, as must the non-sensitive value.
    assert "password=" in masked
    assert "user=admin" in masked


def test_a_percent_encoded_key_after_an_escaped_ampersand_is_still_masked() -> None:
    masker = Masker()
    line = r'{"uri":"/login?user=admin&p%61ssword=hunter2"}'
    assert "hunter2" not in masker.mask_line(line).masked


def test_a_list_valued_authorization_header_is_masked_but_keeps_its_scheme() -> None:
    """Coraza reports every header value as a list."""
    masker = Masker()
    line = '{"headers":{"authorization":["Basic YWRtaW46aHVudGVyMg=="]}}'
    masked = masker.mask_line(line).masked
    assert "YWRtaW46aHVudGVyMg==" not in masked
    # Which scheme was offered is evidence; only the credential goes.
    assert "Basic" in masked


def test_a_list_valued_cookie_header_keeps_the_cookie_names() -> None:
    masker = Masker()
    line = '{"headers":{"cookie":["token=abc.def.ghi; sessionid=sid-hunter2-abc"]}}'
    masked = masker.mask_line(line).masked
    assert "sid-hunter2-abc" not in masked
    # The names say WHICH cookies were sent, which is what a hunt needs.
    assert "sessionid=" in masked and "token=" in masked


# --- masking must not destroy the evidence -----------------------------------------------------


def test_masking_keeps_the_attack_payloads_and_the_scanner_user_agent() -> None:
    """A masker that removed the attack would make the whole pipeline useless."""
    masker = Masker()
    masked = "\n".join(masker.mask_line(line).masked for line in audit_lines())
    for evidence in ("sqlmap", "script", "alert", "UNION", "etc/passwd"):
        assert evidence in masked, f"masking destroyed the evidence {evidence!r}"


def test_masked_audit_lines_are_still_parseable_json() -> None:
    """The masked text is what gets stored; a later re-parse must not choke on it."""
    masker = Masker()
    for n, line in enumerate(audit_lines(), 1):
        masked = masker.mask_line(line).masked
        try:
            json.loads(masked)
        except json.JSONDecodeError as exc:
            pytest.fail(f"masking broke the JSON of audit line {n}: {exc}")


# --- two leaks the first probe set missed ------------------------------------------------------


@pytest.mark.parametrize(
    "line,secret",
    [
        # A cookie whose NAME is not in the sensitive list. The first probe used `token` and
        # `sessionid`, which the query-parameter rule happens to catch, so the real gap was hidden:
        # `_COOKIE_RE` cannot match `"cookie":[` because a quote sits between the name and the
        # colon, and `_mask_list_fields` skips cookies to leave them to the cookie rules.
        ('{"headers":{"cookie":["PHPSESSID=abc123xyz; lang=en"]}}', "abc123xyz"),
        (
            '{"headers":{"set-cookie":["connect.sid=abc123xyz; Path=/; HttpOnly"]}}',
            "abc123xyz",
        ),
        ('{"headers":{"cookie":["JSESSIONID=abc123xyz"]}}', "abc123xyz"),
    ],
    ids=["cookie-list", "set-cookie-list", "cookie-single"],
)
def test_a_cookie_value_is_masked_whatever_the_cookie_is_called(line: str, secret: str) -> None:
    masked = Masker().mask_line(line).masked
    assert secret not in masked, "a session cookie is a secret whatever its name"


def test_a_cookie_list_still_keeps_the_names_and_the_attributes() -> None:
    masked = Masker().mask_line(
        '{"headers":{"set-cookie":["connect.sid=abc123xyz; Path=/; HttpOnly"]}}'
    ).masked
    assert "connect.sid=" in masked, "the cookie NAME is evidence"
    assert "Path=/" in masked and "HttpOnly" in masked, "attributes are not the secret"


@pytest.mark.parametrize(
    "name",
    ["ARGS:password", "ARGS:json.password", "ARGS_POST:current-password", "ARGS:p%61ssword"],
)
def test_crs_match_data_does_not_echo_a_secret_field_value(name: str) -> None:
    r"""CRS reports what it matched AND the whole field value it matched inside.

    Real output from rule 942100 on a login whose password carried a payload:

        Matched Data: s&1c found within ARGS:json.password: hunter2' OR 1=1--

    So a password reaches the store through `messages[].data.data` and through
    `error_message`, in a shape no field, header or query rule looks at. Note `json.password`
    normalises to `jsonpassword`, so the dotted path has to be considered too.
    """
    line = (
        '{"messages":[{"data":{"id":942100,"data":'
        f'"Matched Data: s&1c found within {name}: hunter2\' OR 1=1--"'
        "}}]}"
    )
    masked = Masker().mask_line(line).masked
    assert "hunter2" not in masked, f"the value of {name} survived"
    # The rule id is the detection signal and must stay.
    assert "942100" in masked


def test_crs_match_data_for_a_NON_secret_field_keeps_the_payload_as_evidence() -> None:
    """The payload is the evidence for every field that is not itself a secret."""
    line = (
        '{"messages":[{"data":{"id":942100,"data":'
        "\"Matched Data: s&1c found within ARGS:search: ' OR 1=1--\"}}]}"
    )
    masked = Masker().mask_line(line).masked
    assert "OR 1=1" in masked, "masking must not destroy the attack payload"


def test_the_escaped_ampersand_form_of_match_data_is_also_handled() -> None:
    r"""Coraza writes the `&` of `s&1c` as `&`, and `error_message` escapes its quotes."""
    line = (
        r'{"messages":[{"error_message":"[data \"Matched Data: s&1c found within '
        r'ARGS:json.password: hunter2\"]"}]}'
    )
    assert "hunter2" not in Masker().mask_line(line).masked
