"""Ingest adapters, on golden lines (BUILD-SPEC §10, I4, §23 level 1).

Adapters register **by type**, so a client's WAF later is a new adapter, not a rewrite. A line that
does not match its format is **rejected and counted**, never guessed at.
"""

from __future__ import annotations

import json

import pytest

from security_agent.capabilities.soc import adapters

pytestmark = pytest.mark.unit

INGEST_TIME = "2026-11-24T12:02:35Z"

# --- golden lines ------------------------------------------------------------------------------

#: Our staging nginx format (see staging/nginx/). JSON, so parsing is unambiguous.
NGINX_JSON = json.dumps(
    {
        "time": "2026-11-24T12:02:31+00:00",
        "request_id": "7f3a9c0e1b2d4e5f",
        "remote_addr": "172.18.0.5",
        "host": "staging-juice-shop",
        "method": "POST",
        "uri": "/rest/user/login",
        "query": "",
        "status": 401,
        "bytes_sent": 123,
        "referer": "",
        "user_agent": "Mozilla/5.0 (Macintosh)",
        "request_time": "0.012",
    }
)

#: The classic combined format, for a client whose nginx we do not configure.
NGINX_COMBINED = (
    '172.18.0.5 - - [24/Nov/2026:12:02:31 +0000] "POST /rest/user/login HTTP/1.1" 401 123 '
    '"-" "Mozilla/5.0 (Macintosh)"'
)

#: Coraza's JSON audit entry. The field locations still need confirming on a real entry (§26).
#: The shape below is the REAL one, measured against
#: ``ghcr.io/coreruleset/coraza-crs@sha256:5f67cad0…``; see
#: ``tests/unit/test_coraza_adapter_real_entries.py`` and the fixtures it reads. The earlier
#: version of this sample followed the documented ModSecurity v3 shape and was wrong in five
#: places (``messages`` nested, ``details.ruleId``, ``response.http_code``, an ISO timestamp, and
#: scalar header values), so these tests passed while the adapter could not read a real entry.
CORAZA_UNIX_NANOS = 1795521751123456000  # 2026-11-24T12:02:31.123456Z
CORAZA_TIMESTAMP = "2026-11-24T12:02:31.123456Z"

CORAZA_AUDIT = json.dumps(
    {
        "transaction": {
            # Naive local text, exactly as Coraza writes it. Not usable as a clock.
            "timestamp": "2026/11/24 12:02:31",
            "unix_timestamp": CORAZA_UNIX_NANOS,
            # Coraza's own id. NOT unique in practice, so never the join key.
            "id": "7f3a9c0e1b2d4e5f",
            "client_ip": "172.18.0.5",
            "client_port": 54321,
            "host_port": 8080,
            "request": {
                "method": "POST",
                "uri": "/rest/user/login",
                "http_version": "1.1",
                # Every header value is a LIST.
                "headers": {"host": ["staging-juice-shop"], "user-agent": ["sqlmap/1.8"]},
                "body": '{"email":"\' OR 1=1--","password":"hunter2"}',
            },
            "response": {
                "status": 200,
                "headers": {"x-request-id": ["nginx-rid-default"]},
            },
        },
        # `messages` is a SIBLING of `transaction`, and the rule id is `data.id`, an int.
        "messages": [
            {
                "message": "SQL Injection Attack Detected via libinjection",
                "data": {"id": 942100, "severity": 2, "data": "' OR 1=1--"},
            },
            {
                "message": "Detects basic SQL authentication bypass attempts",
                "data": {"id": 942110, "severity": 2},
            },
        ],
    }
)


def parse(type_name: str, line: str, *, offset: int = 100, source: str | None = None):
    adapter = adapters.get(type_name)
    return adapter.parse(
        line, source=source or f"staging-{type_name}", offset=offset, ingest_time=INGEST_TIME
    )


# --- the registry ------------------------------------------------------------------------------


def test_the_v1_adapters_are_registered_by_type() -> None:
    assert set(adapters.registered_types()) >= {"nginx_access", "coraza_audit"}


def test_an_unknown_type_is_refused_and_lists_what_exists() -> None:
    with pytest.raises(KeyError, match="nginx_access"):
        adapters.get("splunk_cim")


def test_each_adapter_reports_its_own_type() -> None:
    assert adapters.get("nginx_access").type == "nginx_access"
    assert adapters.get("coraza_audit").type == "coraza_audit"


def test_a_new_adapter_can_be_registered_without_touching_existing_code() -> None:
    class ClientWaf(adapters.Adapter):
        type = "client_waf_demo"
        dataset = "client_waf.demo"

        def parse_fields(self, line: str) -> dict[str, object]:
            return {"source.ip": "10.0.0.1", "@timestamp": "2026-01-01T00:00:00Z",
                    "event.original_time": line}

    adapters.register(ClientWaf)
    try:
        assert "client_waf_demo" in adapters.registered_types()
        result = parse("client_waf_demo", "whatever")
        assert result.event is not None and result.event.source_ip == "10.0.0.1"
    finally:
        adapters.unregister("client_waf_demo")
    assert "client_waf_demo" not in adapters.registered_types()


# --- nginx access, JSON format -----------------------------------------------------------------


def test_nginx_json_line_parses_every_field() -> None:
    result = parse("nginx_access", NGINX_JSON)
    assert result.error is None
    event = result.event
    assert event is not None
    assert event.dataset == "nginx.access"
    assert event.timestamp == "2026-11-24T12:02:31.000000Z"
    assert event.original_time == "2026-11-24T12:02:31+00:00"
    assert event.request_id == "7f3a9c0e1b2d4e5f"
    assert event.source_ip == "172.18.0.5"
    assert event.destination_domain == "staging-juice-shop"
    assert event.method == "POST"
    assert event.url_path == "/rest/user/login"
    assert event.status_code == 401
    assert event.user_agent == "Mozilla/5.0 (Macintosh)"
    assert event.ingest_offset == 100
    assert event.ingest_time == "2026-11-24T12:02:35.000000Z"


def test_a_non_utc_access_time_is_converted_and_the_original_kept() -> None:
    line = json.loads(NGINX_JSON)
    line["time"] = "2026-11-24T14:02:31+02:00"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None
    assert event.timestamp == "2026-11-24T12:02:31.000000Z"
    assert event.original_time == "2026-11-24T14:02:31+02:00"


def test_an_empty_query_and_referer_become_none_not_empty_strings() -> None:
    event = parse("nginx_access", NGINX_JSON).event
    assert event is not None
    assert event.url_query is None


def test_a_dash_is_read_as_absent() -> None:
    line = json.loads(NGINX_JSON)
    line.update({"referer": "-", "user_agent": "-", "query": "-"})
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None
    assert event.user_agent is None and event.url_query is None


# --- nginx access, combined format -------------------------------------------------------------


def test_nginx_combined_line_parses() -> None:
    result = parse("nginx_access", NGINX_COMBINED)
    assert result.error is None
    event = result.event
    assert event is not None
    assert event.source_ip == "172.18.0.5"
    assert event.method == "POST"
    assert event.url_path == "/rest/user/login"
    assert event.status_code == 401
    assert event.user_agent == "Mozilla/5.0 (Macintosh)"
    assert event.timestamp == "2026-11-24T12:02:31.000000Z"
    assert event.original_time == "24/Nov/2026:12:02:31 +0000"


def test_a_combined_line_has_no_request_id_so_the_field_stays_none() -> None:
    """The join then needs the §26 fallback, and must not invent an id."""
    event = parse("nginx_access", NGINX_COMBINED).event
    assert event is not None and event.request_id is None


def test_a_combined_line_splits_the_query_from_the_path() -> None:
    line = NGINX_COMBINED.replace(
        "/rest/user/login HTTP/1.1", "/search?q=%3Cscript%3E&page=2 HTTP/1.1"
    )
    event = parse("nginx_access", line).event
    assert event is not None
    assert event.url_path == "/search"
    assert event.url_query == "q=%3Cscript%3E&page=2"


def test_a_combined_line_with_a_non_utc_offset_is_converted() -> None:
    line = NGINX_COMBINED.replace("+0000", "+0200")
    event = parse("nginx_access", line).event
    assert event is not None and event.timestamp == "2026-11-24T10:02:31.000000Z"


# --- the prepare step: decode before rules run (§10, §11) -------------------------------------


def test_the_url_encoded_query_is_decoded_into_its_own_field() -> None:
    line = json.loads(NGINX_JSON)
    line["query"] = "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None
    assert event.url_query == "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"  # raw kept
    assert event.decoded is not None
    assert "<script>alert(1)</script>" in event.decoded  # decoded too


def test_a_double_encoded_payload_is_decoded_repeatedly() -> None:
    line = json.loads(NGINX_JSON)
    line["query"] = "q=%253Cscript%253E"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None and event.decoded is not None
    assert "<script>" in event.decoded


def test_decoding_a_plus_sign_in_a_query_gives_a_space() -> None:
    line = json.loads(NGINX_JSON)
    line["query"] = "q=1+OR+1%3D1"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None and event.decoded is not None
    assert "1 OR 1=1" in event.decoded


def test_an_undecodable_sequence_does_not_lose_the_event() -> None:
    line = json.loads(NGINX_JSON)
    line["query"] = "q=%ZZ%"
    result = parse("nginx_access", json.dumps(line))
    assert result.error is None and result.event is not None


# --- masking is applied at ingest (B9) ---------------------------------------------------------


def test_the_stored_line_is_masked_and_the_hash_is_of_the_original() -> None:
    import hashlib

    result = parse("coraza_audit", CORAZA_AUDIT)
    event = result.event
    assert event is not None
    assert event.raw_sha256 == hashlib.sha256(CORAZA_AUDIT.encode()).hexdigest()
    assert "hunter2" not in event.raw_line
    assert event.raw_masked is True


def test_a_line_with_no_secret_is_not_marked_masked() -> None:
    event = parse("nginx_access", NGINX_JSON).event
    assert event is not None and event.raw_masked is False


def test_the_masked_body_is_stored_and_the_payload_survives() -> None:
    event = parse("coraza_audit", CORAZA_AUDIT).event
    assert event is not None and event.request_body is not None
    assert "' OR 1=1--" in event.request_body  # evidence
    assert "hunter2" not in event.request_body  # secret


def test_no_field_of_the_event_carries_the_secret() -> None:
    event = parse("coraza_audit", CORAZA_AUDIT).event
    assert event is not None
    dumped = json.dumps(event.model_dump(by_alias=True))
    assert "hunter2" not in dumped


# --- coraza audit -------------------------------------------------------------------------------


def test_coraza_audit_entry_parses_every_field() -> None:
    result = parse("coraza_audit", CORAZA_AUDIT)
    assert result.error is None
    event = result.event
    assert event is not None
    assert event.dataset == "coraza.audit"
    assert event.timestamp == CORAZA_TIMESTAMP
    # The response header, never Coraza's own transaction.id (which collides).
    assert event.request_id == "nginx-rid-default"
    assert event.source_ip == "172.18.0.5"
    assert event.destination_domain == "staging-juice-shop"
    assert event.method == "POST"
    assert event.url_path == "/rest/user/login"
    assert event.status_code == 200
    assert event.user_agent == "sqlmap/1.8"


def test_the_matched_crs_rule_ids_are_extracted(  # §11: a second L1 alert source
) -> None:
    event = parse("coraza_audit", CORAZA_AUDIT).event
    assert event is not None
    assert event.crs_matched_rules == ["942100", "942110"]


def test_nginx_request_id_from_the_response_headers_wins_over_corazas_own_id() -> None:
    """§26: only nginx's $request_id is written to BOTH logs, so only it joins them. Returning
    Coraza's transaction id instead would look like a join and produce none."""
    entry = json.loads(CORAZA_AUDIT)
    entry["transaction"]["id"] = "coraza-internal-id"
    entry["transaction"]["response"]["headers"] = {"X-Request-ID": "nginx-rid-42"}
    event = parse("coraza_audit", json.dumps(entry)).event
    assert event is not None and event.request_id == "nginx-rid-42"


def test_a_request_header_request_id_is_NOT_trusted() -> None:
    """It is in part B only if the CLIENT sent it, so it is attacker-chosen — the same mistake as
    trusting X-Real-IP for $remote_addr. This test replaces one that asserted the opposite."""
    entry = json.loads(CORAZA_AUDIT)
    del entry["transaction"]["response"]["headers"]["x-request-id"]
    entry["transaction"]["request"]["headers"]["x-request-id"] = ["attacker-chosen"]
    event = parse("coraza_audit", json.dumps(entry)).event
    assert event is not None and event.request_id is None


def test_corazas_transaction_id_is_NOT_a_fallback() -> None:
    """Measured: 16 real entries carried only 9 distinct `transaction.id` values, so using it
    would merge unrelated requests into one case. No join is better than a wrong one."""
    entry = json.loads(CORAZA_AUDIT)
    del entry["transaction"]["response"]["headers"]["x-request-id"]
    event = parse("coraza_audit", json.dumps(entry)).event
    assert event is not None
    assert event.request_id is None
    assert event.request_id != "7f3a9c0e1b2d4e5f"


def test_an_empty_request_id_header_yields_no_id_rather_than_a_dash() -> None:
    entry = json.loads(CORAZA_AUDIT)
    entry["transaction"]["response"]["headers"] = {"X-Request-ID": ["-"]}
    event = parse("coraza_audit", json.dumps(entry)).event
    assert event is not None and event.request_id is None


def test_the_timestamp_is_derived_from_the_nanosecond_clock() -> None:
    event = parse("coraza_audit", CORAZA_AUDIT).event
    assert event is not None
    assert event.timestamp == CORAZA_TIMESTAMP
    # The raw Coraza form is kept as evidence, unparsed.
    assert event.original_time == "2026/11/24 12:02:31"


def test_an_entry_without_the_nanosecond_clock_is_rejected_not_guessed() -> None:
    entry = json.loads(CORAZA_AUDIT)
    del entry["transaction"]["unix_timestamp"]
    result = parse("coraza_audit", json.dumps(entry))
    assert result.event is None
    assert "unix_timestamp" in (result.error or "")


def test_an_access_line_and_an_audit_entry_sharing_the_nginx_id_join() -> None:
    """The P0 gate: the two logs must join on one request id."""
    access = json.loads(NGINX_JSON)
    access["request_id"] = "shared-rid-99"
    audit = json.loads(CORAZA_AUDIT)
    audit["transaction"]["id"] = "coraza-internal"
    audit["transaction"]["response"]["headers"] = {"X-Request-ID": "shared-rid-99"}

    one = parse("nginx_access", json.dumps(access)).event
    two = parse("coraza_audit", json.dumps(audit)).event
    assert one is not None and two is not None
    assert one.request_id == two.request_id == "shared-rid-99"


def test_an_entry_with_no_messages_has_no_matched_rules() -> None:
    entry = json.loads(CORAZA_AUDIT)
    # Top level: `messages` is a sibling of `transaction`, not a child of it.
    entry["messages"] = []
    event = parse("coraza_audit", json.dumps(entry)).event
    assert event is not None and event.crs_matched_rules == []


def test_the_json_request_body_is_parsed_and_decoded(  # I4
) -> None:
    event = parse("coraza_audit", CORAZA_AUDIT).event
    assert event is not None and event.decoded is not None
    assert "' OR 1=1--" in event.decoded


def test_a_url_encoded_form_body_is_decoded() -> None:
    entry = json.loads(CORAZA_AUDIT)
    entry["transaction"]["request"]["body"] = "email=%27+OR+1%3D1--&password=x"
    event = parse("coraza_audit", json.dumps(entry)).event
    assert event is not None and event.decoded is not None
    assert "' OR 1=1--" in event.decoded


def test_an_audit_entry_without_a_body_still_parses() -> None:
    entry = json.loads(CORAZA_AUDIT)
    entry["transaction"]["request"].pop("body")
    result = parse("coraza_audit", json.dumps(entry))
    assert result.error is None
    assert result.event is not None and result.event.request_body is None


def test_the_host_comes_from_the_request_headers_case_insensitively() -> None:
    entry = json.loads(CORAZA_AUDIT)
    entry["transaction"]["request"]["headers"] = {"Host": "other-host", "User-Agent": "curl/8"}
    event = parse("coraza_audit", json.dumps(entry)).event
    assert event is not None
    assert event.destination_domain == "other-host"
    assert event.user_agent == "curl/8"


# --- malformed input is rejected and counted, never guessed (§10) -----------------------------


@pytest.mark.parametrize(
    "line",
    ["", "   ", "not json at all", "{broken json", "[]", "null", '{"transaction": "not-an-object"}'],
)
def test_a_malformed_coraza_line_is_rejected_with_a_reason(line: str) -> None:
    result = parse("coraza_audit", line)
    assert result.event is None
    assert result.error and len(result.error) > 5


@pytest.mark.parametrize(
    "line",
    ["", "   ", "garbage", "{broken json", '172.18.0.5 - - [bad time] "GET / HTTP/1.1" 200 1'],
)
def test_a_malformed_nginx_line_is_rejected_with_a_reason(line: str) -> None:
    result = parse("nginx_access", line)
    assert result.event is None
    assert result.error and len(result.error) > 5


def test_a_rejected_line_never_yields_a_half_filled_event() -> None:
    result = parse("nginx_access", "garbage")
    assert result.event is None


def test_an_out_of_range_status_is_rejected_rather_than_clamped() -> None:
    line = json.loads(NGINX_JSON)
    line["status"] = 999
    result = parse("nginx_access", json.dumps(line))
    assert result.event is None and result.error is not None


def test_an_invalid_ip_is_rejected_rather_than_dropped() -> None:
    line = json.loads(NGINX_JSON)
    line["remote_addr"] = "not-an-ip"
    result = parse("nginx_access", json.dumps(line))
    assert result.event is None and "ip" in result.error.lower()


def test_a_trailing_newline_is_not_an_error() -> None:
    assert parse("nginx_access", NGINX_JSON + "\n").error is None
    assert parse("coraza_audit", CORAZA_AUDIT + "\n").error is None


# --- every stored text field is masked, not just raw.line (regression) ------------------------


def test_a_secret_in_the_query_string_is_masked_in_every_field() -> None:
    """Regression: the adapters parse url.query and event.decoded from the UNMASKED line, so a
    password in a query string reached url.query, event.decoded and the search column while
    raw.line looked clean. The P0 gate says a planted password never appears unmasked in soc.db."""
    line = json.loads(NGINX_JSON)
    line["query"] = "user=admin&password=hunter2&token=eyJhbGciOiJIUzI1NiJ9.abc.defgh"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None

    dumped = json.dumps(event.model_dump(by_alias=True))
    assert "hunter2" not in dumped
    assert "eyJhbGciOiJIUzI1NiJ9" not in dumped
    assert event.raw_masked is True
    assert "user=admin" in (event.url_query or "")  # the username is still evidence


def test_a_percent_encoded_secret_field_name_is_masked_after_decoding() -> None:
    """``p%61ssword=`` only looks like a password field once decoded, so masking must run after
    the decode step."""
    line = json.loads(NGINX_JSON)
    line["query"] = "p%61ssword=hunter2"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None
    assert "hunter2" not in json.dumps(event.model_dump(by_alias=True))


def test_a_secret_in_the_user_agent_is_masked() -> None:
    line = json.loads(NGINX_JSON)
    line["user_agent"] = "scanner (token=eyJhbGciOiJIUzI1NiJ9.aaaa.bbbb)"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None
    assert "eyJhbGciOiJIUzI1NiJ9" not in json.dumps(event.model_dump(by_alias=True))


def test_masking_a_field_sets_raw_masked_even_when_the_raw_line_was_clean() -> None:
    line = json.loads(NGINX_JSON)
    line["query"] = "password=hunter2"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None and event.raw_masked is True


def test_an_attack_payload_in_a_query_string_is_not_masked() -> None:
    line = json.loads(NGINX_JSON)
    line["query"] = "q=%27+OR+1%3D1--"
    event = parse("nginx_access", json.dumps(line)).event
    assert event is not None and event.decoded is not None
    assert "' OR 1=1--" in event.decoded
