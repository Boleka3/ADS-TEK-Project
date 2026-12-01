"""The normalized event schema (BUILD-SPEC §9, §10, P0).

ECS-style dotted field names, ISO-8601 UTC timestamps with the original kept beside them, and
strict validation: a malformed line is rejected and counted, never guessed at.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from security_agent.capabilities.soc.events import Event

pytestmark = pytest.mark.unit

MINIMAL = {
    "@timestamp": "2026-11-24T12:02:31Z",
    "event.original_time": "24/Nov/2026:12:02:31 +0000",
    "event.dataset": "nginx.access",
    "raw.line": "<masked line>",
    "raw.sha256": "a" * 64,
    "raw.masked": False,
    "ingest.source": "staging-nginx",
    "ingest.offset": 1048213,
    "ingest.time": "2026-11-24T12:02:35Z",
}


def _event(**overrides: object) -> Event:
    return Event.model_validate({**MINIMAL, **overrides})


# --- the spec's illustrative event round-trips ------------------------------------------------


def test_the_section_9_example_validates_and_round_trips() -> None:
    data = {
        **MINIMAL,
        "http.request.id": "7f3a9c0e",
        "source.ip": "172.18.0.5",
        "destination.domain": "staging-juice-shop",
        "http.request.method": "POST",
        "url.path": "/rest/user/login",
        "http.response.status_code": 401,
    }
    event = Event.model_validate(data)
    assert event.source_ip == "172.18.0.5"
    assert event.status_code == 401
    assert event.url_path == "/rest/user/login"
    dumped = event.model_dump(by_alias=True, exclude_none=True)
    for key, value in data.items():
        if key in {"@timestamp", "ingest.time"}:
            continue  # normalized to a fixed precision; covered by its own tests
        assert dumped[key] == value, key
    assert dumped["@timestamp"] == "2026-11-24T12:02:31.000000Z"


def test_dotted_aliases_are_the_wire_format() -> None:
    dumped = _event().model_dump(by_alias=True, exclude_none=True)
    assert "@timestamp" in dumped and "raw.sha256" in dumped
    assert "timestamp" not in dumped and "raw_sha256" not in dumped


# --- timestamps -------------------------------------------------------------------------------


def test_timestamp_is_stored_as_iso_8601_utc_text() -> None:
    event = _event()
    assert event.timestamp == "2026-11-24T12:02:31.000000Z"
    assert isinstance(event.timestamp, str)  # pySigma's SQLite julianday() needs text


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("2026-11-24T12:02:31Z", "2026-11-24T12:02:31.000000Z"),
        ("2026-11-24T12:02:31+00:00", "2026-11-24T12:02:31.000000Z"),
        ("2026-11-24T14:02:31+02:00", "2026-11-24T12:02:31.000000Z"),  # converted to UTC
        ("2026-11-24T12:02:31.500Z", "2026-11-24T12:02:31.500000Z"),
    ],
)
def test_timestamps_are_normalized_to_utc(given: str, expected: str) -> None:
    assert _event(**{"@timestamp": given}).timestamp == expected


def test_a_timestamp_without_a_zone_is_rejected() -> None:
    # Guessing a zone would silently shift every event.
    with pytest.raises(ValidationError, match="(?i)timezone|offset|utc"):
        _event(**{"@timestamp": "2026-11-24T12:02:31"})


def test_an_unparseable_timestamp_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _event(**{"@timestamp": "not-a-time"})


def test_the_original_time_is_kept_verbatim() -> None:
    assert _event().original_time == "24/Nov/2026:12:02:31 +0000"


def test_ingest_time_is_required_because_retention_purges_by_it() -> None:
    data = {k: v for k, v in MINIMAL.items() if k != "ingest.time"}
    with pytest.raises(ValidationError, match="ingest.time"):
        Event.model_validate(data)


# --- the masking invariant --------------------------------------------------------------------


def test_sha256_must_be_64_hex_characters() -> None:
    for bad in ["", "abc", "z" * 64, "A" * 63, "a" * 65]:
        with pytest.raises(ValidationError, match="(?i)sha256"):
            _event(**{"raw.sha256": bad})


def test_sha256_is_accepted_uppercase_and_normalized_to_lowercase() -> None:
    assert _event(**{"raw.sha256": "AB" * 32}).raw_sha256 == "ab" * 32


def test_raw_masked_records_whether_the_line_was_redacted() -> None:
    assert _event(**{"raw.masked": True}).raw_masked is True
    assert _event().raw_masked is False


# --- validation that stops guessing -----------------------------------------------------------


def test_an_unknown_field_is_rejected() -> None:
    # A typo in an adapter must fail loudly, not add a field nothing reads.
    with pytest.raises(ValidationError, match="(?i)extra|permitted"):
        _event(**{"source.ipp": "172.18.0.5"})


@pytest.mark.parametrize("bad_ip", ["not-an-ip", "999.1.1.1", "172.18.0", ""])
def test_an_invalid_source_ip_is_rejected(bad_ip: str) -> None:
    with pytest.raises(ValidationError, match="(?i)ip"):
        _event(**{"source.ip": bad_ip})


@pytest.mark.parametrize("ip", ["172.18.0.5", "127.0.0.1", "2001:db8::1", "::1"])
def test_ipv4_and_ipv6_are_both_accepted(ip: str) -> None:
    assert _event(**{"source.ip": ip}).source_ip == ip


@pytest.mark.parametrize("bad_status", [99, 600, -1, 0])
def test_an_out_of_range_status_code_is_rejected(bad_status: int) -> None:
    with pytest.raises(ValidationError):
        _event(**{"http.response.status_code": bad_status})


@pytest.mark.parametrize("status", [100, 200, 302, 401, 500, 599])
def test_valid_status_codes_are_accepted(status: int) -> None:
    assert _event(**{"http.response.status_code": status}).status_code == status


def test_a_negative_ingest_offset_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _event(**{"ingest.offset": -1})


def test_dataset_must_not_be_empty() -> None:
    with pytest.raises(ValidationError):
        _event(**{"event.dataset": ""})


# --- optional fields: absent is absent, never invented ---------------------------------------


def test_fields_a_log_does_not_carry_are_none_not_guessed() -> None:
    event = _event()
    assert event.source_ip is None
    assert event.status_code is None
    assert event.request_id is None
    assert event.user_agent is None
    assert event.request_body is None
    # "unknown - not logged" is the Investigator's answer; the schema must not fill a default.
    assert "source.ip" not in event.model_dump(by_alias=True, exclude_none=True)


def test_event_id_is_absent_until_the_store_assigns_one() -> None:
    assert _event().event_id is None
    assert _event(**{"event.id": "ev-88412"}).event_id == "ev-88412"


def test_crs_matched_rules_default_to_an_empty_list() -> None:
    assert _event().crs_matched_rules == []
    event = _event(**{"crs.matched_rules": ["942100", "932160"]})
    assert event.crs_matched_rules == ["942100", "932160"]


def test_the_decoded_text_is_a_separate_field_from_the_raw_line() -> None:
    """§11: rules run against both raw and decoded text, so both are kept."""
    event = _event(**{"url.query": "q=%3Cscript%3E", "event.decoded": "q=<script>"})
    assert event.url_query == "q=%3Cscript%3E"
    assert event.decoded == "q=<script>"


# --- immutability -----------------------------------------------------------------------------


def test_an_event_is_frozen_once_validated() -> None:
    event = _event()
    with pytest.raises(ValidationError):
        event.source_ip = "10.0.0.1"  # type: ignore[misc]


# --- uniform timestamp precision (regression) -------------------------------------------------


def test_timestamps_always_carry_six_fractional_digits() -> None:
    """Regression: whole seconds were stored as ``...31Z`` and fractions as ``...31.123000Z``.
    These are compared and ordered AS TEXT, and ``.`` sorts before ``Z``, so a later event sorted
    first. nginx logs whole seconds and Coraza logs fractions, so the mix is the normal case."""
    whole = _event(**{"@timestamp": "2026-11-24T12:02:31Z"}).timestamp
    fraction = _event(**{"@timestamp": "2026-11-24T12:02:31.123Z"}).timestamp
    assert whole == "2026-11-24T12:02:31.000000Z"
    assert fraction == "2026-11-24T12:02:31.123000Z"
    assert len(whole) == len(fraction)
    assert sorted([fraction, whole]) == [whole, fraction], "text order must be chronological"


def test_a_mixed_precision_sequence_sorts_chronologically_as_text() -> None:
    given = [
        "2026-11-24T12:02:31.900Z",
        "2026-11-24T12:02:31Z",
        "2026-11-24T12:02:32Z",
        "2026-11-24T12:02:31.100Z",
    ]
    stored = [_event(**{"@timestamp": t}).timestamp for t in given]
    assert sorted(stored) == [
        "2026-11-24T12:02:31.000000Z",
        "2026-11-24T12:02:31.100000Z",
        "2026-11-24T12:02:31.900000Z",
        "2026-11-24T12:02:32.000000Z",
    ]


def test_ingest_time_gets_the_same_treatment() -> None:
    assert _event(**{"ingest.time": "2026-11-24T12:02:35Z"}).ingest_time == (
        "2026-11-24T12:02:35.000000Z"
    )
