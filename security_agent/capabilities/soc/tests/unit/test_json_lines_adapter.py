"""The ``json_lines`` adapter (BUILD-SPEC §10, I4, §23 level 1).

§10 deferred "the JSON app-log adapter" until a client had such logs. The bar it has to clear is
not "the line parses" -- it is **the same alert fires**. A format we can read but cannot detect on
would be worse than no adapter, because the pipeline would look healthy while detecting nothing.
So the last tests here run a real attack line in a third-party JSON format through the real Sigma
rules and assert the alert.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc import adapters
from security_agent.capabilities.soc.adapters.json_lines import JsonLinesAdapter
from security_agent.capabilities.soc.detection.engine import DetectionEngine
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.core import store
from security_agent.core.ledger import Ledger

pytestmark = pytest.mark.unit

PROJECT_ROOT = Path(__file__).resolve().parents[5]
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"
INGEST_TIME = "2026-12-06T09:00:00Z"
NOW = "2026-12-06T09:00:01.000000Z"


def _parse(line: str, **options):
    adapter = adapters.get("json_lines", **options)
    return adapter.parse(line, source="test", offset=1, ingest_time=INGEST_TIME)


# --- it is registered, like any other adapter --------------------------------------------------


def test_the_adapter_is_registered_by_type() -> None:
    """§10: "adapters register by type", so a new producer is a config line, not a rewrite."""
    assert "json_lines" in adapters.registered_types()
    assert isinstance(adapters.get("json_lines"), JsonLinesAdapter)


# --- a vendor's own key names, supplied by config ----------------------------------------------


def test_a_vendors_key_names_are_read_from_the_field_map() -> None:
    """The point of the adapter: nothing about this log matches our staging format, and no Python
    changes to read it."""
    line = json.dumps(
        {
            "ts": "2026-12-06T08:59:00+00:00",
            "cli": "203.0.113.9",
            "vhost": "shop.example.test",
            "verb": "POST",
            "target": "/rest/user/login",
            "qs": "next=/account",
            "rc": "401",
            "ua": "curl/8.4",
        }
    )
    result = _parse(
        line,
        strict=True,
        field_map={
            "ts": "@timestamp",
            "cli": "source.ip",
            "vhost": "destination.domain",
            "verb": "http.request.method",
            "target": "url.path",
            "qs": "url.query",
            "rc": "http.response.status_code",
            "ua": "user_agent.original",
        },
    )
    assert result.error is None, result.error
    event = result.event
    assert event is not None
    assert event.source_ip == "203.0.113.9"
    assert event.destination_domain == "shop.example.test"
    assert event.method == "POST"
    assert event.url_path == "/rest/user/login"
    assert event.url_query == "next=/account"
    # A string status from a producer that quotes its numbers is coerced, not rejected.
    assert event.status_code == 401
    assert event.user_agent == "curl/8.4"
    assert event.dataset == "json.access"


def test_nested_keys_are_addressable_with_dots() -> None:
    """AWS, Cloudflare and most app frameworks nest the request under its own object, so this is
    the common case rather than an exotic one."""
    line = json.dumps(
        {
            "time": "2026-12-06T08:59:00Z",
            "request": {"method": "GET", "uri": "/search", "query": "q=shoes"},
            "client": {"ip": "198.51.100.4"},
        }
    )
    result = _parse(
        line,
        strict=True,
        field_map={
            "time": "@timestamp",
            "request.method": "http.request.method",
            "request.uri": "url.path",
            "request.query": "url.query",
            "client.ip": "source.ip",
        },
    )
    assert result.error is None, result.error
    assert result.event is not None
    assert result.event.method == "GET"
    assert result.event.url_path == "/search"
    assert result.event.source_ip == "198.51.100.4"


def test_a_full_target_in_one_key_is_split_into_path_and_query() -> None:
    """Many producers log `/search?q=x` in a single field. Without the split, every URL-query rule
    would see an empty `url.query` and match nothing."""
    line = json.dumps({"time": "2026-12-06T08:59:00Z", "request_uri": "/search?q=1%20OR%201=1"})
    result = _parse(line, strict=True,
                    field_map={"time": "@timestamp", "request_uri": "url.path"})
    assert result.event is not None
    assert result.event.url_path == "/search"
    assert result.event.url_query == "q=1%20OR%201=1"
    # the prepare step decoded it for §11's rules
    assert "1 OR 1=1" in (result.event.decoded or "")


# --- it rejects and counts rather than guessing (§10) ------------------------------------------


@pytest.mark.parametrize(
    "line,expected",
    [
        ("", "empty line"),
        ("not json at all", "not a JSON object line"),
        ("{bad json", "not valid JSON"),
        ("[1, 2, 3]", "not a JSON object line"),
    ],
)
def test_a_line_that_does_not_fit_is_rejected_with_a_reason(line: str, expected: str) -> None:
    result = _parse(line)
    assert result.event is None
    assert expected in (result.error or "")


def test_a_line_with_no_mapped_timestamp_is_rejected_and_says_what_to_configure() -> None:
    """An event with no time cannot be correlated, timelined or aged out, so a silent default
    would be worse than a rejection. §10: reject and count, never guess."""
    line = json.dumps({"cli": "203.0.113.9", "target": "/"})
    result = _parse(line, strict=True, field_map={"cli": "source.ip", "target": "url.path"})
    assert result.event is None
    assert "no value for @timestamp" in (result.error or "")
    assert "field_map" in (result.error or ""), "the error should say how to fix it"


def test_a_typod_field_map_target_fails_at_startup_rather_than_dropping_the_field() -> None:
    """A mapping to a field that does not exist would otherwise be accepted and silently drop the
    value -- the shape of the `handoff.allowed_targets` defect (config read by nothing)."""
    with pytest.raises(ValueError, match="unknown event field"):
        adapters.get("json_lines", field_map={"ts": "url.pathh"})


def test_strict_mode_needs_a_map_and_uses_only_it() -> None:
    with pytest.raises(ValueError, match="needs a field_map"):
        adapters.get("json_lines", strict=True)
    # In strict mode a key the map does not name is NOT picked up by a built-in default.
    # `remote_addr` IS a default key, and the map deliberately does not name it.
    line = json.dumps(
        {"ts": "2026-12-06T08:59:00Z", "tgt": "/admin", "remote_addr": "203.0.113.9"}
    )
    result = _parse(line, strict=True, field_map={"ts": "@timestamp", "tgt": "url.path"})
    assert result.event is not None, result.error
    assert result.event.url_path == "/admin"
    assert result.event.source_ip is None, "strict mode must not apply the default key names"


def test_a_line_carrying_only_a_timestamp_is_rejected_not_stored_as_an_empty_event() -> None:
    """Found by measuring: a nested log read with no `field_map` mapped the timestamp and nothing
    else, so it stored an event with no IP, no path and no method -- the pipeline looked healthy
    while detection had nothing to match on. That is a config error, so it is a counted rejection
    (§10) rather than a silent success."""
    line = json.dumps({"time": "2026-12-06T08:59:00Z", "request": {"uri": "/x"}})
    result = _parse(line, strict=True, field_map={"time": "@timestamp"})
    assert result.event is None
    assert "nothing about the request" in (result.error or "")


def test_the_convenience_defaults_read_a_common_log_without_configuration() -> None:
    """Not a claim to understand any vendor's format -- just a usable first look at an unknown
    log, which is why a real deployment pins `field_map`."""
    line = json.dumps(
        {
            "timestamp": "2026-12-06T08:59:00Z",
            "client_ip": "203.0.113.9",
            "method": "GET",
            "path": "/admin",
            "status": 403,
        }
    )
    result = _parse(line)
    assert result.event is not None
    assert result.event.source_ip == "203.0.113.9"
    assert result.event.url_path == "/admin"
    assert result.event.status_code == 403


# --- B9: masking is inherited, and that has to be true for THIS adapter too --------------------


def test_a_secret_in_a_mapped_field_is_masked_like_any_other_adapter() -> None:
    """B9/P0: a planted password must not appear unmasked anywhere. Masking lives in the base
    class, but "it should be inherited" is not evidence -- this asserts it on a mapped field and
    on the raw line."""
    secret = "hunter2"
    line = json.dumps(
        {
            "time": "2026-12-06T08:59:00Z",
            "target": "/login",
            "qs": f"user=admin&password={secret}",
            "body": json.dumps({"email": "a@b.test", "password": secret}),
        }
    )
    result = _parse(
        line,
        strict=True,
        field_map={
            "time": "@timestamp",
            "target": "url.path",
            "qs": "url.query",
            "body": "http.request.body",
        },
    )
    assert result.event is None or result.error is None
    event = result.event
    assert event is not None
    assert event.raw_masked is True
    for field_name, value in (
        ("url.query", event.url_query),
        ("http.request.body", event.request_body),
        ("event.decoded", event.decoded),
        ("raw.line", event.raw_line),
    ):
        assert secret not in (value or ""), f"{secret!r} survived in {field_name}"


# --- the real bar: the same alert fires --------------------------------------------------------


def _store(tmp_path: Path):
    conn = store.connect(":memory:", journal_mode="memory")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    engine = DetectionEngine(conn, ledger, rules_dir=RULES_DIR, clock=lambda: NOW)
    engine.ensure_schema()
    return conn, events, engine


#: One SQL-injection request, written three ways: our staging nginx format, a third-party JSON
#: format with entirely different key names, and the same in a nested shape.
_ATTACK_QUERY = "id=1' UNION SELECT username, password FROM users--"


def _nginx_line() -> str:
    return json.dumps(
        {
            "time": "2026-12-06T08:59:00+00:00",
            "request_id": "aaaabbbbccccdddd",
            "remote_addr": "203.0.113.9",
            "host": "shop.example.test",
            "method": "GET",
            "uri": "/rest/products/search",
            "query": _ATTACK_QUERY,
            "status": 200,
            "user_agent": "sqlmap/1.8",
        }
    )


def _vendor_line() -> str:
    return json.dumps(
        {
            "ts": "2026-12-06T08:59:00+00:00",
            "cli": "203.0.113.9",
            "vhost": "shop.example.test",
            "verb": "GET",
            "target": "/rest/products/search",
            "qs": _ATTACK_QUERY,
            "rc": 200,
            "ua": "sqlmap/1.8",
        }
    )


_VENDOR_MAP = {
    "ts": "@timestamp",
    "cli": "source.ip",
    "vhost": "destination.domain",
    "verb": "http.request.method",
    "target": "url.path",
    "qs": "url.query",
    "rc": "http.response.status_code",
    "ua": "user_agent.original",
}


def _alerts_for(tmp_path: Path, adapter, line: str, *, offset: int) -> set[str]:
    conn, events, engine = _store(tmp_path)
    result = adapter.parse(line, source="s", offset=offset, ingest_time=INGEST_TIME)
    assert result.error is None, result.error
    assert result.event is not None
    events.insert(result.event)
    engine.run_once()
    return {
        str(row["rule_title"])
        for row in conn.execute("SELECT rule_title FROM alerts").fetchall()
    }


def test_the_same_attack_in_a_third_party_json_format_fires_the_same_rules(
    tmp_path: Path,
) -> None:
    """The acceptance bar for a new adapter. The rules key on technique, not on a dataset name or
    a destination host, so a format they were never written against must still raise them --
    measured here rather than assumed."""
    nginx_alerts = _alerts_for(
        tmp_path, adapters.get("nginx_access"), _nginx_line(), offset=10
    )
    vendor_alerts = _alerts_for(
        tmp_path,
        adapters.get("json_lines", strict=True, field_map=_VENDOR_MAP),
        _vendor_line(),
        offset=20,
    )
    assert nginx_alerts, "the fixture must be an attack the rules actually catch"
    assert vendor_alerts == nginx_alerts, (
        "a third-party JSON format detected differently from our own: "
        f"nginx={sorted(nginx_alerts)} vendor={sorted(vendor_alerts)}"
    )


def test_a_configured_dataset_name_does_not_change_what_is_detected(tmp_path: Path) -> None:
    """Detection excludes only the canary dataset, so naming a source does not gate it. Pinned
    because a future dataset filter would silently stop detecting on client logs."""
    alerts = _alerts_for(
        tmp_path,
        adapters.get(
            "json_lines", strict=True, field_map=_VENDOR_MAP, dataset="confira.waf"
        ),
        _vendor_line(),
        offset=30,
    )
    assert alerts
