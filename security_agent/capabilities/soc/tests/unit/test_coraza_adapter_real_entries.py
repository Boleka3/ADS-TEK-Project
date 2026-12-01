"""The ``coraza_audit`` adapter against REAL entries from the pinned image (BUILD-SPEC §26).

Every field path here was read off real output from
``ghcr.io/coreruleset/coraza-crs@sha256:5f67cad0…``, not from documentation. The documented
ModSecurity v3 shape the adapter was first written against is wrong in five places, each of which
made a field silently ``None`` rather than raising:

===========================  =========================================  ====================
what                         documented / assumed                       actually
===========================  =========================================  ====================
matched rules                ``transaction.messages[]``                 top-level ``messages[]``
rule id                      ``…details.ruleId`` (string)               ``…data.id`` (int)
response status              ``response.http_code``                     ``response.status``
timestamp                    ISO 8601                                   ``2026/12/01 23:29:12``
header values                strings                                    lists of strings
===========================  =========================================  ====================

And §26's join question is settled here: ``transaction.id`` is **not unique** (16 real entries
carried only 9 distinct values), so the response header ``x-request-id`` is the only sound join.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from security_agent.capabilities.soc.adapters.coraza_audit import CorazaAuditAdapter
from security_agent.capabilities.soc.adapters.nginx_access import NginxAccessAdapter

pytestmark = pytest.mark.unit

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures"
INGEST_TIME = "2026-12-01T23:30:00.000000Z"


def _lines(name: str) -> list[str]:
    lines = [
        line
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert lines, f"{name} is empty; regenerate it with staging/probe.sh"
    return lines


def _rows(adapter, name: str, source: str) -> list[dict]:
    rows = []
    for n, line in enumerate(_lines(name)):
        result = adapter.parse(line, source=source, offset=n, ingest_time=INGEST_TIME)
        assert result.error is None, f"{name} line {n + 1} was rejected: {result.error}"
        assert result.event is not None
        rows.append(result.event.model_dump(by_alias=True))
    return rows


def audit_rows() -> list[dict]:
    return _rows(CorazaAuditAdapter(), "coraza_audit_real.jsonl", "fixture-coraza")


def access_rows() -> list[dict]:
    return _rows(NginxAccessAdapter(), "nginx_access_real.jsonl", "fixture-nginx")


# --- every real entry parses -------------------------------------------------------------------


def test_every_real_audit_entry_parses() -> None:
    """Every line, not a sample: `_rows` asserts `error is None` on each one."""
    rows = audit_rows()
    assert len(rows) == len(_lines("coraza_audit_real.jsonl"))
    assert len(rows) >= 16, "the probe set should not shrink"


def test_every_real_access_line_parses() -> None:
    rows = access_rows()
    assert len(rows) == len(_lines("nginx_access_real.jsonl"))
    assert len(rows) >= 16, "the probe set should not shrink"


# --- §26: the join -----------------------------------------------------------------------------


def test_coraza_transaction_id_is_not_unique_and_so_is_never_used_as_the_request_id() -> None:
    """The measurement that rules out the obvious join key.

    If this ever starts passing with distinct ids, the fixture changed — do not "fix" it by
    reinstating ``transaction.id`` as a fallback without re-measuring.
    """
    raw = [json.loads(line) for line in _lines("coraza_audit_real.jsonl")]
    tx_ids = [entry["transaction"]["id"] for entry in raw]
    assert len(set(tx_ids)) < len(tx_ids), "transaction.id was expected to collide"

    # ...and none of those colliding values is used as the parsed request id.
    parsed = {row["http.request.id"] for row in audit_rows()}
    assert parsed.isdisjoint(set(tx_ids))


def test_the_request_id_is_present_and_unique_on_every_real_entry() -> None:
    ids = [row["http.request.id"] for row in audit_rows()]
    assert all(ids), "every entry must carry the response X-Request-ID"
    assert len(set(ids)) == len(ids)


def test_every_audit_entry_joins_to_an_access_line() -> None:
    """§26's pass bar: the two logs must describe the same requests."""
    audit = audit_rows()
    audit_ids = {row["http.request.id"] for row in audit}
    access_ids = {row["http.request.id"] for row in access_rows()}
    assert audit_ids == access_ids
    # One id per request, none missing: the join is total, not partial.
    assert len(audit_ids) == len(audit)


def test_a_missing_response_header_yields_no_request_id_rather_than_a_guess() -> None:
    """No fallback. A request-header X-Request-ID is client-controlled and so spoofable, and
    `transaction.id` collides — either would look like a join while producing a wrong one."""
    entry = json.loads(_lines("coraza_audit_real.jsonl")[0])
    del entry["transaction"]["response"]["headers"]["x-request-id"]
    result = CorazaAuditAdapter().parse(
        json.dumps(entry), source="s", offset=0, ingest_time=INGEST_TIME
    )
    assert result.error is None, result.error
    assert result.event.model_dump(by_alias=True)["http.request.id"] is None


def test_a_client_supplied_request_id_header_is_not_trusted() -> None:
    entry = json.loads(_lines("coraza_audit_real.jsonl")[0])
    del entry["transaction"]["response"]["headers"]["x-request-id"]
    entry["transaction"]["request"]["headers"]["x-request-id"] = ["attacker-chosen"]
    result = CorazaAuditAdapter().parse(
        json.dumps(entry), source="s", offset=0, ingest_time=INGEST_TIME
    )
    assert result.error is None, result.error
    assert result.event.model_dump(by_alias=True)["http.request.id"] is None


# --- the five corrected field paths ------------------------------------------------------------


def test_matched_rule_ids_come_from_the_top_level_messages() -> None:
    rows = audit_rows()
    # Entry 3 is the XSS probe: libinjection, the script-tag vector, and the anomaly threshold.
    xss = rows[2]["crs.matched_rules"]
    assert "941100" in xss and "949110" in xss
    # Entry 7 is the sqlmap User-Agent: CRS scanner detection.
    assert "913100" in rows[6]["crs.matched_rules"]
    # Entry 4 is the SQL injection probe.
    assert "942100" in rows[3]["crs.matched_rules"]


def test_rule_ids_are_strings_even_though_coraza_writes_integers() -> None:
    for row in audit_rows():
        assert all(isinstance(rule_id, str) for rule_id in row["crs.matched_rules"])


def test_the_response_status_is_parsed() -> None:
    statuses = [row["http.response.status_code"] for row in audit_rows()]
    assert None not in statuses, "response.status, not response.http_code"
    assert set(statuses) <= {200, 401}
    assert statuses[7] == 401, "the failed login"


def test_the_timestamp_is_tz_aware_and_microsecond_precise() -> None:
    """Coraza's `timestamp` is naive local text; `unix_timestamp` is nanoseconds. Only the second
    one can be compared, and timestamps are compared as TEXT in the store."""
    for row in audit_rows():
        stamp = row["@timestamp"]
        assert stamp.endswith("Z"), stamp
        assert len(stamp) == len("2026-12-01T23:29:12.123456Z"), stamp
    # Monotonic in probe order, which text comparison must also give.
    stamps = [row["@timestamp"] for row in audit_rows()]
    assert stamps == sorted(stamps)


def test_the_original_coraza_timestamp_is_kept_verbatim() -> None:
    row = audit_rows()[0]
    assert "/" in row["event.original_time"], "the raw Coraza form is evidence; keep it"


def test_list_valued_headers_are_unwrapped_not_stringified() -> None:
    for row in audit_rows():
        agent = row["user_agent.original"]
        if agent is not None:
            assert not agent.startswith("["), f"header value left as a list: {agent!r}"
    assert "sqlmap" in audit_rows()[6]["user_agent.original"]


def test_the_host_matches_the_access_log_host() -> None:
    """Coraza reports `127.0.0.1:8088`; nginx `$host` logs `127.0.0.1`. One of them has to give,
    or §12 would correlate on a key that never matches."""
    audit_hosts = {row["destination.domain"] for row in audit_rows()}
    access_hosts = {row["destination.domain"] for row in access_rows()}
    assert audit_hosts == access_hosts, (audit_hosts, access_hosts)


# --- part C, and B9 on the parsed fields -------------------------------------------------------


def test_part_c_carries_the_post_body() -> None:
    """The §25 scenario-1 route: a login payload Sigma URL rules can never see."""
    bodies = [row["http.request.body"] for row in audit_rows()]
    assert any(body for body in bodies), "audit parts must include C"
    assert bodies[7], "the JSON login POST must have a body"


def test_no_parsed_field_of_any_real_entry_contains_a_planted_secret() -> None:
    planted = (
        "hunter2",
        "admin123",
        "YWRtaW46aHVudGVyMg==",
        "c29jLXRlc3Qtc2lnbmF0dXJl",
        "4242424242424242",
        "sid-hunter2-abc",
    )
    leaks: list[str] = []
    for n, row in enumerate(audit_rows(), 1):
        for key, value in row.items():
            text = json.dumps(value) if not isinstance(value, str) else value
            for secret in planted:
                if secret in text:
                    leaks.append(f"entry {n}: {key} contains {secret[:12]}")
    assert leaks == [], "B9 violated on parsed fields:\n" + "\n".join(leaks)


def test_the_attack_evidence_survives_in_the_decoded_field() -> None:
    decoded = audit_rows()[2]["event.decoded"] or ""
    assert "script" in decoded.lower()


# --- an operational failure mode found by hitting it -------------------------------------------


def test_a_nul_padded_line_is_rejected_rather_than_ingested() -> None:
    r"""Truncating a live log without making nginx reopen it leaves a SPARSE file.

    nginx keeps writing at its previous offset, so the file begins with thousands of ``\0`` bytes
    and the first "line" is NUL padding followed by a real entry. This really happened: a
    ``: > access.log`` without restarting the WAF produced a 9470-byte file whose first 96 bytes
    were ``\0``, and ingest reported ``1 malformed`` for each source.

    Being rejected and COUNTED is the correct behaviour (§10, and CLAUDE.md: empty results are
    their own kind, never "benign"). What must never happen is a NUL-prefixed line being stored as
    if it were an event. ``staging/reset.sh`` restarts the WAF after truncating for this reason.
    """
    real = _lines("coraza_audit_real.jsonl")[0]
    padded = "\0" * 96 + real

    result = CorazaAuditAdapter().parse(
        padded, source="s", offset=0, ingest_time=INGEST_TIME
    )
    assert result.event is None, "a NUL-padded line must not become an event"
    assert result.error is not None and "JSON" in result.error
