"""Turning a case into a verification task (BUILD-SPEC §19, §16).

§19's contract was complete and called only from tests: nothing in the running system proposed a
task, so §16's "Approve pentest check" button had nothing to approve. These cover the piece that
was missing, and the two mistakes it took to get the mapping right.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.verification import (
    SEED_TEMPLATES,
    VERIFY_TAG_PREFIX,
    NotVerifiable,
    approve_verification,
    payload_class_of,
    plan_for_case,
)
from security_agent.core import store

pytestmark = pytest.mark.unit

NOW = "2026-12-02T12:00:00.000000Z"
_n = [0]


def _lab():
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    CaseBuilder(conn).ensure_schema()
    conn.execute(
        "INSERT INTO cases (case_id, source_ip, destination, opened_at, last_alert_at, status, "
        "evidence_state, severity, priority, alert_count) "
        "VALUES (1, '172.18.0.1', 'staging', ?, ?, 'needs_human', 'observed', 'High', 3, 1)",
        (NOW, NOW),
    )
    return conn


def _alert(conn, *, rule_id: str, rule_title: str, tags: str, severity: str = "High",
           method: str = "POST", path: str = "/rest/user/login", query: str = "email=x%27+OR+1"):
    _n[0] += 1
    raw = json.dumps({"n": _n[0]})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": NOW, "event.original_time": NOW,
                "event.dataset": "nginx.access", "http.request.id": f"rid-{_n[0]}",
                "source.ip": "172.18.0.1", "destination.domain": "staging",
                "http.request.method": method, "url.path": path, "url.query": query,
                "http.response.status_code": 200, "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{_n[0]}".encode()).hexdigest(),
                "raw.masked": False, "ingest.source": "t", "ingest.offset": _n[0],
                "ingest.time": NOW,
            }
        )
    )
    event_id = conn.execute(
        "SELECT id FROM events WHERE request_id = ?", (f"rid-{_n[0]}",)
    ).fetchone()["id"]
    conn.execute(
        "INSERT INTO alerts (event_id, request_id, source_ip, rule_id, rule_title, rule_version, "
        "rule_sha256, severity, source, tags, detected_at, run_id) "
        "VALUES (?, 'rid', '172.18.0.1', ?, ?, 'v1', 'x', ?, 'sigma', ?, ?, 1)",
        (event_id, rule_id, rule_title, severity, tags, NOW),
    )
    alert_id = conn.execute("SELECT max(id) AS m FROM alerts").fetchone()["m"]
    conn.execute(
        "INSERT INTO case_alerts (case_id, alert_id, added_at) VALUES (1, ?, ?)", (alert_id, NOW)
    )
    conn.commit()
    return alert_id


# --- the mapping, and the two ways I got it wrong first -----------------------------------------


def test_a_rule_declares_its_own_verification_through_a_tag() -> None:
    """The rule that detects a thing names what would settle it. Declarative, travels with the
    rule, and survives a retitling."""
    assert payload_class_of("7a1c-uuid", "attack.t1190,verify.sqli", "SQLi") == "sqli"
    assert payload_class_of("7a1c-uuid", "verify.xss-reflected", "XSS") == "xss-reflected"


def test_a_sigma_uuid_is_not_read_as_a_crs_family() -> None:
    """MISTAKE 1. The first version matched on `family_of(rule_id)`, which takes the first three
    characters. A Sigma rule's id is a UUID, so every Sigma alert came back as family "7a1" and
    every real case in the lab reported "not verifiable"."""
    assert payload_class_of("7a1c6e2b-4d58-4f31-9f0a-1b2c3d4e5f01", "attack.t1190", "SQLi") is None
    assert payload_class_of("7a1c6e2b-4d58", "attack.t1190,verify.sqli", "SQLi") == "sqli"


def test_a_stored_crs_rule_id_has_its_prefix_stripped() -> None:
    """MISTAKE 2. Alerts store `crs:942100`, and `family_of("crs:942100")` returns "crs". Every
    CRS alert was unverifiable until the prefix was stripped."""
    assert payload_class_of("crs:942100", "crs,crs-family-942", "CRS 942100") == "sqli"
    assert payload_class_of("crs:941100", "crs,crs-family-941", "CRS 941100") == "xss-reflected"
    assert payload_class_of("crs:932160", "crs,crs-family-932", "CRS 932160") == (
        "rce-command-injection"
    )


def test_a_family_that_is_detected_but_not_verifiable_maps_to_nothing() -> None:
    assert payload_class_of("crs:913100", "crs,crs-family-913", "CRS 913100") is None
    assert payload_class_of("crs:949110", "crs,crs-family-949", "CRS 949110") is None


def test_a_verify_tag_naming_an_unknown_class_is_not_verifiable() -> None:
    """A tag is a claim, not an instruction: if no templates exist for the class, there is nothing
    to send."""
    assert payload_class_of("7a1c-uuid", "verify.quantum-injection", "x") is None


def test_every_payload_class_has_templates_and_every_template_is_a_reference() -> None:
    """B10: seeds must be the pentest capability's own templates. §19's contract enforces the
    prefix; this keeps the table honest at the source."""
    from security_agent.core.orchestrator.tasks import _SEED_SHAPE

    assert SEED_TEMPLATES, "a mapping with no classes would make nothing verifiable"
    for payload_class, seeds in SEED_TEMPLATES.items():
        assert seeds, f"{payload_class} has no templates"
        for seed in seeds:
            assert any(seed.startswith(prefix) for prefix in _SEED_SHAPE), seed


# --- the plan -----------------------------------------------------------------------------------


def test_the_plan_names_the_endpoint_from_the_event_not_the_rule() -> None:
    """A rule says what was attempted; the event says where."""
    conn = _lab()
    alert_id = _alert(conn, rule_id="7a1c-uuid", rule_title="SQL injection",
                      tags="verify.sqli", method="POST", path="/rest/user/login")

    plan = plan_for_case(conn, 1)
    assert plan.endpoint == "POST /rest/user/login"
    assert plan.payload_class == "sqli"
    assert plan.from_alert_id == alert_id


def test_the_parameter_is_the_name_and_never_the_value() -> None:
    """B10 again, at the smallest scale: the value is the attacker's text."""
    conn = _lab()
    _alert(conn, rule_id="7a1c-uuid", rule_title="SQL injection", tags="verify.sqli",
           query="email=%27+OR+1%3D1--&password=x")

    plan = plan_for_case(conn, 1)
    assert plan.parameter == "email"
    assert "OR" not in str(plan.parameter)
    assert "1=1" not in str(plan.parameter)


def test_the_worst_alert_decides() -> None:
    conn = _lab()
    _alert(conn, rule_id="crs:913100", rule_title="CRS 913100: scanner", tags="crs,crs-family-913",
           severity="Low")
    _alert(conn, rule_id="7a1c-uuid", rule_title="Command injection",
           tags="verify.rce-command-injection", severity="Critical")

    assert plan_for_case(conn, 1).payload_class == "rce-command-injection"


def test_a_case_with_nothing_verifiable_refuses_with_every_reason() -> None:
    conn = _lab()
    _alert(conn, rule_id="7a1c-uuid", rule_title="Honeytoken touched",
           tags="attack.credential-access,attack.t1078")
    _alert(conn, rule_id="crs:913100", rule_title="CRS 913100: scanner",
           tags="crs,crs-family-913")

    with pytest.raises(NotVerifiable) as exc:
        plan_for_case(conn, 1)
    assert "malicious by design" in str(exc.value)
    assert "no vulnerability to confirm" in str(exc.value)


def test_a_case_with_no_alerts_says_so() -> None:
    conn = _lab()
    with pytest.raises(NotVerifiable, match="no alerts"):
        plan_for_case(conn, 1)


def test_a_missing_table_is_not_a_case_with_nothing_to_verify() -> None:
    """"Could not look" is not "looked and found nothing" -- the same rule as everywhere else."""
    conn = store.connect(":memory:", journal_mode="memory")
    with pytest.raises(NotVerifiable, match="missing table"):
        plan_for_case(conn, 1)


# --- approval -----------------------------------------------------------------------------------


def test_approval_creates_an_approved_task(tmp_path) -> None:
    """§19: "Only a human approval creates a task." Proposing and approving happen in one human
    action because there is no earlier moment at which the SOC was allowed to ask."""
    from security_agent.core.orchestrator.tasks import TaskQueue

    conn = _lab()
    _alert(conn, rule_id="7a1c-uuid", rule_title="SQL injection", tags="verify.sqli")
    queue = TaskQueue(conn)

    task_id, plan = approve_verification(
        conn, queue, case_id=1, approved_by="boleka", at=NOW
    )
    row = queue.get(task_id)
    assert row["status"] == "approved"
    assert row["approved_by"] == "boleka"
    assert row["target"] == "staging-juice-shop", "§19 allows only the declared staging target"
    assert plan.payload_class == "sqli"


def test_a_refused_verification_leaves_no_task_behind(tmp_path) -> None:
    from security_agent.core.orchestrator.tasks import TaskQueue

    conn = _lab()
    _alert(conn, rule_id="7a1c-uuid", rule_title="Honeytoken touched", tags="attack.t1078")
    queue = TaskQueue(conn)

    with pytest.raises(NotVerifiable):
        approve_verification(conn, queue, case_id=1, approved_by="boleka", at=NOW)
    assert queue.pending_approval() == []
    assert conn.execute("SELECT count(*) AS n FROM tasks").fetchone()["n"] == 0


def test_the_four_shipped_rules_that_claim_verification_are_the_ones_we_expect() -> None:
    """A guard on the rules themselves: a `verify.` tag added to a rule by accident would create
    verification tasks for something a reproduction cannot settle."""
    from pathlib import Path

    rules_dir = Path(__file__).resolve().parents[5] / "rules" / "sigma"
    tagged = {}
    for path in sorted(rules_dir.glob("*.yml")):
        for line in path.read_text().splitlines():
            line = line.strip()
            if line.startswith(f"- {VERIFY_TAG_PREFIX}"):
                tagged[path.name] = line[2:]

    assert tagged == {
        "web_command_injection.yml": "verify.rce-command-injection",
        "web_path_traversal.yml": "verify.lfi-path-traversal",
        "web_sqli_in_uri.yml": "verify.sqli",
        "web_xss_in_uri.yml": "verify.xss-reflected",
    }, tagged
    for tag in tagged.values():
        assert tag[len(VERIFY_TAG_PREFIX):] in SEED_TEMPLATES, tag
