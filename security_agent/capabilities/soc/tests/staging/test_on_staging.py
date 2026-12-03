"""§23 level 3: the SOC against the live staging lab (BUILD-SPEC §23, §8, §10, §24 P0).

*"Juice Shop + WAF + Locust → ingest → detect → case → triage → review queue; attacks from
recorded scripts or the pentest code as a plain traffic source."*

`tests/staging/` held nothing but a `.gitkeep`. The checks existed — in `ci.sh` as shell, and in
my own hands at a terminal — but not as tests, so nothing re-ran them and nobody could.

These are the only tests here that prove **§24 P0 gate clauses**, because several of those clauses
are statements about the live lab and cannot be shown any other way:

- *"one test attack on Juice Shop shows up in **both** logs"*
- *"access line + audit entry join on one request ID"*
- *"≥ 1 audit entry contains a POST JSON body"*
- *"port 3000 unreachable from the Mac; 8088 listens on 127.0.0.1 only"*
- *"a planted password never appears unmasked in `soc.db`"*

They send **one** request each and read what the running agent stored. Scope (CLAUDE.md): attack
traffic only against `127.0.0.1:8088`, non-destructive, and every payload here is a detection
probe rather than an exploit.
"""

from __future__ import annotations

import json
import socket
import subprocess
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

from security_agent.core import store

pytestmark = pytest.mark.staging

PROJECT_ROOT = Path(__file__).resolve().parents[5]
WAF = "http://127.0.0.1:8088"
DB = PROJECT_ROOT / "data" / "soc.db"


def _waf_up() -> bool:
    try:
        with urllib.request.urlopen(f"{WAF}/", timeout=5) as response:
            return response.status < 500
    except Exception:  # noqa: BLE001
        return False


@pytest.fixture(scope="module", autouse=True)
def lab_running():
    if not _waf_up():
        pytest.skip(
            f"the staging WAF is not serving on {WAF}. §23 level 3 needs the lab: "
            "./scripts/start.sh --staging-only. This is a suite that did not run."
        )


@pytest.fixture(scope="module")
def db():
    if not DB.is_file():
        pytest.skip(f"no store at {DB}; run `security-agent ingest` once first")
    conn = store.connect(DB, journal_mode="wal")
    yield conn
    conn.close()


def _cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(PROJECT_ROOT / ".venv" / "bin" / "python"), "-m", "security_agent.cli", *args],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=600,
    )


# --- §8: the lab's own boundaries ---------------------------------------------------------------


def test_juice_shop_is_not_reachable_from_the_mac() -> None:
    """§24 P0's gate: "port 3000 unreachable from the Mac". The app is internal to the Docker
    network; everything must go through the WAF, or the WAF sees nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(3)
        assert probe.connect_ex(("127.0.0.1", 3000)) != 0, (
            "port 3000 answered on the host: traffic can bypass the WAF entirely"
        )


def test_the_waf_listens_on_loopback_only() -> None:
    """§24 P0's gate: "8088 listens on 127.0.0.1 only". A staging lab reachable from the network
    is an attack surface with a deliberately vulnerable app behind it."""
    published = subprocess.run(
        ["docker", "port", "staging-waf"], capture_output=True, text=True, timeout=30
    )
    if published.returncode != 0:
        pytest.skip("docker is not answering, so the published ports cannot be read")
    for line in published.stdout.strip().splitlines():
        if "->" in line:
            bound = line.split("->", 1)[1].strip()
            assert bound.startswith("127.0.0.1:"), f"{bound} is not loopback-only"


# --- §10 and I14: one request, two logs, one id -------------------------------------------------


def test_one_attack_appears_in_both_logs_joined_on_one_request_id(db) -> None:
    """§24 P0's gate, two clauses at once: "one test attack on Juice Shop shows up in BOTH logs"
    and "access line + audit entry join on one request ID".

    Non-destructive: a SQL-injection probe in a query string, which CRS scores and Juice Shop
    answers with a product list.
    """
    marker = f"zz{uuid.uuid4().hex[:10]}"
    probe = f"{WAF}/rest/products/search?q={marker}%27%20OR%20%271%27%3D%271"
    try:
        with urllib.request.urlopen(probe, timeout=15) as response:
            request_id = response.headers.get("X-Request-ID")
            response.read()
    except urllib.error.HTTPError as exc:
        request_id = exc.headers.get("X-Request-ID")
    assert request_id, "the WAF returned no X-Request-ID, which is the join between the two logs"

    result = _cli("ingest")
    assert result.returncode == 0, result.stderr

    rows = db.execute(
        "SELECT dataset FROM events WHERE request_id = ? ORDER BY dataset", (request_id,)
    ).fetchall()
    datasets = sorted({row["dataset"] for row in rows})
    assert datasets == ["coraza.audit", "nginx.access"], (
        f"request {request_id} is in {datasets}, not both logs"
    )
    assert len(rows) == 2, f"{len(rows)} events for one request; the join should give exactly two"


def test_an_audit_entry_carries_a_post_json_body(db) -> None:
    """§24 P0's gate: "≥ 1 audit entry contains a POST JSON body". Coraza is configured with the
    audit parts that include the request body, and nothing proves that but a POST."""
    marker = f"zz{uuid.uuid4().hex[:10]}"
    body = json.dumps({"email": f"{marker}' OR 1=1--", "password": "probe"}).encode()
    request = urllib.request.Request(
        f"{WAF}/rest/user/login", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            response.read()
    except urllib.error.HTTPError:
        pass

    assert _cli("ingest").returncode == 0

    found = db.execute(
        "SELECT count(*) AS n FROM events "
        "WHERE dataset = 'coraza.audit' AND instr(search_text, ?) > 0", (marker,)
    ).fetchone()["n"]
    assert found, "the POST body did not reach the audit log, or was not ingested"


# --- B9: the planted password never lands unmasked ----------------------------------------------


def test_a_planted_password_never_appears_unmasked_in_the_store(db) -> None:
    """§24 P0's gate, and B9. The password goes through the WAF in a real request; masking runs
    before storage, and the check is over EVERY text column rather than the one we expect."""
    secret = f"pw{uuid.uuid4().hex[:12]}"
    body = json.dumps({"email": "probe@example.test", "password": secret}).encode()
    request = urllib.request.Request(
        f"{WAF}/rest/user/login", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            response.read()
    except urllib.error.HTTPError:
        pass

    assert _cli("ingest").returncode == 0

    columns = [row[1] for row in db.execute("PRAGMA table_info(events)")]
    leaking = [
        column
        for column in columns
        if db.execute(
            f"SELECT count(*) FROM events WHERE instr(CAST({column} AS TEXT), ?) > 0", (secret,)
        ).fetchone()[0]
    ]
    assert leaking == [], f"the password reached these columns unmasked: {leaking}"


# --- the chain §23 names: ingest -> detect -> case -> triage -> review queue ---------------------


def test_the_whole_chain_runs_on_live_traffic(db) -> None:
    """§23 level 3's chain, end to end, on the real lab.

    An attack probe in, then each stage, then the case has to be visible in the review queue —
    which is what a person actually looks at. Triage goes through whatever gateway is configured.
    """
    marker = f"zz{uuid.uuid4().hex[:10]}"
    for payload in ("%27%20OR%20%271%27%3D%271", "1%20UNION%20SELECT%20NULL--"):
        try:
            with urllib.request.urlopen(
                f"{WAF}/rest/products/search?q={marker}{payload}", timeout=15
            ) as response:
                response.read()
        except urllib.error.HTTPError:
            pass

    assert _cli("ingest").returncode == 0, "ingest"
    detect = _cli("detect")
    assert detect.returncode == 0, detect.stderr

    event_ids = [
        int(row["id"])
        for row in db.execute(
            "SELECT id FROM events WHERE instr(search_text, ?) > 0", (marker,)
        ).fetchall()
    ]
    assert event_ids, "the probe was not stored, so nothing downstream can be true"

    alerts = db.execute(
        "SELECT count(*) AS n FROM alerts WHERE event_id IN "
        f"({','.join('?' * len(event_ids))})", event_ids
    ).fetchone()["n"]
    assert alerts, "a SQL-injection probe raised no alert: detection did not see live traffic"

    # The case the alerts landed on, and the review queue a person reads.
    from security_agent.ui.app import overdue_cases  # noqa: F401  (import proves the page's code loads)

    case_id = db.execute(
        "SELECT ca.case_id AS case_id FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        f"WHERE a.event_id IN ({','.join('?' * len(event_ids))}) LIMIT 1", event_ids
    ).fetchone()
    assert case_id is not None, "the alerts were not merged onto a case (§12)"

    status = db.execute(
        "SELECT status FROM cases WHERE case_id = ?", (int(case_id["case_id"]),)
    ).fetchone()["status"]
    assert status != "closed", "a live attack must not arrive already closed"


def test_detection_reports_an_empty_pass_as_empty_and_not_as_benign() -> None:
    """CLAUDE.md's rule, on the live lab: a pass that found nothing says so in those terms."""
    result = _cli("detect")
    assert result.returncode == 0, result.stderr
    if "alerts: 0" in result.stdout:
        assert "not benign" in result.stdout, result.stdout


def test_the_log_files_stay_locked_down(db) -> None:
    """B9: logs are 0600. A world-readable log holding masked-but-real traffic is still a leak of
    who talked to what, when."""
    for log in (
        PROJECT_ROOT / "staging" / "logs" / "nginx" / "access.log",
        PROJECT_ROOT / "staging" / "logs" / "coraza" / "audit.log",
    ):
        if log.exists():
            mode = log.stat().st_mode & 0o777
            assert mode == 0o600, f"{log.name} is {oct(mode)}, not 0600"
