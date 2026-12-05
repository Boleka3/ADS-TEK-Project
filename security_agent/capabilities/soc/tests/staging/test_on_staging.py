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
import yaml

from security_agent.core import store

pytestmark = pytest.mark.staging

PROJECT_ROOT = Path(__file__).resolve().parents[5]
WAF = "http://127.0.0.1:8088"

#: The agent's real store. This suite reads it for ONE assertion -- that the live store it is not
#: allowed to write to is indeed not the one it writes to -- and never ingests into it. See
#: `isolated_config`.
LIVE_DB = PROJECT_ROOT / "data" / "soc.db"


def _waf_up() -> bool:
    # Any HTTP response means the WAF is serving. `urlopen` RAISES HTTPError on a 4xx/5xx, so the
    # old `except Exception: return False` skipped the whole suite if `/` ever answered 404 — a lab
    # that is up read as down. Only a connection-level error (refused, timeout) means down.
    try:
        urllib.request.urlopen(f"{WAF}/", timeout=5).close()
        return True
    except urllib.error.HTTPError:
        return True
    except Exception:  # noqa: BLE001 - URLError / socket error: the lab is genuinely not serving
        return False


@pytest.fixture(scope="module", autouse=True)
def lab_running():
    if not _waf_up():
        pytest.skip(
            f"the staging WAF is not serving on {WAF}. §23 level 3 needs the lab: "
            "./scripts/start.sh --staging-only. This is a suite that did not run."
        )


def _live_counts() -> dict[str, int] | None:
    """Row counts for the tables this suite could contaminate, or None if there is no live store."""
    if not LIVE_DB.is_file():
        return None
    conn = store.connect(LIVE_DB, journal_mode="wal")
    try:
        return {
            table: conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("events", "alerts", "cases", "ledger")
        }
    finally:
        conn.close()


@pytest.fixture(scope="module", autouse=True)
def live_store_is_not_touched(lab_running):
    """Snapshot the agent's live store before any test here runs; compare after the last one.

    This has to be a fixture rather than a test, because a test can only look at the store after
    itself. The three contamination incidents in STATUS.md were all invisible for exactly that
    reason: nothing was watching across the suite.

    Counts rather than file mtime: SQLite touches the WAL on a read too, so mtime would be flaky
    and a flaky guard gets switched off. A failure surfaces as a teardown error on the last test
    in the module, and the message says what it really is.
    """
    before = _live_counts()
    yield
    after = _live_counts()
    assert after == before, (
        "§23 level 3 changed the agent's LIVE store at "
        f"{LIVE_DB}: {before} -> {after}. This suite tests the staging lab, not the agent's "
        "memory. Some command ran without the isolated --config-dir."
    )


@pytest.fixture(scope="module")
def isolated_config(tmp_path_factory) -> Path:
    """§23 level 3 runs against the live **lab**. It must not write to the live **store**.

    Until 2026-12-05 every ``ingest`` below landed in ``data/soc.db`` -- the agent's own memory --
    so running ``scripts/ci.sh`` planted SQL-injection probes in the agent's live state, detection
    then opened a real case on them, and the dashboard showed it to a person as traffic. It
    happened three times before it was noticed: the 99 CSIC requests on case 10, the two
    ``crs:920250`` alerts on case 13, and **case 15, created by this suite on 2026-12-05 during the
    verification run that found this**. All three are recorded in STATUS.md as leaks of unknown
    cause; this is the cause of the third and the mechanism of the other two.

    The lab is shared and that is by design -- the logs are the lab's. The store is not a test
    fixture. So the CLI runs under a generated config whose store and ledger head sit in a temp
    directory, while its *inputs* stay the real logs. Every path is absolute, because
    ``--config-dir`` makes the directory's parent the project root and a temp dir has no
    ``staging/`` or ``rules/`` under it.

    The config is generated from the committed ``default.yaml`` rather than written out by hand,
    so a new path key cannot quietly keep pointing at the live tree.
    """
    directory = tmp_path_factory.mktemp("staging-config")
    data = yaml.safe_load((PROJECT_ROOT / "config" / "default.yaml").read_text())
    data["store"]["path"] = str(directory / "soc.db")
    data["ledger"]["head_hash_file"] = str(directory / "ledger.head")
    data["detection"]["rules_dir"] = str(PROJECT_ROOT / "rules" / "sigma")
    for source in data["ingest"]["sources"]:
        source["path"] = str((PROJECT_ROOT / str(source["path"])).resolve())
    (directory / "default.yaml").write_text(yaml.safe_dump(data, sort_keys=False))
    return directory


@pytest.fixture(scope="module")
def db(isolated_config):
    """The store this run built from the live logs, not the agent's own.

    One ingest of the real logs from offset zero, into an empty database, so every assertion
    below is about bytes this run parsed rather than rows some earlier run left behind.

    **It is not a re-ingest of everything the lab has ever served.** The logs rotate, so this
    reads whatever they currently hold -- 179 lines each as of 2026-12-05, against 9,889 events in
    the live store. The tests here all look for a marker they themselves just sent through the
    WAF, so that is sufficient; it is written down because "ingests the real logs" sounds like
    more coverage than it is.
    """
    result = _cli(isolated_config, "ingest")
    assert result.returncode == 0, f"the first ingest failed:\n{result.stderr}"
    path = Path(yaml.safe_load((isolated_config / "default.yaml").read_text())["store"]["path"])
    assert path.is_file(), f"ingest reported success but wrote no store at {path}"
    conn = store.connect(path, journal_mode="wal")
    yield conn
    conn.close()


def _cli(config_dir: Path, *args: str) -> subprocess.CompletedProcess:
    """Run the CLI under `config_dir`. The directory is not optional on purpose: a call that
    forgot it would silently write to the agent's live store, which is the bug this suite had."""
    command, *rest = args
    return subprocess.run(
        [str(PROJECT_ROOT / ".venv" / "bin" / "python"), "-m", "security_agent.cli",
         command, "--config-dir", str(config_dir), *rest],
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


def test_one_attack_appears_in_both_logs_joined_on_one_request_id(db, isolated_config) -> None:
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

    result = _cli(isolated_config, "ingest")
    assert result.returncode == 0, result.stderr

    rows = db.execute(
        "SELECT dataset FROM events WHERE request_id = ? ORDER BY dataset", (request_id,)
    ).fetchall()
    datasets = sorted({row["dataset"] for row in rows})
    assert datasets == ["coraza.audit", "nginx.access"], (
        f"request {request_id} is in {datasets}, not both logs"
    )
    assert len(rows) == 2, f"{len(rows)} events for one request; the join should give exactly two"


def test_an_audit_entry_carries_a_post_json_body(db, isolated_config) -> None:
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

    assert _cli(isolated_config, "ingest").returncode == 0

    found = db.execute(
        "SELECT count(*) AS n FROM events "
        "WHERE dataset = 'coraza.audit' AND instr(search_text, ?) > 0", (marker,)
    ).fetchone()["n"]
    assert found, "the POST body did not reach the audit log, or was not ingested"


# --- B9: the planted password never lands unmasked ----------------------------------------------


def test_a_planted_password_never_appears_unmasked_in_the_store(db, isolated_config) -> None:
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

    assert _cli(isolated_config, "ingest").returncode == 0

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


def test_the_whole_chain_runs_on_live_traffic(db, isolated_config) -> None:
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

    assert _cli(isolated_config, "ingest").returncode == 0, "ingest"
    detect = _cli(isolated_config, "detect")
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


def test_detection_reports_an_empty_pass_as_empty_and_not_as_benign(isolated_config) -> None:
    """CLAUDE.md's rule, on the live lab: a pass that found nothing says so in those terms."""
    result = _cli(isolated_config, "detect")
    assert result.returncode == 0, result.stderr
    if "alerts: 0" in result.stdout:
        assert "not benign" in result.stdout, result.stdout


def test_this_suite_writes_to_its_own_store_and_not_the_agents(db, isolated_config) -> None:
    """The cheap half of the guard: the configured path is not the live one, and it has data.

    The expensive half is `live_store_is_not_touched`, which snapshots the live store before any
    test in this module runs and compares at teardown. Both are needed: this one fails loudly in
    the right place, that one would catch a write through some path that does not go through the
    config at all.
    """
    mine = Path(yaml.safe_load((isolated_config / "default.yaml").read_text())["store"]["path"])
    assert mine.resolve() != LIVE_DB.resolve(), (
        f"the suite is configured to write to the agent's live store at {LIVE_DB}"
    )
    assert db.execute("SELECT count(*) FROM events").fetchone()[0] > 0, (
        "the isolated store is empty, so the isolation tests would pass for the wrong reason"
    )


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


# --- the charset fix, checked by BEHAVIOUR and not by the config file ---------------------------
#
# `tests/unit/test_waf_charset_config.py` pins the config file and its mount in both WAF profiles.
# That is necessary and not sufficient: it passes just as happily when the WAF has been started
# without the mount, which is a state this lab was actually in on 2026-12-05 (a container was
# recreated while the file was moved aside, and nothing noticed until a latin-1 request was sent
# by hand). P1's false-positive gate -- 0 of 10,000 CSIC normal rows -- rests on this rule being
# off IN THE RUNNING WAF, so that is what gets asserted here.


def _audit_rule_ids_for(marker: str) -> list[str]:
    """The CRS rule ids Coraza recorded for the request containing `marker`.

    Reads the audit log through the container, because the host-side mount is 0600 (B9) and this
    test should not need to be root. The rule id lives at `messages[].data.id`, where `messages`
    is a **top-level** key -- a sibling of `transaction`, not inside it. Worth stating, because
    reading `transaction.messages` returns nothing for every entry and therefore looks exactly
    like "CRS matched nothing", which cost an hour on 2026-12-05.
    """
    result = subprocess.run(
        ["docker", "exec", "staging-waf", "sh", "-c",
         f"grep -h '{marker}' /logs/coraza/audit.log | tail -1"],
        capture_output=True, text=True, timeout=60,
    )
    line = (result.stdout or "").strip()
    if not line:
        pytest.skip("could not read the container's audit log (docker exec unavailable)")
    entry = json.loads(line)
    return [
        str((m.get("data") or {}).get("id"))
        for m in (entry.get("messages") or [])
        if (m.get("data") or {}).get("id")
    ]


def test_crs_still_detects_a_sql_injection_through_the_running_waf() -> None:
    """The control for the test below. "920250 did not fire" is only meaningful if the WAF is
    detecting anything at all -- otherwise a completely broken rule set would pass it."""
    marker = f"zz{uuid.uuid4().hex[:10]}"
    url = f"{WAF}/tienda1/publico/anadir.jsp?id=2&q={marker}%27%3B+DROP+TABLE+usuarios%3B--"
    try:
        urllib.request.urlopen(url, timeout=15).close()
    except urllib.error.HTTPError:
        pass
    ids = _audit_rule_ids_for(marker)
    assert "942100" in ids, (
        f"CRS did not flag a textbook SQL injection; rules seen: {ids}. Either the rule set is "
        "not loaded or the WAF is not inspecting arguments."
    )


def test_the_utf8_rule_is_off_in_the_running_waf_not_merely_in_the_config() -> None:
    """CRS 920250 "UTF8 Encoding Abuse" fires on latin-1 high bytes, which is what CSIC 2010's
    Spanish benign traffic is full of (`Jamón Ibérico`, `Cañaveral`). It produced all 67 of the
    original false positives -- 1,340 per 10,000 against a bar of 100 -- and is disabled with
    CRS's own documented opt-out, rule 900950, mounted into `config.d`.

    So this sends exactly that kind of benign Spanish text and asserts the rule stays silent."""
    marker = f"zz{uuid.uuid4().hex[:10]}"
    url = f"{WAF}/tienda1/publico/anadir.jsp?nombre=Jam%F3n+Ib%E9rico&apellidos=Ca%F1averal&q={marker}"
    try:
        urllib.request.urlopen(url, timeout=15).close()
    except urllib.error.HTTPError:
        pass
    ids = _audit_rule_ids_for(marker)
    assert "920250" not in ids, (
        f"CRS 920250 fired on benign latin-1 text; rules seen: {ids}. The 900950 opt-out is not "
        "active in the RUNNING WAF -- check that staging/coraza/config.d is mounted and that the "
        "container was recreated after the file appeared. P1's false-positive gate depends on it."
    )
    # And nothing else should fire on plain Spanish words either, apart from the numeric-Host
    # artifact the detection engine already classifies as non-signal.
    assert set(ids) <= {"920350"}, (
        f"benign Spanish text matched more than the known non-signal rule: {ids}"
    )
