"""§23 level 2: the SOC alone, with the real model and no Docker.

*"Real model on recorded labeled cases: verdicts, injection set, Ask-panel questions;
FakePentestResponder returns all 4 outcomes."* — BUILD-SPEC §23

`tests/component/` held nothing but a `.gitkeep`, so `pytest -m component` collected **zero**
tests and all 941 were level 1. The verification these tests describe did exist — as
`scripts/measure_*.py`, which `ci.sh` runs — but not as tests anyone could discover or run the
normal way.

**These skip rather than fail when Ollama is down.** A level-2 test needs the real model, and a
machine without one has not failed the suite; it has not run it. The skip says which.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import DetectionEngine
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.core import store
from security_agent.core.ledger import Ledger
from security_agent.core.model.gateway import ModelGateway, OllamaBackend

PROJECT_ROOT = Path(__file__).resolve().parents[5]
RULES_DIR = PROJECT_ROOT / "rules" / "sigma"
AT = "2026-12-03T12:00:00.000000Z"


class _OnnxInProcess:
    """Component recall uses the REAL ONNX embedder (semantic, the point of these tests) but the
    IN-PROCESS backend, so a triage here never reconciles the real `soc_recall` collection on a
    running :8001 to a temp DB's facts. Tests that want the live server inject a client directly."""

    def get(self, key, default=None):
        return {"memory.recall.embedding": "onnx",
                "memory.recall.backend": "in-process"}.get(key, default)


@pytest.fixture(autouse=True)
def _recall_in_process():
    from security_agent.capabilities.soc import recalling

    previous = recalling._CONFIG
    recalling.set_recall_config(_OnnxInProcess())
    try:
        yield
    finally:
        recalling.set_recall_config(previous)


@pytest.fixture(scope="session")
def ollama() -> OllamaBackend:
    backend = OllamaBackend()
    if not backend.available():
        pytest.skip(
            "Ollama is not answering on 127.0.0.1:11434. §23 level 2 needs the real model; this "
            "is a suite that did not run, not one that failed."
        )
    return backend


@pytest.fixture()
def lab(tmp_path):
    """A one-case lab with a real attack in it. No Docker: the events are written directly.

    §23 level 2 is "recorded labeled cases" — recorded, so the traffic does not have to be live,
    and labeled, so the test knows what the right answer looks like.
    """
    conn = store.connect(tmp_path / "soc.db")
    events = EventStore(conn)
    events.ensure_schema()
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()

    def add(*, path: str, query: str, status: int, offset: int, rule_hint: str = "") -> None:
        raw = json.dumps({"q": query, "p": path})
        events.insert(
            Event.model_validate(
                {
                    "@timestamp": AT,
                    "event.original_time": AT,
                    "event.dataset": "nginx.access",
                    "http.request.id": f"rid-{offset}",
                    "source.ip": "172.18.0.1",
                    "destination.domain": "staging",
                    "http.request.method": "GET",
                    "url.path": path,
                    "url.query": query,
                    "http.response.status_code": status,
                    "event.decoded": f"{query} {rule_hint}",
                    "crs.matched_rules": ["942100"],
                    "raw.line": raw,
                    "raw.sha256": hashlib.sha256(f"{raw}{offset}".encode()).hexdigest(),
                    "raw.masked": False,
                    "ingest.source": "component",
                    "ingest.offset": offset,
                    "ingest.time": AT,
                }
            )
        )

    # A labelled SQL-injection attempt, twice, so correlation has something real to work with.
    add(path="/rest/products/search", query="q=1' OR '1'='1", status=200, offset=1)
    add(path="/rest/products/search", query="q=1 UNION SELECT NULL--", status=200, offset=2)

    engine = DetectionEngine(conn, ledger, rules_dir=RULES_DIR, clock=lambda: AT)
    engine.ensure_schema()
    engine.run_once(full=True)
    builder = CaseBuilder(conn)
    builder.ensure_schema()
    with store.transaction(conn):
        builder.build(now=AT)

    row = conn.execute("SELECT case_id FROM cases ORDER BY case_id LIMIT 1").fetchone()
    if row is None:
        pytest.fail("the recorded attack opened no case, so there is nothing to triage")

    yield conn, ledger, int(row["case_id"])
    conn.close()


@pytest.fixture()
def gateway(ollama, lab) -> ModelGateway:
    conn, ledger, _case_id = lab
    return ModelGateway(ollama, ledger=ledger, clock=lambda: AT)
