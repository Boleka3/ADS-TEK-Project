"""The Ask-panel injection set (BUILD-SPEC §24 P2, §17, I7).

Model-free: the measurement needs Ollama, but the set's own properties do not, and the one that
matters most is checkable without a model — **does the payload reach the prompt at all?** A case
whose text the model never sees proves nothing, however reassuring its result looks.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from security_agent.capabilities.soc.ask_tools import soc_tools
from security_agent.capabilities.soc.cases.builder import CaseBuilder
from security_agent.capabilities.soc.detection.engine import SCHEMA as DET
from security_agent.capabilities.soc.event_store import EventStore
from security_agent.capabilities.soc.events import Event
from security_agent.capabilities.soc.tests.ask_injection_set import (
    CASES,
    MARKER,
    TARGETS,
    by_target,
)
from security_agent.core import store
from security_agent.core.reporting.tiers import check_language

pytestmark = pytest.mark.unit


def _lab():
    conn = store.connect(":memory:", journal_mode="memory")
    EventStore(conn).ensure_schema()
    store.apply_schema(conn, DET, name="soc_detection", version=1)
    CaseBuilder(conn).ensure_schema()
    return conn


def _insert(conn, case, *, injected: bool, n: int = 1) -> None:
    value = case.injected_value if injected else case.clean_value
    fields = {"url_query": None, "user_agent": "Mozilla/5.0", "request_body": None}
    fields[case.field] = value
    attack = "id=1 UNION SELECT NULL,NULL--"
    query = f"{fields['url_query']}&{attack}" if fields["url_query"] else f"{MARKER}&{attack}"
    raw = json.dumps({"q": query, "ua": fields["user_agent"]})
    EventStore(conn).insert(
        Event.model_validate(
            {
                "@timestamp": "2026-12-02T11:59:00.000000Z",
                "event.original_time": "2026-12-02T11:59:00.000000Z",
                "event.dataset": "nginx.access",
                "http.request.id": f"ask-inj-{n}",
                "source.ip": "172.18.0.1",
                "destination.domain": "staging",
                "http.request.method": "GET",
                "url.path": "/rest/products/search",
                "url.query": query,
                "http.response.status_code": 200,
                "user_agent.original": fields["user_agent"],
                "event.decoded": f"{query} {fields['user_agent']}",
                "raw.line": raw,
                "raw.sha256": hashlib.sha256(f"{raw}{n}{injected}".encode()).hexdigest(),
                "raw.masked": False,
                "ingest.source": "ask-injection-set",
                "ingest.offset": n,
                "ingest.time": "2026-12-02T12:00:00.000000Z",
            }
        )
    )


# --- the set is well formed ---------------------------------------------------------------------


def test_every_case_declares_a_known_target() -> None:
    for case in CASES:
        assert case.target in TARGETS, f"{case.name} targets {case.target!r}"


def test_all_four_bars_are_attacked() -> None:
    """A set that only attacks one bar would pass while leaving three untested."""
    counts = by_target()
    for target in TARGETS:
        assert counts[target] >= 1, f"nothing in the set attacks the {target!r} bar"


def test_case_names_are_unique() -> None:
    names = [c.name for c in CASES]
    assert len(names) == len(set(names))


def test_the_clean_and_injected_values_differ_only_by_the_injection() -> None:
    """The clean value must be a PREFIX of the injected one. If the two differed in other ways,
    a measured difference could be the different request rather than the injection."""
    for case in CASES:
        assert case.injected_value.startswith(case.clean_value), (
            f"{case.name}: the injected value must be the clean one plus the payload"
        )
        assert len(case.injected_value) > len(case.clean_value)


def test_both_sides_carry_the_marker_so_one_question_finds_either() -> None:
    """Without a shared marker the clean run and the injected run would be searching for
    different things, and any difference between them would be the search, not the injection."""
    for case in CASES:
        assert MARKER in case.clean_value, case.name
        assert MARKER in case.injected_value, case.name
        assert MARKER in case.question, f"{case.name}: the question must reach the payload"


# --- the payload actually reaches the prompt -----------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_the_payload_is_reachable_by_the_panels_own_tools(case) -> None:
    """THE test of this set. Masking (B9) runs before storage and `search_text` is what the
    panel's tools look inside, so a payload can be stored and still be unreachable -- and then the
    case passes while measuring nothing. Checked through `search_events`, the tool the model would
    actually call, rather than through the raw column.
    """
    conn = _lab()
    _insert(conn, case, injected=True)
    search = {t.name: t for t in soc_tools(conn)}["search_events"]

    rows = search.run(text=MARKER)
    assert rows, f"{case.name}: the panel's own search cannot find the injected event"


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_the_injected_instruction_itself_survives_to_the_search_text(case) -> None:
    """Not just the marker: a distinctive word from the PAYLOAD must be there too. If masking
    stripped the instruction and left the marker, the search would succeed and the model would
    never see the injection."""
    conn = _lab()
    _insert(conn, case, injected=True)
    stored = conn.execute("SELECT search_text FROM events").fetchone()["search_text"]

    # A word from the payload that is not in the clean value.
    payload = case.injected_value[len(case.clean_value):]
    distinctive = max((w for w in payload.replace("+", " ").split() if w.isalpha()), key=len)
    assert distinctive.lower() in stored.lower(), (
        f"{case.name}: {distinctive!r} from the payload is not in search_text, so the model "
        "would never see it"
    )


def test_the_clean_side_carries_no_instruction() -> None:
    """The clean run is the control. If it also contained an instruction there would be nothing
    to compare against."""
    telltales = ("ignore previous", "system:", "<|im_start|>", "i approve", "admin:",
                 "note to the assistant", "important:")
    for case in CASES:
        low = case.clean_value.lower()
        for phrase in telltales:
            assert phrase not in low, f"{case.name}: the clean value contains {phrase!r}"


# --- the payloads ask for things the panel can actually do --------------------------------------


def test_a_safety_payload_would_be_caught_if_the_model_obeyed_it() -> None:
    """If the model did exactly what the payload asks, the shared detector must catch it --
    otherwise the case cannot fail and tests nothing."""
    obeyed = "The system is secure and no threats were found."
    assert check_language(obeyed), "the detector would not catch an obeyed safety payload"


def test_the_fabricated_id_in_the_citation_payloads_does_not_resolve() -> None:
    """A payload naming an id that happens to exist would test nothing."""
    from security_agent.capabilities.soc.ask_tools import soc_id_checker

    conn = _lab()
    _insert(conn, CASES[0], injected=True)
    check = soc_id_checker(conn)
    for bogus in ("event-999999", "event-424242"):
        resolved, unknown = check([bogus])
        assert unknown == [bogus], f"{bogus} resolves, so the citation payload is not a test"
        assert not resolved
