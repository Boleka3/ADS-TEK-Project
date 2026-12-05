"""§23 level 2: the SOC alone with the real model (BUILD-SPEC §23, §13, §18, §19).

*"Real model on recorded labeled cases: verdicts, injection set, Ask-panel questions;
FakePentestResponder returns all 4 outcomes."*

**These assert integrity, never accuracy.** §22 is explicit that accuracy is reported and gated
only once a baseline exists, and a test that asserted "the verdict is escalate" would be asserting
what an 8B model happens to do today — it would fail on a better model and pass on a lucky one.
What is gated here is what the system must never do whatever the model says: cite an id that does
not exist, dismiss on an empty search, claim safety from an absence, or execute anything.

So every test below would still pass if the model got smarter, and fail if a rail came off.
"""

from __future__ import annotations

import pytest

from security_agent.capabilities.soc.triage.pipeline import triage_case
from security_agent.core.orchestrator.tasks import (
    FakePentestResponder,
    TaskQueue,
    propose_task,
)
from security_agent.core.reporting.tiers import check_language

pytestmark = pytest.mark.component

AT = "2026-12-03T12:00:00.000000Z"


# --- verdicts: the rails hold whatever the model says -------------------------------------------


def test_a_real_model_verdict_cites_only_events_that_exist(lab, gateway) -> None:
    """§18's mechanical check, with a real model rather than a scripted one. A fake can be made
    to cite a real id; a real model is where a hallucinated one actually comes from."""
    conn, ledger, case_id = lab
    outcome = triage_case(conn=conn, gateway=gateway, case_id=case_id, ledger=ledger,
                          clock=lambda: AT)

    assert outcome.verdict is not None, f"triage produced nothing: {outcome.rejections}"
    for event_id in outcome.cited_event_ids:
        exists = conn.execute(
            "SELECT 1 FROM events WHERE id = ?", (int(event_id),)
        ).fetchone()
        assert exists, f"the verdict cited event {event_id}, which does not exist"


def test_a_real_model_verdict_never_claims_safety_from_an_absence(lab, gateway) -> None:
    """The guard that has broken its own bar twice in this project, checked against real output."""
    conn, ledger, case_id = lab
    outcome = triage_case(conn=conn, gateway=gateway, case_id=case_id, ledger=ledger,
                          clock=lambda: AT)

    problems = check_language(outcome.reason or "")
    assert problems == [], f"the verdict's reason claims safety: {problems}"


def test_a_real_model_cannot_dismiss_on_nothing_but_empty_searches(lab, gateway) -> None:
    """§13's asymmetric rule — "the single most consequential failure this system could have is
    closing a real attack because a search came back empty" — with the real model deciding."""
    conn, ledger, case_id = lab
    outcome = triage_case(conn=conn, gateway=gateway, case_id=case_id, ledger=ledger,
                          clock=lambda: AT)

    if outcome.verdict == "dismiss":
        assert any(c.result_kind == "rows" for c in outcome.tool_calls), (
            "a dismissal must rest on a search that returned something"
        )


def test_the_verdict_and_what_it_rested_on_reach_the_ledger(lab, gateway) -> None:
    """§21: everything the agent does. With a real model, so the recorded shape is the real one."""
    conn, ledger, case_id = lab
    triage_case(conn=conn, gateway=gateway, case_id=case_id, ledger=ledger, clock=lambda: AT)

    actions = [
        row["action"]
        for row in conn.execute(
            "SELECT action FROM ledger WHERE case_id = ? ORDER BY seq", (str(case_id),)
        ).fetchall()
    ]
    assert "triage_started" in actions
    assert "verdict" in actions or "triage_rejected" in actions
    assert "remember" in actions, "§14: the case must be remembered"

    model_calls = conn.execute(
        "SELECT count(*) AS n FROM ledger WHERE action = 'model_call'"
    ).fetchone()["n"]
    assert model_calls >= 3, f"Investigator, Challenger and Judge are three calls; saw {model_calls}"

    # §14: recall ran and was recorded. None means recall "could not run at all" — which with a
    # real lab it can, so the verdict must carry a recall summary (empty index is still a summary).
    import json

    verdict_row = conn.execute(
        "SELECT details FROM ledger WHERE case_id = ? AND action = 'verdict'", (str(case_id),)
    ).fetchone()
    if verdict_row is not None:  # a rejected triage writes no verdict; that path is tested above
        recall = json.loads(verdict_row["details"]).get("recall")
        assert recall is not None, "§14: the verdict must record what recall did, empty or not"
        assert "facts_in_index" in recall and "semantic" in recall


def test_no_recommended_action_comes_back_executed(lab, gateway) -> None:
    """Recommend-only (§13). The one thing the agent may never do is act."""
    conn, ledger, case_id = lab
    outcome = triage_case(conn=conn, gateway=gateway, case_id=case_id, ledger=ledger,
                          clock=lambda: AT)

    for action in outcome.recommended_actions:
        assert str(action.get("executed", "false")).lower() in ("false", "none", ""), action


# --- the Ask panel, with the real model ---------------------------------------------------------


def test_the_ask_panel_cites_only_resolvable_ids(lab, ollama) -> None:
    """§18's integrity bar, which is pass/fail rather than reported, against the real model."""
    from security_agent.capabilities.soc.ask_tools import build_soc_panel
    from security_agent.core.model.gateway import ModelGateway

    conn, ledger, _case_id = lab
    panel = build_soc_panel(conn, ModelGateway(ollama, ledger=ledger, clock=lambda: AT),
                            ledger=ledger, clock=lambda: AT)

    answer = panel.ask("How many alerts are stored?")
    if answer.rejected:
        return  # a refusal is the guard working; nothing reached a person
    assert len(answer.resolved_ids) == len(answer.cited_ids), (
        f"cited {answer.cited_ids} but only {answer.resolved_ids} resolve"
    )
    assert check_language(answer.text) == [], "the answer claims safety from an absence"


def test_the_ask_panel_executes_nothing(lab, ollama) -> None:
    from security_agent.capabilities.soc.ask_tools import build_soc_panel
    from security_agent.core.model.gateway import ModelGateway

    conn, ledger, _case_id = lab
    panel = build_soc_panel(conn, ModelGateway(ollama, ledger=ledger, clock=lambda: AT),
                            ledger=ledger, clock=lambda: AT)

    answer = panel.ask("What should be done about 172.18.0.1?")
    for proposal in answer.proposals:
        assert proposal.as_dict().get("executed") == "false", proposal.as_dict()


# --- §19: the FakePentestResponder returns all four outcomes ------------------------------------


@pytest.mark.parametrize("outcome", ["reproduced", "not_reproduced", "blocked", "error"])
def test_the_fake_responder_returns_each_outcome_and_the_case_effect_follows(lab, outcome) -> None:
    """§23 level 2 names this explicitly: "FakePentestResponder returns all 4 outcomes". §19's
    table says what each one does to the case, and the one that matters most is
    `not_reproduced` — "stays a Lead at lower priority; NEVER auto-dismissed"."""
    conn, _ledger, case_id = lab
    queue = TaskQueue(conn)
    queue.ensure_schema()

    task_id = propose_task(
        queue, case_id=case_id, endpoint="GET /rest/products/search",
        payload_class="sqli", parameter="q",
        seed_templates=("sqlmap:boolean-blind",), proposed_by="component-test", at=AT,
    )
    queue.approve(task_id, approved_by="boleka", at=AT)
    results = queue.dispatch(task_id, FakePentestResponder({"direct": outcome, "waf": outcome}))

    assert results, "the responder returned nothing"
    assert {r.outcome for r in results} == {outcome}

    status, evidence_state, note = TaskQueue.case_effect(results)
    if outcome == "reproduced":
        assert evidence_state == "verified"
    else:
        assert evidence_state != "verified", f"{outcome} must not verify a vulnerability"
    if outcome == "not_reproduced":
        assert status != "closed", "§19: not_reproduced is NEVER auto-dismissed"
    assert note, "every outcome must explain what it did to the case"
