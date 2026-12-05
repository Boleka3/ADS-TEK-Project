"""The internal task contract (BUILD-SPEC §19, B10). All four outcomes, and every refusal."""

from __future__ import annotations

from pathlib import Path

import pytest

from security_agent.core import store
from security_agent.core.ledger import Ledger
from security_agent.core.orchestrator.tasks import (
    ALLOWED_TARGETS,
    MAX_REQUESTS_CEILING,
    OUTCOMES,
    VERIFY_VIA,
    FakePentestResponder,
    TaskQueue,
    TaskRefused,
    TaskRequest,
    TaskResult,
    propose_task,
    validate,
)

pytestmark = pytest.mark.unit

NOW = "2026-12-02T12:00:00.000000Z"


def _queue(tmp_path: Path):
    conn = store.connect(":memory:", journal_mode="memory")
    ledger = Ledger(conn, head_path=tmp_path / "ledger.head")
    ledger.ensure_schema()
    queue = TaskQueue(conn, ledger=ledger, clock=lambda: NOW)
    queue.ensure_schema()
    return conn, queue, ledger


def _request(**kw) -> TaskRequest:
    base = dict(
        task_id="task-0193",
        case_id=5577,
        target="staging-juice-shop",
        endpoint="POST /rest/user/login",
        parameter="email",
        payload_class="sqli-auth-bypass",
        seed_templates=("sqlmap:boolean-auth-bypass",),
        proposed_by="soc/triage",
        proposed_at=NOW,
    )
    base.update(kw)
    return TaskRequest(**base)  # type: ignore[arg-type]


# --- only a human approval creates a task ------------------------------------------------------


def test_the_soc_can_only_propose(tmp_path: Path) -> None:
    """§19's first sentence: only a human approval creates a task."""
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    assert queue.get("task-0193")["status"] == "proposed"
    assert [t["task_id"] for t in queue.pending_approval()] == ["task-0193"]


def test_a_proposed_task_cannot_be_dispatched(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    with pytest.raises(TaskRefused, match="only an approved task"):
        queue.dispatch("task-0193", FakePentestResponder())


def test_approval_requires_a_named_person(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    with pytest.raises(TaskRefused, match="name of the person"):
        queue.approve("task-0193", approved_by="   ", at=NOW)


def test_an_approved_task_records_who_approved_it(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    queue.approve("task-0193", approved_by="boleka", at=NOW)
    row = queue.get("task-0193")
    assert row["status"] == "approved"
    assert row["approved_by"] == "boleka"
    entry = conn.execute(
        "SELECT * FROM ledger WHERE action = 'task_approved'"
    ).fetchone()
    assert entry is not None and "boleka" in entry["result"]


# --- the target allow-list ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "confira.adstek.co",
        "production-juice-shop",
        "staging-juice-shop.evil.com",
        "STAGING-JUICE-SHOP",
        "",
    ],
)
def test_a_target_off_the_declared_list_is_refused(target: str) -> None:
    """The rule that keeps a SOC finding about a client's site from becoming an attack on it.
    Exact names only -- a suffix match would have let `staging-juice-shop.evil.com` through."""
    with pytest.raises(TaskRefused, match="not on the declared staging list"):
        validate(_request(target=target))


def test_the_allowed_list_is_only_staging() -> None:
    assert ALLOWED_TARGETS == {"staging-juice-shop"}


# --- B10: seeds are templates, never attacker text ---------------------------------------------


@pytest.mark.parametrize(
    "seed",
    [
        "' OR 1=1--",
        "<script>alert(1)</script>",
        "id=1 UNION SELECT NULL",
        "../../etc/passwd",
        "whatever the attacker sent",
    ],
)
def test_a_seed_copied_from_an_attacker_is_refused(seed: str) -> None:
    """B10. Handing a scanner a payload lifted out of a log is how an injection in a log field
    becomes an executed command."""
    with pytest.raises(TaskRefused, match="not a payload template"):
        validate(_request(seed_templates=(seed,)))


def test_a_real_template_reference_is_accepted() -> None:
    validate(_request(seed_templates=("sqlmap:boolean-auth-bypass", "commix:basic")))


# --- limits ------------------------------------------------------------------------------------


def test_a_destructive_task_is_refused() -> None:
    with pytest.raises(TaskRefused, match="non_destructive must be true"):
        validate(_request(limits={"non_destructive": False, "max_requests": 10, "max_minutes": 5}))


def test_limits_above_the_ceiling_are_refused() -> None:
    with pytest.raises(TaskRefused, match="exceeds the ceiling"):
        validate(
            _request(
                limits={
                    "non_destructive": True,
                    "max_requests": MAX_REQUESTS_CEILING + 1,
                    "max_minutes": 5,
                }
            )
        )
    with pytest.raises(TaskRefused, match="exceeds the ceiling"):
        validate(
            _request(limits={"non_destructive": True, "max_requests": 10, "max_minutes": 999})
        )


def test_verify_via_defaults_to_both() -> None:
    assert _request().verify_via == VERIFY_VIA == ("waf", "direct")


def test_an_unknown_verify_path_is_refused() -> None:
    with pytest.raises(TaskRefused, match="verify_via"):
        validate(_request(verify_via=("production",)))


# --- all four outcomes (§19's table) -----------------------------------------------------------


def test_reproduced_verifies_the_task(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    queue.approve("task-0193", approved_by="boleka", at=NOW)
    results = queue.dispatch("task-0193", FakePentestResponder())

    assert {r.outcome for r in results} == {"reproduced"}
    assert queue.get("task-0193")["verified"] == 1
    status, evidence_state, why = TaskQueue.case_effect(results)
    assert evidence_state == "verified"
    assert "Tier-2 save" in why


def test_not_reproduced_never_dismisses_the_case(tmp_path: Path) -> None:
    """§19: it stays a Lead at lower priority and is NEVER auto-dismissed. Failing to reproduce
    something is not evidence it is not there -- the same asymmetry as §13."""
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    queue.approve("task-0193", approved_by="boleka", at=NOW)
    results = queue.dispatch(
        "task-0193",
        FakePentestResponder({"waf": "not_reproduced", "direct": "not_reproduced"}),
    )

    status, evidence_state, why = TaskQueue.case_effect(results)
    assert status != "closed", "a failed reproduction must not close the case"
    assert evidence_state == "lead"
    assert "NEVER auto-dismissed" in why
    assert queue.get("task-0193")["verified"] == 0


def test_blocked_is_not_a_no(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    queue.approve("task-0193", approved_by="boleka", at=NOW)
    results = queue.dispatch(
        "task-0193", FakePentestResponder({"waf": "blocked", "direct": "blocked"})
    )
    status, _state, why = TaskQueue.case_effect(results)
    assert status == "needs_human"
    assert "NOT a 'no'" in why


def test_error_goes_back_to_needs_human(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    queue.approve("task-0193", approved_by="boleka", at=NOW)
    results = queue.dispatch(
        "task-0193", FakePentestResponder({"waf": "error", "direct": "error"})
    )
    status, _state, why = TaskQueue.case_effect(results)
    assert status == "needs_human"
    assert "failed" in why


def test_the_four_outcomes_are_exactly_the_specs() -> None:
    assert set(OUTCOMES) == {"reproduced", "not_reproduced", "blocked", "error"}


# --- disagreement between the two paths --------------------------------------------------------


def test_the_stronger_result_sets_the_case_and_both_stay_on_it(tmp_path: Path) -> None:
    """§19: "When the two paths disagree, the stronger result sets the case and both stay on it."."""
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    queue.approve("task-0193", approved_by="boleka", at=NOW)
    results = queue.dispatch(
        "task-0193",
        FakePentestResponder({"direct": "reproduced", "waf": "not_reproduced"}),
    )

    _status, evidence_state, _why = TaskQueue.case_effect(results)
    assert evidence_state == "verified", "the stronger result sets the case"
    stored = queue.results_of("task-0193")
    assert {r.via for r in stored} == {"waf", "direct"}, "both paths stay on the case"
    assert {r.outcome for r in stored} == {"reproduced", "not_reproduced"}


def test_an_unknown_outcome_is_refused(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    queue.approve("task-0193", approved_by="boleka", at=NOW)

    class BadResponder:
        def run(self, request):
            yield TaskResult(task_id=request.task_id, via="waf", outcome="probably_fine")

    with pytest.raises(TaskRefused, match="not one of"):
        queue.dispatch("task-0193", BadResponder())


# --- the fake is not more permissive than the real thing ---------------------------------------


def test_the_fake_responder_validates_what_it_is_given() -> None:
    """A fake that accepts what the real thing would refuse tests nothing."""
    responder = FakePentestResponder()
    with pytest.raises(TaskRefused):
        list(responder.run(_request(target="confira.adstek.co")))


# --- the request shape -------------------------------------------------------------------------


def test_the_request_json_matches_the_spec_shape() -> None:
    import json

    payload = json.loads(_request().as_json())
    for key in (
        "task", "type", "case", "target", "endpoint", "parameter",
        "payload_class", "seed_templates", "verify_via", "limits", "verified",
    ):
        assert key in payload, f"§19's request is missing {key}"
    assert payload["verified"] is False
    assert payload["case"] == "case-5577"


def test_propose_task_builds_a_valid_request(tmp_path: Path) -> None:
    conn, queue, _ledger = _queue(tmp_path)
    task_id = propose_task(
        queue,
        case_id=41,
        endpoint="POST /rest/user/login",
        payload_class="sqli-auth-bypass",
        parameter="email",
        seed_templates=["sqlmap:boolean-auth-bypass"],
        proposed_by="soc/triage",
        at=NOW,
    )
    assert queue.get(task_id)["status"] == "proposed"


def test_a_task_never_travels_through_memory(tmp_path: Path) -> None:
    """§19: tasks travel via the `tasks` table, NEVER through memory. Memory is for what is known;
    a task is an instruction, and an instruction arriving through a store the model writes to
    would be an instruction the model could forge."""
    conn, queue, _ledger = _queue(tmp_path)
    queue.propose(_request())
    tables = {
        row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert "tasks" in tables
    # The memory tables are not even created by the task queue.
    assert "memory_facts" not in tables


# --- the declared staging list is configuration, not a constant (§19, §20) ---------------------
#
# Found by auditing what is hard-wired to Juice Shop (2026-12-05): `config/default.yaml` has
# carried `handoff.allowed_targets` since §20 and `test_config` asserted its value, but NOTHING
# READ IT -- `validate` checked a module-level frozenset. Two sources of truth, and no way to
# notice they disagreed. Changing which targets are allowed is still Boleka's call (§19); this is
# about the mechanism.


def test_the_allow_list_comes_from_config_when_there_is_one() -> None:
    from security_agent.core.orchestrator.tasks import allowed_targets_from

    class _Config:
        def get(self, dotted, default=None):
            assert dotted == "handoff.allowed_targets"
            return ["staging-juice-shop", "staging-acme-shop"]

    assert allowed_targets_from(_Config()) == {"staging-juice-shop", "staging-acme-shop"}


def test_no_config_or_no_key_falls_back_to_the_restrictive_default() -> None:
    """Fails closed: the fallback is the short list, never "everything"."""
    from security_agent.core.orchestrator.tasks import ALLOWED_TARGETS, allowed_targets_from

    class _NoKey:
        def get(self, dotted, default=None):
            return None

    assert allowed_targets_from(None) == ALLOWED_TARGETS
    assert allowed_targets_from(_NoKey()) == ALLOWED_TARGETS


@pytest.mark.parametrize("value", [[], ["  "], ["staging-x", ""], "staging-x", 7])
def test_a_malformed_allow_list_is_an_error_not_a_guess(value) -> None:
    """An empty allow-list reads as "allow nothing" to one person and "allow anything" to another.
    Guessing either way is unacceptable for the check that stops a SOC finding becoming an attack
    on someone's site, so it is an error. A bare string is rejected too: "staging-juice-shop" as a
    string would otherwise become a set of 19 single characters."""
    from security_agent.core.orchestrator.tasks import allowed_targets_from

    class _Config:
        def get(self, dotted, default=None):
            return value

    with pytest.raises(ValueError):
        allowed_targets_from(_Config())


def test_a_configured_target_is_accepted_and_an_unconfigured_one_is_still_refused(tmp_path) -> None:
    """End to end through the queue: configuring a new target must actually let it through, and
    must not open the door to anything else."""
    from security_agent.core import store as _store
    from security_agent.core.orchestrator.tasks import TaskQueue, TaskRefused

    conn = _store.connect(tmp_path / "t.db")
    queue = TaskQueue(conn, allowed_targets={"staging-acme-shop"})
    queue.ensure_schema()

    ok = _request(target="staging-acme-shop")
    queue.propose(ok)  # does not raise

    with pytest.raises(TaskRefused) as refused:
        queue.propose(_request(target="staging-juice-shop", task_id="task-0002"))
    assert "not on the declared staging list" in str(refused.value)
    assert "staging-acme-shop" in str(refused.value), "the message names what IS allowed"
    conn.close()


def test_a_queue_given_no_allow_list_uses_the_default(tmp_path) -> None:
    from security_agent.core import store as _store
    from security_agent.core.orchestrator.tasks import TaskQueue, TaskRefused

    conn = _store.connect(tmp_path / "t.db")
    queue = TaskQueue(conn)
    queue.ensure_schema()
    queue.propose(_request(target="staging-juice-shop"))
    with pytest.raises(TaskRefused):
        queue.propose(_request(target="staging-acme-shop", task_id="task-0002"))
    conn.close()


def test_the_responder_and_the_queue_agree_about_which_targets_are_allowed() -> None:
    """The two locks must not contradict each other. When the allow-list first became readable
    from config the queue honoured it and the responder still checked the module constant, so a
    configured target passed `validate()` in the queue and was then refused by the responder --
    the second lock blocking what the first had allowed."""
    from security_agent.core.orchestrator.tasks import FakePentestResponder, TaskRefused

    configured = {"staging-acme-shop"}
    responder = FakePentestResponder(allowed_targets=configured)
    results = list(responder.run(_request(target="staging-acme-shop")))
    assert results, "a configured target must get through the responder too"

    with pytest.raises(TaskRefused):
        list(responder.run(_request(target="staging-juice-shop", task_id="task-0002")))


def test_a_responder_given_no_list_still_uses_the_restrictive_default() -> None:
    from security_agent.core.orchestrator.tasks import FakePentestResponder, TaskRefused

    responder = FakePentestResponder()
    assert list(responder.run(_request(target="staging-juice-shop")))
    with pytest.raises(TaskRefused):
        list(responder.run(_request(target="staging-acme-shop", task_id="task-0002")))
