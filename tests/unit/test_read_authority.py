"""A rewritten plan can select reads, but cannot supply device commands."""
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    categories,
    deciding,
    obligations,
    observing,
    planning,
    records,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Category, Cell
from read_fixtures import bgp_read
from test_sealed_reads import FIXTURES, plan_for


@pytest.fixture
def recorded_observe(monkeypatch, tmp_path):
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    seen = []

    def reader(socket, command, timeout):
        seen.append(command)
        return (FIXTURES / "ios_bgp_summary_established.txt").read_text()

    monkeypatch.setattr(ActionBase, "run", lambda *args, **kwargs: {})
    monkeypatch.setattr(observe_action, "_read", reader)
    action = object.__new__(observe_action.ActionModule)
    action._task = SimpleNamespace(args={}, delegate_to="ios-01")
    action._connection = SimpleNamespace(socket_path="recording")

    def execute(plan):
        plan.run_id = run.token
        plan.observation_started_at = time.monotonic()
        plan.sampling_policy = planning.SamplingPolicy(initial_delay=0, interval=0)
        stored = {**plan.to_dict(), "digest": plan.digest()}
        planning.verify_plan(stored, run_id=run.token)
        spool.write_document(run, "plan", stored)
        result = action.run(task_vars={})
        assert not result.get("failed")
        fragment = spool.read_document(run, observing.observation_document_name("ios-01"))
        return seen, stored, fragment

    try:
        yield execute
    finally:
        spool.close_run()


def assert_observation_failed(plan, fragment, read, reason, code="OBSERVATION_FAILED"):
    assert "samples" not in fragment
    assert fragment["observations"]
    for observation in fragment["observations"]:
        assert read.read_id in observation["error"]
        assert reason in observation["error"]
        assert observation["rounds"] == []
    decision = deciding.reconcile(plan, [fragment], run_id=plan["run_id"])
    assert decision.status == "FAIL"
    assert decision.codes == ([code, "NO_VERIFIABLE_INTENT"] if code == "INTEGRITY_FAILED" else [code])


@pytest.mark.parametrize("valid_first", [False, True], ids=["only", "after-valid"])
def test_observe_refuses_undeclared_command(recorded_observe, valid_first):
    plan = plan_for()
    original = plan.reads[0]
    rewritten = replace(original, command="reload")
    plan.reads = ([original] if valid_first else []) + [rewritten]
    seen, stored, fragment = recorded_observe(plan)
    assert seen == [], f"device received commands: {seen!r}"
    assert_observation_failed(stored, fragment, rewritten, "command")


@pytest.mark.parametrize("change", ["read_id", "platform"])
def test_observe_refuses_undeclared_read_or_wrong_platform(recorded_observe, change):
    plan = plan_for()
    original = plan.reads[0]
    platform = bgp.EOS if change == "platform" else original.platform
    declared = bgp.CATEGORY.read(platform, bgp.CELL)
    rewritten = records.ReadInstance.create(
        original.device, platform, "unknown_read" if change == "read_id" else declared.read_id,
        original.cell, {}, declared.command,
    )
    # Keep the request identity valid so it cannot mask the authority check.
    assert records.ReadInstance.from_dict(rewritten.to_dict()) == rewritten
    plan.reads = [original, rewritten]
    seen, stored, fragment = recorded_observe(plan)
    assert seen == [], f"device received commands: {seen!r}"
    assert_observation_failed(stored, fragment, rewritten,
                              "declared" if change == "read_id" else "platform",
                              "OBSERVATION_FAILED" if change == "read_id" else "INTEGRITY_FAILED")


def test_observe_records_read_identity_failure(recorded_observe):
    plan = plan_for()
    original = plan.reads[0]
    rewritten = replace(original, read="0" * 16)
    assert rewritten.read != original.read
    plan.reads = [original, rewritten]
    seen, stored, fragment = recorded_observe(plan)
    assert seen == [], f"device received commands: {seen!r}"
    assert_observation_failed(stored, fragment, rewritten, "identity", "INTEGRITY_FAILED")


def test_genuine_plan_still_observes(recorded_observe):
    plan = plan_for()
    seen, stored, fragment = recorded_observe(plan)
    assert seen and set(seen) == {plan.reads[0].command}
    assert all(item["error"] is None for item in fragment["observations"])
    assert deciding.reconcile(stored, [fragment], run_id=stored["run_id"]).status == "PASS"


def test_registry_rejects_conflicting_read():
    declared = bgp.CATEGORY.read(bgp.IOS, bgp.CELL)
    first = replace(bgp.CATEGORY, name="first_owner", reads=(declared,))
    other = replace(bgp.CATEGORY, name="second_owner", reads=(replace(declared, command="reload"),))
    with pytest.raises(ValueError) as caught:
        categories._build_read_registry({first.name: first, other.name: other})
    detail = str(caught.value)
    assert first.name in detail and other.name in detail
    assert declared.platform in detail and declared.read_id in detail


def test_registry_allows_shared_commands_and_separate_platforms():
    other = replace(bgp.CATEGORY, name="other")
    registry = categories._build_read_registry({"bgp": bgp.CATEGORY, "other": other})
    for declared in bgp.CATEGORY.reads:
        assert registry[declared.platform, declared.read_id] == declared
        assert categories.declared_read(declared.platform, declared.read_id) == declared
    assert categories.declared_read(bgp.IOS, "unknown_read") is None


@pytest.mark.parametrize("field,value", [
    ("read", "0" * 16),
    ("device", "ios-02"),
    ("platform", bgp.EOS),
    ("read_id", "unknown_read"),
    ("cell", Cell.from_dict({"vrf": "blue"}).to_dict()),
    ("parameters", {"vrf": "blue"}),
])
def test_read_id_is_recomputed(field, value):
    genuine = bgp_read()
    data = genuine.to_dict()
    assert records.ReadInstance.from_dict(data) == genuine
    data[field] = value
    with pytest.raises(ValueError, match="read.*identity"):
        records.ReadInstance.from_dict(data)


def test_planning_does_not_hide_unexpected_read_errors(monkeypatch):
    derived = plan_for().obligations
    monkeypatch.setattr(obligations, "derive", lambda items: derived)

    def broken(self, platform, cell):
        raise ValueError("broken read declaration")

    monkeypatch.setattr(Category, "read", broken)
    with pytest.raises(ValueError, match="broken read declaration"):
        plan_for()


def test_planning_does_not_hide_unknown_obligation_category(monkeypatch):
    derive = bgp.CATEGORY.omega

    def unknown_category(items):
        return [replace(item, category="missing") for item in derive(items)]

    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, omega=unknown_category))
    with pytest.raises(ValueError, match="unknown intent category 'missing'"):
        plan_for()
