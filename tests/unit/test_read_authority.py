"""A rewritten plan can select reads, but cannot supply device commands."""
import time
from dataclasses import replace
from types import SimpleNamespace

import bgp_detail
import pytest
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    deciding,
    obligations,
    observing,
    planning,
    records,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Binding, Cell
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from read_fixtures import bgp_read
from support.ledger import anchor_run
from test_sealed_reads import FIXTURES, plan_for


@pytest.fixture
def recorded_observe(monkeypatch, tmp_path):
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    seen = []

    # The neighbor detail read answers with the complete no-timer record.
    details = bgp_detail.no_timer()

    def reader(socket, command, timeout):
        seen.append(command)
        return details.get(command) or (FIXTURES / "ios_bgp_summary_established.txt").read_text()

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
        anchor_run(run)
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
def test_observe_refuses_undeclared_command(recorded_observe, monkeypatch, valid_first):
    from support.ledger import legacy_writer

    plan = plan_for(writer=lambda record: legacy_writer(monkeypatch, record))
    original = plan.reads[0]
    rewritten = replace(original, command="reload")
    plan.reads = ([original] if valid_first else []) + [rewritten, *plan.reads[1:]]
    seen, stored, fragment = recorded_observe(plan)
    assert seen == [], f"device received commands: {seen!r}"
    assert_observation_failed(stored, fragment, rewritten, "command")


@pytest.mark.parametrize("change", ["read_id", "platform"])
def test_observe_refuses_undeclared_read_or_wrong_platform(recorded_observe, monkeypatch, change):
    from support.ledger import legacy_writer

    plan = plan_for(writer=lambda record: legacy_writer(monkeypatch, record))
    original = plan.reads[0]
    platform = eos.PLATFORM.platform if change == "platform" else original.platform
    declared = bindings.read_for(platform, "bgp.summary", bgp.CELL)
    rewritten = records.ReadInstance.create(
        original.device, platform, "unknown_read" if change == "read_id" else declared.read_id,
        original.cell, {}, declared.command,
    )
    # Keep the request identity valid so it cannot mask the authority check.
    assert records.ReadInstance.from_dict(rewritten.to_dict()) == rewritten
    plan.reads = [original, rewritten, *plan.reads[1:]]
    seen, stored, fragment = recorded_observe(plan)
    assert seen == [], f"device received commands: {seen!r}"
    assert_observation_failed(stored, fragment, rewritten,
                              "declared" if change == "read_id" else "platform",
                              "OBSERVATION_FAILED" if change == "read_id" else "INTEGRITY_FAILED")


def test_observe_records_read_identity_failure(recorded_observe, monkeypatch):
    from support.ledger import legacy_writer

    plan = plan_for(writer=lambda record: legacy_writer(monkeypatch, record))
    original = plan.reads[0]
    rewritten = replace(original, read="0" * 16)
    assert rewritten.read != original.read
    plan.reads = [original, rewritten, *plan.reads[1:]]
    seen, stored, fragment = recorded_observe(plan)
    assert seen == [], f"device received commands: {seen!r}"
    assert_observation_failed(stored, fragment, rewritten, "identity", "INTEGRITY_FAILED")


def test_genuine_plan_still_observes(recorded_observe):
    plan = plan_for()
    seen, stored, fragment = recorded_observe(plan)
    # Only sealed commands are sent: the summary, and the session claim's neighbor detail.
    assert seen and set(seen) == {read.command for read in plan.reads}
    assert [read.read_id for read in plan.reads] == ["bgp.summary", bgp.NEIGHBOR_DETAIL_READ]
    assert all(item["error"] is None for item in fragment["observations"])
    assert deciding.reconcile(stored, [fragment], run_id=stored["run_id"]).status == "PASS"


def test_registry_rejects_conflicting_read():
    declared = bindings.read_for(ios.PLATFORM.platform, "bgp.summary", bgp.CELL)
    first = replace(bindings.get(bgp.CATEGORY.name, ios.PLATFORM.platform),
                    reads=(declared,))
    other = replace(first, category="second_owner", reads=(replace(declared, command="reload"),))
    with pytest.raises(ValueError) as caught:
        bindings._build_read_registry({(first.category, first.platform): first,
                                       (other.category, other.platform): other})
    detail = str(caught.value)
    assert first.category in detail and other.category in detail
    assert ios.PLATFORM.platform in detail and declared.read_id in detail


@pytest.mark.parametrize("reverse", [False, True])
def test_registry_allows_shared_commands_and_separate_platforms(reverse):
    first = bindings.get(bgp.CATEGORY.name, ios.PLATFORM.platform)
    other = replace(first, category="other")
    declared_bindings = {**bindings.REGISTRY, (other.category, other.platform): other}
    if reverse:
        declared_bindings = dict(reversed(tuple(declared_bindings.items())))
    registry = bindings._build_read_registry(declared_bindings)
    for binding in bindings.declared():
        for declared in binding.reads:
            assert registry[binding.platform, declared.read_id, declared.cell] == declared
            cell = type(declared.cell).from_dict({key: {'{vrf}': 'CVAF', '{process}': '2'}.get(value, value)
                                                 for key, value in declared.cell.dimensions})
            assert bindings.declared_read(binding.platform, declared.read_id, cell) == declared
    assert bindings.declared_read(ios.PLATFORM.platform, "unknown_read") is None


@pytest.mark.parametrize("field,value", [
    ("read", "0" * 16),
    ("device", "ios-02"),
    ("platform", eos.PLATFORM.platform),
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

    def broken(self, read_id, cell):
        raise ValueError("broken read declaration")

    monkeypatch.setattr(Binding, "read", broken)
    with pytest.raises(ValueError, match="broken read declaration"):
        plan_for()


def test_planning_does_not_hide_unknown_obligation_category(monkeypatch):
    derive = bgp.CATEGORY.omega

    def unknown_category(items):
        return [replace(item, category="missing") for item in derive(items)]

    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, omega=unknown_category))
    with pytest.raises(ValueError, match="unknown intent category 'missing'"):
        plan_for()
