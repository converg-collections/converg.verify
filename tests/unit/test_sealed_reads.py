"""The sealed plan selects declared reads and binds their obligation references."""
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    categories,
    deciding,
    intent,
    obligations,
    planning,
    records,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from read_fixtures import substitute_parse
from support.ledger import anchor_run
from test_seal_logic import HOSTVARS, bgp_task

FIXTURES = Path(__file__).parent / "fixtures"
BGP_FIXTURES = sorted(path.name for path in FIXTURES.glob("*bgp*"))


def plan_for(vendor="ios", *, writer=None):
    peer, remote, local = (("10.100.0.2", "65002", "65001") if vendor == "ios"
                           else ("10.100.0.1", "65001", "65002"))
    record = bgp_task(1, f"{vendor}-01", peer, remote, local)
    return planning.build_plan([writer(record) if writer else record], HOSTVARS)


def test_observe_sends_exactly_sealed_commands_in_sealed_order(monkeypatch, tmp_path):
    """Two cells on one device and a second device expose extra or reordered reads."""
    other_cell = Cell.from_dict({"afi": "ipv4", "safi": "unicast", "vrf": "other"})
    derive = obligations.derive
    declared = bindings.read_for(ios.PLATFORM.platform, "bgp.summary", bgp.CELL)
    binding = replace(bindings.get(bgp.CATEGORY.name, ios.PLATFORM.platform), reads=(
        replace(declared, command="show sealed default"),
        replace(declared, read_id="bgp.summary_other", cell=other_cell, command="show sealed other"),
    ))
    parse = declared.parse
    substitute_parse(monkeypatch, binding.platform,
                          parse, reads=binding.reads)

    def two_cells(intents):
        items = derive(intents)
        first = next(item for item in items if item.kind == bgp.PROCESS_PRESENT)
        second = replace(first, obligation_id="f" * 16, kind="bgp.process.other", cell=other_cell, rows=())
        return [first, second, replace(first, device="ios-02", obligation_id="e" * 16)]

    monkeypatch.setattr(obligations, "derive", two_cells)
    # Distinct kinds name their cell reads; each required read is sealed.
    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, kinds=(*bgp.KINDS,
        replace(bgp.CATEGORY.kind(bgp.PROCESS_PRESENT), name="bgp.process.other", reads=("bgp.summary_other",)))))
    hostvars = {**HOSTVARS, "ios-02": HOSTVARS["ios-01"]}
    plan = planning.build_plan([
        bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
        bgp_task(2, "ios-02", "10.100.0.2", "65002", "65001"),
    ], hostvars)
    reads = plan.to_dict().get("reads", [])
    assert len(reads) == 3
    assert [(r["device"], r["read"]) for r in reads] == sorted(
        (r["device"], r["read"]) for r in reads)
    mine = [r for r in reads if r["device"] == "ios-01"]
    assert {r["command"] for r in mine} == {"show sealed default", "show sealed other"}
    seen = []
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    try:
        plan.run_id = run.token
        import time
        plan.observation_started_at = time.monotonic()
        plan.sampling_policy = planning.SamplingPolicy(initial_delay=0)
        spool.write_document(run, "plan", {**plan.to_dict(), "digest": plan.digest()})
        monkeypatch.setattr(ActionBase, "run", lambda *args, **kwargs: {})

        def reader(socket, command, timeout):
            seen.append(command)
            return (FIXTURES / "ios_bgp_summary_established.txt").read_text()

        monkeypatch.setattr(observe_action, "_read", reader)
        action = object.__new__(observe_action.ActionModule)
        action._task = SimpleNamespace(args={}, delegate_to="ios-01")
        action._connection = SimpleNamespace(socket_path="recording")
        anchor_run(run)
        action.run(task_vars={})
        assert seen == [r["command"] for r in mine]
    finally:
        spool.close_run()


@pytest.mark.parametrize("stage", ["derivation", "instantiation"])
def test_uninstantiable_read_seals_an_integrity_problem(monkeypatch, tmp_path, stage):
    derive = obligations.derive
    unread_cell = Cell.from_dict({"afi": "ipv4", "safi": "unicast", "vrf": "unread"})

    def unavailable(intents):
        return [replace(item, cell=unread_cell, rows=()) for item in derive(intents)]

    if stage == "derivation":
        compile_intent = intent.compile_intent

        def unseen_cell(tasks, **kwargs):
            return [replace(item, subject=replace(item.subject, cell=unread_cell))
                    for item in compile_intent(tasks, **kwargs)]

        monkeypatch.setattr(intent, "compile_intent", unseen_cell)
    else:
        monkeypatch.setattr(obligations, "derive", unavailable)
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    try:
        spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
        plan, _ = planning.seal_capture(run, HOSTVARS)
        assert plan.problems
        assert all(code == "INTEGRITY_FAILED" for code, _ in plan.problems)
        assert "cisco.ios.ios" in plan.problems[0][1]
        assert "read" in plan.problems[0][1]
        stored = spool.read_document(run, "plan")
        planning.verify_plan(stored, run_id=run.token)
        assert stored["reads"] == stored["devices"] == []
        decision = deciding.reconcile(stored, [], run_id=run.token)
        assert decision.status == "FAIL"
        assert decision.codes[0] == "INTEGRITY_FAILED"
        assert ("OBSERVATION_FAILED" in decision.codes) is (stage == "instantiation")
    finally:
        spool.close_run()


@pytest.mark.parametrize("fixture", BGP_FIXTURES)
def test_devices_match_intent_for_every_bgp_fixture(fixture):
    plan = plan_for(fixture.split("_", 1)[0])
    assert plan.devices == intent.affected_devices(plan.intents)
    assert plan.devices == sorted({r["device"] for r in plan.to_dict()["reads"]})


def test_two_obligations_share_one_sealed_read():
    vendor = "ios"
    plan = plan_for(vendor)
    assert len(plan.obligations) >= 2
    # An IOS session claim also seals the detail read of its own neighbor; no other claim reads it.
    detail = [read for read in plan.reads if read.read_id == bgp.NEIGHBOR_DETAIL_READ]
    assert [read.parameters for read in detail] == ([{"peer": "10.100.0.2"}] if vendor == "ios" else [])
    shared = [read for read in plan.reads if read not in detail]
    assert len(shared) == 1 and len(plan.to_dict()["reads"]) == 1 + len(detail)
    read = shared[0]
    assert read.parameters == {}
    for item in plan.obligations:
        own = tuple(ref.read for ref in detail if item.kind == bgp.SESSION_ESTABLISHED)
        assert item.reads == (read.read, *own)
        assert item.to_dict()["reads"] == [read.read, *own]


@pytest.mark.parametrize("change", ["command", "remove", "parameters"])
def test_read_edits_are_refused_by_existing_plan_digest(change):
    plan = plan_for()
    plan.run_id = "sealed-reads"
    stored = {**plan.to_dict(), "digest": plan.digest()}
    assert stored.get("reads")
    if change == "remove":
        stored["reads"] = []
    else:
        stored["reads"][0][change] = "show other" if change == "command" else {"vrf": "other"}
    with pytest.raises(planning.PlanIntegrityError, match="digest mismatch"):
        planning.verify_plan(stored)


@pytest.mark.parametrize("damage", ["absent", "other-device"])
def test_artifact_refuses_obligation_read_absent_from_device(damage):
    plan = plan_for()
    body, _ = deciding.build_body_and_counts(plan.to_dict(), [])
    artifact._validate_body(body)
    body = deepcopy(body)
    if damage == "absent":
        body["obligations"][0]["reads"] = ["0" * 16]
    else:
        body["reads"][0]["device"] = "ios-02"
    with pytest.raises(artifact.ArtifactError, match="read.*not listed.*device"):
        artifact._validate_body(body)


def test_fragment_device_requires_a_sealed_read():
    from test_deciding import fragment, seal, shared_plan

    plan = shared_plan()
    plan["reads"] = []
    seal(plan)
    decision = deciding.reconcile(plan, [fragment(digest=plan["digest"])])
    assert decision.status == "FAIL"
    assert decision.codes[0] == "INTEGRITY_FAILED"


def test_read_instance_round_trip_and_frozen_parameters():
    params = {"vrf": "default"}
    read = records.ReadInstance.create("ios-01", ios.PLATFORM.platform, "bgp.summary", bgp.CELL,
                                       params, "show example")
    params["vrf"] = "changed"
    assert read.parameters == {"vrf": "default"}
    with pytest.raises(TypeError):
        read.parameters["vrf"] = "changed"
    with pytest.raises(FrozenInstanceError):
        read.command = "changed"
    data = read.to_dict()
    assert records.ReadInstance.from_dict(data) == read
    data["parameters"]["vrf"] = "changed"
    assert read.parameters == {"vrf": "default"}


def test_read_identity_uses_only_request_dimensions():
    from hashlib import sha256

    params = {"vrf": "default", "prefix": "10.0.0.0/8"}
    args = ["ios-01", ios.PLATFORM.platform, "bgp.summary", bgp.CELL, params, "show example"]
    read = records.ReadInstance.create(*args)
    parts = (args[0], args[1], args[2], repr(bgp.CELL.dimensions),
             *(part for pair in sorted(params.items()) for part in pair))
    encoded = b"".join(len(part.encode()).to_bytes(8, "big") + part.encode() for part in parts)
    assert read.read == sha256(encoded).hexdigest()[:16]
    args[4] = dict(reversed(list(params.items())))
    args[5] = "another command"
    assert records.ReadInstance.create(*args).read == read.read
    for index, value in enumerate(("ios-02", eos.PLATFORM.platform, "other", Cell(), {"vrf": "other"})):
        changed = list(args)
        changed[index] = value
        assert records.ReadInstance.create(*changed).read != read.read
