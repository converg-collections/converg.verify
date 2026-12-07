"""Local regression proofs for retained facts, read identity and declaration authority."""
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    deciding,
    obligations,
    observing,
    planning,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    ReadInstance,
)
from read_fixtures import bgp_read, record, substitute_parse, timing
from sealed_plans import ios_neighbor, relabelled_omega
from test_deciding import fragment, seal, shared_plan
from test_fact_index import value
from test_observing import Clock
from test_preservation import context, observation
from test_seal_logic import HOSTVARS, bgp_task


def temporal(read=None, name="bgp"):
    read = read or bgp_read()
    return Obligation("a" * 16, "ios-01", bgp.SESSION_ESTABLISHED, "10.100.0.2",
                      {"remote_as": 65002}, 3, cell=bgp.CELL, category=name, reads=(read.read,))


@pytest.mark.parametrize("error_type", [RuntimeError, TypeError])
@pytest.mark.parametrize("fail_once", [False, True], ids=["always", "first-round-only"])
def test_decode_error_terminal_on_real_observe_and_reconcile(monkeypatch, error_type, fail_once):
    calls = []

    def decode(*args):
        calls.append(args)
        if not fail_once or args[1]["bgp.summary"]["local_as"] == 65000:
            raise error_type("broken category decoder")
        return bgp.decode(*args)

    # The broken copy derives a session and a neighbor claim from its own intent.
    monkeypatch.setitem(categories.REGISTRY, "broken", replace(bgp.CATEGORY, name="broken", decode=decode, omega=(
        relabelled_omega("broken", {bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_CONFIGURED}))))
    read = bgp_read()
    normalized = []

    def normalize(*args):
        result = {**value(), "local_as": 65001 if normalized else 65000}
        normalized.append(result)
        return result

    substitute_parse(monkeypatch, ios.PLATFORM.platform, normalize)
    monkeypatch.setitem(bindings.REGISTRY, ("broken", ios.PLATFORM.platform),
                        replace(bindings.get("bgp", ios.PLATFORM.platform), category="broken"))
    # Sealed after the parser is substituted, so every claim reads the summary alone.
    intents = [ios_neighbor(), replace(ios_neighbor(), category="broken")]
    items = [replace(item, reads=(read.read,)) for item in obligations.sealed(intents, 3)]
    good = [item for item in items if item.category == "bgp"]
    bad = [item for item in items if item.category == "broken"]
    assert [item.kind for item in bad] == [bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ESTABLISHED]
    pack = SimpleNamespace(name="converg.verify.ios", version="0.1.0", platform=ios.PLATFORM.platform)
    clock = Clock()
    policy = planning.SamplingPolicy(initial_delay=0, interval=1, deadline=10)
    observed, count = observing.observe_device(
        "ios-01", pack, [item.to_dict() for item in items], lambda *args: "", reads=[read],
        policy=policy, started_at=0, now=clock.now, sleep=clock.sleep)
    assert count == 3 and clock.seconds == 2
    assert observed[0].error is None
    plan = planning.Plan(run_id="decode", observation_started_at=0, devices=["ios-01"], intents=intents,
                         reads=[read], obligations=items, packs={"ios-01": ios.PLATFORM.platform},
                         sampling_policy=policy, preservation={"enabled": False,
                         "started_monotonic": None, "excluded": {}})
    result = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [{
        "device": "ios-01", "plan_digest": plan.digest(), "observations": [o.to_dict() for o in observed]}])
    assert result.status == "FAIL" and result.codes == ["INTEGRITY_FAILED"]
    findings = {f.obligation_id: f for f in result.findings}
    assert all(findings[item.obligation_id].status == "met" for item in good)
    assert all(findings[item.obligation_id].code == "INTEGRITY_FAILED"
               and findings[item.obligation_id].detail == "broken category decoder" for item in bad)


@pytest.mark.parametrize("unhealthy", ["Idle", "wrong-as"])
@pytest.mark.parametrize("final_start,expected", [(1, "samples"), (105, "age_witness")])
def test_age_licence_respects_retained_rounds(unhealthy, final_start, expected):
    item = temporal()
    policy = planning.SamplingPolicy(initial_delay=0, interval=1)
    bad = value("Idle") if unhealthy == "Idle" else value(remote_as=65999)
    observed = replace(record(value(), count=0), rounds=(
        Acquisition(0, bad, timing(0, 0)),
        Acquisition(1, value(seconds=100), timing(final_start, final_start))))
    index = FactIndex([bgp_read()], [observed], [item])
    licence = verdict.licence_for(item, index, policy)
    assert licence.basis == expected
    assert licence.licensed is (expected == "age_witness")
    if expected == "samples":
        assert "prove 1" in licence.failures["CONVERGENCE_TIMEOUT"]


def test_preservation_read_order_follows_obligation(monkeypatch, synthetic_negative_witness):
    first = ios_bgp.BINDING.reads[0]
    second = replace(first, read_id="second", command="show second")

    def decode(device, values, cell):
        return bgp.decode(device, {"bgp.summary": values[first.read_id]}, cell)

    category = replace(bgp.CATEGORY, name="two_reads", decode=decode)
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    binding = replace(ios_bgp.BINDING, category=category.name, reads=(first, second))
    monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), binding)
    reads = [ReadInstance.create("ios-01", ios.PLATFORM.platform, read.read_id, read.cell, {}, read.command)
             for read in (first, second)]
    item = replace(temporal(), category=category.name, reads=tuple(read.read for read in reads))
    observed = [replace(observation("Idle", 5), read=read.read,
                        rounds=(Acquisition(0, observation("Idle", 5).to_dict()["rounds"][0]["value"],
                                            timing(start, start + 1)),))
                for read, start in zip(reads, (30, 12))]
    reports = [preservation.evaluate(context(), ["ios-01"], FactIndex(reads, order, [item]),
                                     [item], planning.SamplingPolicy())
               for order in (observed, observed[::-1])]
    assert reports[0] == reports[1]
    finding = reports[0]["findings"][0]
    assert finding["status"] == "REFUTED"
    assert finding["evidence"]["read_timing"] == timing(30, 31)


def test_not_established_gets_sealed_temporal_requirement(monkeypatch):
    item = replace(temporal(), kind=bgp.SESSION_NOT_ESTABLISHED, required_samples=None)
    monkeypatch.setattr(obligations, "derive", lambda *args: [item])
    plan = planning.build_plan([bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")], HOSTVARS,
                               sampling_policy=planning.SamplingPolicy(required_samples=4))
    assert plan.obligations[0].required_samples == 4
    assert bgp.SESSION_NOT_ESTABLISHED in bgp.CATEGORY.temporal_kinds


def test_reconcile_recomputes_sealed_read_id(monkeypatch):
    from support.ledger import legacy_writer
    from test_deciding import neighbor_plan

    plan = neighbor_plan(writer=lambda record: legacy_writer(monkeypatch, record))
    old = plan["reads"][0]["read"]
    plan["reads"][0]["read"] = "f" * 16
    for item in plan["obligations"]:
        item["reads"] = ["f" * 16 if ref == old else ref for ref in item["reads"]]
    seal(plan)
    result = deciding.reconcile(plan, [fragment(read="f" * 16, digest=plan["digest"])])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "identity" in result.summary


def test_reconcile_sealed_read_platform_matches_plan(monkeypatch):
    from support.ledger import legacy_writer
    from test_deciding import neighbor_plan

    plan = neighbor_plan(writer=lambda record: legacy_writer(monkeypatch, record))
    read = bgp_read(platform=eos.PLATFORM.platform)
    plan["reads"] = [read.to_dict()]
    for item in plan["obligations"]:
        item["reads"] = [read.read]
    seal(plan)
    # Valid recomputed id and the IOS record pack matches plan.packs. Only the
    # sealed read's EOS platform differs from the planned IOS platform.
    assert ReadInstance.from_dict(read.to_dict()) == read
    result = deciding.reconcile(plan, [fragment(read=read.read, digest=plan["digest"])])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "read" in result.summary and "planned platform" in result.summary


@pytest.mark.parametrize("key", ["samples", "evidence_basis", "anything"])
def test_fragment_has_closed_top_level_keys(key):
    data = {**fragment(), key: "unexpected"}
    result = deciding.reconcile(shared_plan(), [data])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "fragment" in result.summary and "keys" in result.summary


@pytest.mark.parametrize("change", ["platform", "undeclared", "parameters"])
def test_read_once_refuses_unauthorized_request_before_sending(monkeypatch, change):
    read = bgp_read()
    if change == "platform":
        bad = bgp_read(platform=eos.PLATFORM.platform)
    else:
        bad = ReadInstance.create(read.device, read.platform,
                                  "unknown" if change == "undeclared" else read.read_id,
                                  read.cell, {"vrf": "blue"} if change == "parameters" else {}, read.command)
    assert ReadInstance.from_dict(bad.to_dict()) == bad
    sent = []
    substitute_parse(monkeypatch, ios.PLATFORM.platform, lambda *args: value())
    pack = SimpleNamespace(platform=ios.PLATFORM.platform)
    acquired, error = observing._read_once(pack, [read, bad], lambda *args: sent.append(args),
                                          5, 10, lambda: 0, lambda: "2026-09-24T00:00:00Z", 0)
    assert sent == []
    assert acquired == {}
    assert {"platform": "platform differs", "undeclared": "not declared",
            "parameters": "parameters"}[change] in error


@pytest.mark.parametrize("field", ["cell", "platform", "device"])
def test_malformed_sealed_read_is_integrity_failure(field, monkeypatch):
    from support.ledger import legacy_writer
    from test_deciding import neighbor_plan

    plan = neighbor_plan(writer=lambda record: legacy_writer(monkeypatch, record))
    plan["reads"][0][field] = None
    seal(plan)
    result = deciding.reconcile(plan, [fragment(digest=plan["digest"])])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "no valid sealed policy or reads" in result.summary


@pytest.mark.parametrize("remove_check", [False, True], ids=["declared-check", "without-check"])
def test_undeclared_read_never_calls_reader(monkeypatch, remove_check):
    import inspect

    read = bgp_read()
    bad = ReadInstance.create(read.device, read.platform, "unknown", read.cell, {}, read.command)
    sent = []
    read_once = observing._read_once
    if remove_check:
        # The later dereference also stops sending, but loses the explicit error contract.
        source = inspect.getsource(read_once).replace("if declared is None:", "if False:")
        namespace = dict(vars(observing))
        exec(compile(source, "<read-without-declaration-check>", "exec"), namespace)  # noqa: S102
        read_once = namespace["_read_once"]
    try:
        if remove_check:
            with pytest.raises(AttributeError, match="command"):
                read_once(SimpleNamespace(platform=read.platform), [read, bad],
                          lambda *args: sent.append(args), 5, 10, lambda: 0, lambda: "now", 0)
        else:
            acquired, error = read_once(
                SimpleNamespace(platform=read.platform), [read, bad],
                lambda *args: sent.append(args), 5, 10, lambda: 0, lambda: "now", 0)
            assert acquired == {}
            assert "not declared" in error
    finally:
        assert sent == []
