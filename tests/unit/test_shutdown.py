from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    obligations,
    observing,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
from read_fixtures import bgp_read, decide_observations, record
from test_observing import Clock

ADAPTER = adapters.for_action("cisco.ios.ios_bgp_global")
FIELDS = ADAPTER.extract({"state": "merged", "config": {
    "as_number": "65001", "neighbors": [{"neighbor_address": "10.100.0.2",
    "remote_as": "65002", "shutdown": {"set": True}}],
}})


def shutdown_items():
    return [replace(item, reads=(bgp_read().read,), required_samples=(
        3 if item.kind in bgp.CATEGORY.temporal_kinds else None))
            for item in obligations.derive(ADAPTER.to_intent("ios-01", FIELDS, bindings.get(
                ADAPTER.category.name, ADAPTER.platform)))]


def shutdown_plan():
    """The plan seal stores for the shutdown task, in its stored form."""
    plan = planning.build_plan([{"sequence": 1, "host": "ios-01", "action": ADAPTER.action, "fields": FIELDS}],
                               {"ios-01": {"ansible_network_os": "ios"}}, preservation_enabled=False)
    assert not plan.problems, plan.problems
    return plan.to_dict()


@pytest.mark.parametrize("state", ["Active", "Idle", "Established", "missing", "Idle (Admin)"])
def test_shutdown_requires_observed_administrative_state(state, tmp_path):
    items = shutdown_items()
    session = next(item for item in items if item.kind.startswith("bgp.session."))
    assert session.kind == bgp.SESSION_ADMIN_DOWN
    raw = (Path(__file__).parent / "fixtures/ios_bgp_summary_idle.txt").read_text()
    raw = raw.replace("never    Idle", f"never    {'0' if state == 'Established' else state}")
    if state == "missing":
        raw = "\n".join(line for line in raw.splitlines() if not line.startswith("10.100.0.2"))
    clock = Clock()
    observed, samples = observing.observe_device(
        "ios-01", packs.for_platform("cisco.ios.ios"), [session.to_dict()],
        lambda command, timeout: raw,
        reads=[bgp_read()], policy=planning.SamplingPolicy(initial_delay=0, interval=1, deadline=3),
        now=clock.now, sleep=clock.sleep,
    )
    result = decide_observations([session], observed, [])
    assert result.status == ("PASS" if state == "Idle (Admin)" else "FAIL")
    assert samples == 3
    if state != "Idle (Admin)":
        assert "administrative shutdown evidence" in result.summary
        # Removing the read error must not turn an ambiguous state into shutdown proof.
        forged = Observation(**{**observed[0].to_dict(), "error": None})
        result = decide_observations([session], [forged], [])
        assert result.status == "FAIL"
        assert "STATE_MISMATCH" in result.codes
    plan = shutdown_plan()
    artifact.write(tmp_path, "shutdown", result, {
        "intent": plan["intents"], "reads": plan["reads"], "obligations": plan["obligations"],
        "observations": [item.to_dict() for item in observed],
        "required_samples": plan["sampling_policy"]["required_samples"],
    }, {})


def test_shutdown_rejects_wrong_remote_as_and_nonempty_prefixes():
    session = next(item for item in shutdown_items() if item.kind == bgp.SESSION_ADMIN_DOWN)
    for changes, code in [({"remote_as": 65999}, "STATE_MISMATCH"),
                          ({"prefixes": 0}, "INTEGRITY_FAILED")]:
        value = {"local_as": 65001, "neighbors": {session.peer: {
            "state": "Idle (Admin)", "remote_as": 65002, "prefixes": None, **changes,
        }}}
        observation = record(value)
        assert code in decide_observations([session], [observation], []).codes


def test_eos_active_cannot_prove_administrative_shutdown():
    pack = packs.for_platform("arista.eos.eos")
    raw = (Path(__file__).parent / "fixtures/eos_bgp_summary_idle.json").read_text()
    value = bindings.normalize(pack.platform, "bgp.summary", raw)
    from assertion_fixtures import bgp_intent
    items = bgp.omega([bgp_intent("eos-01", "10.100.0.1", 65002, 65001,
                                              present=True, enabled=False, cell=bgp.CELL)])
    session = next(item for item in items if item.kind == bgp.SESSION_ADMIN_DOWN)
    session = replace(session, required_samples=3)
    observed = record(value, device=session.device, platform=pack.platform)
    result = decide_observations([session], [observed], [])
    assert result.status == "FAIL"
    assert "STATE_MISMATCH" in result.codes
