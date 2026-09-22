from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    obligations,
    observing,
    packs,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
from test_observing import Clock


def shutdown_items():
    adapter = adapters.for_action("cisco.ios.ios_bgp_global")
    fields = adapter.extract({"state": "merged", "config": {
        "as_number": "65001", "neighbors": [{"neighbor_address": "10.100.0.2",
        "remote_as": "65002", "shutdown": {"set": True}}],
    }})
    return obligations.derive(adapter.to_intent("ios-01", fields))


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
        policy=planning.SamplingPolicy(initial_delay=0, interval=1, deadline=3),
        now=clock.now, sleep=clock.sleep,
    )
    result = verdict.decide([session], observed, [])
    assert result.status == ("PASS" if state == "Idle (Admin)" else "FAIL")
    assert samples == (3 if state == "Idle (Admin)" else 0)
    if state != "Idle (Admin)":
        assert "administrative shutdown evidence" in result.summary
        # A forged count must not turn an ambiguous final state into shutdown proof.
        forged = Observation(**{**observed[0].to_dict(), "samples": 3, "error": None})
        result = verdict.decide([session], [forged], [])
        assert result.status == "FAIL"
        assert "STATE_MISMATCH" in result.codes
    artifact.write(tmp_path, "shutdown", result, {
        "intent": [], "obligations": [session.to_dict()],
        "observations": [item.to_dict() for item in observed],
    }, {})


def test_shutdown_rejects_wrong_remote_as_and_nonempty_prefixes():
    session = next(item for item in shutdown_items() if item.kind == bgp.SESSION_ADMIN_DOWN)
    for changes, code in [({"remote_as": 65999}, "STATE_MISMATCH"),
                          ({"prefixes": 0}, "INTEGRITY_FAILED")]:
        value = {"local_as": 65001, "neighbors": {session.peer: {
            "state": "Idle (Admin)", "remote_as": 65002, "prefixes": None, **changes,
        }}}
        observation = Observation(session.obligation_id, session.device, "converg.verify.ios",
                                  "0.1.0", value, 3)
        assert code in verdict.decide([session], [observation], []).codes


def test_eos_active_cannot_prove_administrative_shutdown():
    pack = packs.for_platform("arista.eos.eos")
    raw = (Path(__file__).parent / "fixtures/eos_bgp_summary_idle.json").read_text()
    value = pack.normalize("bgp_summary", raw)
    from ansible_collections.converg.verify.plugins.plugin_utils.records import NeighborIntent
    items = bgp.omega([NeighborIntent("eos-01", "10.100.0.1", 65002, 65001,
                                              present=True, enabled=False, cell=bgp.CELL)])
    session = next(item for item in items if item.kind == bgp.SESSION_ADMIN_DOWN)
    observed = Observation(session.obligation_id, session.device, pack.name, pack.version,
                           value, 3)
    result = verdict.decide([session], [observed], [])
    assert result.status == "FAIL"
    assert "STATE_MISMATCH" in result.codes
