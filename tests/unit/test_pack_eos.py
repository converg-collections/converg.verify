from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, packs
from ansible_collections.converg.verify.plugins.plugin_utils.age import eos_age
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos
from read_fixtures import decide_observations, record

FIXTURES = Path(__file__).parent / "fixtures"
from read_fixtures import bgp_read


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_the_registry_selects_the_eos_pack_by_platform():
    pack = packs.for_platform("arista.eos.eos")

    assert pack is not None
    assert pack.platform == "arista.eos.eos"
    assert pack.name == "converg.verify.eos"
    assert pack.version == "0.1.0"


def test_the_category_declares_the_json_summary_command():
    pack = packs.for_platform("arista.eos.eos")

    assert pack is not None
    assert pack.read_module == "arista.eos.eos_command"
    declared = bindings.read_for(pack.platform, "bgp.summary", bgp.CELL)
    assert (declared.read_id, declared.command) == (
        "bgp.summary", "show ip bgp summary vrf default | json")


def test_an_established_session_normalizes_string_as_numbers_to_integers():
    pack = packs.for_platform("arista.eos.eos")

    value = bindings.normalize(pack.platform,
        "bgp.summary", read("eos_bgp_summary_established.json")
    )

    assert value == {
        "local_as": 65002,
        "neighbors": {
            "10.100.0.1": {
                "state": "Established",
                "raw_state": "Established",
                "remote_as": 65001,
                "prefixes": 0,
                "age": eos_age(1789589180.540305, "Established"),
            }
        },
    }
    assert type(value["local_as"]) is int
    assert type(value["neighbors"]["10.100.0.1"]["remote_as"]) is int


def test_eos_active_normalizes_to_the_shared_idle_state():
    pack = packs.for_platform("arista.eos.eos")

    value = bindings.normalize(pack.platform, "bgp.summary", read("eos_bgp_summary_idle.json"))

    assert value["neighbors"]["10.100.0.1"] == {
        "state": "Idle",
        "raw_state": "Active",
        "remote_as": 65001,
        "prefixes": None,
        "age": eos_age(1789589339.329144, "Idle"),
    }


def test_zero_neighbors_preserves_the_local_as_from_the_envelope():
    pack = packs.for_platform("arista.eos.eos")

    value = bindings.normalize(pack.platform,
        "bgp.summary", read("eos_bgp_summary_no_neighbors.json")
    )

    assert value == {"local_as": 65002, "neighbors": {}}


def test_vendor_epoch_is_retained_without_claiming_an_age():
    pack = packs.for_platform("arista.eos.eos")

    value = bindings.normalize(pack.platform,
        "bgp.summary", read("eos_bgp_summary_established.json")
    )

    neighbor = value["neighbors"]["10.100.0.1"]
    assert set(neighbor) == {"state", "remote_as", "prefixes", "age", "raw_state"}


def test_non_json_output_raises_rather_than_returning_empty():
    pack = packs.for_platform("arista.eos.eos")

    with pytest.raises(packs.PackError, match="bgp.summary"):
        bindings.normalize(pack.platform, "bgp.summary", "not json at all")


def test_json_without_the_default_vrf_envelope_raises():
    pack = packs.for_platform("arista.eos.eos")

    with pytest.raises(packs.PackError, match="default VRF"):
        bindings.normalize(pack.platform, "bgp.summary", '{"vrfs": {}}')


def test_an_unknown_read_raises():
    pack = packs.for_platform("arista.eos.eos")

    with pytest.raises(packs.PackError, match="unknown read"):
        bindings.normalize(pack.platform, "running_bgp", "router bgp 65002")


def test_both_packs_normalize_to_the_same_structure_and_types():
    ios_pack = packs.for_platform("cisco.ios.ios")
    eos_pack = packs.for_platform("arista.eos.eos")

    ios_value = bindings.normalize(ios_pack.platform,
        "bgp.summary", read("ios_bgp_summary_established.txt")
    )
    eos_value = bindings.normalize(eos_pack.platform,
        "bgp.summary", read("eos_bgp_summary_established.json")
    )

    assert set(ios_value) == set(eos_value) == {"local_as", "neighbors"}
    assert type(ios_value["local_as"]) is type(eos_value["local_as"]) is int
    assert type(ios_value["neighbors"]) is type(eos_value["neighbors"]) is dict

    ios_neighbor = next(iter(ios_value["neighbors"].values()))
    eos_neighbor = next(iter(eos_value["neighbors"].values()))
    assert set(ios_neighbor) == set(eos_neighbor) == {
        "state",
        "remote_as",
        "prefixes",
        "age",
        "raw_state",
    }
    assert type(ios_neighbor["state"]) is type(eos_neighbor["state"]) is str
    assert type(ios_neighbor["remote_as"]) is type(eos_neighbor["remote_as"]) is int
    assert type(ios_neighbor["prefixes"]) is type(eos_neighbor["prefixes"]) is int


@pytest.mark.parametrize("peer", ["2001:DB8::1", "Ethernet1", "010.100.0.1"])
def test_non_ipv4_peers_do_not_enter_normalized_evidence(peer, tmp_path):
    import json

    from ansible_collections.converg.verify.plugins.plugin_utils import (
        artifact,
    )
    from assertion_fixtures import bgp_intent

    payload = json.loads(read("eos_bgp_summary_established.json"))
    payload["vrfs"]["default"]["peers"][peer] = {"peerState": "Established", "asn": 65003,
                                                   "prefixAccepted": 0}
    pack = packs.for_platform("arista.eos.eos")
    value = bindings.normalize(pack.platform, "bgp.summary", json.dumps(payload))
    assert set(value["neighbors"]) == {"10.100.0.1"}
    intents = [bgp_intent(device="eos-01", peer="10.100.0.1", local_as=65002,
                              remote_as=65001, present=True, cell=bgp.CELL)]
    items = [replace(item, required_samples=(3 if item.kind in bgp.CATEGORY.temporal_kinds else None))
             for item in bgp.omega(intents)]
    observations = [record(value, device="eos-01", platform=eos.PLATFORM.platform)]
    decision = decide_observations(items, observations, [])
    assert decision.status == "PASS"
    written = artifact.write(tmp_path, "test", decision, {
        "reads": [bgp_read("eos-01", eos.PLATFORM.platform).to_dict()], "intent": [item.to_dict() for item in intents],
        "obligations": [item.to_dict() for item in items],
        "observations": [item.to_dict() for item in observations], "required_samples": 3,
    }, {})
    assert written.path.exists()


@pytest.mark.parametrize("raw,key", [
    (('{"vrfs":{"default":{"asn":65002,"peers":{'
     '"10.100.0.1":{"peerState":"Idle","asn":65001},'
     '"10.100.0.1":{"peerState":"Established","asn":65001,"prefixAccepted":0}'
     '}}}}'), "10.100.0.1"),
    ('{"vrfs":{"default":{"asn":65002,"asn":65003,"peers":{}}}}', "asn"),
])
def test_duplicate_json_keys_fail_closed(raw, key):
    from ansible_collections.converg.verify.plugins.plugin_utils import observing, planning
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    pack = packs.for_platform("arista.eos.eos")
    with pytest.raises(packs.PackError, match=r"duplicate JSON key \(type str\)") as caught:
        bindings.normalize(pack.platform, "bgp.summary", raw)
    assert key not in str(caught.value)
    item = Obligation("a" * 16, "eos-01", "bgp.session.established", "10.100.0.1",
                      {"remote_as": 65001}, 1, cell=bgp.CELL, category=bgp.CATEGORY.name)
    observed, count = observing.observe_device(
        "eos-01", pack, [item.to_dict()], lambda command, timeout: raw,
        reads=[bgp_read("eos-01", eos.PLATFORM.platform)], policy=planning.SamplingPolicy(initial_delay=0, required_samples=1),
    )
    result = decide_observations([item], observed, [])
    assert count == 0
    assert result.status == "FAIL"
    assert result.codes == ["OBSERVATION_FAILED"]
    assert "duplicate JSON key (type str)" in result.summary
