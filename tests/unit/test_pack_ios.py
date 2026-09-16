from __future__ import annotations

from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import obligations, packs
from ansible_collections.converg.verify.plugins.plugin_utils.records import NeighborIntent

FIXTURES = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def ios_obligations():
    intent = NeighborIntent(
        device="ios-01",
        peer="10.100.0.2",
        local_as=65001,
        remote_as=65002,
        present=True,
    )
    return obligations.derive([intent])


def test_the_registry_selects_the_ios_pack_by_platform():
    pack = packs.for_platform("cisco.ios.ios")

    assert pack is not None
    assert pack.platform == "cisco.ios.ios"
    assert pack.name == "converg.verify.ios"
    assert pack.version == "0.1.0"


def test_an_unknown_platform_has_no_pack():
    assert packs.for_platform("acme.router.os") is None


def test_the_pack_declares_only_the_summary_read():
    pack = packs.for_platform("cisco.ios.ios")

    assert pack is not None
    assert pack.read_module == "cisco.ios.ios_command"
    assert [
        (item.read_id, item.command) for item in pack.plan_reads(ios_obligations())
    ] == [("bgp_summary", "show bgp ipv4 unicast summary")]


def test_an_established_session_uses_the_numeric_prefix_column():
    pack = packs.for_platform("cisco.ios.ios")

    value = pack.normalize(
        "bgp_summary", read("ios_bgp_summary_established.txt")
    )

    assert value == {
        "local_as": 65001,
        "neighbors": {
            "10.100.0.2": {
                "state": "Established",
                "remote_as": 65002,
                "prefixes": 0,
            }
        },
    }


def test_an_idle_session_normalizes_as_idle_despite_shifted_spacing():
    pack = packs.for_platform("cisco.ios.ios")

    value = pack.normalize("bgp_summary", read("ios_bgp_summary_idle.txt"))

    assert value["neighbors"]["10.100.0.2"] == {
        "state": "Idle",
        "remote_as": 65002,
        "prefixes": None,
    }


def test_an_administratively_idle_session_normalizes_as_idle():
    pack = packs.for_platform("cisco.ios.ios")
    raw = read("ios_bgp_summary_idle.txt").replace("never    Idle", "never    Idle (Admin)")

    value = pack.normalize("bgp_summary", raw)

    assert value["neighbors"]["10.100.0.2"]["state"] == "Idle"


def test_empty_output_is_a_valid_observation_with_an_unknown_local_as():
    pack = packs.for_platform("cisco.ios.ios")

    value = pack.normalize("bgp_summary", read("ios_bgp_summary_no_neighbors.txt"))

    assert value == {"local_as": None, "neighbors": {}}


def test_unparsable_output_raises_rather_than_returning_empty():
    pack = packs.for_platform("cisco.ios.ios")

    with pytest.raises(packs.PackError, match="bgp_summary"):
        pack.normalize("bgp_summary", "% Invalid input detected")


def test_an_unknown_read_raises():
    pack = packs.for_platform("cisco.ios.ios")

    with pytest.raises(packs.PackError, match="unknown read"):
        pack.normalize("running_bgp", "router bgp 65001")
