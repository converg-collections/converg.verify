from __future__ import annotations

from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, packs
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ios_bgp import _age as ios_age
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

FIXTURES = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_the_registry_selects_the_ios_pack_by_platform():
    pack = packs.for_platform("cisco.ios.ios")

    assert pack is not None
    assert pack.platform == "cisco.ios.ios"
    assert pack.name == "converg.verify.ios"
    assert pack.version == "0.1.0"


def test_an_unknown_platform_has_no_pack():
    assert packs.for_platform("acme.router.os") is None


def test_the_category_declares_the_summary_command():
    pack = packs.for_platform("cisco.ios.ios")

    assert pack is not None
    assert pack.read_module == "cisco.ios.ios_command"
    declared = bindings.read_for(pack.platform, "bgp.summary", bgp.CELL)
    assert (declared.read_id, declared.command) == ("bgp.summary", "show bgp ipv4 unicast summary")


def test_an_established_session_uses_the_numeric_prefix_column():
    pack = packs.for_platform("cisco.ios.ios")

    value = bindings.normalize(pack.platform,
        "bgp.summary", read("ios_bgp_summary_established.txt")
    )

    assert value == {
        "local_as": 65001,
        "neighbors": {
            "10.100.0.2": {
                "state": "Established",
                "raw_state": "0",
                "remote_as": 65002,
                "prefixes": 0,
                "age": ios_age("00:01:57", "Established"),
            }
        },
    }


def test_an_idle_session_normalizes_as_idle_despite_shifted_spacing():
    pack = packs.for_platform("cisco.ios.ios")

    value = bindings.normalize(pack.platform, "bgp.summary", read("ios_bgp_summary_idle.txt"))

    assert value["neighbors"]["10.100.0.2"] == {
        "state": "Idle",
        "raw_state": "Idle",
        "remote_as": 65002,
        "prefixes": None,
        "age": ios_age("never", "Idle"),
    }


def test_an_administratively_idle_session_preserves_administrative_state():
    pack = packs.for_platform("cisco.ios.ios")
    raw = read("ios_bgp_summary_idle.txt").replace("never    Idle", "never    Idle (Admin)")

    value = bindings.normalize(pack.platform, "bgp.summary", raw)

    assert value["neighbors"]["10.100.0.2"]["state"] == "Idle (Admin)"


def test_empty_output_is_a_valid_observation_with_an_unknown_local_as():
    pack = packs.for_platform("cisco.ios.ios")

    value = bindings.normalize(pack.platform, "bgp.summary", read("ios_bgp_summary_no_neighbors.txt"))

    assert value == {"local_as": None, "neighbors": {}, "local_as_unreadable": "empty_ios_summary"}
    bgp.validate_summary(value)
    family = bgp.decode('ios-01', {'bgp.summary': value})
    assert family.enumerated and not family.records
    assert family.context.unreadable == frozenset({'local_as'})
    assert family.context.text_for('local_as') == (
        'the IOS summary prints nothing when the process has no neighbors in this family, '
        'so converg cannot read the local AS from it')


@pytest.mark.parametrize('marker', [True, False, None, 'raw device text', ''])
def test_empty_summary_local_as_reason_is_closed(marker):
    with pytest.raises(ValueError):
        bgp.validate_summary({'local_as': None, 'neighbors': {}, 'local_as_unreadable': marker})


@pytest.mark.parametrize('state', ['established', 'idle'])
def test_empty_summary_reason_cannot_hide_readable_process_evidence(state):
    value = dict(bindings.normalize('cisco.ios.ios', 'bgp.summary', read(f'ios_bgp_summary_{state}.txt')))
    value['local_as_unreadable'] = 'empty_ios_summary'
    with pytest.raises(ValueError):
        bgp.validate_summary(value)


def test_unparsable_output_raises_rather_than_returning_empty():
    pack = packs.for_platform("cisco.ios.ios")

    with pytest.raises(packs.PackError, match="bgp.summary"):
        bindings.normalize(pack.platform, "bgp.summary", "% Invalid input detected")


def test_an_unknown_read_raises():
    pack = packs.for_platform("cisco.ios.ios")

    with pytest.raises(packs.PackError, match="unknown read"):
        bindings.normalize(pack.platform, "running_bgp", "router bgp 65001")


@pytest.mark.parametrize("state", [
    "Idle", "Active", "Connect", "OpenSent", "OpenConfirm", "Idle (Admin)",
    "Idle (PfxCt)", "Admin", "NoNeg", "0", "1", "123456",
])
def test_real_session_vocabulary_requires_numeric_prefix_counts(state):
    raw = read("ios_bgp_summary_idle.txt").replace("never    Idle", f"never    {state}")
    assert f"never    {state}" in raw
    value = bindings.normalize(packs.for_platform("cisco.ios.ios").platform, "bgp.summary", raw)
    assert value["neighbors"]["10.100.0.2"] == {
        "state": "Established" if state.isdigit() else ("Idle (Admin)" if state == "Idle (Admin)" else "Idle"),
        "raw_state": state,
        "remote_as": 65002,
        "prefixes": int(state) if state.isdigit() else None,
        "age": ios_age("never", "Established" if state.isdigit() else "Idle"),
    }


def test_short_peer_row_is_a_parse_error():
    raw = read("ios_bgp_summary_idle.txt")
    row = next(line for line in raw.splitlines() if line.startswith("10.100.0.2"))
    raw = raw.replace(row, " ".join(row.split()[:9]))
    with pytest.raises(packs.PackError, match="10.100.0.2.*short summary row"):
        bindings.normalize(packs.for_platform("cisco.ios.ios").platform, "bgp.summary", raw)


def test_non_numeric_remote_as_is_a_named_parse_error():
    raw = read("ios_bgp_summary_idle.txt").replace("65002", "invalid")
    with pytest.raises(packs.PackError, match="10.100.0.2.*invalid remote AS"):
        bindings.normalize(packs.for_platform("cisco.ios.ios").platform, "bgp.summary", raw)


def test_duplicate_peer_rows_are_a_parse_error():
    raw = read("ios_bgp_summary_idle.txt")
    row = next(line for line in raw.splitlines() if line.startswith("10.100.0.2"))
    raw += "\n" + row.replace("Idle", "0")
    with pytest.raises(packs.PackError, match="10.100.0.2.*duplicate summary row"):
        bindings.normalize(packs.for_platform("cisco.ios.ios").platform, "bgp.summary", raw)


@pytest.mark.parametrize("token", ["1.10.", "1.10suffix", "1.65536", "65536.1", "4294967296", "0"])
def test_summary_requires_a_complete_local_as(token):
    raw = read("ios_bgp_summary_established.txt").replace("local AS number 65001", f"local AS number {token}")
    with pytest.raises(packs.PackError, match="invalid local AS"):
        bindings.normalize("cisco.ios.ios", "bgp.summary", raw)


def test_summary_normalizes_dotted_remote_as():
    raw = read("ios_bgp_summary_idle.txt").replace("65002", "1.10")
    value = bindings.normalize("cisco.ios.ios", "bgp.summary", raw)
    assert value["neighbors"]["10.100.0.2"]["remote_as"] == 65546
