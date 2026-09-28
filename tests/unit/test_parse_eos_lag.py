"""EOS EtherChannel and LACP draft parsers against published JSON samples.

Sources are in CAPTURE-NOTES.md: the NANOG 77 file is real device output; the
ANTA and autonet-arista files are third-party test data converted from Python
literals to JSON. Inputs named SYNTHETIC are built in the test by the one edit
the test names. They are never device output.
"""
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_lag
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
PORT_CHANNEL = "eos_port_channel_detailed_published_autonet.json"
INTERFACE = "eos_lacp_interface_detailed_published_anta.json"
INTERFACE_TRIMMED = "eos_lacp_interface_detailed_published_anta_trimmed.json"
NEIGHBOR = "eos_lacp_neighbor_published_nanog77.json"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def load(name: str) -> dict:
    return json.loads(read(name))


def bits(*names):
    return {name: name in names for name in f.STATE_BITS}


IN_SYNC = bits("activity", "aggregation", "synchronization", "collecting", "distributing")


# ---- lag.summary: show port-channel detailed | json -------------------------------------

def test_port_channel_detailed_parses_bundles_and_members():
    assert eos_lag.parse_port_channel(read(PORT_CHANNEL)) == {
        "bundles": {"Port-Channel1": {
            "members": ("Ethernet5", "Ethernet6"),
            "active_members": 1, "min_links": 0, "inactive_lag": False,
        }},
        "members": {
            "Ethernet5": {
                "bundle": "Port-Channel1", "listed": "inactive", "lacp_mode": None,
                "protocol": None, "raw_reason": "waiting for LACP response",
                "time_became_active": None,
                "time_became_inactive": {"epoch": None, "never": True},
            },
            "Ethernet6": {
                "bundle": "Port-Channel1", "listed": "active", "lacp_mode": "active",
                "protocol": "lacp", "raw_reason": None,
                "time_became_active": {"epoch": 1646592377.4616487, "never": False},
                "time_became_inactive": None,
            },
        },
    }


def test_the_published_inactive_member_carries_no_mode():
    # Schema 4.4 reads EOS `mode` from this read. This sample shows it only on
    # active members, so a not-bundled member's mode needs another source.
    inactive = load(PORT_CHANNEL)["portChannels"]["Port-Channel1"]["inactivePorts"]["Ethernet5"]
    assert set(inactive) == {"reasonUnconfigured", "timeBecameInactive"}


def test_synthetic_empty_port_channel_list_is_an_empty_enumeration():
    # Uncertified: a cEOS baseline capture shows what cEOS prints with no port-channel.
    assert eos_lag.parse_port_channel('{"portChannels": {}}') == {"bundles": {}, "members": {}}


def test_synthetic_empty_port_channel_is_kept_with_no_members():
    data = load(PORT_CHANNEL)
    channel = data["portChannels"]["Port-Channel1"]
    channel["activePorts"], channel["inactivePorts"] = {}, {}
    parsed = eos_lag.parse_port_channel(json.dumps(data))
    assert parsed["bundles"]["Port-Channel1"]["members"] == ()
    assert parsed["members"] == {}


def test_synthetic_member_under_two_port_channels_is_refused():
    data = load(PORT_CHANNEL)
    data["portChannels"]["Port-Channel2"] = json.loads(
        json.dumps(data["portChannels"]["Port-Channel1"]))
    with pytest.raises(PackError, match="member Ethernet5 is also listed under Port-Channel1"):
        eos_lag.parse_port_channel(json.dumps(data))


def test_synthetic_member_both_active_and_inactive_is_refused():
    data = load(PORT_CHANNEL)
    channel = data["portChannels"]["Port-Channel1"]
    channel["activePorts"]["Ethernet5"] = channel["activePorts"]["Ethernet6"]
    with pytest.raises(PackError, match="member Ethernet5 is also listed under "
                                        "Port-Channel1 inactive"):
        eos_lag.parse_port_channel(json.dumps(data))


def test_synthetic_duplicate_json_key_is_refused():
    raw = read(PORT_CHANNEL).replace('"minLinks": 0,', '"minLinks": 0,\n"minLinks": 1,')
    with pytest.raises(PackError, match="duplicate JSON key 'minLinks'"):
        eos_lag.parse_port_channel(raw)


def test_synthetic_non_empty_rx_ports_is_refused():
    data = load(PORT_CHANNEL)
    data["portChannels"]["Port-Channel1"]["rxPorts"] = {"Ethernet7": {}}
    with pytest.raises(PackError, match="rxPorts entries"):
        eos_lag.parse_port_channel(json.dumps(data))


@pytest.mark.parametrize(("path", "value", "message"), [
    (("activePorts",), None, "activePorts is not an object"),
    (("activePorts", "Ethernet6", "timeBecameActive"), "1646592377", "invalid timeBecameActive"),
    (("activePorts", "Ethernet6", "timeBecameActive"), True, "invalid timeBecameActive"),
    (("activePorts", "Ethernet6", "timeBecameActive"), -1, "invalid timeBecameActive"),
    (("minLinks",), "0", "invalid minLinks"),
    (("inactiveLag",), 0, "invalid inactiveLag"),
])
def test_synthetic_wrong_field_types_are_refused(path, value, message):
    data = load(PORT_CHANNEL)
    node = data["portChannels"]["Port-Channel1"]
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    with pytest.raises(PackError, match=message):
        eos_lag.parse_port_channel(json.dumps(data))


@pytest.mark.parametrize("zero", [0.0, 0, -0.0])
@pytest.mark.parametrize(("listing", "member", "key"), [
    ("inactivePorts", "Ethernet5", "timeBecameInactive"),
    ("activePorts", "Ethernet6", "timeBecameActive"),
])
def test_an_epoch_of_zero_is_never_and_carries_no_epoch(zero, listing, member, key):
    # 0.0 means the event never happened, for every EOS epoch field.
    data = load(PORT_CHANNEL)
    data["portChannels"]["Port-Channel1"][listing][member][key] = zero
    record = eos_lag.parse_port_channel(json.dumps(data))["members"][member]
    field = "time_became_inactive" if key == "timeBecameInactive" else "time_became_active"
    assert record[field] == {"epoch": None, "never": True}


def test_an_epoch_field_not_printed_is_not_read_and_not_never():
    record = eos_lag.parse_port_channel(read(PORT_CHANNEL))["members"]["Ethernet5"]
    assert record["time_became_active"] is None


def test_a_small_positive_epoch_is_an_epoch_not_never():
    data = load(PORT_CHANNEL)
    data["portChannels"]["Port-Channel1"]["activePorts"]["Ethernet6"]["timeBecameActive"] = 1e-6
    record = eos_lag.parse_port_channel(json.dumps(data))["members"]["Ethernet6"]
    assert record["time_became_active"] == {"epoch": 1e-6, "never": False}


@pytest.mark.parametrize("rendering", ["NaN", "Infinity", "-Infinity"])
def test_synthetic_non_finite_epoch_is_refused(rendering):
    raw = read(PORT_CHANNEL).replace("1646592377.4616487", rendering)
    with pytest.raises(PackError, match="invalid timeBecameActive"):
        eos_lag.parse_port_channel(raw)


def test_the_free_text_reason_is_kept_raw_and_nothing_is_derived_from_it():
    data = load(PORT_CHANNEL)
    inactive = data["portChannels"]["Port-Channel1"]["inactivePorts"]["Ethernet5"]
    inactive["reasonUnconfigured"] = "bundled"          # SYNTHETIC: a word that looks like state
    record = eos_lag.parse_port_channel(json.dumps(data))["members"]["Ethernet5"]
    assert record["raw_reason"] == "bundled"
    assert record["listed"] == "inactive"
    assert f.eos_member_state(record["listed"], None, "test", key="Ethernet5") == "inactive"


@pytest.mark.parametrize("word", ["static", "Active", "", 1, None, ["active"]])
def test_synthetic_unknown_lacp_mode_is_an_unknown_word_on_that_member(word):
    data = load(PORT_CHANNEL)
    data["portChannels"]["Port-Channel1"]["activePorts"]["Ethernet6"]["lacpMode"] = word
    with pytest.raises(f.UnknownWord, match="unknown lacpMode") as caught:
        eos_lag.parse_port_channel(json.dumps(data))
    assert caught.value.key == "Ethernet6"
    assert caught.value.fields == frozenset({"mode", "mode_source"})
    assert caught.value.text.startswith('"lacpMode": ')


def test_the_published_active_member_mode_comes_from_lacp_mode():
    record = eos_lag.parse_port_channel(read(PORT_CHANNEL))["members"]["Ethernet6"]
    assert f.eos_member_mode("test", key="Ethernet6", lacp_mode=record["lacp_mode"]) == {
        "mode": "active", "mode_source": "lacpMode"}


def test_the_published_negotiating_member_mode_comes_from_the_activity_bit():
    # The ANTA member is in the LACP read; with no lacpMode the Activity bit is the source.
    record = eos_lag.parse_lacp_interface(read(INTERFACE))["Ethernet5"]
    assert f.eos_member_mode("test", key="Ethernet5", actor_state=record["actor_state"]) == {
        "mode": "active", "mode_source": "activity_bit"}


def test_synthetic_missing_inactive_list_is_refused():
    data = load(PORT_CHANNEL)
    del data["portChannels"]["Port-Channel1"]["inactivePorts"]
    with pytest.raises(PackError, match="has no inactivePorts field"):
        eos_lag.parse_port_channel(json.dumps(data))


@pytest.mark.parametrize(("raw", "message"), [
    ("", "did not return valid JSON"),
    ("not json", "did not return valid JSON"),
    ("[]", "the JSON document is not an object"),
    ("{}", "has no portChannels field"),
    ('{"portChannels": []}', "portChannels is not an object"),
])
def test_malformed_documents_are_refused(raw, message):
    with pytest.raises(PackError, match=message):
        eos_lag.parse_port_channel(raw)


# ---- lag.lacp_internal: show lacp interface detailed | json -----------------------------

def test_lacp_interface_detailed_parses_both_states_and_churn():
    assert eos_lag.parse_lacp_interface(read(INTERFACE)) == {
        "Ethernet5": {
            "bundle": "Port-Channel5",
            "actor_port_status": "negotiation",
            "actor_state": bits("activity", "aggregation", "synchronization"),
            "partner_state": bits("activity", "aggregation", "collecting", "distributing"),
            "actor_churn_state": "noChurn",
            "partner_churn_state": "churnMonitor",
        },
    }


def test_the_trimmed_anta_entry_without_defaulted_and_expired_is_refused():
    # Published test data that omits two bits. They are never assumed false.
    with pytest.raises(PackError, match=r"actorPortState has an LACP state with missing bits "
                                        r"\['defaulted', 'expired'\]"):
        eos_lag.parse_lacp_interface(read(INTERFACE_TRIMMED))


def test_synthetic_non_empty_orphan_ports_are_refused():
    data = load(INTERFACE)
    data["orphanPorts"] = {"Ethernet9": {}}
    with pytest.raises(PackError, match="orphanPorts entries"):
        eos_lag.parse_lacp_interface(json.dumps(data))


def test_synthetic_member_under_two_port_channels_is_refused_in_the_lacp_read():
    data = load(INTERFACE)
    data["portChannels"]["Port-Channel6"] = data["portChannels"]["Port-Channel5"]
    with pytest.raises(PackError, match="member Ethernet5 is also listed under Port-Channel5"):
        eos_lag.parse_lacp_interface(json.dumps(data))


def test_synthetic_bundled_member_with_defaulted_partner_is_kept_and_not_fresh():
    # SYNTHETIC: actorPortStatus bundled while the partner is defaulted. The parser
    # keeps both as printed; freshness, and so the claim, refuses the partner.
    data = load(INTERFACE)
    member = data["portChannels"]["Port-Channel5"]["interfaces"]["Ethernet5"]
    member["actorPortStatus"] = "bundled"
    member["actorPortState"] = dict(IN_SYNC)
    member["partnerPortState"] = dict(IN_SYNC, defaulted=True)
    record = eos_lag.parse_lacp_interface(json.dumps(data))["Ethernet5"]
    assert record["actor_port_status"] == "bundled"
    assert record["partner_state"]["defaulted"] is True
    assert f.partner_fresh(record["actor_state"], record["partner_state"], None, 0) is False


@pytest.mark.parametrize("word", ["noAgg", "Bundled", "", 3, None])
def test_synthetic_unknown_actor_port_status_is_an_unknown_word_in_the_lacp_read(word):
    data = load(INTERFACE)
    data["portChannels"]["Port-Channel5"]["interfaces"]["Ethernet5"]["actorPortStatus"] = word
    with pytest.raises(f.UnknownWord, match="unknown actorPortStatus") as caught:
        eos_lag.parse_lacp_interface(json.dumps(data))
    assert (caught.value.key, caught.value.fields) == ("Ethernet5", frozenset({"member_state"}))


def test_the_published_words_derive_member_states_with_the_listing():
    negotiating = eos_lag.parse_lacp_interface(read(INTERFACE))["Ethernet5"]
    assert f.eos_member_state("inactive", negotiating["actor_port_status"], "test",
                              key="Ethernet5") == "inactive"
    bundled = eos_lag.parse_lacp_neighbor(read(NEIGHBOR))["Ethernet51"]
    assert f.eos_member_state("active", bundled["actor_port_status"], "test",
                              key="Ethernet51") == "bundled"


@pytest.mark.parametrize("key", ["actorPortStatus", "actorPortState", "partnerPortState"])
def test_synthetic_missing_required_member_field_is_refused(key):
    data = load(INTERFACE)
    del data["portChannels"]["Port-Channel5"]["interfaces"]["Ethernet5"][key]
    with pytest.raises(PackError, match=f"has no {key} field"):
        eos_lag.parse_lacp_interface(json.dumps(data))


# ---- lag.lacp_neighbor: show lacp neighbor | json ---------------------------------------

def nanog_partner(port):
    return {
        "bundle": "Port-Channel2000", "actor_port_status": "bundled",
        "partner_system": (32768, "76:83:ef:ed:66:5d"),
        "raw_partner_system": "8000,76-83-ef-ed-66-5d",
        "partner_oper_key": 10, "partner_port": port, "partner_port_priority": 32768,
        "partner_state": IN_SYNC, "partner_age": None,
    }


def test_lacp_neighbor_parses_the_real_nanog_output():
    assert eos_lag.parse_lacp_neighbor(read(NEIGHBOR)) == {
        "Ethernet51": nanog_partner(15),
        "Ethernet52": nanog_partner(32783),
    }


def test_the_two_nanog_members_share_one_partner_system_and_key():
    parsed = eos_lag.parse_lacp_neighbor(read(NEIGHBOR))
    assert len({(r["partner_system"], r["partner_oper_key"]) for r in parsed.values()}) == 1


def test_synthetic_two_members_with_different_partners_are_both_kept():
    data = load(NEIGHBOR)
    data["portChannels"]["Port-Channel2000"]["interfaces"]["Ethernet52"][
        "partnerSystemId"] = "8000,00-1c-73-04-36-d7"
    parsed = eos_lag.parse_lacp_neighbor(json.dumps(data))
    assert parsed["Ethernet51"]["partner_system"] == (32768, "76:83:ef:ed:66:5d")
    assert parsed["Ethernet52"]["partner_system"] == (32768, "00:1c:73:04:36:d7")


@pytest.mark.parametrize("bit", ["defaulted", "expired"])
def test_synthetic_bundled_member_with_a_stale_partner_is_kept_and_not_fresh(bit):
    data = load(NEIGHBOR)
    data["portChannels"]["Port-Channel2000"]["interfaces"]["Ethernet51"][
        "partnerPortState"][bit] = True
    record = eos_lag.parse_lacp_neighbor(json.dumps(data))["Ethernet51"]
    assert record["actor_port_status"] == "bundled"
    assert f.partner_fresh(IN_SYNC, record["partner_state"], record["partner_age"], 0) is False


def test_synthetic_unknown_actor_port_status_is_an_unknown_word_in_the_neighbor_read():
    data = load(NEIGHBOR)
    data["portChannels"]["Port-Channel2000"]["interfaces"]["Ethernet52"][
        "actorPortStatus"] = "standby"
    with pytest.raises(f.UnknownWord, match="unknown actorPortStatus 'standby' on Ethernet52"):
        eos_lag.parse_lacp_neighbor(json.dumps(data))


def test_synthetic_duplicate_member_json_key_is_refused():
    raw = read(NEIGHBOR).replace('"Ethernet52"', '"Ethernet51"')
    with pytest.raises(PackError, match="duplicate JSON key 'Ethernet51'"):
        eos_lag.parse_lacp_neighbor(raw)


def test_synthetic_member_under_two_port_channels_is_refused_in_the_neighbor_read():
    data = load(NEIGHBOR)
    moved = data["portChannels"]["Port-Channel2000"]["interfaces"]["Ethernet52"]
    data["portChannels"]["Port-Channel3000"] = {"interfaces": {"Ethernet51": moved}}
    with pytest.raises(PackError, match="member Ethernet51 is also listed under "
                                        "Port-Channel2000"):
        eos_lag.parse_lacp_neighbor(json.dumps(data))


@pytest.mark.parametrize(("key", "value", "message"), [
    ("partnerSystemId", "32768,76-83-ef-ed-66-5d", "invalid LACP system id"),
    ("partnerSystemId", "8000,7683.efed.665d", "invalid LACP system id"),
    ("partnerOperKey", "10", "invalid partnerOperKey"),
    ("partnerOperKey", 10, "invalid partnerOperKey"),
    ("partnerPortId", "15", "invalid partnerPortId"),
    ("partnerPortId", True, "invalid partnerPortId"),
    ("partnerPortPriority", 70000, "out of range partnerPortPriority"),
])
def test_synthetic_partner_fields_of_another_form_are_refused(key, value, message):
    data = load(NEIGHBOR)
    data["portChannels"]["Port-Channel2000"]["interfaces"]["Ethernet51"][key] = value
    with pytest.raises(PackError, match=message):
        eos_lag.parse_lacp_neighbor(json.dumps(data))


def test_the_ios_and_eos_renderings_of_the_nanog_partner_join():
    eos = eos_lag.parse_lacp_neighbor(read(NEIGHBOR))["Ethernet51"]["partner_system"]
    assert eos == f.system_id("32768, 7683.efed.665d", "ios", "test")


def test_eos_has_no_sys_id_parser_until_a_sample_exists():
    assert set(eos_lag.PARSERS) == {f.SUMMARY_READ, f.LACP_INTERNAL_READ, f.LACP_NEIGHBOR_READ}


def test_structural_breaks_are_never_reported_as_unknown_words():
    # The partial-read type turns an unknown word into one unreadable part; a structural break
    # must stay a whole-read refusal, so it must never be an UnknownWord.
    duplicate = read(NEIGHBOR).replace('"Ethernet52"', '"Ethernet51"')
    moved = load(INTERFACE)
    moved["portChannels"]["Port-Channel6"] = moved["portChannels"]["Port-Channel5"]
    cut = read(PORT_CHANNEL)[:-40]
    for parse, raw in ((eos_lag.parse_lacp_neighbor, duplicate),
                       (eos_lag.parse_lacp_interface, json.dumps(moved)),
                       (eos_lag.parse_port_channel, cut)):
        with pytest.raises(PackError) as caught:
            parse(raw)
        assert not isinstance(caught.value, f.UnknownWord)
