"""EOS EtherChannel and LACP parsers on the cEOS 4.32.0F lab captures and published samples.

The `eos_*` fixtures without `_published_` are real eos-01 output from
2026-09-28, copied byte for byte from raw files under `domain-captures-2026-09-28/lag/`,
and two vEOS-lab 4.36.1F probe files (CAPTURE-NOTES.md, "EtherChannel and LACP
lab captures"). The `_published_` files are the NANOG 77 device output and the
ANTA and autonet-arista test data (CAPTURE-NOTES.md, published samples).
Inputs named SYNTHETIC are built in the test by the one edit the test names.
They are never device output.
"""
import json
import math
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_lag
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
PORT_CHANNEL_PUBLISHED = "eos_port_channel_detailed_published_autonet.json"
INTERFACE_ANTA = "eos_lacp_interface_detailed_published_anta.json"
INTERFACE_ANTA_TRIMMED = "eos_lacp_interface_detailed_published_anta_trimmed.json"
NEIGHBOR_NANOG = "eos_lacp_neighbor_published_nanog77.json"
INTERFACE = "eos_lacp_interface_detailed.json"
PEER = "eos_lacp_peer_detailed.json"
PO6, PO7, ET2, ET3 = "Port-Channel6", "Port-Channel7", "Ethernet2", "Ethernet3"
IOS_01 = (32768, "00:1e:49:ac:f4:00")


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def load(name: str) -> dict:
    return json.loads(read(name))


def bits(*names):
    return {name: name in names for name in f.STATE_BITS}


IN_SYNC = bits("activity", "aggregation", "synchronization", "collecting", "distributing")


@pytest.mark.parametrize(("read_id", "name"), [
    (read_id, name) for read_id, names in eos_lag.CERTIFIED.items() for name in names])
def test_every_certified_parser_passes_on_its_ceos_captures(read_id, name):
    eos_lag.PARSERS[read_id](read(name))


def test_every_declared_eos_read_has_a_parser_and_the_partner_read_is_the_peer_read():
    assert set(eos_lag.PARSERS) == set(f.EOS_COMMANDS)
    assert eos_lag.PARSERS[f.LACP_NEIGHBOR_READ] is eos_lag.parse_lacp_peer


# ---- lag.summary: show port-channel detailed | json -----------------------------------------

def members(name):
    return eos_lag.parse_port_channel(read(name))["members"]


def test_a_static_member_prints_off_with_static_and_reads_as_on():
    parsed = eos_lag.parse_port_channel(read("eos_port_channel_detailed_static.json"))
    et3 = parsed["members"][ET3]
    assert (et3["raw_lacp_mode"], et3["raw_protocol"], et3["summary_mode"]) == (
        "off", "static", "on")
    assert parsed["members"][ET2]["summary_mode"] == "active"
    assert f.eos_member_mode("test", key=ET3, summary_mode=et3["summary_mode"]) == {
        "mode": "on", "mode_source": "lag.summary"}
    # The static member is absent from the LACP read of the same round.
    assert set(eos_lag.parse_lacp_interface(read(INTERFACE))) == {ET2}


def test_the_passive_word_is_certified():
    assert members("eos_port_channel_detailed_passive.json")[ET3]["summary_mode"] == "passive"


def test_an_inactive_member_prints_no_mode_and_keeps_its_reason_raw():
    et3 = members("eos_port_channel_detailed_inactive.json")[ET3]
    assert et3 == {
        "bundle": PO7, "listed": "inactive", "summary_mode": None, "raw_lacp_mode": None,
        "raw_protocol": None, "raw_reason": "partner not in sync", "time_became_active": None,
        "time_became_inactive": {"epoch": 1790557311.8474953, "never": False},
    }
    # No summary source; before the configuration read an inactive static member has no
    # source at all.
    assert f.eos_member_mode("test", key=ET3) is None


def test_time_became_inactive_zero_is_never_on_the_device():
    et2 = members("eos_port_channel_detailed_never_inactive.json")[ET2]
    assert et2["time_became_inactive"] == {"epoch": None, "never": True}
    assert et2["raw_reason"] == "partner not in sync"


def test_an_empty_reason_is_kept_as_printed():
    parsed = members("eos_port_channel_detailed_empty_reason.json")
    assert (parsed[ET2]["raw_reason"], parsed[ET3]["raw_reason"]) == ("partner not in sync", "")
    assert parsed[ET3]["time_became_inactive"] == {"epoch": None, "never": True}


def test_the_lag_e_run_left_port_channel6_present_with_no_member():
    # eos_lag_interfaces `replaced` with Po6 = {Ethernet2} stripped both members:
    # lag.bundle.exact_members and lag.member.present refute on this read.
    parsed = eos_lag.parse_port_channel(read("eos_port_channel_detailed_no_members.json"))
    assert parsed["members"] == {}
    assert parsed["bundles"][PO6] == {
        "members": (), "active_members": 0, "min_links": 0, "inactive_lag": False,
        "fallback_state": "unconfigured", "current_weight": 0, "max_weight": 0}


def test_the_published_autonet_sample_still_parses():
    parsed = eos_lag.parse_port_channel(read(PORT_CHANNEL_PUBLISHED))
    assert parsed["bundles"]["Port-Channel1"]["members"] == ("Ethernet5", "Ethernet6")
    assert parsed["members"]["Ethernet6"]["summary_mode"] == "active"
    assert parsed["members"]["Ethernet5"]["time_became_inactive"] == {"epoch": None,
                                                                      "never": True}


def test_the_veos_text_form_prints_always_where_the_json_prints_zero():
    # vEOS-lab 4.36.1F, `show port-channel 10 detailed`: the text rendering of the
    # `never` rule. The JSON read is the declared one, so the text is refused.
    text = read("eos_port_channel_10_detailed_veos.txt")
    [row] = [line.split() for line in text.splitlines() if line.strip().startswith("Ethernet2")]
    assert row[:2] == ["Ethernet2", "Always"]
    assert " ".join(row[2:]) == "waiting for LACP response"
    with pytest.raises(PackError, match="did not return valid JSON"):
        eos_lag.parse_port_channel(text)


@pytest.mark.parametrize(("change", "error"), [
    ({"lacpMode": "off", "protocol": "lacp"}, "which disagree"),
    ({"lacpMode": "active", "protocol": "static"}, "which disagree"),
    ({"lacpMode": None, "protocol": "static"}, 'invalid lacpMode \\(type NoneType\\): not a string'),
    ({"protocol": 3}, 'invalid protocol \\(type int\\): not a string'),
])
def test_synthetic_mode_pairs_that_disagree_or_are_not_words_are_refused(change, error):
    # A string outside the tables is an unreadable part (test_lag_parts.py); a known pair
    # that disagrees and a word of the wrong JSON type still refuse the whole read.
    data = load("eos_port_channel_detailed_static.json")
    data["portChannels"][PO7]["activePorts"][ET3].update(change)
    with pytest.raises(PackError, match=error):
        eos_lag.parse_port_channel(json.dumps(data))


@pytest.mark.parametrize("key", ["protocol"])
def test_synthetic_mode_word_without_its_pair_is_refused(key):
    data = load("eos_port_channel_detailed_static.json")
    del data["portChannels"][PO7]["activePorts"][ET3][key]
    with pytest.raises(PackError, match=f"without {key}$"):
        eos_lag.parse_port_channel(json.dumps(data))


def test_synthetic_member_under_two_port_channels_is_refused():
    data = load("eos_port_channel_detailed_passive.json")
    data["portChannels"][PO7]["activePorts"][ET3] = data["portChannels"][PO6]["activePorts"][ET3]
    with pytest.raises(PackError, match=f"member {ET3} is also listed under"):
        eos_lag.parse_port_channel(json.dumps(data))


def test_synthetic_member_both_active_and_inactive_is_refused():
    data = load("eos_port_channel_detailed_inactive.json")
    data["portChannels"][PO7]["activePorts"][ET3] = {"lacpMode": "active", "protocol": "lacp"}
    with pytest.raises(PackError, match=f"member {ET3} is also listed under {PO7}"):
        eos_lag.parse_port_channel(json.dumps(data))


def test_synthetic_duplicate_json_key_is_refused():
    raw = read("eos_port_channel_detailed_static.json").replace(
        '"minLinks": 0,', '"minLinks": 0,\n"minLinks": 1,', 1)
    with pytest.raises(PackError, match='duplicate JSON key \\(type str\\)'):
        eos_lag.parse_port_channel(raw)


def test_synthetic_non_empty_rx_ports_is_refused():
    data = load("eos_port_channel_detailed_static.json")
    data["portChannels"][PO6]["rxPorts"] = {"Ethernet7": {}}
    with pytest.raises(PackError, match="rxPorts entries"):
        eos_lag.parse_port_channel(json.dumps(data))


def test_synthetic_non_canonical_member_key_is_refused():
    raw = read("eos_port_channel_detailed_static.json").replace('"Ethernet3"', '"Et3"')
    with pytest.raises(PackError, match='\\(type str\\) is not in canonical form'):
        eos_lag.parse_port_channel(raw)


@pytest.mark.parametrize(("path", "value", "message"), [
    (("activePorts",), None, "activePorts is not an object"),
    (("activePorts", ET2, "timeBecameActive"), "1790557095", "invalid timeBecameActive"),
    (("activePorts", ET2, "timeBecameActive"), True, "invalid timeBecameActive"),
    (("activePorts", ET2, "timeBecameActive"), -1, "invalid timeBecameActive"),
    (("minLinks",), "0", "invalid minLinks"),
    (("inactiveLag",), 0, "invalid inactiveLag"),
    (("currWeight",), 1.0, "invalid currWeight"),
    (("fallbackState",), "", "invalid fallbackState"),
])
def test_synthetic_wrong_field_types_are_refused(path, value, message):
    data = load("eos_port_channel_detailed_static.json")
    node = data["portChannels"][PO6]
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    with pytest.raises(PackError, match=message):
        eos_lag.parse_port_channel(json.dumps(data))


@pytest.mark.parametrize("zero", [0.0, 0, -0.0])
def test_an_epoch_of_zero_is_never_for_every_epoch_field(zero):
    data = load("eos_port_channel_detailed_static.json")
    data["portChannels"][PO6]["activePorts"][ET2]["timeBecameActive"] = zero
    record = eos_lag.parse_port_channel(json.dumps(data))["members"][ET2]
    assert record["time_became_active"] == {"epoch": None, "never": True}


@pytest.mark.parametrize("rendering", ["NaN", "Infinity", "-Infinity"])
def test_synthetic_non_finite_epoch_is_refused(rendering):
    raw = read("eos_port_channel_detailed_static.json").replace("1790557460.8316665", rendering)
    with pytest.raises(PackError, match="invalid timeBecameActive"):
        eos_lag.parse_port_channel(raw)


def test_synthetic_missing_inactive_list_is_refused():
    data = load("eos_port_channel_detailed_static.json")
    del data["portChannels"][PO6]["inactivePorts"]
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


# ---- lag.lacp_internal: show lacp interface detailed | json ---------------------------------

def test_the_interface_read_carries_actor_and_partner():
    assert eos_lag.parse_lacp_interface(read(INTERFACE)) == {ET2: {
        "bundle": PO6, "actor_port_status": "bundled", "actor_state": IN_SYNC,
        "actor_port": 2, "actor_port_priority": 32768, "actor_oper_key": 6,
        "partner_system": IOS_01, "raw_partner_system": "8000,00-1e-49-ac-f4-00",
        "partner_port": 4, "partner_port_priority": 32768, "partner_oper_key": 5,
        "partner_state": IN_SYNC,
        "actor_last_rx": {"epoch": 1790557567.8146086, "never": False},
        "actor_churn_state": "noChurn", "partner_churn_state": "noChurn",
    }}


def test_a_bundle_with_no_member_in_sync_prints_an_empty_interfaces_object():
    assert eos_lag.parse_lacp_interface(read("eos_lacp_interface_detailed_empty.json")) == {}


def test_the_anta_test_data_lacks_keys_the_device_prints_and_is_refused():
    # ANTA's test input has no partnerSysId, port ids, keys or actorLastRxTime;
    # cEOS 4.32.0F prints every one on every member.
    with pytest.raises(PackError, match="has no details field|has no partnerSysId field"):
        eos_lag.parse_lacp_interface(read(INTERFACE_ANTA))
    with pytest.raises(PackError):
        eos_lag.parse_lacp_interface(read(INTERFACE_ANTA_TRIMMED))


@pytest.mark.parametrize("key", ["actorPortStatus", "actorPortState", "partnerPortState",
                                 "partnerSysId", "actorOperKey", "actorPortPriority",
                                 "actorPortId", "partnerPortId", "partnerOperKey",
                                 "partnerPortPriority", "details"])
def test_synthetic_missing_member_field_is_refused(key):
    data = load(INTERFACE)
    del data["portChannels"][PO6]["interfaces"][ET2][key]
    with pytest.raises(PackError, match=f"has no {key} field"):
        eos_lag.parse_lacp_interface(json.dumps(data))


def test_synthetic_missing_last_rx_time_is_refused():
    data = load(INTERFACE)
    del data["portChannels"][PO6]["interfaces"][ET2]["details"]["actorLastRxTime"]
    with pytest.raises(PackError, match="has no actorLastRxTime field"):
        eos_lag.parse_lacp_interface(json.dumps(data))


def test_synthetic_state_without_defaulted_and_expired_is_refused():
    data = load(INTERFACE)
    state = data["portChannels"][PO6]["interfaces"][ET2]["actorPortState"]
    del state["defaulted"], state["expired"]
    with pytest.raises(PackError, match=r"missing bits \['defaulted', 'expired'\]"):
        eos_lag.parse_lacp_interface(json.dumps(data))


def test_synthetic_non_empty_orphan_ports_are_refused():
    data = load(INTERFACE)
    data["orphanPorts"] = {"Ethernet9": {}}
    with pytest.raises(PackError, match="orphanPorts entries"):
        eos_lag.parse_lacp_interface(json.dumps(data))


def test_synthetic_member_under_two_port_channels_is_refused_in_the_lacp_read():
    data = load(INTERFACE)
    data["portChannels"][PO7] = data["portChannels"][PO6]
    with pytest.raises(PackError, match=f"member {ET2} is also listed under {PO6}"):
        eos_lag.parse_lacp_interface(json.dumps(data))


@pytest.mark.parametrize("word", ["noAgg", "Bundled", ""])
def test_synthetic_unknown_actor_port_status_is_a_part_on_that_member(word):
    data = load(INTERFACE)
    data["portChannels"][PO6]["interfaces"][ET2]["actorPortStatus"] = word
    parsed = eos_lag.parse_lacp_interface(json.dumps(data))
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason) == (ET2, frozenset({"member_state"}),
                                                    "unknown_word")
    assert "actor_port_status" not in parsed[ET2]


@pytest.mark.parametrize("word", [3, None, ["bundled"]])
def test_synthetic_actor_port_status_that_is_not_a_string_is_refused(word):
    data = load(INTERFACE)
    data["portChannels"][PO6]["interfaces"][ET2]["actorPortStatus"] = word
    with pytest.raises(PackError, match="invalid actorPortStatus .*: not a string") as caught:
        eos_lag.parse_lacp_interface(json.dumps(data))
    assert not isinstance(caught.value, f.UnknownWord)


# ---- lag.lacp_neighbor: show lacp peer detailed | json --------------------------------------

def peer(port, priority=32768, system=IOS_01, raw="8000,00-1e-49-ac-f4-00", state=IN_SYNC):
    return {"bundle": PO6, "actor_port_status": "bundled", "partner_system": system,
            "raw_partner_system": raw, "partner_oper_key": 5, "partner_port": port,
            "partner_port_priority": priority, "partner_state": state}


def test_the_peer_read_parses_the_partner():
    assert eos_lag.parse_lacp_peer(read(PEER)) == {ET2: peer(4)}


def test_the_peer_read_certifies_the_hex_priority_rendering():
    assert eos_lag.parse_lacp_peer(read("eos_lacp_peer_detailed_priority.json")) == {
        ET3: peer(5, priority=100, system=(100, "00:1e:49:ac:f4:00"),
                  raw="0064,00-1e-49-ac-f4-00", state=dict(IN_SYNC, activity=False))}


def test_the_two_lacp_reads_of_one_round_agree_on_the_partner():
    interface = eos_lag.parse_lacp_interface(read("eos_lacp_interface_detailed_silent.json"))
    peers = eos_lag.parse_lacp_peer(read("eos_lacp_peer_detailed_silent.json"))
    eos_lag.partner_reads_agree(interface, peers)
    assert set(interface) == set(peers) == {ET2, ET3}


@pytest.mark.parametrize(("field", "value"), [
    ("partnerSystemId", "8000,00-1e-49-ac-f4-01"), ("partnerPortId", 9),
    ("partnerOperKey", "0x0007"), ("partnerPortPriority", 100),
])
def test_synthetic_partner_fields_that_differ_between_the_reads_are_refused(field, value):
    data = load("eos_lacp_peer_detailed_silent.json")
    data["portChannels"][PO6]["interfaces"][ET3][field] = value
    interface = eos_lag.parse_lacp_interface(read("eos_lacp_interface_detailed_silent.json"))
    with pytest.raises(PackError, match=f"{ET3} partner_.* in lag.lacp_internal but"):
        eos_lag.partner_reads_agree(interface, eos_lag.parse_lacp_peer(json.dumps(data)))


def test_a_member_in_one_lacp_read_only_is_not_a_disagreement():
    interface = eos_lag.parse_lacp_interface(read("eos_lacp_interface_detailed_silent.json"))
    eos_lag.partner_reads_agree(interface, eos_lag.parse_lacp_peer(
        read("eos_lacp_peer_detailed_expired.json")))


def test_the_published_nanog_sample_has_the_peer_member_shape():
    # `show lacp neighbor | json` from a real device, before the command was
    # deprecated; the same member keys, no `details`.
    parsed = eos_lag.parse_lacp_peer(read(NEIGHBOR_NANOG))
    assert parsed["Ethernet51"]["partner_system"] == (32768, "76:83:ef:ed:66:5d")
    assert parsed["Ethernet52"]["partner_port"] == 32783
    assert len({(r["partner_system"], r["partner_oper_key"]) for r in parsed.values()}) == 1


@pytest.mark.parametrize(("key", "value", "message"), [
    ("partnerSystemId", "32768,00-1e-49-ac-f4-00", "invalid LACP system id"),
    ("partnerSystemId", "8000,001e.49ac.f400", "invalid LACP system id"),
    ("partnerOperKey", "5", "invalid partnerOperKey"),
    ("partnerOperKey", 5, "invalid partnerOperKey"),
    ("partnerPortId", "4", "invalid partnerPortId"),
    ("partnerPortId", True, "invalid partnerPortId"),
    ("partnerPortPriority", 70000, "out of range partnerPortPriority"),
    ("details", [], "details is not an object"),
])
def test_synthetic_partner_fields_of_another_form_are_refused(key, value, message):
    data = load(PEER)
    data["portChannels"][PO6]["interfaces"][ET2][key] = value
    with pytest.raises(PackError, match=message):
        eos_lag.parse_lacp_peer(json.dumps(data))


def test_synthetic_duplicate_member_json_key_is_refused():
    raw = read("eos_lacp_peer_detailed_silent.json").replace('"Ethernet3"', '"Ethernet2"')
    with pytest.raises(PackError, match='duplicate JSON key \\(type str\\)'):
        eos_lag.parse_lacp_peer(raw)


# ---- partner_fresh on EOS, from one silent round and the round after -------------------------

def test_a_silent_partner_stays_fresh_until_the_device_drops_it():
    # Round r014: Ethernet3's partner has been silent about 86 s. The bits are
    # still in sync, the member is still in activePorts and in the peer read,
    # and with the clock read the age is within the 90 s bound. Round r015:
    # the device has dropped the member from both reads, so it is not fresh.
    clock = json.loads(read("eos_clock_silent.json"))["utcTime"]
    record = eos_lag.parse_lacp_interface(read("eos_lacp_interface_detailed_silent.json"))[ET3]
    assert record["partner_state"]["synchronization"] is True
    age = f.eos_partner_age(clock, record["actor_last_rx"], "test")
    assert 86 < age < 87
    active = members("eos_port_channel_detailed_silent.json")[ET3]["listed"] == "active"
    in_peer = ET3 in eos_lag.parse_lacp_peer(read("eos_lacp_peer_detailed_silent.json"))
    assert f.eos_partner_fresh(record["actor_state"], record["partner_state"],
                               in_active_ports=active, in_peer_read=in_peer,
                               partner_age=age, slack=0) is True
    expired = members("eos_port_channel_detailed_expired.json")[ET3]
    assert expired["listed"] == "inactive"
    assert ET3 not in eos_lag.parse_lacp_peer(read("eos_lacp_peer_detailed_expired.json"))
    assert f.eos_partner_fresh(record["actor_state"], record["partner_state"],
                               in_active_ports=False, in_peer_read=False,
                               partner_age=None, slack=0) is False


def test_a_partner_never_heard_from_is_infinitely_old():
    assert f.eos_partner_age(1.0, {"epoch": None, "never": True}, "test") == math.inf


# ---- member state across reads --------------------------------------------------------------

def test_a_member_rejoining_between_two_reads_makes_the_round_disagree():
    # Two reads 0.27 s apart: the port-channel read lists Ethernet3 inactive and
    # the LACP read already says bundled. The decode join refuses that round.
    listed = members("eos_port_channel_detailed_rejoin.json")[ET3]["listed"]
    word = eos_lag.parse_lacp_interface(read("eos_lacp_interface_detailed_rejoin.json"))[ET3][
        "actor_port_status"]
    assert (listed, word) == ("inactive", "bundled")
    with pytest.raises(PackError, match="listed inactive in the port-channel read"):
        f.eos_member_state(listed, word, "test", key=ET3)


# ---- lag.sys_id and lag.counters ------------------------------------------------------------

def test_sys_id_reads_the_upper_case_hex_priority_and_cross_checks_the_details():
    assert eos_lag.parse_sys_id(read("eos_lacp_sys_id_detailed.json")) == {
        "system_priority": 200, "system_mac": "00:1c:73:e5:fa:09",
        "raw": "00C8,00-1c-73-e5-fa-09"}
    assert eos_lag.parse_sys_id(read("eos_lacp_sys_id_plain.json"))["system_priority"] == 32768


@pytest.mark.parametrize(("path", "value", "message"), [
    (("details", "priority"), 100, "disagrees with details"),
    (("details", "address"), "00:1c:73:e5:fa:0a", "disagrees with details"),
    (("details", "address"), "001c.73e5.fa09", "invalid address"),
    (("miscLacpSysIds",), ["x"], "miscLacpSysIds entries"),
    (("systemId",), "200,00-1c-73-e5-fa-09", "invalid LACP system id"),
])
def test_synthetic_sys_id_breaks_are_refused(path, value, message):
    data = load("eos_lacp_sys_id_detailed.json")
    node = data
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    with pytest.raises(PackError, match=message):
        eos_lag.parse_sys_id(json.dumps(data))


def counters(word, received, sent, bundle=PO6):
    return {"bundle": bundle, "actor_port_status": word, "lacpdus_received": received,
            "lacpdus_sent": sent, "markers_received": 0, "markers_sent": 0,
            "marker_responses_received": 0, "marker_responses_sent": 0, "illegal_received": 0}


def test_counters_list_every_member_with_every_certified_status_word():
    assert eos_lag.parse_counters(read("eos_lacp_counters.json")) == {
        ET2: counters("bundled", 20, 37)}
    assert eos_lag.parse_counters(read("eos_lacp_counters_negotiation.json"))[ET3] == counters(
        "negotiation", 17, 70, bundle=PO7)
    assert eos_lag.parse_counters(read("eos_lacp_counters_mismatch.json"))[ET3] == counters(
        "mismatchAgg", 55, 217)
    assert eos_lag.parse_counters(read("eos_lacp_counters_no_members.json")) == {}


def test_the_status_words_the_counters_read_prints_are_the_table():
    words = {record["actor_port_status"]
             for name in eos_lag.CERTIFIED[f.COUNTERS_READ]
             for record in eos_lag.parse_counters(read(name)).values()}
    assert words == set(f.EOS_ACTOR_PORT_STATUS)


@pytest.mark.parametrize(("key", "value", "message"), [
    ("lacpdusRxCount", "20", "invalid lacpdusRxCount"),
    ("lacpdusRxCount", -1, "out of range lacpdusRxCount"),
    ("illegalRxCount", True, "invalid illegalRxCount"),
])
def test_synthetic_counter_of_another_form_is_refused(key, value, message):
    data = load("eos_lacp_counters.json")
    data["portChannels"][PO6]["interfaces"][ET2][key] = value
    with pytest.raises(PackError, match=message):
        eos_lag.parse_counters(json.dumps(data))


def test_synthetic_missing_counter_is_refused():
    data = load("eos_lacp_counters.json")
    del data["portChannels"][PO6]["interfaces"][ET2]["markersRxCount"]
    with pytest.raises(PackError, match="has no markersRxCount field"):
        eos_lag.parse_counters(json.dumps(data))


# ---- refused commands: negative fixtures ----------------------------------------------------

@pytest.mark.parametrize("name", ["eos_lacp_neighbor_refused.txt",
                                  "eos_lacp_neighbor_json_refused.txt",
                                  "eos_port_channel_summary_refused_veos.txt"])
@pytest.mark.parametrize("read_id", sorted(eos_lag.PARSERS))
def test_every_parser_refuses_a_refused_command(name, read_id):
    with pytest.raises(PackError, match="the device refused the command"):
        eos_lag.PARSERS[read_id](read(name))


def test_the_ceos_refusal_names_the_peer_read():
    assert read("eos_lacp_neighbor_refused.txt") == (
        "% Unavailable command (This command is deprecated by 'show lacp peer')\n")


def test_structural_breaks_are_never_reported_as_unknown_words():
    # The partial-read type turns an unknown word into one unreadable part; a structural break
    # must stay a whole-read refusal, so it must never be an UnknownWord.
    duplicate = read("eos_lacp_peer_detailed_silent.json").replace('"Ethernet3"', '"Ethernet2"')
    moved = load(INTERFACE)
    moved["portChannels"][PO7] = moved["portChannels"][PO6]
    cut = read("eos_port_channel_detailed_static.json")[:-40]
    for parse, raw in ((eos_lag.parse_lacp_peer, duplicate),
                       (eos_lag.parse_lacp_interface, json.dumps(moved)),
                       (eos_lag.parse_port_channel, cut)):
        with pytest.raises(PackError) as caught:
            parse(raw)
        assert not isinstance(caught.value, f.UnknownWord)
