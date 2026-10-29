"""LACP field vocabulary: state byte, system id, keys, member tokens, modes, freshness.

Values are quoted from the c8000v 17.06.05 and cEOS 4.32.0F lab captures or the
published samples named in fixtures/CAPTURE-NOTES.md, or built in the test.
"""
import hashlib
import math
import re
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

W = "test"


def bits(*names):
    return {name: name in names for name in f.STATE_BITS}


IN_SYNC = bits("activity", "aggregation", "synchronization", "collecting", "distributing")


def test_bit_order_matches_the_decoded_genie_sample():
    # Published IOS `show lacp neighbor detail`: 0x3F prints Active, Short, and
    # Yes for Aggregation, Synchronization, Collecting, Distributing, No for
    # Defaulted and Expired. 0xF prints the same with Collecting and
    # Distributing No.
    assert f.decode_state(0x3F, W) == bits("activity", "timeout", "aggregation",
                                           "synchronization", "collecting", "distributing")
    assert f.decode_state(0xF, W) == bits("activity", "timeout", "aggregation",
                                          "synchronization")


def test_bit_order_matches_the_flag_columns_of_the_genie_samples():
    # `SA` with 0x3D (csr1000v lacp internal) and `SP` with 0x3C (csr1000v
    # lacp neighbor): bit 0 is Activity, bit 1 is Timeout.
    assert f.decode_state(0x3D, W) == IN_SYNC
    assert f.decode_state(0x3C, W) == dict(IN_SYNC, activity=False)


def test_the_two_high_bits_are_defaulted_then_expired():
    assert f.decode_state(0x40, W) == bits("defaulted")
    assert f.decode_state(0x80, W) == bits("expired")


def test_every_byte_decodes_to_eight_bits_that_sum_back():
    for value in range(256):
        decoded = f.decode_state(value, W)
        assert tuple(decoded) == f.STATE_BITS
        assert sum(1 << bit for bit, name in enumerate(f.STATE_BITS) if decoded[name]) == value


@pytest.mark.parametrize("value", [True, -1, 256, "0x3F", None, 3.0])
def test_decode_refuses_anything_but_a_byte(value):
    with pytest.raises(PackError, match="invalid LACP state byte"):
        f.decode_state(value, W)


@pytest.mark.parametrize(("raw", "value"), [("0x3D", 0x3D), ("0xF", 0xF), ("0x0", 0),
                                            ("0xff", 0xFF)])
def test_state_byte_reads_the_ios_rendering(raw, value):
    assert f.state_byte(raw, W) == value


@pytest.mark.parametrize("raw", ["3D", "0x", "0x100", "0xZZ", 61, " 0x3D", "0X3D"])
def test_state_byte_refuses_other_renderings(raw):
    with pytest.raises(PackError, match="invalid LACP port state"):
        f.state_byte(raw, W)


def test_eos_state_object_needs_all_eight_boolean_bits():
    assert f.state_from_booleans(dict(IN_SYNC), W) == IN_SYNC
    trimmed = {k: v for k, v in IN_SYNC.items() if k not in {"defaulted", "expired"}}
    with pytest.raises(PackError, match=r"missing bits \['defaulted', 'expired'\]"):
        f.state_from_booleans(trimmed, W)
    with pytest.raises(PackError, match=r"unknown bits \(type list\)"):
        f.state_from_booleans(dict(IN_SYNC, churn=False), W)
    with pytest.raises(PackError, match="not a boolean"):
        f.state_from_booleans(dict(IN_SYNC, expired=0), W)
    with pytest.raises(PackError, match="not an object"):
        f.state_from_booleans([True] * 8, W)


@pytest.mark.parametrize(("raw", "value"), [("0x1", 1), ("0x000a", 10), ("0x10E", 270),
                                            ("0x804", 0x804), ("0xFFFF", 0xFFFF)])
def test_hex_number_reads_keys_and_port_numbers(raw, value):
    assert f.hex_number(raw, W, "key") == value


@pytest.mark.parametrize("raw", ["1", "0x10000", 10, "0x", "x10", None])
def test_hex_number_refuses_other_forms(raw):
    with pytest.raises(PackError, match="invalid key"):
        f.hex_number(raw, W, "key")


@pytest.mark.parametrize(("raw", "value"), [("32768", 32768), (15, 15), ("0", 0)])
def test_unsigned_reads_decimal_text_and_json_ints(raw, value):
    assert f.unsigned(raw, W, "priority") == value


@pytest.mark.parametrize("raw", [True, "-1", "\u0663", 1.0, "1e3", 65536, "65536"])
def test_unsigned_refuses_bools_signs_non_ascii_floats_and_overflow(raw):
    with pytest.raises(PackError, match="priority"):
        f.unsigned(raw, W, "priority")


@pytest.mark.parametrize(("raw", "mac"), [
    ("6487.88ff.68ef", "64:87:88:ff:68:ef"),
    ("001E.49FF.3CAF", "00:1e:49:ff:3c:af"),
    ("76-83-ef-ed-66-5d", "76:83:ef:ed:66:5d"),
    ("76-83-EF-ED-66-5D", "76:83:ef:ed:66:5d"),
])
def test_canonical_mac_accepts_both_vendor_forms(raw, mac):
    assert f.canonical_mac(raw, W) == mac


@pytest.mark.parametrize("raw", ["6487:88ff:68ef", "76-83-ef-ed-66", "76:83:ef:ed:66:5d",
                                 "6487.88ff.68e", "", None])
def test_canonical_mac_refuses_other_forms(raw):
    with pytest.raises(PackError, match="invalid MAC address"):
        f.canonical_mac(raw, W)


@pytest.mark.parametrize(("raw", "platform", "expected"), [
    ("00127,6487.88ff.68ef", "ios", (127, "64:87:88:ff:68:ef")),   # neighbor detail
    ("32768, 001e.49ff.3caf", "ios", (32768, "00:1e:49:ff:3c:af")),  # sys-id
    ("8000,76-83-ef-ed-66-5d", "eos", (32768, "76:83:ef:ed:66:5d")),  # NANOG 77
    ("0064,76-83-ef-ed-66-5d", "eos", (100, "76:83:ef:ed:66:5d")),
    # Certified on the lab.
    ("00200,001c.73e5.fa09", "ios", (200, "00:1c:73:e5:fa:09")),
    ("100, 001e.49ac.f400", "ios", (100, "00:1e:49:ac:f4:00")),
    ("00000,0000.0000.0000", "ios", f.ZERO_SYSTEM),
    ("00C8,00-1c-73-e5-fa-09", "eos", (200, "00:1c:73:e5:fa:09")),
    ("0064,00-1e-49-ac-f4-00", "eos", (100, "00:1e:49:ac:f4:00")),
])
def test_system_id_canonicalizes_both_vendor_renderings(raw, platform, expected):
    assert f.system_id(raw, platform, W) == expected


def test_one_system_rendered_by_each_vendor_canonicalizes_to_one_value():
    assert (f.system_id("32768, 7683.efed.665d", "ios", W)
            == f.system_id("8000,76-83-ef-ed-66-5d", "eos", W))
    # The lab pair: eos-01 reads its own id as 00C8 and ios-01 reads it as 00200.
    assert (f.system_id("00C8,00-1c-73-e5-fa-09", "eos", W)
            == f.system_id("00200,001c.73e5.fa09", "ios", W))


@pytest.mark.parametrize(("raw", "platform"), [
    ("70000,6487.88ff.68ef", "ios"),
    ("32768,76-83-ef-ed-66-5d", "eos"),   # five digits: not the EOS rendering
    ("8000,7683.efed.665d", "eos"),        # dotted MAC under the EOS radix is refused
    ("8000 76-83-ef-ed-66-5d", "eos"),
    ("6487.88ff.68ef", "ios"),             # plain `show lacp neighbor` Dev ID has no priority
    (None, "ios"),
])
def test_system_id_refuses_other_renderings(raw, platform):
    with pytest.raises(PackError, match="invalid|out of range"):
        f.system_id(raw, platform, W)


def test_system_id_refuses_an_unknown_platform():
    with pytest.raises(PackError, match="no system id rendering"):
        f.system_id("8000,76-83-ef-ed-66-5d", "junos", W)


@pytest.mark.parametrize(("token", "state"), [
    ("bndl", "bundled"), ("P", "bundled"), ("hot-sby", "hot_standby"), ("H", "hot_standby"),
    ("susp", "suspended"), ("s", "suspended"), ("I", "individual"), ("D", "down"),
    ("w", "waiting"), ("u", "unsuitable"),
])
def test_ios_member_tokens_map_into_the_vocabulary(token, state):
    assert f.ios_member_state(token, W, key="Gi2", text=f"1\tPo1(RU)\t\tLACP\t Gi2({token})") \
        == state
    assert state in f.MEMBER_STATES


@pytest.mark.parametrize("token", ["p", "S", "Pd", "bndl-sby", "stand-alone", "f", "d", ""])
def test_ios_member_tokens_outside_the_table_are_unknown_words_on_that_member(token):
    line = f"1\tPo1(RU)\t\tLACP\t Gi2({token})"
    with pytest.raises(f.UnknownWord, match="unknown member state") as caught:
        f.ios_member_state(token, W, key="Gi2", text=line)
    assert isinstance(caught.value, PackError)      # the whole read is refused for now
    assert (caught.value.key, caught.value.fields, caught.value.word, caught.value.text) == (
        "Gi2", frozenset({"member_state"}), token, line)
    assert caught.value.reason == "unknown_word"
    assert "lab capture that prints the word" in caught.value.closes


def test_every_letter_token_is_in_the_legend_c8000v_prints():
    # `hot-sby` is the one token no legend lists; the published csr1000v row prints it.
    assert set(f._IOS_MEMBER_TOKENS) - f.IOS_C8000V_LEGEND_TOKENS == {"hot-sby"}


def test_the_certified_member_tokens_are_the_five_c8000v_printed():
    # Each is checked against its fixture's rows in test_parse_ios_lag.py.
    assert set(f.CERTIFIED_IOS_MEMBER_TOKENS) == {"bndl", "susp", "D", "hot-sby", "P"}
    assert set(f.CERTIFIED_IOS_MEMBER_TOKENS) <= set(f._IOS_MEMBER_TOKENS)


# ---- unknown words --------------------------------------------------------------------

def test_an_unknown_word_needs_a_key_and_fields():
    with pytest.raises(ValueError, match="key"):
        f.UnknownWord(W, key="", fields=("mode",), what="w", word="x", text="x", closes="c")
    with pytest.raises(ValueError, match="fields"):
        f.UnknownWord(W, key="Et1", fields=(), what="w", word="x", text="x", closes="c")


def test_an_unknown_word_keeps_at_most_200_characters_of_device_text():
    error = f.UnknownWord(W, key="Et1", fields=("mode",), what="w", word="x",
                          text="y" * 500, closes="c")
    assert error.text == "y" * 200


# ---- EOS member state -------------------------------------------------------------------

@pytest.mark.parametrize(("listed", "word", "state"), [
    ("active", "bundled", "bundled"),
    ("inactive", "negotiation", "inactive"),
    ("inactive", "mismatchAgg", "inactive"),
    ("active", None, "bundled"),        # a static member: the LACP read does not list it
    ("inactive", None, "inactive"),
])
def test_eos_member_state_derives_from_the_listing_and_the_word(listed, word, state):
    assert f.eos_member_state(listed, word, W, key="Ethernet5") == state
    assert state in f.MEMBER_STATES


@pytest.mark.parametrize(("listed", "word"), [("inactive", "bundled"), ("active", "negotiation")])
def test_eos_member_state_refuses_a_word_that_contradicts_the_listing(listed, word):
    with pytest.raises(PackError, match=f"listed {listed} in the port-channel read"):
        f.eos_member_state(listed, word, W, key="Ethernet5")


@pytest.mark.parametrize("word", ["Bundled", "noAgg", "bundled ", "", 1, ["bundled"]])
def test_eos_member_state_word_outside_the_table_is_an_unknown_word(word):
    with pytest.raises(f.UnknownWord, match="unknown actorPortStatus") as caught:
        f.eos_member_state("active", word, W, key="Ethernet5")
    assert caught.value.fields == frozenset({"member_state"})
    assert caught.value.key == "Ethernet5"
    assert "actorPortStatus" in caught.value.text


def test_eos_member_state_refuses_a_listing_it_does_not_know():
    with pytest.raises(ValueError, match="listed"):
        f.eos_member_state("rx", "bundled", W, key="Ethernet5")


# ---- member mode and its source ------------------------------------------------------

@pytest.mark.parametrize(("lacp_mode", "protocol", "mode"), [
    ("active", "lacp", "active"), ("passive", "lacp", "passive"), ("off", "static", "on"),
])
def test_eos_summary_mode_reads_the_printed_pair(lacp_mode, protocol, mode):
    assert f.eos_summary_mode(lacp_mode, protocol, W, key="Ethernet3") == mode


@pytest.mark.parametrize(("lacp_mode", "protocol"), [
    ("off", "lacp"), ("active", "static"), ("passive", "static"),
])
def test_eos_summary_mode_refuses_a_pair_that_disagrees(lacp_mode, protocol):
    with pytest.raises(PackError, match="which disagree") as caught:
        f.eos_summary_mode(lacp_mode, protocol, W, key="Ethernet3")
    assert not isinstance(caught.value, f.UnknownWord)


@pytest.mark.parametrize(("lacp_mode", "protocol", "what"), [
    ("on", "static", "lacpMode"), ("Active", "lacp", "lacpMode"), (None, "lacp", "lacpMode"),
    ("active", "LACP", "protocol"), ("off", "pagp", "protocol"), ("active", 1, "protocol"),
])
def test_eos_summary_mode_word_outside_the_tables_is_an_unknown_mode(lacp_mode, protocol, what):
    with pytest.raises(f.UnknownWord, match=f"unknown {what}") as caught:
        f.eos_summary_mode(lacp_mode, protocol, W, key="Ethernet3")
    assert caught.value.fields == frozenset({"mode", "mode_source"})
    assert caught.value.key == "Ethernet3"


@pytest.mark.parametrize(("kwargs", "expected"), [
    ({"summary_mode": "active"}, ("active", "lag.summary")),
    ({"summary_mode": "on"}, ("on", "lag.summary")),
    ({"summary_mode": "active", "actor_state": IN_SYNC}, ("active", "lag.summary")),
    ({"actor_state": IN_SYNC}, ("active", "lag.lacp_internal")),
    ({"actor_state": dict(IN_SYNC, activity=False)}, ("passive", "lag.lacp_internal")),
    ({"actor_state": dict(IN_SYNC, activity=False), "config_mode": "passive"},
     ("passive", "lag.lacp_internal")),
    ({"config_mode": "on"}, ("on", "platform.interfaces")),
    ({"summary_mode": "on", "config_mode": "on"}, ("on", "lag.summary")),
])
def test_eos_member_mode_takes_the_first_source_and_names_its_read(kwargs, expected):
    mode, source = expected
    assert f.eos_member_mode(W, key="Ethernet5", **kwargs) == {"mode": mode,
                                                               "mode_source": source}
    assert mode in f.MODES and source in f.MODE_SOURCES


@pytest.mark.parametrize(("kwargs", "expected"), [
    ({"internal_flags": "SA"}, ("active", "lag.lacp_internal")),
    ({"internal_flags": "FA"}, ("active", "lag.lacp_internal")),
    ({"internal_flags": "SP"}, ("passive", "lag.lacp_internal")),
    ({"internal_flags": "SP", "bundle_members_mode": "passive"}, ("passive", "lag.lacp_internal")),
    ({"bundle_members_mode": "active"}, ("active", "lag.bundle_members")),
    ({"config_mode": "on"}, ("on", "platform.interfaces")),
    ({"bundle_members_mode": "passive", "config_mode": "passive"},
     ("passive", "lag.bundle_members")),
])
def test_ios_member_mode_takes_the_first_source_and_names_its_read(kwargs, expected):
    mode, source = expected
    assert f.ios_member_mode(W, key="GigabitEthernet4", **kwargs) == {"mode": mode,
                                                                      "mode_source": source}


def test_a_member_with_no_mode_source_is_not_read_never_a_value():
    # An inactive static member on EOS, or an `on` member on IOS, before the
    # configuration read exists: the mode is an absent field, never None
    # compared with Equals("on").
    assert f.eos_member_mode(W, key="Ethernet5") is None
    assert f.ios_member_mode(W, key="GigabitEthernet3") is None


@pytest.mark.parametrize(("vendor", "kwargs"), [
    ("eos", {"summary_mode": "active", "actor_state": dict(IN_SYNC, activity=False)}),
    ("eos", {"summary_mode": "on", "actor_state": IN_SYNC}),
    ("eos", {"actor_state": IN_SYNC, "config_mode": "on"}),
    ("eos", {"summary_mode": "passive", "config_mode": "active"}),
    ("ios", {"internal_flags": "SA", "bundle_members_mode": "passive"}),
    ("ios", {"internal_flags": "SP", "config_mode": "on"}),
    ("ios", {"bundle_members_mode": "active", "config_mode": "on"}),
])
def test_member_mode_refuses_sources_that_disagree(vendor, kwargs):
    function = f.eos_member_mode if vendor == "eos" else f.ios_member_mode
    with pytest.raises(PackError, match="mode sources disagree"):
        function(W, key="Ethernet5", **kwargs)


def test_an_unknown_configured_mode_is_an_unknown_mode_closed_by_the_configuration_read():
    for function in (f.eos_member_mode, f.ios_member_mode):
        with pytest.raises(f.UnknownWord, match="unknown channel-group mode") as caught:
            function(W, key="Ethernet5", config_mode="desirable")
        assert caught.value.fields == frozenset({"mode", "mode_source"})
        assert caught.value.closes == "the channel-group configuration read exists"


def test_eos_member_mode_refuses_an_actor_state_without_the_activity_bit():
    with pytest.raises(PackError, match="no Activity bit"):
        f.eos_member_mode(W, key="Ethernet5", actor_state={"timeout": True})


@pytest.mark.parametrize("flags", ["A", "SX", "SAA", 1])
def test_ios_member_mode_refuses_flags_it_cannot_read(flags):
    with pytest.raises(PackError, match="invalid LACP flags"):
        f.ios_member_mode(W, key="GigabitEthernet3", internal_flags=flags)


def test_the_mode_sources_are_read_ids_in_the_ruled_order():
    assert f.MODE_SOURCES == ("lag.summary", "lag.lacp_internal", "lag.bundle_members",
                              "platform.interfaces")
    assert set(f.EOS_SUMMARY_MODES.values()) <= f.MODES
    assert set(f.IOS_BUNDLE_MEMBER_MODES.values()) <= f.MODES


# ---- declared reads ---------------------------------------------------------------------

def test_no_declared_command_is_one_the_lab_devices_refuse():
    for platform, commands in (("ios", f.IOS_COMMANDS), ("eos", f.EOS_COMMANDS)):
        assert not set(commands.values()) & set(f.REFUSED_COMMANDS[platform])
    assert not any("neighbor" in command for command in f.EOS_COMMANDS.values())
    assert "detail" not in f.IOS_COMMANDS[f.SUMMARY_READ]


def test_the_declared_ios_reads_are_the_re_declared_ones():
    assert f.IOS_COMMANDS == {
        "lag.summary": "show etherchannel summary",
        "lag.lacp_internal": "show lacp internal detail",
        "lag.lacp_neighbor": "show lacp neighbor detail",
        "lag.sys_id": "show lacp sys-id",
        "lag.counters": "show lacp counters",
        "lag.bundle_members": "show interfaces {bundle} etherchannel",
        "lag.member_resets": "show interfaces {member}",
    }
    assert f.EOS_COMMANDS[f.LACP_NEIGHBOR_READ] == "show lacp peer detailed | json"


@pytest.mark.parametrize(("platform", "printed", "name"), [
    ("ios", "Gi3", "GigabitEthernet3"), ("ios", "GigabitEthernet3", "GigabitEthernet3"),
    ("ios", "Po5", "Port-channel5"), ("eos", "Ethernet2", "Ethernet2"),
    ("eos", "Port-Channel6", "Port-Channel6"),
])
def test_interface_names_are_canonicalized_for_parser_keys(platform, printed, name):
    assert f.interface_name(platform, printed, W) == name


@pytest.mark.parametrize("printed", ["Xx3", "", None, "Gi"])
def test_an_interface_name_that_cannot_be_read_is_a_pack_error(printed):
    with pytest.raises(PackError, match="^test: "):
        f.interface_name("ios", printed, W)


@pytest.mark.parametrize(("rendering", "seconds"), [
    ("0d:00h:03m:14s", 194),   # published Catalyst `show etherchannel detail`
    ("0d:00h:03m:16s", 196),   # same sample, second member
    ("0d:00h:00m:00s", 0),
    ("2d:23h:59m:59s", 2 * 86400 + 86399),
    ("12d:01h:00m:00s", 12 * 86400 + 3600),
])
def test_ios_member_duration_reads_the_dhms_rendering_uncertified(rendering, seconds):
    assert f.ios_member_duration(rendering, W) == {
        "seconds": seconds, "semantics": "member_state_duration", "granularity_seconds": 1,
        "certified": False, "basis": "ios_dhms_duration", "transition_epoch": None,
    }


@pytest.mark.parametrize("rendering", [
    "0d:24h:00m:00s", "0d:00h:60m:00s", "0d:00h:00m:60s", "00:03:14", "3m14s",
    "0d:0h:03m:14s", "01d:00h:00m:00s", "0d:00h:03m:14s ", "1d00h", "never", None,
])
def test_ios_member_duration_refuses_other_renderings(rendering):
    with pytest.raises(PackError, match="member duration"):
        f.ios_member_duration(rendering, W)


FAST_ACTOR = dict(IN_SYNC, timeout=True)
SLOW_ACTOR = IN_SYNC


@pytest.mark.parametrize(("actor", "age", "slack", "fresh"), [
    (FAST_ACTOR, 0, 0, True),
    (FAST_ACTOR, 3, 0, True),
    (FAST_ACTOR, 4, 0, False),
    (FAST_ACTOR, 4, 1.0, True),
    (SLOW_ACTOR, 90, 0, True),
    (SLOW_ACTOR, 91, 0, False),
    (SLOW_ACTOR, 90.4, 0.5, True),
    (SLOW_ACTOR, 25, 0, True),       # the csr1000v `show lacp neighbor` sample, SA, 25s
])
def test_partner_fresh_bounds_age_by_three_periods_of_the_rate_the_actor_asked(
        actor, age, slack, fresh):
    assert f.partner_fresh(actor, IN_SYNC, age, slack) is fresh


def test_a_defaulted_or_expired_partner_is_never_fresh_even_with_age_zero():
    assert f.partner_fresh(FAST_ACTOR, dict(IN_SYNC, defaulted=True), 0, 10) is False
    assert f.partner_fresh(FAST_ACTOR, dict(IN_SYNC, expired=True), 0, 10) is False


def test_without_an_age_freshness_reduces_to_the_two_bits():
    assert f.partner_fresh(SLOW_ACTOR, IN_SYNC, None, 0) is True
    assert f.partner_fresh(SLOW_ACTOR, dict(IN_SYNC, defaulted=True), None, 0) is False


def test_a_missing_actor_or_partner_state_is_not_fresh():
    assert f.partner_fresh(None, IN_SYNC, 0, 0) is False
    assert f.partner_fresh(SLOW_ACTOR, None, 0, 0) is False


@pytest.mark.parametrize("slack", [-1, math.inf, math.nan, True, "1"])
def test_partner_fresh_refuses_a_bad_slack(slack):
    with pytest.raises(ValueError, match="slack"):
        f.partner_fresh(SLOW_ACTOR, IN_SYNC, 0, slack)


def test_lag_bindings_are_registered_on_both_platforms():
    assert {platform for category, platform in bindings.REGISTRY if category == "lag"} == {f.IOS, f.EOS}


# ---- partner_fresh per vendor -----------------------------------------------------------

def neighbor_record(age, cleared=False, state=IN_SYNC):
    return {"partner_cleared": cleared, "partner_age": age, "partner_state": state}


@pytest.mark.parametrize(("record", "fresh"), [
    (neighbor_record(25), True),                          # the s1b capture, SA, 25s
    (neighbor_record(90), True),
    (neighbor_record(91), False),
    (neighbor_record(98, cleared=True), False),           # cleared at expiry, Age counting
    (neighbor_record(0, cleared=True), False),
    (neighbor_record(0, state=dict(IN_SYNC, expired=True)), False),
    (None, False),                                        # no neighbor record at all
])
def test_ios_partner_fresh_needs_an_uncleared_partner_within_the_bound(record, fresh):
    assert f.ios_partner_fresh(SLOW_ACTOR, record, 0) is fresh


@pytest.mark.parametrize(("active", "peer", "age", "fresh"), [
    (True, True, None, True),       # no clock read: the two presences and the bits
    (True, True, 86.2, True),       # the silent round, still inside 90 s
    (True, True, 91.0, False),      # with a clock read, beyond the bound
    (False, True, None, False),     # the member left activePorts at expiry
    (True, False, None, False),     # the member left the peer read at expiry
])
def test_eos_partner_fresh_needs_both_presences_and_the_bound(active, peer, age, fresh):
    assert f.eos_partner_fresh(SLOW_ACTOR, IN_SYNC, in_active_ports=active, in_peer_read=peer,
                               partner_age=age, slack=0) is fresh


def test_eos_partner_fresh_never_takes_a_defaulted_partner():
    assert f.eos_partner_fresh(SLOW_ACTOR, dict(IN_SYNC, defaulted=True), in_active_ports=True,
                               in_peer_read=True, partner_age=None, slack=0) is False


def test_eos_partner_age_is_the_clock_minus_the_last_lacpdu():
    assert f.eos_partner_age(100.5, {"epoch": 40.0, "never": False}, W) == 60.5
    assert f.eos_partner_age(100.5, {"epoch": None, "never": True}, W) == math.inf


@pytest.mark.parametrize("clock", [39.9, math.nan, True, "100"])
def test_eos_partner_age_refuses_a_clock_it_cannot_use(clock):
    with pytest.raises(PackError, match="clock"):
        f.eos_partner_age(clock, {"epoch": 40.0, "never": False}, W)


@pytest.mark.parametrize("function", [
    lambda slack: f.ios_partner_fresh(SLOW_ACTOR, neighbor_record(1), slack),
    lambda slack: f.eos_partner_fresh(SLOW_ACTOR, IN_SYNC, in_active_ports=False,
                                      in_peer_read=False, partner_age=None, slack=slack),
])
def test_the_vendor_freshness_functions_refuse_a_bad_slack(function):
    with pytest.raises(ValueError, match="slack"):
        function(-1)


def test_the_detail_sentences_say_what_the_captures_show():
    assert f.IOS_PARTNER_CLEARED.format(age=98) == (
        "partner cleared by the device after LACP expiry; last LACPDU 98 s ago")
    assert "device clock read" in f.EOS_FRESH_WITHOUT_CLOCK


# ---- the lab captures are the bytes the notes name ---------------------------------------

FIXTURES = Path(__file__).parent / "fixtures"
_LAB_SECTION = "## EtherChannel and LACP lab captures, 2026-09-28"


def lab_capture_rows():
    notes = (FIXTURES / "CAPTURE-NOTES.md").read_text(encoding="utf-8")
    section = notes[notes.index(_LAB_SECTION):]
    return re.findall(r"^\| `([^`]+)` \| `([^`]+)` \|.*\| `([0-9a-f]{64})` \|$", section,
                      flags=re.MULTILINE)


def test_every_lag_lab_fixture_matches_the_sha_256_its_notes_state():
    rows = lab_capture_rows()
    assert len(rows) == 64  # ios_interfaces_po5_etherchannel_static.txt added with the static bundle read
    assert len({name for name, _, _ in rows}) == len(rows)
    for name, _source, digest in rows:
        assert hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest() == digest, name


def test_every_certified_fixture_is_a_noted_lab_capture():
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_lag, ios_lag
    noted = {name for name, _, _ in lab_capture_rows()} | {"ios_etherchannel_summary_zero_groups.txt"}
    for module in (ios_lag, eos_lag):
        for read, names in module.CERTIFIED.items():
            assert read in module.PARSERS
            assert set(names) <= noted, (read, set(names) - noted)
