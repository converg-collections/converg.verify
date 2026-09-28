"""LACP field vocabulary: state byte, system id, keys, member tokens, duration, freshness.

Every value here is either quoted from a published sample named in
fixtures/CAPTURE-NOTES.md or built in the test. None is device output from our lab.
"""
import math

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
    with pytest.raises(PackError, match=r"unknown bits \['churn'\]"):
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
])
def test_system_id_canonicalizes_both_vendor_renderings(raw, platform, expected):
    assert f.system_id(raw, platform, W) == expected


def test_one_system_rendered_by_each_vendor_canonicalizes_to_one_value():
    assert (f.system_id("32768, 7683.efed.665d", "ios", W)
            == f.system_id("8000,76-83-ef-ed-66-5d", "eos", W))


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
    assert "healthy bundle and of one excluded member" in caught.value.closes


def test_every_letter_token_is_in_the_legend_c8000v_prints():
    # `hot-sby` is the one token no legend lists; the published csr1000v row prints it.
    assert set(f._IOS_MEMBER_TOKENS) - f.IOS_C8000V_LEGEND_TOKENS == {"hot-sby"}


def test_no_member_token_is_certified_before_a_row_prints_it():
    assert set(f.CERTIFIED_IOS_MEMBER_TOKENS) <= set(f._IOS_MEMBER_TOKENS)
    assert dict(f.CERTIFIED_IOS_MEMBER_TOKENS) == {}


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


# ---- EOS member mode and its source -----------------------------------------------------

@pytest.mark.parametrize(("kwargs", "expected"), [
    ({"lacp_mode": "active"}, {"mode": "active", "mode_source": "lacpMode"}),
    ({"lacp_mode": "active", "actor_state": IN_SYNC},
     {"mode": "active", "mode_source": "lacpMode"}),
    ({"actor_state": IN_SYNC}, {"mode": "active", "mode_source": "activity_bit"}),
    ({"actor_state": dict(IN_SYNC, activity=False)},
     {"mode": "passive", "mode_source": "activity_bit"}),
    ({"actor_state": dict(IN_SYNC, activity=False), "config_mode": "passive"},
     {"mode": "passive", "mode_source": "activity_bit"}),
    ({"config_mode": "on"}, {"mode": "on", "mode_source": "config"}),
    ({"lacp_mode": "on", "config_mode": "on"}, {"mode": "on", "mode_source": "lacpMode"}),
])
def test_eos_member_mode_takes_the_first_source_and_names_it(kwargs, expected):
    assert f.eos_member_mode(W, key="Ethernet5", **kwargs) == expected
    assert expected["mode"] in f.MODES and expected["mode_source"] in f.MODE_SOURCES


def test_eos_member_mode_with_no_source_is_not_read_never_a_value():
    # The published inactive autonet member: no lacpMode, and a static member is
    # absent from the LACP read. Until the configuration read exists, no source.
    assert f.eos_member_mode(W, key="Ethernet5") is None


@pytest.mark.parametrize("kwargs", [
    {"lacp_mode": "active", "actor_state": dict(IN_SYNC, activity=False)},
    {"lacp_mode": "on", "actor_state": IN_SYNC},
    {"actor_state": IN_SYNC, "config_mode": "on"},
    {"lacp_mode": "passive", "config_mode": "active"},
])
def test_eos_member_mode_refuses_sources_that_disagree(kwargs):
    with pytest.raises(PackError, match="mode sources disagree"):
        f.eos_member_mode(W, key="Ethernet5", **kwargs)


@pytest.mark.parametrize(("kwargs", "what"), [
    ({"lacp_mode": "static"}, "lacpMode"),
    ({"lacp_mode": "Active"}, "lacpMode"),
    ({"lacp_mode": 1}, "lacpMode"),
    ({"config_mode": "desirable"}, "channel-group mode"),
])
def test_eos_member_mode_unknown_word_is_an_unknown_mode(kwargs, what):
    with pytest.raises(f.UnknownWord, match=f"unknown {what}") as caught:
        f.eos_member_mode(W, key="Ethernet5", actor_state=IN_SYNC, **kwargs)
    assert caught.value.fields == frozenset({"mode", "mode_source"})


def test_eos_member_mode_refuses_an_actor_state_without_the_activity_bit():
    with pytest.raises(PackError, match="no Activity bit"):
        f.eos_member_mode(W, key="Ethernet5", actor_state={"timeout": True})


def test_the_mode_source_vocabulary_is_fixed_in_precedence_order():
    assert f.MODE_SOURCES == ("lacpMode", "activity_bit", "config")
    assert f.EOS_LACP_MODES <= f.MODES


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


def test_no_lag_binding_is_registered_by_this_lane():
    assert not any(category == "lag" for category, _ in bindings.REGISTRY)
