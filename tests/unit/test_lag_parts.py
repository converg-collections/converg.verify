"""Unreadable parts of the LAG reads: one unknown word on one subject, every other record read.

A word outside its table on a subject whose key the parser read is an unreadable part of that
subject (reason `unknown_word`), carrying the subject key, the fields it leaves unread, the
device text and the capture that closes it. The record keeps every field it read. Structural
breaks still refuse the whole read. Every fixture is a committed capture (CAPTURE-NOTES.md).
Inputs named SYNTHETIC are built in the test from a capture by the one edit the test names.
They are never device output.
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_lag, ios_lag
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM as EOS
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM as IOS

FIXTURES = Path(__file__).parent / "fixtures"
GI3, GI4, PO5 = "GigabitEthernet3", "GigabitEthernet4", "Port-channel5"
ET2, ET3, PO6, PO7 = "Ethernet2", "Ethernet3", "Port-Channel6", "Port-Channel7"
MODE = frozenset({"mode", "mode_source"})
MEMBER_STATE = frozenset({"member_state"})


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def edited(name: str, old: str, new: str) -> str:
    text = read(name)
    assert text.count(old) == 1, old
    return text.replace(old, new)


def edited_json(name: str, path: tuple[str, ...], key: str, value) -> str:
    data = json.loads(read(name))
    target = data
    for step in path:
        target = target[step]
    target[key] = value
    return json.dumps(data)


# ---- every real capture still parses, with no part -------------------------------------------

@pytest.mark.parametrize(("parsers", "read_id", "name"), [
    *((ios_lag.PARSERS, read_id, name)
      for read_id, names in ios_lag.CERTIFIED.items() for name in names),
    *((eos_lag.PARSERS, read_id, name)
      for read_id, names in eos_lag.CERTIFIED.items() for name in names),
])
def test_every_real_capture_parses_to_a_plain_value_with_no_part(parsers, read_id, name):
    assert not isinstance(parsers[read_id](read(name)), c.ParseResult)


# ---- each conversion: the hostile input that used to refuse the read ---------------------------

# (parser, SYNTHETIC input, part key, fields, what the part's record keeps, a record still read)
CONVERSIONS = {
    "ios member token": (
        ios_lag.parse_summary,
        lambda: edited("ios_etherchannel_summary_bndl_susp.txt", "Gi4(susp)", "Gi4(sus)"),
        GI4, MEMBER_STATE,
        lambda v: v["members"][GI4] == {"raw_name": "Gi4", "bundle": PO5, "group": 5,
                                        "raw_member_state": "sus"},
        lambda v: v["members"][GI3]["member_state"] == "bundled"),
    "ios hot standby token": (
        ios_lag.parse_summary,
        lambda: edited("ios_etherchannel_summary_hot_standby.txt", "(hot-sby)", "(hot-stby)"),
        GI3, MEMBER_STATE,
        lambda v: v["members"][GI3]["raw_member_state"] == "hot-stby",
        lambda v: v["members"][GI4]["member_state"] == "bundled"),
    "ios port-channel flags": (
        ios_lag.parse_summary,
        lambda: edited("ios_etherchannel_summary_bndl_susp.txt", "Po5(RU)", "Po5(RX)"),
        PO5, frozenset({"layer", "oper_up"}),
        lambda v: v["bundles"][PO5] == {"raw_name": "Po5", "group": 5, "raw_flags": "RX",
                                        "protocol": "lacp", "raw_protocol": "LACP",
                                        "members": (GI3, GI4)},
        lambda v: v["members"][GI4]["member_state"] == "suspended"),
    "ios lacp mode word": (
        ios_lag.parse_bundle_members,
        lambda: edited("ios_interfaces_po5_etherchannel_hot_standby.txt",
                       "LACP Mode: Passive", "LACP Mode: On"),
        GI4, MODE,
        lambda v: v["members"][GI4] == {"raw_name": "GigabitEthernet4", "listed": "active",
                                        "bundled": True, "raw_lacp_mode": "On"},
        lambda v: v["members"][GI3]["lacp_mode"] == "active"),
    "eos lacpMode": (
        eos_lag.parse_port_channel,
        lambda: edited_json("eos_port_channel_detailed_static.json",
                            ("portChannels", PO7, "activePorts", ET3), "lacpMode", "on"),
        ET3, MODE,
        lambda v: "summary_mode" not in v["members"][ET3]
        and (v["members"][ET3]["raw_lacp_mode"], v["members"][ET3]["raw_protocol"])
        == ("on", "static"),
        lambda v: v["members"][ET2]["summary_mode"] == "active"),
    "eos protocol": (
        eos_lag.parse_port_channel,
        lambda: edited_json("eos_port_channel_detailed_static.json",
                            ("portChannels", PO6, "activePorts", ET2), "protocol", "pagp"),
        ET2, MODE,
        lambda v: "summary_mode" not in v["members"][ET2]
        and v["members"][ET2]["time_became_active"] is not None,
        lambda v: v["members"][ET3]["summary_mode"] == "on"),
    "eos actorPortStatus, interface read": (
        eos_lag.parse_lacp_interface,
        lambda: edited_json("eos_lacp_interface_detailed.json",
                            ("portChannels", PO6, "interfaces", ET2), "actorPortStatus",
                            "noAgg"),
        ET2, MEMBER_STATE,
        lambda v: "actor_port_status" not in v[ET2] and v[ET2]["partner_port"] is not None,
        lambda v: True),
    "eos actorPortStatus, peer read": (
        eos_lag.parse_lacp_peer,
        lambda: edited_json("eos_lacp_peer_detailed.json",
                            ("portChannels", PO6, "interfaces", ET2), "actorPortStatus",
                            "noAgg"),
        ET2, MEMBER_STATE,
        lambda v: "actor_port_status" not in v[ET2] and v[ET2]["partner_oper_key"] == 5,
        lambda v: True),
    "eos actorPortStatus, counters read": (
        eos_lag.parse_counters,
        lambda: edited_json("eos_lacp_counters_mismatch.json",
                            ("portChannels", PO6, "interfaces", ET3), "actorPortStatus",
                            "noAgg"),
        ET3, MEMBER_STATE,
        lambda v: "actor_port_status" not in v[ET3] and "lacpdus_received" in v[ET3],
        lambda v: v[ET2]["actor_port_status"] == "bundled"),
}


@pytest.mark.parametrize("case", sorted(CONVERSIONS))
def test_an_unknown_word_is_one_part_on_its_subject_and_every_other_record_is_read(case):
    parse, raw, key, fields, keeps, others = CONVERSIONS[case]
    result = parse(raw())
    assert isinstance(result, c.ParseResult)
    [part] = result.unreadable
    assert (part.key, part.fields, part.reason) == (key, fields, "unknown_word")
    assert part.text and len(part.text) <= 200
    assert "lab capture that prints" in part.closes
    assert keeps(result.value)
    assert others(result.value)


@pytest.mark.parametrize("case", sorted(CONVERSIONS))
def test_the_declared_read_admits_the_part_in_its_key_domain(case):
    parse, raw, key, *_ = CONVERSIONS[case]
    domain = ios_lag.KEY_DOMAIN if parse.__module__ == ios_lag.__name__ else eos_lag.KEY_DOMAIN
    declared = c.Read("lag.probe", c.Cell(), "probe", parse, False, key_domain=domain, enumerates=True)
    [part] = declared.parse(raw()).unreadable
    assert part.key == key
    # Without a key domain the normaliser cannot check the key, so it refuses the part.
    with pytest.raises(PackError, match="no key in the read domain"):
        c.Read("lag.probe", c.Cell(), "probe", parse, False, enumerates=True).parse(raw())


def test_the_ios_part_carries_the_device_row_and_what_closes_it():
    raw = edited("ios_etherchannel_summary_bndl_susp.txt", "Gi4(susp)", "Gi4(sus)")
    [part] = ios_lag.parse_summary(raw).unreadable
    assert part == c.Unreadable(GI4, MEMBER_STATE, "unknown_word",
                                "5\tPo5(RU)\t\tLACP\t Gi3(bndl) Gi4(sus)",
                                "a lab capture that prints the word, added to the table "
                                "with its fixture")


def test_the_eos_part_carries_the_json_field_as_printed():
    raw = edited_json("eos_lacp_interface_detailed.json", ("portChannels", PO6, "interfaces", ET2),
                      "actorPortStatus", "noAgg")
    [part] = eos_lag.parse_lacp_interface(raw).unreadable
    assert part.text == '"actorPortStatus": "noAgg"'


def test_two_unknown_words_are_two_parts_in_device_order():
    raw = edited("ios_etherchannel_summary_bndl_susp.txt", "Gi3(bndl) Gi4(susp)",
                 "Gi3(bnd) Gi4(sus)")
    result = ios_lag.parse_summary(raw)
    assert [part.key for part in result.unreadable] == [GI3, GI4]
    assert result["groups_in_use"] == 1 and result["bundles"][PO5]["oper_up"] is True


@pytest.mark.parametrize(("platform", "key", "inside"), [
    (IOS.platform, GI3, True),
    (IOS.platform, PO5, True),
    (IOS.platform, "Gi3", False),                 # printed abbreviation, not canonical
    (IOS.platform, "Port-Channel5", False),       # the EOS spelling
    (IOS.platform, "Zz4", True),                  # well formed, unknown type, as printed
    (IOS.platform, "Zz4/0/1", True),
    (IOS.platform, "Zz 4", False),                # a device never prints a space
    (IOS.platform, "Gi04", False),                # a known type with an invalid number
    (IOS.platform, "4Gi", False),                 # malformed
    (IOS.platform, "", False),
    (IOS.platform, None, False),
    (EOS.platform, ET2, True),
    (EOS.platform, PO6, True),
    (EOS.platform, "Et2", False),
    (EOS.platform, "GigabitEthernet3", True),     # no such type on eos: printed name
])
def test_the_lag_key_domain_is_canonical_names_and_printed_names_of_unknown_type(
        platform, key, inside):
    assert f.key_domain(platform)(key) is inside


# ---- structural breaks still refuse the whole read, part or no part ----------------------------

@pytest.mark.parametrize(("parse", "raw", "message"), [
    # SYNTHETIC: an unknown token beside a member listed twice.
    (ios_lag.parse_summary,
     lambda: edited("ios_etherchannel_summary_bndl_susp.txt", "Gi3(bndl) Gi4(susp)",
                    "Gi3(bnd) Gi3(susp)"), "duplicate member"),
    # SYNTHETIC: unknown flags on a table whose stated count disagrees.
    (ios_lag.parse_summary,
     lambda: edited("ios_etherchannel_summary_bndl_susp.txt", "Po5(RU)", "Po5(RX)").replace(
         "in use: 1", "in use: 2"), "states 2 channel-groups in use"),
    # SYNTHETIC: an unknown LACP Mode word in a member list whose count disagrees.
    (ios_lag.parse_bundle_members,
     lambda: edited("ios_interfaces_po5_etherchannel_hot_standby.txt", "LACP Mode: Passive",
                    "LACP Mode: On").replace("Active Member List contains 1",
                                             "Active Member List contains 2"),
     "states 2 interfaces but lists 1"),
    # SYNTHETIC: a known lacpMode and protocol pair that disagree.
    (eos_lag.parse_port_channel,
     lambda: edited_json("eos_port_channel_detailed_static.json",
                         ("portChannels", PO7, "activePorts", ET3), "protocol", "lacp"),
     "which disagree"),
    # SYNTHETIC: a word printed as a number is a JSON type error.
    (eos_lag.parse_counters,
     lambda: edited_json("eos_lacp_counters.json", ("portChannels", PO6, "interfaces", ET2),
                         "actorPortStatus", 7), "not a string"),
])
def test_a_structural_break_still_refuses_the_whole_read(parse, raw, message):
    with pytest.raises(PackError, match=message) as caught:
        parse(raw())
    assert not isinstance(caught.value, f.UnknownWord)


def test_an_unknown_word_on_a_member_listed_under_two_bundles_still_refuses():
    data = json.loads(read("eos_lacp_interface_detailed.json"))
    data["portChannels"][PO6]["interfaces"][ET2]["actorPortStatus"] = "noAgg"
    data["portChannels"][PO7] = data["portChannels"][PO6]
    with pytest.raises(PackError, match=f"member {ET2} is also listed under {PO6}"):
        eos_lag.parse_lacp_interface(json.dumps(data))


# ---- what the engine makes of a part ---------------------------------------------------------

FIELDS = (
    c.FactField("key", c.Role.KEY, lambda v: isinstance(v, str)),
    c.FactField("present", c.Role.STATE, lambda v: v is True),
    c.FactField("bundle", c.Role.CONFIG, lambda v: isinstance(v, str), optional=True),
    c.FactField("member_state", c.Role.STATE, lambda v: v in f.MEMBER_STATES, optional=True),
    c.FactField("layer", c.Role.CONFIG, lambda v: v in {"l2", "l3"}, optional=True),
    c.FactField("oper_up", c.Role.STATE, lambda v: isinstance(v, bool), optional=True),
    c.FactField("members", c.Role.CONFIG, lambda v: isinstance(v, tuple), optional=True),
    c.FactField("partner_system", c.Role.STATE, lambda v: v is None or isinstance(v, tuple),
                optional=True),
    c.FactField("partner_fresh", c.Role.STATE, lambda v: isinstance(v, bool), optional=True),
)
PROBE = SimpleNamespace(name="lag", fields=FIELDS)
NAMES = {field.name for field in FIELDS}


def subject(key):
    return c.SubjectKey("ios-01", c.Cell(), key)


def family(result, extra=None):
    """A test decode of the summary read: one record per member and per bundle.

    It passes the parts to the engine's attachment step exactly as the fact index does for a
    read the category owns; the decode itself never sees them.
    """
    value = getattr(result, "value", result)
    records = [c.FactRecord(subject(name), FIELDS, {
        "key": name, "present": True,
        **{k: v for k, v in record.items() if k in NAMES},
        **(extra or {}).get(name, {})})
        for name, record in (*value["members"].items(), *value["bundles"].items())]
    return FactIndex._attach(c.FamilyFacts(tuple(records)), PROBE, "ios-01", c.Cell(),
                             {f.SUMMARY_READ: getattr(result, "unreadable", ())},
                             frozenset({f.SUMMARY_READ}))


def outcome(facts, key, field, expected, polarity=c.Polarity.ASSERTED):
    row = c.Row(subject(key), field, c.Equals(expected), polarity, "point", "point", "probe")
    return engine.evaluate_row(row, facts.get(subject(key)))


def test_a_member_part_leaves_only_its_fields_unknown_and_proves_its_presence():
    # The unknown word that used to refuse `show etherchannel summary`, on the real round.
    raw = edited("ios_etherchannel_summary_bndl_susp.txt", "Gi4(susp)", "Gi4(sus)")
    facts = family(ios_lag.parse_summary(raw))
    assert outcome(facts, GI4, "member_state", "suspended") == c.RowOutcome(
        c.RowStatus.UNKNOWN, "unknown_word")
    assert outcome(facts, GI4, "bundle", PO5).status is c.RowStatus.PROVEN
    assert outcome(facts, GI4, "present", True).status is c.RowStatus.PROVEN
    assert outcome(facts, GI4, "present", True, c.Polarity.ABSENT).status is c.RowStatus.REFUTED
    assert outcome(facts, GI3, "member_state", "bundled").status is c.RowStatus.PROVEN
    assert outcome(facts, PO5, "oper_up", True).status is c.RowStatus.PROVEN


def test_a_bundle_part_leaves_its_flags_unknown_and_its_members_read():
    raw = edited("ios_etherchannel_summary_bndl_susp.txt", "Po5(RU)", "Po5(RX)")
    facts = family(ios_lag.parse_summary(raw))
    for field in ("layer", "oper_up"):
        assert outcome(facts, PO5, field, True).reason == "unknown_word"
    assert outcome(facts, PO5, "members", (GI3, GI4)).status is c.RowStatus.PROVEN
    assert outcome(facts, GI3, "member_state", "bundled").status is c.RowStatus.PROVEN


def test_the_same_round_without_the_edit_proves_every_row():
    facts = family(ios_lag.parse_summary(read("ios_etherchannel_summary_bndl_susp.txt")))
    assert outcome(facts, GI4, "member_state", "suspended").status is c.RowStatus.PROVEN
    assert outcome(facts, PO5, "layer", "l3").status is c.RowStatus.PROVEN


# ---- an empty partner read is a value: no partner learned ------------------------------------

def test_an_empty_partner_read_beside_an_lacp_group_is_no_partner_learned():
    # One real round (s1a2): LACP group 5 with both members down, the actor read lists both,
    # the partner read prints nothing.
    summary = ios_lag.parse_summary(read("ios_etherchannel_summary_members_down.txt"))
    internal = ios_lag.parse_lacp_internal(read("ios_lacp_internal_plain_members_down.txt"))
    neighbor = ios_lag.parse_lacp_neighbor_detail(read("ios_lacp_neighbor_detail_no_partner.txt"))
    assert neighbor == {}
    ios_lag.lacp_internal_covers_summary(summary, internal)
    partners = {name: f.ios_member_partner(internal[name]["state"], neighbor, name, 0)
                for name in (GI3, GI4)}
    for values in partners.values():
        assert values == {**dict.fromkeys(f.PARTNER_FIELDS), "partner_fresh": False}
    facts = family(summary, extra={name: {"partner_system": None, "partner_fresh": False}
                                   for name in partners})
    # `lag.partner.in_sync` refutes on the value; it is never unknown and never a refusal.
    assert outcome(facts, GI3, "partner_fresh", True) == c.RowOutcome(
        c.RowStatus.REFUTED, "value_differs")
    assert "no partner learned" in f.IOS_NO_PARTNER


def test_a_member_absent_from_a_populated_partner_read_learned_no_partner():
    neighbor = dict(ios_lag.parse_lacp_neighbor_detail(read("ios_lacp_neighbor_detail.txt")))
    actor = dict.fromkeys(f.STATE_BITS, False) | {"activity": True, "synchronization": True}
    heard = f.ios_member_partner(actor, neighbor, GI3, 0)
    assert heard["partner_fresh"] is True and heard["partner_age"] == 25
    del neighbor[GI4]
    assert f.ios_member_partner(actor, neighbor, GI4, 0) == {
        **dict.fromkeys(f.PARTNER_FIELDS), "partner_fresh": False}


def test_the_actor_read_must_list_every_lacp_member_the_summary_lists():
    summary = ios_lag.parse_summary(read("ios_etherchannel_summary_bndl_susp.txt"))
    internal = ios_lag.parse_lacp_internal_detail(read("ios_lacp_internal_detail.txt"))
    ios_lag.lacp_internal_covers_summary(summary, internal)   # the same real round
    # SYNTHETIC: the same actor read without Gi4.
    with pytest.raises(PackError, match=f"omits LACP member {GI4} that lag.summary lists"):
        ios_lag.lacp_internal_covers_summary(summary, {GI3: internal[GI3]})
    # A member whose summary token is an unreadable part is still listed, so still required.
    parted = ios_lag.parse_summary(edited("ios_etherchannel_summary_bndl_susp.txt",
                                          "Gi4(susp)", "Gi4(sus)"))
    with pytest.raises(PackError, match=f"omits LACP member {GI4}"):
        ios_lag.lacp_internal_covers_summary(parted, {GI3: internal[GI3]})


# ---- a field with no read source yet is absent, never a part ------------------------------------

def test_a_mode_with_no_source_is_absent_and_names_what_supplies_it():
    assert f.ios_member_mode("probe", key=GI3) is None
    assert f.eos_member_mode("probe", key=ET3) is None
    assert "channel-group configuration read" in f.LANDS_IN["mode"]


def test_every_field_with_no_read_source_names_the_read_that_supplies_it():
    # IOS max_bundle and fast_switchover now come from platform.interfaces; EOS has no such leaf.
    assert set(f.LANDS_IN) == {"mode", "actor_port_priority", "link", "partner_age", "member_since"}
    for field, text in f.LANDS_IN.items():
        assert "no read source" in text, field
        assert "configuration read" in text or "clock read" in text, field


# ---- an Age rendering other than whole seconds -------------------------------------------------

def test_an_unknown_partner_age_leaves_the_age_and_freshness_unread_and_the_rest_read():
    # SYNTHETIC: the real round with Gi4's `25s` printed as `1m`.
    raw = edited("ios_lacp_neighbor_detail.txt", "0x3              25s", "0x3              1m")
    parsed = ios_lag.parse_lacp_neighbor_detail(raw)
    [part] = parsed.unreadable
    assert part == c.Unreadable(
        GI4, frozenset({"partner_age", "partner_fresh"}), "unknown_word",
        "Gi4            32768,001c.73e5.fa09  0x3              1m        SA",
        "a lab capture that prints the word, added to the table with its fixture")
    assert "partner_age" not in parsed[GI4] and parsed[GI4]["raw_partner_age"] == "1m"
    assert parsed[GI4]["partner_system"] == (32768, "00:1c:73:e5:fa:09")
    assert parsed[GI3]["partner_age"] == 25
    slow = dict.fromkeys(f.STATE_BITS, False)
    partner = f.ios_member_partner(slow, parsed, GI4, 0)
    assert "partner_age" not in partner and "partner_fresh" not in partner
    assert partner["partner_state"] == parsed[GI4]["partner_state"]
    assert f.ios_member_partner(slow, parsed, GI3, 0)["partner_fresh"] is True
    with pytest.raises(ValueError, match="partner age was not read"):
        f.ios_partner_fresh(slow, parsed[GI4], 0)


def test_an_unknown_age_on_a_cleared_partner_leaves_only_the_age_unread():
    # A cleared partner is never fresh, whatever its age, so freshness is still read.
    raw = edited("ios_lacp_neighbor_detail_partner_cleared.txt", "98s", "1m38s")
    parsed = ios_lag.parse_lacp_neighbor_detail(raw)
    [part] = parsed.unreadable
    assert (part.key, part.fields) == (GI4, frozenset({"partner_age"}))
    partner = f.ios_member_partner(dict.fromkeys(f.STATE_BITS, False), parsed, GI4, 0)
    assert partner["partner_fresh"] is False and partner["partner_system"] is None


def test_an_unknown_actor_age_leaves_only_the_actor_age_unread():
    raw = edited("ios_lacp_internal_detail.txt", "0x4          12s", "0x4          -")
    parsed = ios_lag.parse_lacp_internal_detail(raw)
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason) == (GI3, frozenset({"actor_age"}),
                                                    "unknown_word")
    assert "actor_age" not in parsed[GI3] and parsed[GI3]["raw_flags"] == "SA"
    assert parsed[GI4]["actor_age"] == 0


def test_an_unknown_age_does_not_hide_a_structural_break():
    # SYNTHETIC: the age edit plus flags that disagree with the state byte.
    raw = edited("ios_lacp_internal_detail.txt", "0x4          12s    SA",
                 "0x4          -    FA")
    with pytest.raises(PackError, match="flags FA disagree"):
        ios_lag.parse_lacp_internal_detail(raw)
    # SYNTHETIC: a port row with no age at all does not match the row rule.
    raw = edited("ios_lacp_neighbor_detail.txt", "0x3              25s", "0x3")
    with pytest.raises(PackError, match="expected the port row line"):
        ios_lag.parse_lacp_neighbor_detail(raw)


# ---- a member of an interface type the table does not hold ------------------------------------

ZZ3, ZZ4 = "Zz3", "Zz4"
CLOSES_TYPE = ("a lab capture that prints the interface type, added to the interface name table "
               "with its fixture")


def whole(key, text):
    return c.Unreadable(key, None, "uncertified_name", text, CLOSES_TYPE)


def renamed_json(name, bundle, section, old, new):
    data = json.loads(read(name))
    ports = data["portChannels"][bundle][section]
    data["portChannels"][bundle][section] = {new if k == old else k: v for k, v in ports.items()}
    return json.dumps(data)


ROW = "5\tPo5(RU)\t\tLACP\t Gi3(bndl) Zz4(susp)"
# (parser, SYNTHETIC input, the parts, a check on the value)
UNCERTIFIED = {
    "ios summary": (
        ios_lag.parse_summary,
        lambda: edited("ios_etherchannel_summary_bndl_susp.txt", "Gi4(susp)", "Zz4(susp)"),
        [whole(ZZ4, ROW),
         c.Unreadable(PO5, frozenset({"members"}), "uncertified_name", ROW, CLOSES_TYPE)],
        lambda v: set(v["members"]) == {GI3} and v["bundles"][PO5]["members"] == (GI3,)
        and v["bundles"][PO5]["oper_up"] is True and v["groups_in_use"] == 1),
    "ios actor detail": (
        ios_lag.parse_lacp_internal_detail,
        lambda: edited("ios_lacp_internal_detail.txt", "\nGi4 ", "\nZz4 "),
        [whole(ZZ4, "Zz4              32768,001e.49ac.f400  0x5           0s    FA")],
        lambda v: set(v) == {GI3} and v[GI3]["actor_age"] == 12),
    "ios actor plain": (
        ios_lag.parse_lacp_internal,
        lambda: edited("ios_lacp_internal_plain.txt", "\nGi4 ", "\nZz4 "),
        [whole(ZZ4, "Zz4           FA      susp      32768        0x5       0x5     0x5         "
                    "0xF")],
        lambda v: set(v) == {GI3}),
    "ios partner detail": (
        ios_lag.parse_lacp_neighbor_detail,
        lambda: edited("ios_lacp_neighbor_detail.txt", "\nGi4 ", "\nZz4 "),
        [whole(ZZ4, "Zz4            32768,001c.73e5.fa09  0x3              25s        SA")],
        lambda v: set(v) == {GI3} and v[GI3]["partner_age"] == 25),
    "ios counters": (
        ios_lag.parse_counters,
        lambda: edited("ios_lacp_counters.txt", "\nGi4 ", "\nZz4 "),
        [whole(ZZ4, "Zz4              17     51       0      0        0      0         0")],
        lambda v: set(v) == {GI3} and v[GI3]["lacpdus_sent"] == 15),
    "ios bundle members": (
        ios_lag.parse_bundle_members,
        lambda: read("ios_interfaces_po5_etherchannel_hot_standby.txt").replace(
            "GigabitEthernet4", ZZ4),
        [whole(ZZ4, "Port: Zz4 (index: 1)")],
        lambda v: v["configured"] == (GI3,) and set(v["members"]) == {GI3}
        and v["members"][GI3]["lacp_mode"] == "active"),
    "eos port-channel": (
        eos_lag.parse_port_channel,
        lambda: renamed_json("eos_port_channel_detailed_static.json", PO7, "activePorts",
                             ET3, ZZ3),
        [whole(ZZ3, '"Zz3"'),
         c.Unreadable(PO7, frozenset({"members", "active_members"}), "uncertified_name",
                      '"Zz3"', CLOSES_TYPE)],
        lambda v: set(v["members"]) == {ET2} and v["bundles"][PO7]["members"] == ()
        and v["bundles"][PO6]["members"] == (ET2,)),
    "eos lacp interface": (
        eos_lag.parse_lacp_interface,
        lambda: renamed_json("eos_lacp_interface_detailed.json", PO6, "interfaces", ET2, ZZ3),
        [whole(ZZ3, '"Zz3"')],
        lambda v: v == {}),
    "eos lacp peer": (
        eos_lag.parse_lacp_peer,
        lambda: renamed_json("eos_lacp_peer_detailed.json", PO6, "interfaces", ET2, ZZ3),
        [whole(ZZ3, '"Zz3"')],
        lambda v: v == {}),
    "eos counters": (
        eos_lag.parse_counters,
        lambda: renamed_json("eos_lacp_counters_mismatch.json", PO6, "interfaces", ET3, ZZ3),
        [whole(ZZ3, '"Zz3"')],
        lambda v: set(v) == {ET2} and v[ET2]["actor_port_status"] == "bundled"),
}


@pytest.mark.parametrize("case", sorted(UNCERTIFIED))
def test_a_member_of_unknown_type_is_a_whole_record_part_keyed_on_its_printed_name(case):
    parse, raw, parts, check = UNCERTIFIED[case]
    result = parse(raw())
    assert isinstance(result, c.ParseResult)
    assert list(result.unreadable) == parts
    assert check(result.value)


@pytest.mark.parametrize("case", sorted(UNCERTIFIED))
def test_the_declared_read_admits_the_printed_name_part(case):
    parse, raw, parts, _ = UNCERTIFIED[case]
    domain = ios_lag.KEY_DOMAIN if parse.__module__ == ios_lag.__name__ else eos_lag.KEY_DOMAIN
    declared = c.Read("lag.probe", c.Cell(), "probe", parse, False, key_domain=domain, enumerates=True)
    assert list(declared.parse(raw()).unreadable) == parts


def test_an_unknown_word_on_an_uncertified_member_adds_no_second_part():
    raw = edited("ios_etherchannel_summary_bndl_susp.txt", "Gi4(susp)", "Zz4(sus)")
    assert [part.key for part in ios_lag.parse_summary(raw).unreadable] == [ZZ4, PO5]
    data = json.loads(renamed_json("eos_lacp_counters_mismatch.json", PO6, "interfaces", ET3,
                                   ZZ3))
    data["portChannels"][PO6]["interfaces"][ZZ3]["actorPortStatus"] = "noAgg"
    assert [part.key for part in eos_lag.parse_counters(json.dumps(data)).unreadable] == [ZZ3]


@pytest.mark.parametrize(("parse", "raw", "message"), [
    # SYNTHETIC: two members of unknown type with one printed name.
    (ios_lag.parse_summary,
     lambda: edited("ios_etherchannel_summary_bndl_susp.txt", "Gi3(bndl) Gi4(susp)",
                    "Zz4(bndl) Zz4(susp)"), "duplicate member Zz4"),
    (ios_lag.parse_lacp_neighbor_detail,
     lambda: read("ios_lacp_neighbor_detail.txt").replace("\nGi3 ", "\nZz4 ").replace(
         "\nGi4 ", "\nZz4 "), "duplicate member Zz4"),
    (ios_lag.parse_bundle_members,
     lambda: read("ios_interfaces_po5_etherchannel_hot_standby.txt").replace(
         "GigabitEthernet3", ZZ4).replace("GigabitEthernet4", ZZ4), "duplicate member Zz4"),
    # SYNTHETIC: the object of an unknown-type member is still checked in full.
    (eos_lag.parse_lacp_interface,
     lambda: json.dumps({"portChannels": {PO6: {"interfaces": {ZZ3: {}}}}}),
     f"member {ZZ3} has no details field"),
    # SYNTHETIC: a known type with an invalid number is malformed, never a part.
    (ios_lag.parse_summary,
     lambda: edited("ios_etherchannel_summary_bndl_susp.txt", "Gi4(susp)", "Gi04(susp)"),
     "invalid GigabitEthernet number"),
    # SYNTHETIC: EOS prints canonical names, so a known type in short form is refused.
    (eos_lag.parse_port_channel,
     lambda: renamed_json("eos_port_channel_detailed_static.json", PO7, "activePorts", ET3,
                          "Et3"), "not in canonical form"),
    # SYNTHETIC: a printed name with a space is never a device name.
    (eos_lag.parse_counters,
     lambda: renamed_json("eos_lacp_counters_mismatch.json", PO6, "interfaces", ET3, "Zz 3"),
     "never prints a space"),
    # SYNTHETIC: the block of an unknown-type member is still checked in full.
    (ios_lag.parse_lacp_internal_detail,
     lambda: edited("ios_lacp_internal_detail.txt", "\nGi4              32768,001e.49ac.f400  "
                    "0x5           0s    FA", "\nZz4              32768,001e.49ac.f400  "
                    "0x5           0s    SA"), "flags SA disagree"),
    # SYNTHETIC: an unknown-type port still counts in the stated list sizes.
    (ios_lag.parse_bundle_members,
     lambda: read("ios_interfaces_po5_etherchannel_hot_standby.txt").replace(
         "GigabitEthernet4", ZZ4).replace("contains 2 configured", "contains 3 configured"),
     "states 3 configured interfaces but lists 2"),
])
def test_an_unknown_type_does_not_hide_a_structural_break(parse, raw, message):
    with pytest.raises(PackError, match=message):
        parse(raw())


def test_an_eos_member_of_unknown_type_under_two_port_channels_is_refused():
    data = json.loads(renamed_json("eos_lacp_interface_detailed.json", PO6, "interfaces", ET2,
                                   ZZ3))
    data["portChannels"][PO7] = data["portChannels"][PO6]
    with pytest.raises(PackError, match=f"member {ZZ3} is also listed under {PO6}"):
        eos_lag.parse_lacp_interface(json.dumps(data))


def test_the_engine_proves_the_uncertified_member_present_and_leaves_the_bundle_set_unknown():
    raw = edited("ios_etherchannel_summary_bndl_susp.txt", "Gi4(susp)", "Zz4(susp)")
    facts = family(ios_lag.parse_summary(raw))
    stub = facts.get(subject(ZZ4))
    assert stub is not None and stub.unreadable == frozenset({"*"})
    assert outcome(facts, ZZ4, "present", True).status is c.RowStatus.PROVEN
    assert outcome(facts, ZZ4, "member_state", "suspended").reason == "uncertified_name"
    assert outcome(facts, PO5, "members", (GI3, GI4)).reason == "uncertified_name"
    assert outcome(facts, PO5, "oper_up", True).status is c.RowStatus.PROVEN
    assert outcome(facts, GI3, "member_state", "bundled").status is c.RowStatus.PROVEN
