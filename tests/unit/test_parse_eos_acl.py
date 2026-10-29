"""EOS ACL parsers against the cEOS P-E9 lab capture, edits of it, and published data.

`eos_acl_ipv4_pe9.json` and `eos_acl_ipv4_summary_pe9.json` are eos-01 captures (cEOS
4.32.0F, see CAPTURE-NOTES.md). The vEOS-lab 4.36.1F captures are tested in
test_acl_real_captures.py. The ANTA files are published data. Inputs named SYNTHETIC are
written or derived in the test and are never device output; a derived input names its edit.
"""
import copy
import json
from pathlib import Path

import pytest
from acl_expectations import json_shape, parts_message
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_attachment_fields as attachment,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
CONTROL = "default-control-plane-acl"
ARBGP = "$$arbgp-ttlSec-ip-vrf-default$$"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def capture() -> dict:
    return json.loads(read("eos_acl_ipv4_pe9.json"))


def summary_capture() -> dict:
    return json.loads(read("eos_acl_ipv4_summary_pe9.json"))


def entry(seq, **fields):
    return {"seq": seq, "kind": "entry", **fields}


def control_rule(document: dict, seq: int) -> dict:
    acl = next(item for item in document["aclList"] if item["name"] == CONTROL)
    return next(rule for rule in acl["sequence"] if rule["sequenceNumber"] == seq)


# The ruleFilter of the captured `20 permit ip any any tracked`, with `tracked` cleared:
# every field at its "matches anything" value, as eos-01 prints it.
_BASE_FILTER = copy.deepcopy(control_rule(capture(), 20)["ruleFilter"])
_BASE_FILTER["tracked"] = False
HOST_MASK = 0xFFFFFFFF


def rule(seq, text, *, log=False, **changes):
    """SYNTHETIC: a rule object in the captured shape, its ruleFilter edited by `changes`."""
    rule_filter = copy.deepcopy(_BASE_FILTER)
    for key, value in changes.items():
        rule_filter[key] = value
    return {"text": text, "action": text.split()[0], "log": log, "ruleFilter": rule_filter,
            "sequenceNumber": seq}


def acl(name, rules, *, standard=False, readonly=False, dynamic=False, type_="Ip4Acl"):
    return {"type": type_, "name": name, "readonly": readonly, "standard": standard,
            "dynamic": dynamic, "countersEnabled": False, "implicitRule": [],
            "sequence": list(rules)}


def payload(*acls) -> str:
    return json.dumps({"aclList": list(acls)})


# The P-E9 capture -------------------------------------------------------------------------

def test_the_p_e9_capture_parses_every_list_and_rule():
    result = eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_pe9.json"))

    assert list(result) == json_shape([ARBGP, "CV_PROBE", CONTROL])
    assert json_shape({name: (record["type"], record["system"], record["kind"])
            for name, record in result.items()}) == json_shape({
        ARBGP: ("extended", True, "ip"),       # dynamic: true
        "CV_PROBE": ("standard", False, "ip"),
        CONTROL: ("extended", True, "ip"),     # readonly: true
    })
    assert json_shape(result["CV_PROBE"]["entries"]) == json_shape((entry(10, action="permit", src="10.100.255.9/32"),))
    assert json_shape(result[ARBGP]["entries"]) == json_shape((
        entry(1, action="permit", protocol=f.ANY, src="10.100.255.1/32", dst=f.ANY),
        entry(5, action="permit", protocol=f.ANY, src="10.100.253.1/32", dst=f.ANY),
    ))
    control = result[CONTROL]["entries"]
    assert [item["seq"] for item in control] == list(range(10, 280, 10))
    assert json_shape(control[1]) == json_shape(entry(20, action="permit", protocol=f.ANY, src=f.ANY, dst=f.ANY,
                               tracked=True))
    assert json_shape(control[2]) == json_shape(entry(30, action="permit", protocol=17, src=f.ANY, dst=f.ANY,
                               dst_ports=("eq", (3784,)), ttl=("eq", (255,))))
    assert json_shape(control[5]) == json_shape(entry(60, action="permit", protocol=17, src=f.ANY,
                               src_ports=("eq", (7784,)), dst=f.ANY, dst_ports=("eq", (51081,))))
    assert json_shape(control[21]["protocol"]) == 46  # rsvp
    assert json_shape(control[15]["dst_ports"]) == json_shape(("range", (5900, 5910)))


def test_multi_value_ports_compare_as_sets_whatever_the_device_order():
    # Ratified equality. eos-01 prints rule 90's ports as
    # [67, 68, 161, 520, 123, 646, 319, 320]; the entry holds them sorted, and a task
    # that names them in another order builds the same entry.
    device = eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_pe9.json"))[CONTROL]["entries"][8]
    assert json_shape(control_rule(capture(), 90)["ruleFilter"]["dstPort"]["ports"]) == json_shape([
        67, 68, 161, 520, 123, 646, 319, 320])
    task = f.eos_entry({"sequence": 90, "grant": "permit", "protocol": "udp",
                        "source": {"any": True},
                        "destination": {"any": True, "port_protocol": {
                            "eq": "ptp-general ntp bootpc ldp snmp bootps rip ptp-event"}}},
                       "ipv4", False)
    assert json_shape(device) == json_shape(task)


def test_every_name_the_capture_prints_is_certified_by_it():
    protocols = f.EOS_PROTOCOLS["ipv4"]
    ports = {6: f.EOS_TCP_PORTS, 17: f.EOS_UDP_PORTS}
    printed = []
    for item in capture()["aclList"]:
        for captured in item["sequence"]:
            words = captured["text"].split()
            protocol = protocols.entries.get(words[1])
            if protocol is not None:
                printed.append((protocols, words[1]))
            printed += [(ports[protocol], word) for word in words
                        if protocol in ports and word in ports[protocol].entries]
    assert len(printed) > 50
    for table, word in printed:
        assert f.PE9 in table.certification(word), (table.name, word)


def test_the_standard_flag_sets_the_type_and_the_grammar():
    # SYNTHETIC: a list whose rule text reads as standard, flagged extended, is refused;
    # the same text flagged standard is a standard entry.
    source = {"ip": "192.0.2.0", "mask": 0xFFFFFF00}
    standard = rule(10, "permit 192.0.2.0/24", standard=True, source=source)
    result = eos_acl.parse_ipv4_lists(payload(acl("S", [standard], standard=True)))
    assert json_shape(result["S"]["type"]) == "standard"
    assert json_shape(result["S"]["entries"]) == json_shape((entry(10, action="permit", src="192.0.2.0/24"),))
    parts_message(eos_acl.parse_ipv4_lists(payload(acl("S", [standard]))), match=r"\(type str\) is not in the EOS IPv4 protocol")


def test_system_comes_from_the_flags_not_the_name():
    # SYNTHETIC: the control-plane list's name with both flags false is an ordinary list.
    result = eos_acl.parse_ipv4_lists(payload(
        acl(CONTROL, []), acl("RO", [], readonly=True), acl("DYN", [], dynamic=True)))
    assert {name: record["system"] for name, record in result.items()} == {
        CONTROL: False, "RO": True, "DYN": True}


# The ruleFilter cross-check ---------------------------------------------------------------

def _edit(seq, path, value):
    document = capture()
    target = control_rule(document, seq)
    *parents, last = path
    for key in parents:
        target = target[key]
    target[last] = value
    return json.dumps(document)


@pytest.mark.parametrize(("seq", "path", "value", "field"), [
    (30, ("ruleFilter", "dstPort", "ports"), [3785], "dst_ports"),
    (30, ("ruleFilter", "ttl", "value"), 254, "ttl"),
    (30, ("action",), "deny", "action"),
    (30, ("log",), True, "log"),
    (10, ("ruleFilter", "protocol"), 58, "protocol"),
    (10, ("ruleFilter", "protoMask"), 0, "protocol"),
    (10, ("ruleFilter", "icmp", "type"), 8, "icmp"),
    (10, ("ruleFilter", "source", "mask"), HOST_MASK, "src"),
    (10, ("ruleFilter", "destination", "mask"), 0xFFFFFF00, "dst"),
    (20, ("ruleFilter", "tracked"), False, "tracked"),
    (80, ("ruleFilter", "established"), True, "established"),
    (80, ("ruleFilter", "tcpFlags"), 2, "tcp_flags"),
    (160, ("ruleFilter", "dstPort", "oper"), "eq", "dst_ports"),
    (160, ("ruleFilter", "dstPort", "oper"), "within", "dst_ports"),
    (210, ("ruleFilter", "srcPort", "ports"), [180], "src_ports"),
    (70, ("ruleFilter", "fragments"), True, "fragments"),
    (70, ("ruleFilter", "nexthopGroup"), "NHG", "nexthop_group"),
    (70, ("ruleFilter", "dscp"), {"value": 46, "mask": 63, "match": True}, "dscp"),
    (70, ("ruleFilter", "vlan", "id"), 10, "vlan"),
], ids=lambda value: str(value))
def test_a_text_and_rule_filter_disagreement_refuses_the_list(seq, path, value, field):
    # SYNTHETIC: the P-E9 capture with one ruleFilter field or rule key changed.
    raw = _edit(seq, path, value)
    message = parts_message(eos_acl.parse_ipv4_lists(raw))
    assert f"list {CONTROL} rule {seq}: the text and ruleFilter disagree" in message
    assert "unplaceable_line, closed by a capture of this rule form" in message
    assert f"disagree on {field}" in message


def test_the_rule_filter_standard_flag_is_not_the_list_type():
    # cEOS 4.32 prints `ruleFilter.standard: true` for a standard list's rule (CV_PROBE in
    # P-E9); vEOS 4.36 prints false (P-E2). The list's own `standard` flag is the type.
    assert control_rule(capture(), 70)["ruleFilter"]["standard"] is False
    edited = eos_acl.parse_ipv4_lists(_edit(70, ("ruleFilter", "standard"), True))
    assert edited == eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_pe9.json"))


def test_a_masked_address_the_text_prints_as_a_prefix_agrees():
    # SYNTHETIC: host bits under the mask do not change the match set, so a ruleFilter
    # that keeps them agrees with the text's prefix.
    text = "permit ip 192.0.2.0/24 any"
    source = {"ip": "192.0.2.77", "mask": 0xFFFFFF00}
    result = eos_acl.parse_ipv4_lists(payload(acl("A", [rule(10, text, source=source)])))
    assert json_shape(result["A"]["entries"][0]["src"]) == "192.0.2.0/24"
    # The printed ruleFilter address is kept for the detail.
    assert json_shape(result["A"]["raw_filter_ip"]) == json_shape({10: {"src": "192.0.2.77"}})
    assert json_shape(result["A"]["raw"]) == json_shape({10: text})


def test_a_rule_without_rule_filter_that_is_not_a_remark_is_an_unreadable_part():
    # SYNTHETIC: the capture with rule 30's ruleFilter removed.
    document = capture()
    del control_rule(document, 30)["ruleFilter"]
    parts_message(eos_acl.parse_ipv4_lists(json.dumps(document)), match=f"{CONTROL}: list {CONTROL} rule 30: a rule has no "
                                        r"ruleFilter \(unplaceable_line")
    remark = rule(10, "remark with a filter")
    parts_message(eos_acl.parse_ipv4_lists(payload(acl("R", [remark]))), match="a remark carries a ruleFilter")


@pytest.mark.parametrize(("path", "reason"), [
    (("ruleFilter", "tcpFlags"), "has no int 'tcpFlags'"),
    (("ruleFilter", "source"), "source is not an object"),
    (("ruleFilter", "icmp", "code"), "has no int 'code'"),
    (("log",), "has no bool 'log'"),
])
def test_a_rule_filter_of_another_shape_refuses_the_read(path, reason):
    # SYNTHETIC: the capture with one key removed. The shape is certified by P-E9.
    document = capture()
    target = control_rule(document, 30)
    for key in path[:-1]:
        target = target[key]
    del target[path[-1]]
    with pytest.raises(PackError, match=reason):
        eos_acl.parse_ipv4_lists(json.dumps(document))


def test_a_name_outside_the_table_is_an_unreadable_part_that_names_its_capture():
    # SYNTHETIC: a port name eos-01 has not printed.
    raw = payload(acl("A", [rule(10, "permit tcp any any eq cvnoport", protocol=6,
                                 protoMask=255)]), acl("B", []))
    message = parts_message(eos_acl.parse_ipv4_lists(raw))
    assert "1 unreadable part: A: list A rule 10: (type str) is not in the EOS TCP port" in message
    assert "uncertified_name, closed by a P-E6t and P-E6n capture" in message


# Ordering and hostile inputs --------------------------------------------------------------

HOST_1 = {"ip": "192.0.2.1", "mask": HOST_MASK}
NET = {"ip": "192.0.2.0", "mask": 0xFFFFFF00}


def order_rules(first_seq=10, second_seq=20, swapped=False):
    deny = rule(first_seq, "deny ip host 192.0.2.1 any", source=HOST_1)
    permit = rule(second_seq, "permit ip 192.0.2.0/24 any", source=NET)
    return [permit, deny] if swapped else [deny, permit]


EXPRESSED = f.eos_entries({"name": "CONVERG_ACL_ORD", "aces": [
    {"sequence": 10, "grant": "deny", "protocol": "ip", "source": {"host": "192.0.2.1"},
     "destination": {"any": True}},
    {"sequence": 20, "grant": "permit", "protocol": "ip",
     "source": {"subnet_address": "192.0.2.0/24"}, "destination": {"any": True}},
]}, "ipv4")


def without_seq(entries):
    return [{key: value for key, value in item.items() if key != "seq"} for item in entries]


def observed(rules):
    return eos_acl.parse_ipv4_lists(payload(acl("CONVERG_ACL_ORD", rules)))[
        "CONVERG_ACL_ORD"]["entries"]


def test_the_ordered_pair_equals_its_task():
    assert json_shape(observed(order_rules())) == json_shape(EXPRESSED)


def test_a_reorder_is_visible_even_when_the_json_lists_it_in_task_order():
    # SYNTHETIC: N-E1, with the JSON array still in the old display order.
    reordered = observed([rule(30, "deny ip host 192.0.2.1 any", source=HOST_1),
                          rule(20, "permit ip 192.0.2.0/24 any", source=NET)])
    assert without_seq(reordered) == list(reversed(without_seq(EXPRESSED)))


def test_a_resequenced_list_keeps_content_and_changes_numbers():
    # SYNTHETIC: N-E2, `resequence 100 5`.
    result = observed(order_rules(100, 105))
    assert without_seq(result) == without_seq(EXPRESSED)
    assert result != EXPRESSED


def test_an_unexpressed_entry_before_an_expressed_one_is_kept_in_place():
    # SYNTHETIC: N-E7, `5 permit ip any any`.
    result = observed([rule(5, "permit ip any any"), *order_rules()])
    assert json_shape(result[0]) == json_shape(entry(5, action="permit", protocol=f.ANY, src=f.ANY, dst=f.ANY))
    assert json_shape(result[1:]) == json_shape(EXPRESSED)


def test_eos_merged_patching_shows_as_extra_keys_on_the_matched_entry():
    # SYNTHETIC: M3's prediction. The task names `log` at 20; the device keeps its own
    # fields too. The extra keys are on the observed entry, for the partial match to report.
    task = f.eos_entry({"sequence": 20, "grant": "permit", "protocol": "ip",
                        "source": {"subnet_address": "192.0.2.0/24"},
                        "destination": {"any": True}, "log": True}, "ipv4", False)
    device = observed([rule(20, "permit ip 192.0.2.0/24 any ttl eq 33 log", log=True,
                            source=NET, ttl={"value": 33, "oper": "eq"})])[0]
    assert {key: device[key] for key in task} == task
    assert set(device) - set(task) == {"ttl"}


def test_a_remark_is_not_cross_checked():
    # SYNTHETIC: a remark as P-E1 prints it, with the `action` it carries left out; the
    # real P-E1 remark (with `"action": "permit"`) is tested on the capture.
    remark = {"text": "remark converg fixture", "sequenceNumber": 10}
    result = eos_acl.parse_ipv4_lists(payload(acl("R", [remark])))
    assert json_shape(result["R"]["entries"]) == json_shape(({"seq": 10, "kind": "remark",
                                       "remark": f.remark_digest("converg fixture")},))


def test_the_anta_samples_lack_the_list_keys_eos_prints_and_are_refused():
    # ANTA's test data keeps only name, sequence, sequenceNumber and text. eos-01 prints
    # type, standard, readonly and dynamic on every list (P-E9).
    with pytest.raises(PackError, match=f"list {CONTROL} has no str 'type'"):
        eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_published_anta_success.json"))
    assert eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_published_anta_empty.json")) == {}


@pytest.mark.parametrize(("raw", "reason"), [
    ("", "did not return valid JSON"),
    ("[]", "no aclList array"),
    ('{"aclList": {}}', "no aclList array"),
    ('{"aclList": [], "aclList": []}', 'duplicate JSON key \\(type str\\)'),
    ('{"aclList": [1]}', "not an object"),
    ('{"aclList": [{"sequence": []}]}', "invalid name"),
    (payload({**acl("A", []), "sequence": None}), "has no list 'sequence'"),
    (payload(acl("A", [], type_="Ip6Acl")), "has type \\(type str\\), not 'Ip4Acl'"),
    (payload({**acl("A", []), "standard": "false"}), "has no bool 'standard'"),
    (payload({**acl("A", []), "readonly": 0}), "has no bool 'readonly'"),
    (payload(acl("A", [{"text": "permit ip any any"}])), "has no int 'sequenceNumber'"),
    (payload(acl("A", [{"sequenceNumber": True, "text": "x"}])), "has no int 'sequenceNumber'"),
    (payload(acl("A", [{"sequenceNumber": 10}])), "has no str 'text'"),
    (payload(acl("A", [rule(10, "permit ip any any"), rule(10, "deny ip any any")])),
     "duplicate sequence number 10"),
    (payload(acl("A", []), acl("A", [])), "duplicate list name A"),
    (payload(acl("A", [rule(10, "permit ip any any counters")])), r"unrecognised word \(type str\)"),
    (payload(acl("A", [rule(0, "permit ip any any")])), "sequence is outside"),
    (payload(acl("A B", [])), "invalid name"),
])
def test_hostile_json_refuses_the_read(raw, reason):
    if reason not in (r"unrecognised word \(type str\)", "sequence is outside"):
        with pytest.raises(PackError, match=reason):
            eos_acl.parse_ipv4_lists(raw)
    else:
        parts_message(eos_acl.parse_ipv4_lists(raw), match=reason)


# IPv6 -------------------------------------------------------------------------------------

def test_ipv6_standard_lists_follow_the_flag():
    # SYNTHETIC: `ipv6 access-list standard` rules, as EOS would print them, with the
    # ruleFilter of the real P-E6r `permit tcp 2001:db8::/64 any eq ssh` edited to match.
    real = json.loads(read("eos_acl_ipv6_veos_pe6r_cv_e8.json"))["aclList"][0]["sequence"][1]
    rules = []
    for seq, text, action, ip, length in ((10, "permit 2001:db8::/32", "permit",
                                           "2001:db8::", 32),
                                          (20, "deny any", "deny", "::", 0)):
        item = copy.deepcopy(real)
        item.update(sequenceNumber=seq, text=text, action=action)
        item["ruleFilter"].update(protocol=0, protoMask=0,
                                  dstPort={"oper": "any", "ports": [], "maxPorts": 10},
                                  source={"ip": ip, "mask": length})
        rules.append(item)
    result = eos_acl.parse_ipv6_lists(payload(acl("S6", rules, standard=True, type_="Ip6Acl")))
    assert result["S6"]["type"] is None
    assert json_shape(result["S6"]["entries"]) == json_shape((entry(10, action="permit", src="2001:db8::/32"),
                                       entry(20, action="deny", src=f.ANY)))
    parts_message(eos_acl.parse_ipv6_lists(payload(acl("A", [{"sequenceNumber": 10,
                                                   "text": "permit ip any any"}],
                                             type_="Ip6Acl"))), match=r"\(type str\) is not in the EOS IPv6")
    with pytest.raises(PackError, match=r"has type \(type str\), not 'Ip6Acl'"):
        eos_acl.parse_ipv6_lists(payload(acl("A", [])))


# Attachments: the summary read -------------------------------------------------------------

def test_the_p_e9_summary_parses_and_inverts_to_service_binding_points():
    parsed = eos_acl.parse_ipv4_summary(read("eos_acl_ipv4_summary_pe9.json"))

    assert list(parsed) == json_shape([ARBGP, "CV_PROBE", CONTROL])
    assert json_shape(parsed["CV_PROBE"]) == json_shape({
        "key": "CV_PROBE", "type": "standard", "system": False, "sequence_length": 1,
        "hardware_partial": False, "configured_in": (), "configured_out": (),
        "active_in": (), "active_out": (), "raw_warnings": ()})
    # A service point is keyed with its VRF; an unfilled slot is an absent field.
    assert json_shape(eos_acl.attachments(parsed)) == json_shape({
        "bgp vrf default": {"kind": "service", "name": "bgp", "vrf": "default",
                            "in_acl": ARBGP, "in_active": "active", "raw_warnings": ()},
        "control-plane vrf default": {"kind": "service", "name": "control-plane",
                                      "vrf": "default", "in_acl": CONTROL,
                                      "in_active": "active", "raw_warnings": ()},
    })


def _summary_with(**changes) -> dict:
    """SYNTHETIC: the P-E9 summary with CV_PROBE's binding arrays replaced."""
    document = summary_capture()
    probe = next(item for item in document["aclList"] if item["name"] == "CV_PROBE")
    probe.update(changes)
    return document


def point(name, vrf="default"):
    return {"name": name, "vrf": vrf}


def test_an_interface_binding_is_configured_and_active_or_inactive():
    # SYNTHETIC: the vEOS probe's question. CV_PROBE ingress on Ethernet1, active, and
    # egress on Ethernet4, configured but not active.
    document = _summary_with(configuredIngressIntfs=[point("Ethernet1")],
                             activeIngressIntfs=[point("Ethernet1")],
                             configuredEgressIntfs=[point("Ethernet4")])
    result = eos_acl.attachments(eos_acl.parse_ipv4_summary(json.dumps(document)))
    assert result["Ethernet1"] == {"kind": "interface", "name": "Ethernet1", "vrf": "default",
                                   "in_acl": "CV_PROBE", "in_active": "active",
                                   "raw_warnings": ()}
    assert result["Ethernet4"]["out_active"] == "inactive"
    # The summary cannot tell an empty slot from an undefined bound list: the in slot is
    # absent, never None.
    assert "in_acl" not in result["Ethernet4"] and "in_active" not in result["Ethernet4"]


def test_a_control_plane_list_bound_in_two_vrfs_reads_as_two_records():
    # SYNTHETIC: the service key includes the VRF.
    document = _summary_with(configuredIngressIntfs=[point("control-plane", "MGMT")],
                             activeIngressIntfs=[point("control-plane", "MGMT")])
    result = eos_acl.attachments(eos_acl.parse_ipv4_summary(json.dumps(document)))
    assert result["control-plane vrf default"]["in_acl"] == CONTROL
    assert result["control-plane vrf MGMT"]["in_acl"] == "CV_PROBE"


@pytest.mark.parametrize(("changes", "reason"), [
    ({"activeIngressIntfs": [point("Ethernet1")]},
     "active in on Ethernet1 in VRF default without a configured binding"),
    ({"configuredIngressIntfs": [point("control-plane")]}, "control-plane has two in lists"),
    ({"configuredIngressIntfs": [point("Ethernet1", "MGMT")],
      "configuredEgressIntfs": [point("Ethernet1")]},
     "Ethernet1 is bound in VRF MGMT and VRF default"),
])
def test_attachment_inconsistencies_refuse_the_read(changes, reason):
    document = _summary_with(**changes)
    with pytest.raises(PackError, match=reason):
        eos_acl.attachments(eos_acl.parse_ipv4_summary(json.dumps(document)))


@pytest.mark.parametrize(("changes", "reason"), [
    ({"configuredIngressIntfs": [point("Ethernet1"), point("Ethernet1")]}, "twice"),
    ({"configuredIngressIntfs": [{"name": "Ethernet1", "vrf": 1}]}, "invalid item"),
    ({"configuredIngressIntfs": [{"name": "Ethernet1", "vrf": ""}]}, "invalid item"),
    ({"configuredIngressIntfs": [{"name": "Ethernet1", "port": 1}]}, "invalid item"),
    ({"configuredIngressIntfs": [point("Ethernet 1")]}, "invalid item"),
    ({"configuredIngressIntfs": None}, "has no list 'configuredIngressIntfs'"),
    ({"sequenceLength": -1}, "negative sequenceLength"),
    ({"sequenceLength": "1"}, "has no int 'sequenceLength'"),
    ({"notFullySupportedByHardware": None}, "has no bool 'notFullySupportedByHardware'"),
    ({"dynamic": None}, "has no bool 'dynamic'"),
])
def test_hostile_summary_json_refuses_the_read(changes, reason):
    with pytest.raises(PackError, match=reason):
        eos_acl.parse_ipv4_summary(json.dumps(_summary_with(**changes)))


def test_the_summary_refuses_a_repeated_list():
    document = summary_capture()
    document["aclList"].append(document["aclList"][0])
    with pytest.raises(PackError, match="duplicate list name"):
        eos_acl.parse_ipv4_summary(json.dumps(document))


def test_every_parser_is_listed_by_read_id():
    assert eos_acl.PARSERS == {
        (f.LIST, "ipv4"): eos_acl.parse_ipv4_lists,
        (f.LIST, "ipv6"): eos_acl.parse_ipv6_lists,
        attachment.SUMMARY4: eos_acl.parse_ipv4_summary,
        attachment.SUMMARY6: eos_acl.parse_ipv6_summary,
    }
    assert set(eos_acl.CERTIFIED) == {*eos_acl.PARSERS, "platform.interfaces"}
