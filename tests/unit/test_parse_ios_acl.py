"""IOS-XE ACL draft parsers against published samples.

Every fixture here is a published sample (see CAPTURE-NOTES.md), never an ios-01
capture, so nothing in this file certifies a read. Session lines the samples carry (the
command echo, `exec prompt timestamp` lines, a trailing prompt) are removed in the test
by `session_output`, which names each line it removes. Inputs named SYNTHETIC are
derived in the test from a sample by the edit the test names.
"""
from pathlib import Path

import pytest
from acl_expectations import json_shape, parts_message
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_acl
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def session_output(name: str, leading: tuple[str, ...] = (), trailing: str | None = None) -> str:
    """The sample with the named session lines removed, and nothing else changed."""
    lines = read(name).split("\n")
    for expected in leading:
        while lines and not lines[0].strip():
            lines.pop(0)
        assert lines[0].strip() == expected, f"{name} does not start with {expected!r}"
        lines.pop(0)
    if trailing is not None:
        while lines and not lines[-1].strip():
            lines.pop()
        assert lines[-1].strip() == trailing
        lines.pop()
    return "\n".join(lines)


def entry(seq, **fields):
    return {"seq": seq, "kind": "entry", **fields}


EXTENDED = session_output("ios_acl_ipv4_published_genie_extended.txt", leading=(
    "Router#show ip access-lists ACL_TEST",
    "Load for five secs: 1%/0%; one minute: 2%; five minutes: 2%",
    "Time source is NTP, 18:12:32.965 EST Mon Oct 17 2016",
))


def test_the_extended_sample_parses_to_one_list_sorted_by_sequence():
    lists = ios_acl.parse_ipv4_lists(EXTENDED)

    assert list(lists) == json_shape(["ACL_TEST"])
    record = lists["ACL_TEST"]
    assert json_shape(record["type"]) == "extended" and json_shape(record["kind"]) == "ip"
    assert record["present"] is True and record["system"] is False
    assert json_shape(record["time_range_state"]) == json_shape({}) and record["resolved_entries"] is None
    assert [item["seq"] for item in record["entries"]] == list(range(10, 180, 10))
    assert json_shape(record["entries"][0]) == json_shape(entry(
        10, action="deny", protocol=6, src="10.69.188.0/24", dst="192.168.16.1/32",
        dst_ports=("eq", (80,))))
    assert json_shape(record["hits"]) == json_shape({})


def test_the_standard_sample_reads_display_forms_and_counters():
    record = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_published_genie_standard.txt"))["43"]

    assert json_shape(record["type"]) == "standard"
    assert json_shape(record["entries"]) == json_shape((
        entry(10, action="permit", src="10.1.0.2/32"),
        entry(20, action="permit", src="10.144.0.9/32"),
        entry(30, action="permit", src=("10.70.0.0", "0.0.10.255")),
        entry(40, action="permit", src="10.196.0.0/16"),
    ))
    assert json_shape(record["hits"]) == json_shape({10: 1168716, 40: 8353358})


def test_an_empty_list_is_present_with_no_entries():
    text = session_output("ios_acl_ipv4_published_genie_empty_list.txt",
                          leading=("show access-lists",), trailing="ntc-pod19-csrv#")
    lists = ios_acl.parse_ipv4_lists(text)

    assert json_shape(lists["meraki-fqdn-dns"]["entries"]) == json_shape(())
    assert lists["meraki-fqdn-dns"]["present"] is True
    assert json_shape(lists["1"]["entries"]) == json_shape((
        entry(10, action="deny", src="10.9.3.4/32", log=True),
        entry(20, action="permit", src=f.ANY),
    ))
    assert json_shape(lists["1"]["hits"]) == json_shape({10: 18, 20: 58})


def test_the_trailing_prompt_is_unplaceable_when_left_in():
    text = session_output("ios_acl_ipv4_published_genie_empty_list.txt",
                          leading=("show access-lists",))
    parts_message(ios_acl.parse_ipv4_lists(text), match="list meraki-fqdn-dns has an unplaceable line "
                                        r"\(unplaceable_line, .*'ntc-pod19-csrv#'")


def test_the_extended_ipv4_block_of_the_mixed_sample():
    # SYNTHETIC: the IPv4 lists of the mixed `show access-lists` sample, cut before the
    # first IPv6 header. `show ip access-lists` never prints the IPv6 and MAC lists.
    text = read("ios_acl_mixed_published_genie_show_access_lists.txt")
    lists = ios_acl.parse_ipv4_lists(text.split("IPv6 access list ipv6_acl")[0])

    assert list(lists) == json_shape(["acl_name", "ipv4_acl", "test1", "test22", "test33"])
    assert json_shape(lists["test1"]["entries"]) == json_shape((
        entry(10, action="permit", protocol=103, src=f.ANY, dst=f.ANY, dscp=0, option=222,
              log=True),
        entry(20, action="permit", protocol=1, src=("0.1.1.1", "255.0.0.0"), dst=f.ANY,
              icmp=(10, 66)),
    ))
    assert json_shape(lists["test22"]["entries"][1]) == json_shape(entry(
        20, action="permit", protocol=6, src="10.16.2.2/32", src_ports=("eq", (23, 80, 443)),
        dst=f.ANY, precedence=7, ttl=("eq", (255,))))
    assert json_shape(lists["acl_name"]["hits"]) == json_shape({10: 10031})


def test_an_ipv6_header_in_the_ipv4_read_is_refused():
    # A header of a kind the read does not print is structural: taken as a line of the
    # list above it, it would hide the list it opens.
    with pytest.raises(PackError, match="unrecognised list header 'IPv6 access list ipv6_acl'"):
        ios_acl.parse_ipv4_lists(read("ios_acl_mixed_published_genie_show_access_lists.txt"))


def test_the_role_based_sample_is_a_system_record_of_its_own_kind():
    lists = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_published_genie_role_based.txt"))

    assert list(lists) == json_shape(["role permit_icmp"])
    record = lists["role permit_icmp"]
    assert json_shape((record["kind"], record["system"], record["type"])) == json_shape(("role_based", True, None))
    assert json_shape(record["entries"]) == json_shape((entry(10, action="permit", protocol=1, icmp=(0, None)),))
    assert json_shape(record["hits"]) == json_shape({10: 19})


def test_role_based_rules_name_ports_by_side_and_never_collide_with_an_ip_list():
    # SYNTHETIC: role-based rules as the SGACL grammar writes them, beside an IP list of
    # the same name.
    lists = ios_acl.parse_ipv4_lists(
        "Role-based IP access list web\n    10 permit tcp dst eq www\n"
        "    20 permit udp src eq 53 dst range 1024 2047\n    30 deny ip\n"
        "Extended IP access list web\n    10 permit ip any any\n")
    assert json_shape(lists["role web"]["entries"]) == json_shape((
        entry(10, action="permit", protocol=6, dst_ports=("eq", (80,))),
        entry(20, action="permit", protocol=17, src_ports=("eq", (53,)),
              dst_ports=("range", (1024, 2047))),
        entry(30, action="deny", protocol=f.ANY),
    ))
    assert json_shape(lists["web"]["kind"]) == "ip" and lists["web"]["system"] is False


def test_the_published_fqdn_sample_fails_closed_for_its_name_and_names_every_part():
    # The Genie sample prints the FQDN block with `host dynamic` entries and an extended
    # list of the same name with no fqdn entry. The fold rule needs
    # fqdn entries in the extended list, so it fails closed for that name. P-I10r cannot
    # answer the direction: c8000v 17.06 refuses an fqdn entry without an object group.
    # preauth_v4 and the xACSACLx list now read: P-I6 certifies bootps and bootpc.
    text = session_output("ios_acl_ipv4_published_genie_fqdn_and_system.txt",
                          leading=("show ip access-lists",))
    message = parts_message(ios_acl.parse_ipv4_lists(text))
    assert "1 unreadable part: " in message
    assert ("FQDN_ACL_WEBAUTH_REDIRECT: FQDN list FQDN_ACL_WEBAUTH_REDIRECT shadows a list "
            "with no fqdn entry (unmodelled_kind, closed by an FQDN list capture on a "
            "platform that accepts FQDN entries") in message


def test_system_lists_are_marked_by_rule():
    # SYNTHETIC: the FQDN block and the two lists that use bootps and bootpc removed.
    text = session_output("ios_acl_ipv4_published_genie_fqdn_and_system.txt",
                          leading=("show ip access-lists",))
    lines = text.split("\n")
    start = lines.index("Extended IP access list FQDN_ACL_WEBAUTH_REDIRECT")
    kept = []
    skipping = False
    for line in lines[start:]:
        if not line.startswith(" "):
            skipping = line.endswith(("preauth_v4", "xACSACLx-IP-CWA_PRE_AUTH-69692867"))
        if not skipping:
            kept.append(line)
    lists = ios_acl.parse_ipv4_lists("\n".join(kept))
    # meraki-fqdn-dns is device-generated; rule (e) finds it once acl.config exists.
    assert json_shape({name: record["system"] for name, record in lists.items()}) == json_shape({
        "FQDN_ACL_WEBAUTH_REDIRECT": False, "IP-Adm-V4-Int-ACL-global": True,
        "implicit_deny": True, "implicit_permit": True, "meraki-fqdn-dns": False,
    })
    assert json_shape(lists["FQDN_ACL_WEBAUTH_REDIRECT"]["entries"]) == json_shape((
        entry(100000, action="deny", protocol=f.ANY, src=f.ANY, dst="100.8.12.107/32"),))


FOLD = """FQDN IP access list CV_FQDN
    10 permit ip any host 192.0.2.10
    20 permit ip any host 192.0.2.11
Extended IP access list CV_FQDN
    10 permit ip any fqdn cv.example
"""


def test_an_fqdn_block_folds_into_the_list_it_resolves():
    # SYNTHETIC: P-I10's list as the model describes it; the capture confirms the rendering.
    record = ios_acl.parse_ipv4_lists(FOLD)["CV_FQDN"]
    assert json_shape(record["entries"]) == json_shape((entry(10, action="permit", protocol=f.ANY, src=f.ANY,
                                       dst=("fqdn", "cv.example")),))
    assert json_shape(record["resolved_entries"]) == json_shape((
        entry(10, action="permit", protocol=f.ANY, src=f.ANY, dst="192.0.2.10/32"),
        entry(20, action="permit", protocol=f.ANY, src=f.ANY, dst="192.0.2.11/32"),
    ))


@pytest.mark.parametrize(("text", "reason"), [
    ("FQDN IP access list X\n    10 permit ip any host 192.0.2.10\n",
     "X: FQDN list X has no extended list of the same name"),
    ("FQDN IP access list X\nStandard IP access list X\n    10 permit any\n",
     "X: FQDN list X has no extended list of the same name"),
    ("FQDN IP access list X\nExtended IP access list X\n    10 permit ip any any\n",
     "X: FQDN list X shadows a list with no fqdn entry"),
    (FOLD.replace("host 192.0.2.11", "host 192.0.2.11 eq bootps"),
     r"CV_FQDN: FQDN list CV_FQDN line .*\(unplaceable_line"),
])
def test_the_fold_fails_closed_for_that_name(text, reason):
    parts_message(ios_acl.parse_ipv4_lists(text), match=reason)


def test_a_repeated_fqdn_block_is_structural():
    with pytest.raises(PackError, match="duplicate FQDN list name CV_FQDN"):
        ios_acl.parse_ipv4_lists(FOLD + "FQDN IP access list CV_FQDN\n")


def test_the_cisco_sample_reads_its_dynamic_entry_in_sequence_order():
    # The device displays sequence 10 between 3 and 5; the record is sorted by sequence.
    text = session_output("ios_acl_ipv4_published_cisco_resequenced.txt",
                          leading=("Device# show access-list 150",))
    record = ios_acl.parse_ipv4_lists(text)["150"]

    assert [item["seq"] for item in record["entries"]] == json_shape([1, 3, 5, 7, 9, 10, 11, 13, 15, 17,
                                                          19])
    assert json_shape(record["entries"][4]) == json_shape(entry(9, dynamic="test", action="permit", protocol=f.ANY,
                                         src=f.ANY, dst=f.ANY))
    assert json_shape(record["entries"][5]) == json_shape(entry(10, action="permit", protocol=6, src=f.ANY, dst=f.ANY,
                                         dst_ports=("eq", (22,)), log=True))


def test_a_dynamic_entry_with_a_timeout():
    # SYNTHETIC: P-I10's `dynamic CV_DYN timeout 5 permit ip any any`, in the display form
    # the documentation names. The capture confirms how 17.06 prints the timeout.
    record = ios_acl.parse_ipv4_lists(
        "Extended IP access list 101\n    20 Dynamic CV_DYN timeout 5 permit ip any any\n")["101"]
    assert json_shape(record["entries"]) == json_shape((entry(20, dynamic="CV_DYN", dynamic_timeout=5,
                                       action="permit", protocol=f.ANY, src=f.ANY, dst=f.ANY),))


def test_a_service_object_group_in_the_protocol_position():
    # SYNTHETIC: a service object group in the protocol position.
    record = ios_acl.parse_ipv4_lists(
        "Extended IP access list SVC\n    10 permit object-group WEB_SVC any host 192.0.2.1\n"
    )["SVC"]
    assert json_shape(record["entries"]) == json_shape((entry(10, action="permit", protocol=("object_group", "WEB_SVC"),
                                       src=f.ANY, dst="192.0.2.1/32"),))


def test_a_reflexive_list_is_read_to_its_header_and_its_sessions_are_a_part():
    # SYNTHETIC: the display form of Cisco's reflexive list documentation. The sessions
    # are not configuration; until ACL reads carry parts the part refuses the read.
    text = ("Extended IP access list inboundfilters\n    10 evaluate tcptraffic\n"
            "Reflexive IP access list tcptraffic\n"
            "     permit tcp host 172.19.99.67 eq telnet host 192.168.60.185 eq 11005 "
            "(5 matches) (time left 115)\n")
    parts_message(ios_acl.parse_ipv4_lists(text), match="1 unreadable part: reflexive tcptraffic: reflexive "
                                        "list tcptraffic holds 1 sessions .session_state")
    parts = []
    record = ios_acl._reflexive("tcptraffic", None, "Reflexive IP access list tcptraffic",
                                [line.strip() for line in text.splitlines()[3:]], parts)
    assert record == {"key": "reflexive tcptraffic", "kind": "reflexive", "present": True,
                      "type": None, "entry_count": 1, "system": True, "hits": {}}
    assert [(item["key"], item["fields"], item["reason"]) for item in parts] == [
        ("reflexive tcptraffic", frozenset({"entries"}), "session_state")]


def test_a_mac_list_is_a_record_of_its_own_kind():
    # The mixed `show access-lists` sample: MAC lists print only in that read; its IP and
    # IPv6 blocks bound the MAC block and are not read here.
    text = read("ios_acl_mixed_published_genie_show_access_lists.txt")
    lists = ios_acl.parse_mac_lists(text)

    assert list(lists) == json_shape(["mac mac_acl"])
    record = lists["mac mac_acl"]
    assert json_shape((record["kind"], record["system"], record["type"])) == json_shape(("mac", False, None))
    assert json_shape(record["entries"]) == json_shape((
        {"kind": "entry", "action": "permit", "src": f.ANY, "dst": f.ANY},
        {"kind": "entry", "action": "deny", "src": f.ANY, "dst": f.ANY, "ethertype": "msdos"},
        {"kind": "entry", "action": "deny", "src": f.ANY, "dst": f.ANY, "vlan_id": 10},
        {"kind": "entry", "action": "permit", "src": "0001.00ff.0235", "dst": "0003.00ff.0306",
         "lsap": (0x1, 0xD8FE)},
        {"kind": "entry", "action": "permit", "src": f.ANY, "dst": f.ANY, "ethertype": "aarp",
         "cos": 4, "vlan_id": 20},
    ))


@pytest.mark.parametrize(("text", "reason"), [
    ("Extended MAC access list M\n    permit any\n", r"mac M line 'permit any'"),
    ("Extended MAC access list M\n    10 permit any any\n    deny any any\n",
     "mixes numbered and unnumbered rules"),
    ("Extended MAC access list M\n    10 permit any any\n    10 deny any any\n",
     "duplicate sequence number 10"),
    ("Extended MAC access list M\nExtended MAC access list M\n", "duplicate list name mac M"),
])
def test_mac_list_hostile_inputs(text, reason):
    if reason.startswith(("mixes", "duplicate")):
        with pytest.raises(PackError, match=reason):
            ios_acl.parse_mac_lists(text)
    else:
        parts_message(ios_acl.parse_mac_lists(text), match=reason)


def test_the_mac_read_places_ip_blocks_by_header_and_never_reads_them():
    # `show access-lists` prints every IP list beside the MAC lists. Their entries belong
    # to the IP reads: a line the IP grammar cannot read is not the MAC read's to refuse,
    # and no IP record comes out of it. SYNTHETIC lines added to P-I10r.
    text = read("ios_acl_all_pi10r.txt")
    broken = ("Extended IP access list CV_ODD\n    10 permit udp any any eq cvnoport\n"
              "IPv6 access list CV_ODD6\n    permit ipv6 any any cvnoword sequence 10\n")
    assert ios_acl.parse_mac_lists(broken + text) == ios_acl.parse_mac_lists(text)
    assert set(ios_acl.parse_mac_lists(broken + text)) == {"mac CV_MAC"}
    parts_message(ios_acl.parse_ipv4_lists(broken.split("IPv6")[0]), match="cvnoport")
    parts_message(ios_acl.parse_ipv6_lists("IPv6" + broken.split("IPv6")[1]), match="cvnoword")
    # A header of an unknown kind still cannot be placed.
    with pytest.raises(PackError, match="unrecognised list header"):
        ios_acl.parse_mac_lists("Standard MAC access list M\n" + text)


def test_the_ios_read_ids_are_the_confirmed_ones():
    assert (f.IPV4_LIST, f.IPV6_LIST, f.MAC_LIST, f.CONFIG) == (
        "acl.ipv4_list", "acl.ipv6_list", "acl.mac_list", "acl.config")
    assert set(ios_acl.PARSERS) == {"acl.ipv4_list", "acl.ipv6_list", "acl.mac_list",
                                    "acl.config"}


def test_the_ipv4_read_refuses_a_mac_header():
    # SYNTHETIC: a MAC block appended to an IPv4 list. 17.06 prints MAC lists only under
    # `show access-lists` (P-I10r), so in `show ip access-lists` it is an unknown header.
    with pytest.raises(PackError, match="unrecognised list header 'Extended MAC access list M'"):
        ios_acl.parse_ipv4_lists("Extended IP access list A\nExtended MAC access list M \n"
                                 "    permit any any\n")


def test_an_ipv4_time_range_state_is_kept_beside_the_entry():
    # SYNTHETIC: P-I6's time-range line, as IOS prints it with its state and a counter.
    record = ios_acl.parse_ipv4_lists(
        "Extended IP access list CV_TR_ACL\n"
        "    10 permit ip any any time-range CV_TR (inactive) (5 matches)\n"
        "    20 deny ip any any\n")["CV_TR_ACL"]
    assert json_shape(record["entries"][0]) == json_shape(entry(10, action="permit", protocol=f.ANY, src=f.ANY,
                                         dst=f.ANY, time_range="CV_TR"))
    assert json_shape(record["time_range_state"]) == json_shape({10: "inactive"})
    assert json_shape(record["hits"]) == json_shape({10: 5})


def test_ipv6_sample_sequence_at_end_and_counters():
    text = session_output("ios_acl_ipv6_published_genie_outfilter.txt",
                          leading=("Router# show ipv6 access-list OutFilter_IPv6",))
    record = ios_acl.parse_ipv6_lists(text)["OutFilter_IPv6"]

    assert record["type"] is None
    assert [item["seq"] for item in record["entries"]] == json_shape([
        30, 40, 50, 60, 70, 74, 75, 80, 90, 100, 110, 120])
    assert json_shape(record["entries"][0]) == json_shape(entry(30, action="permit", protocol=58, src=f.ANY,
                                         dst=f.ANY, icmp=(130, None)))
    assert json_shape(record["entries"][2]) == json_shape(entry(50, action="deny", protocol=103, src=f.ANY, dst=f.ANY))
    assert json_shape(record["entries"][7]) == json_shape(entry(80, action="permit", protocol=f.ANY, src=f.ANY,
                                         dst="2001::/16", log_input=True))
    assert json_shape(record["hits"]) == json_shape({120: 3974749339})


def test_ipv6_per_user_lists_are_system_and_indentation_does_not_matter():
    text = session_output("ios_acl_ipv6_published_genie_per_user.txt",
                          leading=("Device> show ipv6 access-list",))
    lists = ios_acl.parse_ipv6_lists(text)

    assert lists["inbound"]["system"] is False
    assert lists["Virtual-Access2.1#427819008151"]["system"] is True
    assert json_shape(lists["inbound"]["hits"]) == json_shape({10: 8, 20: 15})
    assert json_shape(lists["Virtual-Access2.1#427819008151"]["entries"][0]) == json_shape(entry(
        1, action="permit", protocol=6, src="2001:db8:1::32/128", src_ports=("eq", (179,)),
        dst="2001:db8:2::32/128", dst_ports=("eq", (11000,))))


def test_ipv6_time_range_state_is_kept_out_of_the_entry():
    text = session_output("ios_acl_ipv6_published_genie_time_range.txt",
                          leading=("show ipv6 access-list time_based",))
    record = ios_acl.parse_ipv6_lists(text)["time_based"]

    assert json_shape(record["entries"][0]) == json_shape(entry(10, action="permit", protocol=6, src="2000::1/128",
                                         dst="2002::1/128", time_range="GO"))
    assert "time_range" not in record["entries"][1]
    assert json_shape(record["time_range_state"]) == json_shape({10: "active", 40: "active", 50: "active",
                                          80: "active"})


def test_the_ipv6_fqdn_sample_fails_closed_for_its_name():
    # No `IPv6 access list` of the same name, so the fold has nothing to fold into.
    parts_message(ios_acl.parse_ipv6_lists(read("ios_acl_ipv6_published_genie_fqdn.txt")), match="1 unreadable part: FQDN_v6ACL_WEBAUTH_REDIRECT: FQDN "
                                        "list FQDN_v6ACL_WEBAUTH_REDIRECT has no extended")


def test_the_ipv6_fqdn_entries_read_as_fqdn_matches():
    # SYNTHETIC: the sample's FQDN block with an IPv6 list of the same name that carries
    # the fqdn entry, so the fold succeeds.
    text = read("ios_acl_ipv6_published_genie_fqdn.txt")
    record = ios_acl.parse_ipv6_lists(
        text + "\nIPv6 access list FQDN_v6ACL_WEBAUTH_REDIRECT\n"
        "    deny ipv6 any fqdn *.atoz.msn.com sequence 4\n")["FQDN_v6ACL_WEBAUTH_REDIRECT"]
    assert json_shape(record["resolved_entries"][0]) == json_shape(entry(4, action="deny", protocol=f.ANY, src=f.ANY,
                                                  dst=("fqdn", "*.atoz.msn.com")))
    assert len(record["resolved_entries"]) == 17


def test_an_ipv6_address_with_a_wildcard_is_the_pair_form():
    # SYNTHETIC: the ipv6_acl block of the mixed sample. Its sequence 80 rule carries an
    # address and a non-contiguous wildcard on each side.
    text = read("ios_acl_mixed_published_genie_show_access_lists.txt")
    block = text.split("IPv6 access list ipv6_acl")[1].split("IPv6 access list preauth_v6")[0]
    record = ios_acl.parse_ipv6_lists("IPv6 access list ipv6_acl" + block)["ipv6_acl"]
    assert json_shape(record["entries"][2]) == json_shape(entry(
        80, action="permit", protocol=f.ANY, src=("0:0:9:9::3", "2001:db8:10:10::4"),
        dst=("0:0:1:1::1", "2001:db8:24:24::6"), log=True))


def test_a_contiguous_ipv6_wildcard_is_a_prefix():
    # SYNTHETIC: P-I10's `permit ipv6 2001:db8:0:1::1 ::ffff:ffff:ffff:ffff any`.
    record = ios_acl.parse_ipv6_lists(
        "IPv6 access list CV_V6W\n"
        "    permit ipv6 2001:db8:0:1::1 ::ffff:ffff:ffff:ffff any sequence 10\n"
        "    permit ipv6 2001:db8:0:1::/64 any sequence 20\n")["CV_V6W"]
    assert record["entries"][0]["src"] == record["entries"][1]["src"] == "2001:db8:0:1::/64"


def test_ipv6_role_based_lists_are_keyed_by_kind():
    lists = ios_acl.parse_ipv6_lists(
        "IPv6 Role-based access list v6role\n    permit icmp (19 matches) sequence 10\n")
    assert json_shape(lists["role v6role"]["entries"]) == json_shape((entry(10, action="permit", protocol=58),))
    assert json_shape(lists["role v6role"]["hits"]) == json_shape({10: 19})


def test_empty_output_has_no_lists():
    # Uncertified: whether IOS-XE prints nothing at all for zero lists is P-I8's question.
    assert ios_acl.parse_ipv4_lists("") == {}
    assert ios_acl.parse_ipv6_lists("\n") == {}


# SYNTHETIC hostile inputs ----------------------------------------------------------------

ORDERED = """Extended IP access list CONVERG_ACL_ORD
    10 deny ip host 192.0.2.1 any
    20 permit ip 192.0.2.0 0.0.0.255 any
"""
EXPRESSED = f.ios_entries({"name": "CONVERG_ACL_ORD", "acl_type": "extended", "aces": [
    {"sequence": 10, "grant": "deny", "protocol": "ip", "source": {"host": "192.0.2.1"},
     "destination": {"any": True}},
    {"sequence": 20, "grant": "permit", "protocol": "ip",
     "source": {"address": "192.0.2.0", "wildcard_bits": "0.0.0.255"},
     "destination": {"any": True}},
]}, "ipv4")


def without_seq(entries):
    return [{key: value for key, value in item.items() if key != "seq"} for item in entries]


def test_the_ordered_pair_equals_its_task():
    assert json_shape(ios_acl.parse_ipv4_lists(ORDERED)["CONVERG_ACL_ORD"]["entries"]) == json_shape(EXPRESSED)


def test_a_reorder_that_flips_first_match_is_visible():
    # SYNTHETIC: N-I1. `no 10`, then `30 deny ip host 192.0.2.1 any`.
    reordered = """Extended IP access list CONVERG_ACL_ORD
    20 permit ip 192.0.2.0 0.0.0.255 any
    30 deny ip host 192.0.2.1 any
"""
    observed = ios_acl.parse_ipv4_lists(reordered)["CONVERG_ACL_ORD"]["entries"]

    assert observed != EXPRESSED
    assert without_seq(observed) == list(reversed(without_seq(EXPRESSED)))


def test_display_order_cannot_hide_a_reorder():
    # SYNTHETIC: the same reordered list, printed with 30 first.
    shuffled = """Extended IP access list CONVERG_ACL_ORD
    30 deny ip host 192.0.2.1 any
    20 permit ip 192.0.2.0 0.0.0.255 any
"""
    observed = ios_acl.parse_ipv4_lists(shuffled)["CONVERG_ACL_ORD"]["entries"]
    assert [item["action"] for item in observed] == ["permit", "deny"]


def test_a_resequenced_list_keeps_content_order_and_changes_numbers():
    # SYNTHETIC: N-I2. `ip access-list resequence CONVERG_ACL_ORD 100 5`.
    resequenced = """Extended IP access list CONVERG_ACL_ORD
    100 deny ip host 192.0.2.1 any
    105 permit ip 192.0.2.0 0.0.0.255 any
"""
    observed = ios_acl.parse_ipv4_lists(resequenced)["CONVERG_ACL_ORD"]["entries"]

    assert without_seq(observed) == without_seq(EXPRESSED)
    assert [item["seq"] for item in observed] == [100, 105]
    assert observed != EXPRESSED


def test_an_unexpressed_entry_before_an_expressed_one_is_kept_in_place():
    # SYNTHETIC: N-I7. `5 permit ip any any` in front of the expressed pair.
    fronted = """Extended IP access list CONVERG_ACL_ORD
    5 permit ip any any
    10 deny ip host 192.0.2.1 any
    20 permit ip 192.0.2.0 0.0.0.255 any
"""
    observed = ios_acl.parse_ipv4_lists(fronted)["CONVERG_ACL_ORD"]["entries"]

    assert json_shape(observed[0]) == json_shape(entry(5, action="permit", protocol=f.ANY, src=f.ANY, dst=f.ANY))
    assert json_shape(observed[1:]) == json_shape(EXPRESSED)
    preceding = [item["seq"] for item in observed if item not in EXPRESSED
                 and item["seq"] < EXPRESSED[-1]["seq"]]
    assert json_shape(preceding) == json_shape([5])


@pytest.mark.parametrize(("text", "reason"), [
    ("Extended IP access list A\n    10 permit ip any any\n    10 deny ip any any\n",
     "duplicate sequence number 10"),
    ("Extended IP access list A\n    10 permit ip any any\nExtended IP access list A\n",
     "duplicate list name A"),
    ("Extended IP access list A\nStandard IP access list A\n", "duplicate list name A"),
    ("    10 permit ip any any\n", "text before the first list header"),
    ("Extended IP access list A\n    permit ip any any\n", "unplaceable line"),
    ("Extended IP access list A\n    10 permit ip any any bogus\n", "unrecognised word 'bogus'"),
    ("Extended IP access list A (dynamic)\n", "unknown annotation"),
    ("Extended IP access list A\n    0 permit ip any any\n", "sequence 0 is outside"),
    ("Reflexive IP access list R\n", "reflexive R: reflexive list R holds 0 sessions"),
    ("Reflexive IP access list R\n    10 permit ip any any\n",
     "reflexive R: reflexive list R has an unplaceable line"),
    ("Standard IP access list 1\n    10 permit ip any any\n", "'ip' is not an IPv4 address"),
    ("Extended IP access list A\nStandard MAC access list M\n",
     "unrecognised list header 'Standard MAC access list M'"),
    (("Extended IP access list A\n    10 Dynamic D permit ip any any\n"
      "Extended IP access list B\n    10 permit udp any any eq ssh\n"),
     "1 unreadable part: B: list B: 'ssh'"),
    ("Extended IP access list A B\n", "unknown annotation|unrecognised list header"),
    ("Extended IP access list A\n    10 permit ip any any time-range T (active) (inactive)\n",
     "two time-range states"),
])
def test_ipv4_hostile_inputs_refuse_the_read(text, reason):
    if reason.startswith(("duplicate", "unknown annotation", "unrecognised list header", "text before")):
        with pytest.raises(PackError, match=reason):
            ios_acl.parse_ipv4_lists(text)
    else:
        parts_message(ios_acl.parse_ipv4_lists(text), match=reason)


@pytest.mark.parametrize(("text", "reason"), [
    (("IPv6 access list A\n    permit ipv6 any any sequence 10\n"
      "    deny ipv6 any any sequence 10\n"), "duplicate sequence number 10"),
    ("IPv6 access list A\n    permit ipv6 any any\n", "unplaceable line"),
    ("IPv6 access list A\n    10 permit ipv6 any any\n", "unplaceable line"),
    ("IPv6 access list A\nIPv6 access list A\n", "duplicate list name A"),
    ("IPv6 access list A\n    permit ip any any sequence 10\n", "'ip' is not in the IOS IPv6"),
])
def test_ipv6_hostile_inputs_refuse_the_read(text, reason):
    if reason.startswith(("duplicate",)):
        with pytest.raises(PackError, match=reason):
            ios_acl.parse_ipv6_lists(text)
    else:
        parts_message(ios_acl.parse_ipv6_lists(text), match=reason)


def test_non_text_is_refused():
    with pytest.raises(PackError):
        ios_acl.parse_ipv4_lists(None)
    with pytest.raises(PackError):
        ios_acl.parse_ipv6_lists(b"IPv6 access list A")


# Attachments: the platform.interfaces block read ------------------------------------------

EXCERPT = read("ios_interfaces_running_config_excerpt.txt")


def test_the_ios_01_interface_blocks_carry_no_attachment():
    blocks = interface_blocks.parse_ios_blocks(EXCERPT)
    result = ios_acl.attachments_from_blocks(blocks)

    assert list(result["ipv4"]) == ["Loopback0", "Loopback1", "Loopback2", "Loopback9",
                                    "GigabitEthernet1", "GigabitEthernet2", "GigabitEthernet3",
                                    "GigabitEthernet4", "GigabitEthernet5"]
    assert all(slots == {"in_acl": None, "out_acl": None}
               for family in result.values() for slots in family.values())


def test_attachment_lines_in_the_ios_01_blocks():
    # SYNTHETIC: P-I9's two lines inserted under Loopback9 of the ios-01 capture.
    text = EXCERPT.replace(" ip ospf 1 area 1\n", " ip ospf 1 area 1\n"
                           " ip access-group CV_ACL_V4 in\n ipv6 traffic-filter CV_ACL_V6 out\n")
    result = ios_acl.attachments_from_blocks(interface_blocks.parse_ios_blocks(text))
    assert result["ipv4"]["Loopback9"] == {"in_acl": "CV_ACL_V4", "out_acl": None}
    assert result["ipv6"]["Loopback9"] == {"in_acl": None, "out_acl": "CV_ACL_V6"}
    assert result["ipv4"]["Loopback0"] == {"in_acl": None, "out_acl": None}


def test_the_cisco_ios_unit_sample_fills_both_families():
    blocks = interface_blocks.parse_ios_blocks(read("ios_acl_attach_published_cisco_ios_unit.txt"))
    assert ios_acl.attachments_from_blocks(blocks) == {
        "ipv4": {"GigabitEthernet0/1": {"in_acl": "110", "out_acl": "123"},
                 "GigabitEthernet0/2": {"in_acl": "110", "out_acl": "123"}},
        "ipv6": {"GigabitEthernet0/1": {"in_acl": "temp_v6", "out_acl": "test_v6"},
                 "GigabitEthernet0/2": {"in_acl": None, "out_acl": None}},
    }


def test_a_sub_mode_access_group_is_not_an_interface_attachment():
    # SYNTHETIC: an access-group two levels deep, inside a sub-mode of the interface.
    text = ("interface GigabitEthernet2\n service instance 10 ethernet\n"
            "  ip access-group SUB in\n ip access-group TOP in\n!\n")
    result = ios_acl.attachments_from_blocks(interface_blocks.parse_ios_blocks(text))
    assert result["ipv4"]["GigabitEthernet2"] == {"in_acl": "TOP", "out_acl": None}


@pytest.mark.parametrize(("text", "reason"), [
    ("interface Gi2\n ip access-group A in\n ip access-group B in\n", "duplicate projected field"),
    ("interface Gi2\n ip access-group A\n", "unreadable attachment line"),
    ("interface Gi2\n ip access-group common C A in\n", "unreadable attachment line"),
    ("interface Gi2\n ipv6 traffic-filter A sideways\n", "unreadable attachment line"),
])
def test_attachment_hostile_inputs_refuse_the_read(text, reason):
    parsed = interface_blocks.parse_ios_blocks(text)
    assert parsed.unreadable
    assert reason in parsed.unreadable[0].text
    assert parsed.unreadable[0].fields <= interface_blocks.FIELDS


def test_every_parser_is_listed_by_read_id():
    assert ios_acl.PARSERS == {
        f.IPV4_LIST: ios_acl.parse_ipv4_lists,
        f.IPV6_LIST: ios_acl.parse_ipv6_lists,
        f.MAC_LIST: ios_acl.parse_mac_lists,
        f.CONFIG: ios_acl.parse_config,
    }
    assert set(ios_acl.CERTIFIED) == {*ios_acl.PARSERS, "platform.interfaces"}
