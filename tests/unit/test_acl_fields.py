"""The ACL canonical entry: one grammar for device text and for task arguments.

Inputs named SYNTHETIC are written in the test. They are never device output.
"""
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import AdapterFieldError
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f

FIXTURES = Path(__file__).parent / "fixtures"
COLLECTIONS = Path.home() / ".ansible" / "collections" / "ansible_collections"


def ios(ace, afi="ipv4", list_type="extended"):
    return f.ios_entry(ace, afi, list_type)


def eos(ace, afi="ipv4", standard=False):
    return f.eos_entry(ace, afi, standard)


def rule(text, dialect=f.IOS, afi="ipv4", standard=False, role_based=False):
    return f.parse_rule(text, dialect, afi, standard=standard, role_based=role_based)


# Addresses -------------------------------------------------------------------------------

@pytest.mark.parametrize("value", [
    f.host("ipv4", "192.0.2.5"),
    f.wildcard("192.0.2.5", "0.0.0.0"),
    f.prefix("ipv4", "192.0.2.5/32"),
])
def test_host_slash_32_and_zero_wildcard_are_one_value(value):
    assert value == "192.0.2.5/32"


def test_a_contiguous_wildcard_is_a_prefix_with_host_bits_cleared():
    assert f.wildcard("192.0.2.5", "0.0.0.255") == "192.0.2.0/24"
    assert f.wildcard("192.0.2.0", "0.0.0.255") == f.prefix("ipv4", "192.0.2.77/24")


def test_a_non_contiguous_wildcard_stays_a_masked_pair():
    assert f.wildcard("10.70.10.0", "0.0.10.255") == ("10.70.0.0", "0.0.10.255")
    assert f.wildcard("0.1.1.1", "255.0.0.0") == ("0.1.1.1", "255.0.0.0")


def test_the_whole_space_is_any_in_every_spelling():
    assert f.wildcard("0.0.0.0", "255.255.255.255") == f.ANY
    assert f.prefix("ipv4", "0.0.0.0/0") == f.ANY
    assert f.prefix("ipv6", "::/0") == f.ANY


def test_ipv6_prefixes_are_lower_case_and_compressed():
    assert f.prefix("ipv6", "2001:DB8:B30A:DC63::/64") == "2001:db8:b30a:dc63::/64"
    assert f.host("ipv6", "2001:DB8:1::32") == "2001:db8:1::32/128"


@pytest.mark.parametrize("call", [
    lambda: f.host("ipv4", "192.0.2.256"),
    lambda: f.host("ipv4", "2001:db8::1"),
    lambda: f.prefix("ipv4", "192.0.2.0"),
    lambda: f.prefix("ipv4", "192.0.2.0/33"),
    lambda: f.wildcard("192.0.2.0", "0.0.0.x"),
])
def test_malformed_addresses_are_refused(call):
    with pytest.raises(f.EntryError):
        call()


# Name tables -----------------------------------------------------------------------------

def _tables():
    tables = [value for value in vars(f).values() if isinstance(value, f.NameTable)]
    return tables + [*f.IOS_PROTOCOLS.values(), *f.EOS_PROTOCOLS.values()]


def test_every_name_table_names_its_source_and_what_certifies_it():
    tables = _tables()
    assert len(tables) >= 16
    for table in tables:
        assert table.certified_by and table.source
        for capture in table.certified_entries.values():
            assert capture.startswith(("P-E6n", "P-E9", "P-E8", "P-I6", "BASE", f.PORT_HELP,
                                       f.IGMP_CAPTURE, "numeric ICMP"))
        for closes in table.open_entries.values():
            assert closes.startswith(("a capture on ios-01", "a numeric TCP"))


def test_the_eos_tables_are_the_devices_own_and_fully_certified():
    # Every name in the EOS tables is certified by P-E6n.
    eos = [f.EOS_TCP_PORTS, f.EOS_UDP_PORTS, f.EOS_ICMP4, f.EOS_ICMP6,
           *f.EOS_PROTOCOLS.values()]
    assert all(table.certified for table in eos)
    fully = {table.name for table in _tables() if table.certified}
    assert fully == {table.name for table in eos} | {f.IOS_UDP_PORTS.name, f.IOS_IGMP.name, f.IOS_ICMP4.name}
    assert f.EOS_UDP_PORTS.certification("bfd") == f"{f.PE6N}; {f.PE9}"
    assert f.EOS_TCP_PORTS.certification("ftp") == f.PE6N
    assert f.EOS_PROTOCOLS["ipv4"].certification("ip") == f.PE9
    with pytest.raises(f.UncertifiedName) as raised:
        f.EOS_TCP_PORTS.certification("cvnoport")
    assert raised.value.closes == f.EOS_TCP_PORTS.certified_by


def test_the_ios_tables_certify_what_the_device_printed_and_name_what_stays_open():
    # The port help prints every TCP and UDP name with its number; P-I6 printed some of
    # them in a list read too. TCP 514 has two names, so which one `eq 514` prints is open.
    assert set(f.IOS_TCP_PORTS.certified_entries) == set(f.IOS_TCP_PORTS.entries) - {"syslog"}
    assert set(f.IOS_TCP_PORTS.open_entries) == {"syslog"}
    assert "514" in f.IOS_TCP_PORTS.open_entries["syslog"]
    assert f.IOS_UDP_PORTS.certified
    assert f.IOS_TCP_PORTS.certification("ftp").startswith(f.PORT_HELP)
    assert f.IOS_TCP_PORTS.certification("www").endswith(f"{f.PI6}: eq 80 prints www")
    assert f.IOS_UDP_PORTS.certification("domain").endswith(f"{f.PI6}: eq 53 prints domain")
    assert "ac3-ios_0.txt" in f.IOS_TCP_PORTS.certification("cmd")
    # Each IGMP word was entered and printed as its number.
    assert f.IOS_IGMP.certified
    assert f.IOS_IGMP.certification("dvmrp") == f"{f.IGMP_CAPTURE}: dvmrp prints as 3"
    # The ICMP help lists names only: every number stays open until it is entered by number.
    assert f.IOS_ICMP4.certified
    assert not f.IOS_ICMP4.open_entries
    for table in (f.IOS_ICMP6, *f.IOS_PROTOCOLS.values()):
        assert not table.certified_entries


def test_the_onep_names_are_the_device_numbers():
    # The help prints `Onep Cleartext (15001)` and `Onep TLS (15002)`; 5001 and 5002 have no
    # name on 17.06.05 and print as numbers.
    assert f.IOS_TCP_PORTS.value("onep-plain") == 15001
    assert f.IOS_TCP_PORTS.value("onep-tls") == 15002
    assert 5001 not in f.IOS_TCP_PORTS.entries.values()
    assert rule("permit tcp any any eq onep-plain") == rule("permit tcp any any eq 15001")
    assert "onep-plain" not in f.IOS_UDP_PORTS.entries


def test_an_open_name_must_be_in_its_table_and_not_certified():
    with pytest.raises(ValueError, match="open names outside the table"):
        f._table("T", {"a": 1}, "source", "capture", open_entries={"b": "a capture"})
    with pytest.raises(ValueError, match="both certified and open"):
        f._table("T", {"a": 1}, "source", "capture", {"a": "P-X"}, {"a": "a capture"})


def test_a_certified_name_must_be_in_its_table():
    with pytest.raises(ValueError, match="certified names outside the table"):
        f._table("T", {"a": 1}, "source", "capture", {"b": "P-X"})


def test_the_ios_port_tables_are_the_device_tables():
    # The oracle is the device help (test_ios_acl_tables.py regenerates it from the
    # capture), never the installed cisco.ios: 11.4.2 maps onep-plain and onep-tls to 5001
    # and 5002, 11.6.0 to 15001 and 15002, and the device prints 15001 and 15002.
    for table, name in ((f.IOS_TCP_PORTS, "ios_acl_names_tcp.tsv"),
                        (f.IOS_UDP_PORTS, "ios_acl_names_udp.tsv")):
        rows = [line.split("\t") for line in (FIXTURES / name).read_text().splitlines()
                if not line.startswith("#")]
        assert dict(table.entries) == {row[0]: int(row[1]) for row in rows}
    assert len(f.IOS_TCP_PORTS.entries) == 36 and len(f.IOS_UDP_PORTS.entries) == 28
    assert "msrpc" not in f.IOS_UDP_PORTS.entries
    with pytest.raises(f.UncertifiedName) as raised:
        rule("permit udp any any eq www")
    assert raised.value.closes == f.IOS_UDP_PORTS.certified_by


def test_every_installed_module_port_name_is_a_device_name():
    # Holds for every cisco.ios in tests/requirements: the module's port names are the
    # device's TCP names. Its numbers are not compared: they changed between releases.
    import ast

    source = (COLLECTIONS / "cisco/ios/plugins/module_utils/network/ios/config/acls/acls.py")
    if not source.exists():
        pytest.skip("cisco.ios is not installed")
    tree = ast.parse(source.read_text(encoding="utf-8"))
    function = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                    and node.name == "port_protocl_no_to_protocol")
    mapping = next(node.value for node in ast.walk(function) if isinstance(node, ast.Assign))
    module = ast.literal_eval(mapping)
    assert set(module.values()) <= set(f.IOS_TCP_PORTS.entries)
    assert set(f.IOS_TCP_PORTS.entries) - set(module.values()) == {"syslog"}


def test_the_icmp_tables_cover_every_argspec_flag():
    ios_flags = _argspec("cisco/ios", "ios")["protocol_options"]["options"]["icmp"]["options"]
    eos_options = _argspec("arista/eos", "eos")["protocol_options"]["options"]
    for flag in ios_flags:
        assert flag.replace("_", "-") in f.IOS_ICMP4.entries
    missing = {flag for flag in eos_options["icmp"]["options"]
               if not flag.startswith("message_")
               and flag.replace("_", "-") not in f.EOS_ICMP4.entries}
    # vEOS names type 32 `mobile-host-redirect` (P-E6t); the argspec's `mobile_redirect`
    # is documented as the same message, and the intake maps it to that word.
    assert missing == {"mobile_redirect"} == {
        word.replace("-", "_") for word in f.EOS_ICMP4_ARGSPEC_WORDS}
    assert f.EOS_ICMP4.value(f.EOS_ICMP4_ARGSPEC_WORDS["mobile-redirect"]) == (32, None)
    for flag in eos_options["icmpv6"]["options"]:
        assert flag.replace("_", "-") in f.EOS_ICMP6.entries
    ios_igmp = _argspec("cisco/ios", "ios")["protocol_options"]["options"]["igmp"]["options"]
    # Every argspec IGMP word is either in the device table or refused by the device.
    words = {flag.replace("_", "-") for flag in ios_igmp}
    assert words - set(f.IOS_IGMP.entries) == set(f.IOS_IGMP_REFUSED)
    assert set(f.IOS_IGMP.entries) <= words


def _argspec(collection, vendor):
    """The installed argspec, read as a literal so no vendor import is needed."""
    import ast

    source = (COLLECTIONS / collection / "plugins/module_utils/network" / vendor
              / "argspec/acls/acls.py")
    if not source.exists():
        pytest.skip(f"{collection} is not installed")
    tree = ast.parse(source.read_text(encoding="utf-8"))
    spec = next(node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", None) == "argument_spec")
    spec = ast.literal_eval(spec)
    return spec["config"]["options"]["acls"]["options"]["aces"]["options"]


def test_a_name_outside_the_table_is_refused_never_guessed():
    with pytest.raises(f.EntryError, match="is not in the IOS UDP port name table"):
        rule("permit udp any eq ssh any")
    with pytest.raises(AdapterFieldError, match="destination.port_protocol.eq"):
        ios({"grant": "permit", "protocol": "udp", "source": {"any": True},
             "destination": {"any": True, "port_protocol": {"eq": "ssh"}}})


def test_udp_135_has_no_ios_name():
    with pytest.raises(f.EntryError):
        rule("permit udp any any eq msrpc")
    assert rule("permit tcp any any eq msrpc")["dst_ports"] == ("eq", (135,))


# Device text and task arguments meet in one structure ------------------------------------

def test_an_ios_task_and_the_ios_text_it_expresses_are_equal():
    task = ios({"sequence": 10, "grant": "permit", "protocol": "tcp",
                "source": {"host": "192.0.2.1"},
                "destination": {"any": True, "port_protocol": {"eq": "www"}}})
    device = {"seq": 10, **rule("permit tcp host 192.0.2.1 any eq 80")}
    assert task == device


def test_port_names_and_numbers_compare_by_number():
    assert rule("permit tcp any any eq www") == rule("permit tcp any any eq 80")
    assert rule("permit tcp any any eq bgp") == rule("permit tcp any any eq 179")
    assert rule("permit tcp any any eq 443 80", f.EOS) == rule("permit tcp any any eq www 443",
                                                               f.EOS)


def test_eos_ssh_bfd_and_https_resolve_through_the_eos_table():
    assert rule("permit tcp any any eq ssh", f.EOS)["dst_ports"] == ("eq", (22,))
    assert rule("permit udp any any eq bfd", f.EOS)["dst_ports"] == ("eq", (3784,))
    assert rule("permit tcp any any eq https", f.EOS)["dst_ports"] == ("eq", (443,))
    with pytest.raises(f.EntryError):
        rule("permit tcp any any eq ssh")  # not in the IOS seed


def test_an_eos_task_as_fields_and_as_a_line_are_equal():
    fields = eos({"sequence": 20, "grant": "permit", "protocol": "tcp",
                  "source": {"subnet_address": "192.0.2.0/24"},
                  "destination": {"any": True, "port_protocol": {"eq": "https"}}, "log": True})
    line = eos({"sequence": 20, "line": "permit tcp 192.0.2.0/24 any eq https log"})
    alias = eos({"sequence": 20, "ace": "permit tcp 192.0.2.0 0.0.0.255 any eq 443 log"})
    assert fields == line == alias


def test_eos_merged_numbers_render_through_the_controller_but_compare_by_number():
    # eos_acls sends `socket.getservbyport(22)`; the canonical value is the number.
    assert eos({"grant": "permit", "protocol": "tcp", "source": {"any": True},
                "destination": {"any": True, "port_protocol": {"eq": "22"}}})["dst_ports"] == (
        "eq", (22,))


def test_ios_standard_entries_use_only_the_source():
    assert ios({"sequence": 20, "grant": "deny", "source": {"address": "192.0.2.99"},
                "log": {"set": True}}, list_type="standard") == {
        "seq": 20, "kind": "entry", "action": "deny", "src": "192.0.2.99/32", "log": True}
    assert rule("deny   192.0.2.99 log", standard=True) == {
        "kind": "entry", "action": "deny", "src": "192.0.2.99/32", "log": True}
    assert rule("permit 10.4.4.0, wildcard bits 0.0.0.255", standard=True)["src"] == (
        "10.4.4.0/24")


def test_ios_standard_lists_refuse_extended_arguments():
    with pytest.raises(AdapterFieldError, match=r"aces\[\]\.protocol"):
        ios({"grant": "permit", "protocol": "ip", "source": {"any": True}},
            list_type="standard")


def test_ios_remarks_are_the_tasks_list_as_written_even_when_repeated():
    entry = ios({"sequence": 10, "grant": "permit", "protocol": "ip", "source": {"any": True},
                 "destination": {"any": True}, "remarks": ["same", "same"]})
    assert entry["remarks"] == (f.remark_digest("same"), f.remark_digest("same"))
    assert ios({"remarks": ["tail"]}) == {"kind": "remark", "remarks": (f.remark_digest("tail"),)}


def test_eos_remarks_are_numbered_entries():
    assert eos({"sequence": 45, "remark": "Run by ansible"}) == {
        "seq": 45, "kind": "remark", "remark": f.remark_digest("Run by ansible")}
    assert rule("remark Run by ansible", f.EOS) == {"kind": "remark", "remark": f.remark_digest("Run by ansible")}


def test_eos_remark_space_runs_collapse_on_both_sides():
    # P-E6r: `remark  two  spaces` is stored as `remark two spaces`.
    assert eos({"sequence": 40, "remark": "two  spaces"}) == {
        "seq": 40, "kind": "remark", "remark": f.remark_digest("two spaces")}
    assert rule("remark two spaces", f.EOS) == rule("remark  two  spaces ", f.EOS)


def test_ios_protocol_options_name_the_protocol_and_its_detail():
    entry = ios({"grant": "permit", "protocol_options": {"tcp": {"syn": True, "ack": True,
                                                                 "established": True}},
                 "source": {"any": True}, "destination": {"any": True}})
    assert entry["protocol"] == 6
    assert entry["tcp_flags"] == frozenset({"syn", "ack"})
    assert entry["established"] is True
    echo = ios({"grant": "permit", "protocol_options": {"icmp": {"echo_reply": True}},
                "source": {"any": True}, "destination": {"any": True}})
    assert echo["icmp"] == (0, None) == rule("permit icmp any any echo-reply")["icmp"]
    number = ios({"grant": "deny", "protocol_options": {"protocol_number": 103},
                  "source": {"any": True}, "destination": {"any": True}})
    assert number["protocol"] == 103 == rule("deny pim any any")["protocol"]


def test_ios_ipv6_icmp_names_use_the_ipv6_table():
    entry = ios({"grant": "permit", "protocol_options": {"icmp": {"packet_too_big": True}},
                 "source": {"any": True}, "destination": {"any": True}}, afi="ipv6",
                list_type=None)
    assert entry["protocol"] == 58
    assert entry["icmp"] == (2, None)
    with pytest.raises(AdapterFieldError):
        ios({"grant": "permit", "protocol_options": {"icmp": {"echo": True}},
             "source": {"any": True}, "destination": {"any": True}}, afi="ipv6", list_type=None)


def test_protocol_and_protocol_options_must_agree():
    with pytest.raises(AdapterFieldError) as raised:
        ios({"grant": "permit", "protocol": "udp", "protocol_options": {"tcp": {"syn": True}},
             "source": {"any": True}, "destination": {"any": True}})
    assert raised.value.field == "config[].acls[].aces[].protocol"


def test_eos_protocol_4_means_ip_in_ip_not_any():
    # eos_acls renders protocol "4" as `ip` (any protocol). Intent keeps protocol 4, so a
    # device that shows `ip` is a mismatch, not a match.
    task = eos({"grant": "permit", "protocol": "4", "source": {"any": True},
                "destination": {"any": True}})
    assert task["protocol"] == 4
    assert task != rule("permit ip any any", f.EOS)


def test_eos_icmp_type_and_code_numbers():
    entry = eos({"grant": "permit", "protocol": "icmp", "source": {"any": True},
                 "destination": {"any": True},
                 "protocol_options": {"icmp": {"message_type": 3, "message_code": 4}}})
    assert entry["icmp"] == (3, 4) == f.EOS_ICMP4.value("packet-too-big")
    with pytest.raises(AdapterFieldError):
        eos({"grant": "permit", "protocol": "icmp", "source": {"any": True},
             "destination": {"any": True},
             "protocol_options": {"icmp": {"message_type": 3, "message_num": 4}}})


def test_eos_mobile_redirect_is_icmp_type_32():
    # The eos_acls argspec documents `mobile_redirect` as "Mobile host redirect"; vEOS
    # names type 32 `mobile-host-redirect` (P-E6t). The intake maps the one to the other.
    task = eos({"grant": "permit", "protocol": "icmp", "source": {"any": True},
                "destination": {"any": True},
                "protocol_options": {"icmp": {"mobile_redirect": True}}})
    assert task["icmp"] == (32, None)
    assert task == rule("permit icmp any any mobile-host-redirect", f.EOS)
    assert task == rule("permit icmp any any 32", f.EOS)
    # The device never prints the argspec word, and the IPv6 table has no such flag.
    with pytest.raises(f.EntryError):
        rule("permit icmp any any mobile-redirect", f.EOS)
    with pytest.raises(AdapterFieldError):
        eos({"grant": "permit", "protocol": "icmpv6", "source": {"any": True},
             "destination": {"any": True},
             "protocol_options": {"icmpv6": {"mobile_redirect": True}}}, afi="ipv6")


def test_eos_vlan_and_hop_limit():
    entry = eos({"grant": "permit", "vlan": "55 0xE2", "protocol": "icmpv6",
                 "source": {"any": True}, "destination": {"any": True},
                 "hop_limit": {"eq": "255"}, "log": True}, afi="ipv6")
    assert entry["vlan"] == (False, 55, 0xE2)
    assert entry["hop_limit"] == ("eq", (255,))
    assert entry == rule("permit vlan 55 0xe2 icmpv6 any any hop-limit eq 255 log", f.EOS,
                         afi="ipv6")


def test_ios_list_type_follows_the_module_documentation():
    assert f.ios_list_type({"name": "88"}, "ipv4") == "standard"
    assert f.ios_list_type({"name": "150"}, "ipv4") == "extended"
    assert f.ios_list_type({"name": "X", "acl_type": "standard"}, "ipv4") == "standard"
    assert f.ios_list_type({"name": "X"}, "ipv6") is None
    # P-I8 prints 1300 as standard and 2000 as extended.
    assert f.ios_list_type({"name": "1300"}, "ipv4") == "standard"
    assert f.ios_list_type({"name": "1999"}, "ipv4") == "standard"
    assert f.ios_list_type({"name": "2000"}, "ipv4") == "extended"
    assert f.ios_list_type({"name": "2699"}, "ipv4") == "extended"
    for name in ("CONVERG_ACL_V4", "200", "1299", "2700"):
        with pytest.raises(AdapterFieldError, match="acl_type"):
            f.ios_list_type({"name": name}, "ipv4")


def test_ios_entries_keep_task_order():
    entries = f.ios_entries({"name": "CONVERG_ACL_ORD", "acl_type": "extended", "aces": [
        {"grant": "permit", "protocol": "ip", "source": {"address": "192.0.2.0",
                                                         "wildcard_bits": "0.0.0.255"},
         "destination": {"any": True}},
        {"grant": "deny", "protocol": "ip", "source": {"host": "192.0.2.1"},
         "destination": {"any": True}},
    ]}, "ipv4")
    assert [entry["action"] for entry in entries] == ["permit", "deny"]


def test_ansible_null_suboptions_are_unset():
    entry = ios({"sequence": 10, "grant": "permit", "protocol": "ip", "dscp": None,
                 "log": {"set": None, "user_cookie": None}, "option": None,
                 "source": {"any": True, "host": None, "address": None,
                            "wildcard_bits": None, "object_group": None,
                            "port_protocol": None},
                 "destination": {"any": True}})
    assert entry == {"seq": 10, "kind": "entry", "action": "permit", "protocol": f.ANY,
                     "src": f.ANY, "dst": f.ANY}


@pytest.mark.parametrize(("ace", "field"), [
    ({"grant": "allow", "protocol": "ip", "source": {"any": True},
      "destination": {"any": True}}, "grant"),
    ({"grant": "permit", "protocol": "ip", "source": {"any": True, "host": "192.0.2.1"},
      "destination": {"any": True}}, "source"),
    ({"grant": "permit", "protocol": "ip", "source": {"address": "192.0.2.0"},
      "destination": {"any": True}}, "source.wildcard_bits"),
    ({"grant": "permit", "protocol": "ip", "source": {"any": True},
      "destination": {"any": True, "port_protocol": {"eq": "80"}}},
     "destination.port_protocol"),
    ({"grant": "permit", "protocol": "ip", "source": {"any": True},
      "destination": {"any": True}, "unknown": 1}, "unknown"),
    ({"grant": "permit", "protocol": "ip", "source": {"any": True},
      "destination": {"any": True}, "option": {"lsr": True, "ssr": True}}, "option"),
    ({"grant": "permit", "protocol": "ip", "source": {"any": True},
      "destination": {"any": True}, "sequence": 0}, "sequence"),
])
def test_ios_arguments_that_cannot_be_verified_are_named(ace, field):
    with pytest.raises(AdapterFieldError) as raised:
        ios(ace)
    assert raised.value.field == f"config[].acls[].aces[].{field}"


@pytest.mark.parametrize(("ace", "field"), [
    ({"sequence": 10, "remark": "x", "grant": "permit"}, "remark"),
    ({"line": "permit tcp any any eq cvnoport"}, "line"),
    ({"line": "permit ip any any", "grant": "permit"}, "line"),
    ({"grant": "permit", "protocol": "ip", "source": {"address": "192.0.2.0"},
      "destination": {"any": True}}, "source.wildcard_bits"),
    ({"grant": "permit", "protocol": "ip", "source": {"any": True},
      "destination": {"any": True}, "hop_limit": {"eq": "1"}}, "hop_limit"),
])
def test_eos_arguments_that_cannot_be_verified_are_named(ace, field):
    with pytest.raises(AdapterFieldError) as raised:
        eos(ace)
    assert raised.value.field == f"config[].acls[].aces[].{field}"


# The grammar fails closed ----------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "permit tcp any any eq 80 bogus",
    "permit tcp any any log log",
    "permit udp any any established",
    "permit ip 192.0.2.0/24 any",          # IOS prints IPv4 masks as wildcards
    "allow ip any any",
    "permit ip any",
    "permit tcp any any range 90 80",
    "Dynamic test permit",
    "Dynamic test timeout 0 permit ip any any",
    "Dynamic test timeout permit ip any any",
    "permit object-group WEB any any eq 80",
    "permit object-group WEB any any established",
    "permit ipv6 2001:db8::1 any",
    "permit ipv6 2001:db8::1 192.0.2.1 any",
    "permit ip any host dynamic",
    "permit tcp any any time-range GO (active)",
    "remark not in this read",
    "",
])
def test_the_ios_grammar_refuses_what_it_cannot_fully_read(text):
    afi = "ipv6" if "2001" in text else "ipv4"
    with pytest.raises(f.EntryError):
        rule(text, afi=afi)


def test_ios_option_fields_from_published_rules():
    assert rule("permit pim any any dscp default option 222 log") == {
        "kind": "entry", "action": "permit", "protocol": 103, "src": f.ANY, "dst": f.ANY,
        "dscp": 0, "option": 222, "log": True}
    assert rule("permit tcp host 10.16.2.2 eq www telnet 443 any precedence network ttl eq 255"
                ) == {"kind": "entry", "action": "permit", "protocol": 6,
                      "src": "10.16.2.2/32", "src_ports": ("eq", (23, 80, 443)), "dst": f.ANY,
                      "precedence": 7, "ttl": ("eq", (255,))}
    assert rule("permit tcp any range ftp-data bgp any")["src_ports"] == ("range", (20, 179))
    assert rule("permit icmp 0.1.1.1 255.0.0.0 any 10 66")["icmp"] == (10, 66)


def test_an_ios_log_cookie_is_kept():
    assert rule("permit ip any any log AUDIT")["log"] == ("cookie", "AUDIT")
    assert ios({"grant": "permit", "protocol": "ip", "source": {"any": True},
                "destination": {"any": True},
                "log": {"set": True, "user_cookie": "AUDIT"}})["log"] == ("cookie", "AUDIT")


def test_a_time_range_state_is_split_off_before_the_grammar():
    # The state is read-time state: the parser keeps it beside the
    # entry and the canonical entry is the same at any time of day.
    active = f.split_time_range_state("permit tcp any any time-range GO (active)")
    inactive = f.split_time_range_state("permit tcp any any time-range GO (inactive)")
    assert active == ("permit tcp any any time-range GO", "active")
    assert inactive == ("permit tcp any any time-range GO", "inactive")
    assert rule(active[0]) == rule(inactive[0])
    assert f.split_time_range_state("permit tcp any any log") == ("permit tcp any any log", None)
    assert f.split_time_range_state("permit ip any any time-range T (active) log") == (
        "permit ip any any time-range T log", "active")
    with pytest.raises(f.EntryError, match="two time-range states"):
        f.split_time_range_state("permit ip any any time-range T (active) (inactive)")


# Device content modelled in round 2 ------------------------

def test_igmp_host_report_is_ios_type_2_in_both_directions():
    # P-I6 prints `permit igmp any any host-report` as `permit igmp any any 2`.
    assert rule("permit igmp any any 2") == rule("permit igmp any any host-report") == ios(
        {"grant": "permit", "protocol_options": {"igmp": {"host_report": True}},
         "source": {"any": True}, "destination": {"any": True}})
    assert rule("permit igmp any any 2")["igmp"] == 2
    assert f.IOS_IGMP.certification("host-report").endswith(f"{f.PI6}: host-report prints as 2")
    assert all(0 <= value <= 15 for value in f.IOS_IGMP.entries.values())


def test_a_reflect_option_names_the_reflexive_list_it_creates():
    # Ruled for round 3: modelled, not refused. No sample or capture prints it yet.
    assert rule("permit tcp any any reflect tcptraffic") == {
        "kind": "entry", "action": "permit", "protocol": 6, "src": f.ANY, "dst": f.ANY,
        "reflect": "tcptraffic"}
    assert rule("permit ipv6 any any reflect V6R timeout 300", afi="ipv6")[
        "reflect_timeout"] == 300
    for text in ("permit ip any any reflect", "permit ip any any reflect R timeout 0",
                 "permit ip any any reflect R timeout"):
        with pytest.raises(f.EntryError):
            rule(text)
    with pytest.raises(f.EntryError):
        rule("permit ip any any reflect R", f.EOS)


def test_a_lock_and_key_entry_carries_its_name_and_timeout():
    assert rule("Dynamic test permit ip any any") == {
        "kind": "entry", "dynamic": "test", "action": "permit", "protocol": f.ANY,
        "src": f.ANY, "dst": f.ANY}
    assert rule("Dynamic CV_DYN timeout 5 permit tcp any host 192.0.2.1 eq 23")[
        "dynamic_timeout"] == 5
    with pytest.raises(f.EntryError, match="IOS extended lists only"):
        rule("Dynamic test permit 192.0.2.1", standard=True)
    with pytest.raises(f.EntryError, match="IOS extended lists only"):
        rule("Dynamic test permit ip any any", f.EOS)


def test_fqdn_matches_in_both_printed_forms():
    assert rule("permit ip any fqdn cv.example")["dst"] == ("fqdn", "cv.example")
    assert rule("deny ip any host dynamic www.msft10.com")["dst"] == ("fqdn", "www.msft10.com")
    assert rule("deny ipv6 any host dynamic *.atoz.msn.com", afi="ipv6")["dst"] == (
        "fqdn", "*.atoz.msn.com")
    with pytest.raises(f.EntryError):
        rule("permit ip any fqdn cv.example", f.EOS)


def test_a_service_object_group_takes_the_protocol_position():
    assert rule("permit object-group WEB any object-group SERVERS log") == {
        "kind": "entry", "action": "permit", "protocol": ("object_group", "WEB"),
        "src": f.ANY, "dst": ("object_group", "SERVERS"), "log": True}
    with pytest.raises(f.EntryError):
        rule("permit object-group WEB any any", f.EOS)


def test_ipv6_wildcards_take_the_ipv4_pair_form():
    assert f.wildcard("2001:db8:0:1::1", "::ffff:ffff:ffff:ffff", "ipv6") == "2001:db8:0:1::/64"
    assert f.wildcard("2001:db8::5", "::", "ipv6") == "2001:db8::5/128"
    assert f.wildcard("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ipv6") == f.ANY
    assert f.wildcard("2001:db8:9:9::3", "2001:db8:10:10::4", "ipv6") == (
        "0:0:9:9::3", "2001:db8:10:10::4")
    assert rule("permit ipv6 2001:db8:0:1::1 ::ffff:ffff:ffff:ffff any", afi="ipv6")[
        "src"] == f.prefix("ipv6", "2001:db8:0:1::/64")
    with pytest.raises(f.EntryError):
        rule("permit ipv6 2001:db8::1 ::ffff any", f.EOS, afi="ipv6")


def test_role_based_rules_carry_no_addresses():
    assert rule("permit icmp echo-reply", role_based=True) == {
        "kind": "entry", "action": "permit", "protocol": 1, "icmp": (0, None)}
    assert rule("permit tcp src eq 22 dst range 1024 2047 log", role_based=True) == {
        "kind": "entry", "action": "permit", "protocol": 6, "src_ports": ("eq", (22,)),
        "dst_ports": ("range", (1024, 2047)), "log": True}
    for text in ("permit ip any any", "permit icmp dst eq 80", "permit tcp dst 80"):
        with pytest.raises(f.EntryError):
            rule(text, role_based=True)
    with pytest.raises(f.EntryError, match="IOS only"):
        rule("permit ip", f.EOS, role_based=True)


def test_the_ratified_equalities():
    # Any is the zero prefix and the all-ones wildcard; host bits
    # under the mask do not change the match; eq and neq values compare as sets.
    assert rule("permit ip any any") == rule("permit ip 0.0.0.0 255.255.255.255 any")
    assert f.prefix("ipv4", "0.0.0.0/0") == f.prefix("ipv6", "::/0") == f.ANY
    assert rule("permit ipv6 any 2001:db8:1d14::/16", afi="ipv6") == rule(
        "permit ipv6 any 2001::/16", afi="ipv6")
    assert rule("permit tcp any any eq 443 22 www") == rule("permit tcp any any eq www 22 443")
    assert rule("permit tcp any any neq 443 22") == rule("permit tcp any any neq 22 443")


def _mac(text):
    return f.parse_mac_rule(text)


def test_mac_rules_from_the_published_sample():
    assert _mac("permit any any") == {"kind": "entry", "action": "permit", "src": f.ANY,
                                      "dst": f.ANY}
    assert _mac("deny   any any msdos")["ethertype"] == "msdos"
    assert _mac("permit host 0001.00ff.0235 host 0003.00ff.0306 lsap 0x1 0xD8FE")["lsap"] == (
        1, 0xD8FE)
    assert _mac("permit any any aarp cos 4 vlan 20") == {
        "kind": "entry", "action": "permit", "src": f.ANY, "dst": f.ANY, "ethertype": "aarp",
        "cos": 4, "vlan_id": 20}


def test_mac_sides_use_the_ipv4_address_rules():
    # SYNTHETIC: P-I10's `permit host 0000.1111.2222 any` and the mask forms.
    assert _mac("permit host 0000.1111.2222 any")["src"] == "0000.1111.2222"
    assert _mac("permit 0000.1111.2222 0000.0000.0000 any")["src"] == "0000.1111.2222"
    assert _mac("permit 0000.1111.2222 ffff.ffff.ffff any")["src"] == f.ANY
    assert _mac("permit 0000.1111.22FF 0000.0000.00ff any")["src"] == (
        "0000.1111.2200", "0000.0000.00ff")
    assert _mac("permit any any 0x8041 0x0")["ethertype"] == (0x8041, 0)


@pytest.mark.parametrize("text", [
    "", "allow any any", "permit any", "permit host 0000.1111 any",
    "permit any any cos 8", "permit any any vlan 4096", "permit any any vlan 10 vlan 11",
    "permit any any msdos aarp", "permit any any lsap 0x1", "permit any any 0x10000 0x0",
    "permit any any cos 4 msdos",
])
def test_the_mac_grammar_refuses_what_it_cannot_fully_read(text):
    with pytest.raises(f.EntryError):
        _mac(text)


# Kinds, keys, system lists and unreadable parts --------------------------------------------

def test_non_ip_kinds_are_keyed_by_a_prefix_that_cannot_collide():
    assert f.list_key(f.KIND_IP, "web") == "web"
    assert f.list_key(f.KIND_ROLE_BASED, "web") == "role web"
    assert f.list_key(f.KIND_REFLEXIVE, "web") == "reflexive web"
    assert f.list_key(f.KIND_MAC, "web") == "mac web"
    for name in ("", "a b", None):
        with pytest.raises(f.EntryError):
            f.list_key(f.KIND_IP, name)


@pytest.mark.parametrize(("arguments", "system"), [
    ({"name": "preauth_v4", "kind": "ip", "module_set": f.IOS_SYSTEM_LISTS}, True),     # (a)
    ({"name": "inbound", "kind": "ip", "annotation": "per-user"}, True),                # (b)
    ({"name": "inbound", "kind": "ip", "annotation": "downloaded"}, True),              # (b)
    ({"name": "r", "kind": "reflexive"}, True),                                          # (c)
    ({"name": "r", "kind": "role_based"}, True),                                         # (c)
    ({"name": "x", "kind": "ip", "readonly": True}, True),                               # (d)
    ({"name": "x", "kind": "ip", "dynamic": True}, True),                                # (d)
    ({"name": "meraki-fqdn-dns", "kind": "ip", "module_set": f.IOS_SYSTEM_LISTS}, False),
    ({"name": "default-control-plane-acl", "kind": "ip"}, False),
    ({"name": "m", "kind": "mac"}, False),
])
def test_system_lists_are_found_by_rule(arguments, system):
    assert f.system_list(arguments.pop("name"), arguments.pop("kind"), **arguments) is system


def test_parts_carry_what_the_contract_type_will_carry():
    item = f.part("preauth_v4", f.ENTRY_FIELDS, f.UNCERTIFIED_NAME, "x" * 300, "P-I6", "why")
    assert item == {"key": "preauth_v4", "fields": f.ENTRY_FIELDS, "reason": "uncertified_name",
                    "text": "x" * 200, "closes": "P-I6", "detail": "why"}
    assert f.part("k", None, f.SESSION_STATE, "t", "c", "d")["fields"] is None
    with pytest.raises(ValueError, match="subject key"):
        f.part("", None, f.SESSION_STATE, "t", "c", "d")
    with pytest.raises(ValueError, match="not a partial-read reason"):
        f.part("k", None, "guessed", "t", "c", "d")


def test_settle_parts_removes_only_unread_values_and_refuses_unplaceable_parts():
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult
    from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

    value = {"a": {"entries": (), "present": True}, "b": {"entries": (), "present": True}}
    assert isinstance(f.settle_parts("where", value, []), ParseResult)
    parts = [f.part("a", None, f.UNMODELLED_KIND, "text a", "P-I10", "detail a"),
             f.part("b", {"entries"}, f.UNKNOWN_WORD, "text b", "P-E6", "detail b")]
    result = f.settle_parts("where", value, parts)
    assert result == {"b": {"present": True}}
    assert len(result.unreadable) == 2
    with pytest.raises(PackError, match="cannot be placed"):
        f.settle_parts("where", {}, parts[1:])


def _config_rules(name):
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return [line.split(None, 1)[1] for line in text.splitlines() if line.startswith("   ")]


def test_the_eos_grammar_reads_every_published_rule():
    parsed = [rule(text, f.EOS) for text in _config_rules(
        "eos_acl_config_published_arista_eos_unit.txt")]
    assert parsed == [
        {"kind": "entry", "action": "deny", "protocol": 6, "src": "20.0.0.0/8", "dst": f.ANY,
         "log": True},
        {"kind": "entry", "action": "permit", "protocol": 6, "src": f.ANY, "dst": f.ANY},
    ]
    parsed = [rule(text, f.EOS) for text in _config_rules(
        "eos_acl_config_published_arista_eos_unit_idempotent.txt")]
    assert parsed[:2] == [
        {"kind": "remark", "remark": f.remark_digest("test")},
        {"kind": "entry", "action": "permit", "protocol": 6, "src": "192.0.2.0/24",
         "dst": f.ANY, "dst_ports": ("eq", (443,)), "log": True},
    ]
    assert len(parsed) == 6


def test_eos_standard_rules_are_read_by_shape_when_the_type_is_unknown():
    assert rule("permit 192.0.2.0/24", f.EOS, standard=None) == {
        "kind": "entry", "action": "permit", "src": "192.0.2.0/24"}
    assert rule("deny any", f.EOS, standard=None) == {"kind": "entry", "action": "deny",
                                                      "src": f.ANY}
    assert rule("permit host 192.0.2.99", f.EOS, standard=None)["src"] == "192.0.2.99/32"
    assert rule("permit ip any any", f.EOS, standard=None)["protocol"] == f.ANY


def test_sorted_entries_refuses_a_repeated_sequence():
    with pytest.raises(f.EntryError, match="duplicate sequence number 10"):
        f.sorted_entries([{"seq": 10}, {"seq": 10}], "list X")
    assert f.sorted_entries([{"seq": 20}, {"seq": 5}], "list X") == ({"seq": 5}, {"seq": 20})


def test_the_builders_handle_every_argspec_ace_key():
    assert set(_argspec("cisco/ios", "ios")) == f._IOS_ACE_KEYS
    assert set(_argspec("arista/eos", "eos")) == f._EOS_ACE_KEYS


def test_ios_tos_option_evaluate_and_fragments():
    entry = ios({"grant": "permit", "protocol": "ip", "source": {"any": True},
                 "destination": {"any": True}, "tos": {"max_throughput": True},
                 "option": {"record_route": True}, "enable_fragments": True,
                 "time_range": "WORK", "ttl": {"range": {"start": 1, "end": 5}}})
    assert entry == {"kind": "entry", "action": "permit", "protocol": f.ANY, "src": f.ANY,
                     "dst": f.ANY, "tos": 4, "option": 7, "fragments": True,
                     "time_range": "WORK", "ttl": ("range", (1, 5))}
    assert entry == rule("permit ip any any tos max-throughput option record-route fragments "
                         "time-range WORK ttl range 1 5")
    assert ios({"sequence": 30, "evaluate": "tcptraffic"}) == {
        "seq": 30, "kind": "entry", "evaluate": "tcptraffic"}
    assert rule("evaluate tcptraffic") == {"kind": "entry", "evaluate": "tcptraffic"}


def test_eos_standard_lists_and_fragment_rules():
    assert f.eos_entries({"name": "S", "standard": True, "aces": [
        {"sequence": 10, "grant": "permit", "source": {"subnet_address": "192.0.2.0/24"}},
        {"sequence": 20, "line": "deny any"},
    ]}, "ipv4") == (
        {"seq": 10, "kind": "entry", "action": "permit", "src": "192.0.2.0/24"},
        {"seq": 20, "kind": "entry", "action": "deny", "src": f.ANY},
    )
    with pytest.raises(AdapterFieldError):
        f.eos_entries({"name": "S", "standard": True, "aces": [
            {"grant": "permit", "protocol": "ip", "source": {"any": True}}]}, "ipv4")
    assert eos({"sequence": 5, "fragment_rules": True}) == {
        "seq": 5, "kind": "entry", "fragment_rules": True}
    assert rule("fragment-rules", f.EOS) == {"kind": "entry", "fragment_rules": True}
