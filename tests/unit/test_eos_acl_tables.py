"""The EOS ACL name tables are the device's own.

Every input here is a vEOS-lab 4.36.1F capture or a table derived from one (see
CAPTURE-NOTES.md). Each derived TSV is regenerated from the P-E6n JSON (the number in
`ruleFilter`, the name in `text`) and the P-E6t `?` help streams, and must match the
committed file byte for byte. The literals in `eos_acl_tables` must equal the TSVs. So
a table can change only with the device output it came from.
"""
import csv
import json
import re
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_acl_tables as tables,
)

FIXTURES = Path(__file__).parent / "fixtures"
_HELP = re.compile(r"  (?P<name>[a-z][a-z0-9-]*) +.*\((?P<number>[0-9]+(?:/[0-9]+)?)\)")
_ANY = 65535


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def help_names(name: str) -> dict[str, list[str]]:
    """`?` help lines that end in a number, `name  description (N)` or `(T/C)`."""
    names: dict[str, list[str]] = {}
    for line in read(name).splitlines():
        match = _HELP.fullmatch(line)
        if match is not None:
            names.setdefault(match.group("number"), []).append(match.group("name"))
    return names


def rules(name: str) -> list[dict]:
    (acl,) = json.loads(read(name))["aclList"]
    return acl["sequence"]


def port_tsv(numbers: str, help_file: str) -> str:
    helps = help_names(help_file)
    rows = ["number\trendered_name\thelp_names"]
    for rule in rules(numbers):
        (number,) = rule["ruleFilter"]["dstPort"]["ports"]
        rows.append(f"{number}\t{rule['text'].split()[-1]}\t"
                    f"{','.join(helps.get(str(number), []))}")
    return "\n".join(rows) + "\n"


def icmp_tsv(numbers: str, help_file: str) -> str:
    helps = help_names(help_file)
    rows = ["type\tcode\trendered_name\thelp_names"]
    for rule in rules(numbers):
        icmp_type, code = rule["ruleFilter"]["icmp"]["type"], rule["ruleFilter"]["icmp"]["code"]
        key = str(icmp_type) if code == _ANY else f"{icmp_type}/{code}"
        rows.append(f"{icmp_type}\t{'any' if code == _ANY else code}\t"
                    f"{rule['text'].split()[-1]}\t{','.join(helps.get(key, []))}")
    return "\n".join(rows) + "\n"


def protocol_tsv() -> str:
    rows = ["afi\tnumber\trendered"]
    for afi, numbers in (("ipv4", "eos_acl_ipv4_veos_pe6n_num_proto.json"),
                         ("ipv6", "eos_acl_ipv6_veos_pe6n_num_proto6.json")):
        for rule in rules(numbers):
            rows.append(f"{afi}\t{rule['ruleFilter']['protocol']}\t{rule['text'].split()[1]}")
    return "\n".join(rows) + "\n"


REGENERATED = {
    "eos_acl_names_tcp.tsv": lambda: port_tsv("eos_acl_ipv4_veos_pe6n_num_tcp.json",
                                              "eos_acl_help_veos_pe6t_tcp_eq.txt"),
    "eos_acl_names_udp.tsv": lambda: port_tsv("eos_acl_ipv4_veos_pe6n_num_udp.json",
                                              "eos_acl_help_veos_pe6t_udp_eq.txt"),
    "eos_acl_names_icmp.tsv": lambda: icmp_tsv("eos_acl_ipv4_veos_pe6n_num_icmp.json",
                                               "eos_acl_help_veos_pe6t_icmp.txt"),
    "eos_acl_names_icmpv6.tsv": lambda: icmp_tsv("eos_acl_ipv6_veos_pe6n_num_icmp6.json",
                                                 "eos_acl_help_veos_pe6t_icmpv6.txt"),
    "eos_acl_names_protocols.tsv": protocol_tsv,
}


@pytest.mark.parametrize("name", sorted(REGENERATED))
def test_each_tsv_regenerates_from_the_captures_byte_for_byte(name):
    assert REGENERATED[name]() == read(name)


def tsv(name: str) -> list[list[str]]:
    return list(csv.reader(read(name).splitlines(), delimiter="\t"))[1:]


def test_the_literals_equal_the_tsvs():
    assert tables.TCP_PORTS == {row[1]: int(row[0]) for row in tsv("eos_acl_names_tcp.tsv")}
    assert tables.UDP_PORTS == {row[1]: int(row[0]) for row in tsv("eos_acl_names_udp.tsv")}
    for literal, name in ((tables.ICMP4, "eos_acl_names_icmp.tsv"),
                          (tables.ICMP6, "eos_acl_names_icmpv6.tsv")):
        assert literal == {row[2]: (int(row[0]), None if row[1] == "any" else int(row[1]))
                           for row in tsv(name)}
    rows = tsv("eos_acl_names_protocols.tsv")
    for afi, names, numeric in (("ipv4", tables.PROTOCOLS4, tables.NUMERIC4),
                                ("ipv6", tables.PROTOCOLS6, tables.NUMERIC6)):
        assert names == {row[2]: int(row[1]) for row in rows
                         if row[0] == afi and not row[2].isdigit()}
        assert numeric == tuple(int(row[1]) for row in rows if row[0] == afi and row[2].isdigit())


def test_every_help_name_prints_as_itself_and_no_number_has_two_names():
    for name in ("eos_acl_names_tcp.tsv", "eos_acl_names_udp.tsv"):
        rows = tsv(name)
        assert all(row[1] == row[2] for row in rows)
        assert len({row[0] for row in rows}) == len(rows) == len({row[1] for row in rows})
    for name in ("eos_acl_names_icmp.tsv", "eos_acl_names_icmpv6.tsv"):
        assert all(row[2] == row[3] for row in tsv(name))


def test_the_parser_uses_the_device_tables():
    assert f.EOS_TCP_PORTS.entries == tables.TCP_PORTS
    assert f.EOS_UDP_PORTS.entries == tables.UDP_PORTS
    assert f.EOS_ICMP4.entries == tables.ICMP4
    assert f.EOS_ICMP6.entries == tables.ICMP6
    assert f.EOS_PROTOCOLS["ipv4"].entries == {"ip": f.ANY, **tables.PROTOCOLS4}
    assert f.EOS_PROTOCOLS["ipv6"].entries == {"ipv6": f.ANY, **tables.PROTOCOLS6, "rsvp": 46}


def test_the_ruling_facts_hold_on_the_tables():
    # What the vEOS help streams and lists print about the protocol tables.
    assert "icmpv6" not in f.EOS_PROTOCOLS["ipv4"].entries
    assert f.EOS_PROTOCOLS["ipv6"].value("icmpv6") == 58
    assert tables.NUMERIC4 == (4, 255)
    assert tables.NUMERIC6 == (0, 43, 44, 50, 51, 112)
    assert f.parse_rule("permit tcp any any eq ssh https", f.EOS, "ipv4", standard=False)[
        "dst_ports"] == ("eq", (22, 443))
    assert f.parse_rule("permit tcp any any eq ssh", f.EOS, "ipv4", standard=False) == (
        f.parse_rule("permit tcp any any eq 22", f.EOS, "ipv4", standard=False))


@pytest.mark.parametrize("name", [
    "eos_acl_ipv4_veos_pe6n_num_tcp.json", "eos_acl_ipv4_veos_pe6n_num_udp.json",
    "eos_acl_ipv4_veos_pe6n_num_icmp.json", "eos_acl_ipv4_veos_pe6n_num_proto.json",
])
def test_every_p_e6n_ipv4_rule_reads_and_agrees_with_its_rule_filter(name):
    (record,) = eos_acl.parse_ipv4_lists(read(name)).values()
    assert len(record["entries"]) == len(rules(name))


@pytest.mark.parametrize("name", [
    "eos_acl_ipv6_veos_pe6n_num_icmp6.json", "eos_acl_ipv6_veos_pe6n_num_proto6.json",
])
def test_every_p_e6n_ipv6_rule_reads_and_agrees_with_its_rule_filter(name):
    (record,) = eos_acl.parse_ipv6_lists(read(name)).values()
    assert len(record["entries"]) == len(rules(name))
