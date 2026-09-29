# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS ACL name tables, as ios-01 (c8000v, IOS XE 17.06.05) lists them.

Every literal below equals one of the derived tables in tests/unit/fixtures
(`ios_acl_names_*.tsv`), which are computed from the device's own output: the `?` help
streams of the port-name capture (2026-09-29) and the IGMP capture (2026-09-28).
tests/unit/test_ios_acl_tables.py regenerates each TSV from those captures byte for byte
and checks that these literals equal the TSVs, so a table cannot drift from the device.

The port help prints each name with its number (`bgp  Border Gateway Protocol (179)`).
The ICMP help prints names only, so the ICMP numbers are not here: `acl_fields` keeps
them from RFC 792 and RFC 1812, uncertified. The IGMP help prints five type words and
`<0-15>`; each word was entered and printed back as a number.
"""
from __future__ import annotations

PORT_CAPTURE = "IOS port help (ios-01 IOS XE 17.06.05, 2026-09-29)"
IGMP_CAPTURE = "IOS IGMP capture (ios-01 IOS XE 17.06.05, 2026-09-28)"
VERSION = "IOS XE 17.06.05"

# ios_acl_names_tcp.tsv: `permit tcp any any eq ?`, name to number. 514 has two names.
TCP_PORTS = {
    "bgp": 179, "chargen": 19, "cmd": 514, "daytime": 13, "discard": 9, "domain": 53,
    "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70,
    "hostname": 101, "ident": 113, "irc": 194, "klogin": 543, "kshell": 544, "login": 513,
    "lpd": 515, "msrpc": 135, "nntp": 119, "onep-plain": 15001, "onep-tls": 15002,
    "pim-auto-rp": 496, "pop2": 109, "pop3": 110, "smtp": 25, "sunrpc": 111, "syslog": 514,
    "tacacs": 49, "talk": 517, "telnet": 23, "time": 37, "uucp": 540, "whois": 43, "www": 80,
}

# ios_acl_names_udp.tsv: `permit udp any any eq ?`, name to number.
UDP_PORTS = {
    "biff": 512, "bootpc": 68, "bootps": 67, "discard": 9, "dnsix": 195, "domain": 53,
    "echo": 7, "isakmp": 500, "mobile-ip": 434, "nameserver": 42, "netbios-dgm": 138,
    "netbios-ns": 137, "netbios-ss": 139, "non500-isakmp": 4500, "ntp": 123,
    "pim-auto-rp": 496, "rip": 520, "ripv6": 521, "snmp": 161, "snmptrap": 162,
    "sunrpc": 111, "syslog": 514, "tacacs": 49, "talk": 517, "tftp": 69, "time": 37,
    "who": 513, "xdmcp": 177,
}

# ios_acl_names_icmp.tsv: `permit icmp any any ?`, the ICMP message names. The help
# gives no numbers.
ICMP4_NAMES = frozenset({
    "administratively-prohibited", "alternate-address", "conversion-error",
    "dod-host-prohibited", "dod-net-prohibited", "echo", "echo-reply",
    "general-parameter-problem", "host-isolated", "host-precedence-unreachable",
    "host-redirect", "host-tos-redirect", "host-tos-unreachable", "host-unknown",
    "host-unreachable", "information-reply", "information-request", "mask-reply",
    "mask-request", "mobile-redirect", "net-redirect", "net-tos-redirect",
    "net-tos-unreachable", "net-unreachable", "network-unknown", "no-room-for-option",
    "option-missing", "packet-too-big", "parameter-problem", "port-unreachable",
    "precedence-unreachable", "protocol-unreachable", "reassembly-timeout", "redirect",
    "router-advertisement", "router-solicitation", "source-quench", "source-route-failed",
    "time-exceeded", "timestamp-reply", "timestamp-request", "traceroute", "ttl-exceeded",
    "unreachable",
})

# ios_acl_names_igmp.tsv: `permit igmp any any ?`, each word entered and printed as its
# number by `show ip access-lists` and the running configuration.
IGMP = {"dvmrp": 3, "host-query": 1, "host-report": 2, "pim": 4, "trace": 5}
# `<0-15>` in the help; every number 0 to 15 was entered and printed unchanged.
IGMP_NUMBERS = (0, 15)
# The ios_acls argspec words the device refused (`% Invalid input detected at '^'
# marker.`), in the order they were entered.
IGMP_REFUSED = ("v1host-report", "v2host-report", "v2leave-group", "v3host-report",
                "mtrace-resp", "mtrace-route")
