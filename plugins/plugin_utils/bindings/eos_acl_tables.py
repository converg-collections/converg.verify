# SPDX-License-Identifier: GPL-3.0-or-later
"""EOS ACL name tables, as vEOS-lab 4.36.1F prints them.

Every literal below is one of the five derived tables in tests/unit/fixtures
(`eos_acl_names_*.tsv`), which are computed from the device's own output: the `?` help
streams of P-E6t and the P-E6n reads, where every help entry was entered as a number and
read back as JSON. `ruleFilter` carries the number and `text` the printed name.
tests/unit/test_eos_acl_tables.py regenerates each TSV from those captures byte for byte
and checks that these literals equal the TSVs, so a table cannot drift from the device.

Every name here is certified. A name outside a table is not guessed: the parser records
the entry as unreadable (`uncertified_name`) and the intake raises `AdapterFieldError`.
"""
from __future__ import annotations

SOURCE = "P-E6t and P-E6n (vEOS-lab 4.36.1F, 2026-09-28)"

# TCP port name to number: each number entered in a vEOS list and the name read back.
TCP_PORTS = {
    "tcpmux": 1, "rje": 5, "echo": 7, "discard": 9, "systat": 11, "daytime": 13, "qotd": 17,
    "msp": 18, "chargen": 19, "ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25,
    "nsw-fe": 27, "msg-icp": 29, "dsp": 33, "time": 37, "rlp": 39, "whois": 43, "gre": 47,
    "tacacs": 49, "re-mail-ck": 50, "la-maint": 51, "xns-time": 52, "domain": 53, "xns-ch": 54,
    "isi-gl": 55, "xns-mail": 58, "gopher": 70, "netrjs-1": 71, "netrjs-2": 72, "netrjs-3": 73,
    "netrjs-4": 74, "finger": 79, "www": 80, "kerberos": 88, "hostname": 101, "iso-tsap": 102,
    "acr-nema": 104, "csnet-ns": 105, "rtelnet": 107, "snagas": 108, "pop2": 109, "pop3": 110,
    "sunrpc": 111, "ident": 113, "uucp-path": 117, "sqlserv": 118, "nntp": 119, "imap": 143,
    "bftp": 152, "sgmp": 153, "sqlsrv": 156, "snmp": 161, "snmptrap": 162, "print-srv": 170,
    "vmnet": 175, "bgp": 179, "irc": 194, "smux": 199, "at-rtmp": 201, "qmtp": 209, "z39-50": 210,
    "ipx": 213, "mpp": 218, "imap3": 220, "esro-gen": 259, "bgmp": 264, "http-mgmt": 280,
    "asip-webadmin": 311, "pkix-timestamp": 318, "ptp-event": 319, "ptp-general": 320,
    "matip-type-a": 350, "matip-type-b": 351, "odmr": 366, "rpc2portmap": 369, "clearcase": 371,
    "hp-alarm-mgr": 383, "arns": 384, "aurp": 387, "ldap": 389, "ups": 401, "svrloc": 427,
    "https": 443, "snpp": 444, "microsoft-ds": 445, "kpasswd": 464, "tcpnethaspsrv": 475,
    "pim-auto-rp": 496, "citadel": 504, "exec": 512, "login": 513, "cmd": 514, "lpd": 515,
    "talk": 517, "efs": 520, "ncp": 524, "courier": 530, "netwnews": 532, "uucp": 540,
    "commerce": 542, "klogin": 543, "kshell": 544, "dhcpv6-client": 546, "dhcpv6-server": 547,
    "afpovertcp": 548, "new-rwho": 550, "rtsp": 554, "remotefs": 556, "nntps": 563,
    "submission": 587, "http-alt": 591, "http-rpc-epmap": 593, "tunnel": 604, "ipp": 631,
    "rlzdbase": 635, "ldaps": 636, "msdp": 639, "repcmd": 641, "ldp": 646, "rmc": 657,
    "mac-srvr-admin": 660, "acap": 674, "msexch-routing": 691, "ha-cluster": 694,
    "ieee-mms-ssl": 695, "epp": 700, "lmp": 701, "iris-beep": 702, "silc": 706, "cisco-tdp": 711,
    "tbrpf": 712, "kerberos-adm": 749, "netconf-ssh": 830, "dhcp-failover2": 847, "godi": 848,
    "iscsi": 860, "rsync": 873, "ftps-data": 989, "ftps": 990, "nas": 991, "imaps": 993,
    "pop3s": 995, "openvpn": 1194, "pkt-krb-ipsec": 1293, "ms-sql-s": 1433, "ms-sql-m": 1434,
    "pptp": 1723, "radius": 1812, "radius-acct": 1813, "nfs": 2049, "mlag": 4432, "ntske": 4460,
    "nat": 4532, "gnmi": 6030, "cvx-inband-ssl": 9978, "cvx-inband": 9979, "switch-cvx-ssl": 9985,
    "lanz": 50001, "mlag-arp-sync": 50002, "cvx": 50003, "cvx-cluster": 50004, "eco-dhcp": 50005,
    "eco-ipfix": 50006,
}

# UDP port name to number: each number entered in a vEOS list and the name read back.
UDP_PORTS = {
    "tcpmux": 1, "rje": 5, "echo": 7, "discard": 9, "systat": 11, "daytime": 13, "qotd": 17,
    "msp": 18, "chargen": 19, "nsw-fe": 27, "msg-icp": 29, "dsp": 33, "time": 37, "rlp": 39,
    "nameserver": 42, "tacacs": 49, "re-mail-ck": 50, "la-maint": 51, "xns-time": 52, "domain": 53,
    "xns-ch": 54, "isi-gl": 55, "xns-mail": 58, "bootps": 67, "bootpc": 68, "tftp": 69,
    "kerberos": 88, "acr-nema": 104, "csnet-ns": 105, "snagas": 108, "sunrpc": 111, "auth": 113,
    "sqlserv": 118, "ntp": 123, "netbios-ns": 137, "netbios-dgm": 138, "netbios-ss": 139,
    "bftp": 152, "sgmp": 153, "sqlsrv": 156, "snmp": 161, "snmptrap": 162, "xdmcp": 177,
    "dnsix": 195, "smux": 199, "at-rtmp": 201, "qmtp": 209, "z39-50": 210, "ipx": 213, "mpp": 218,
    "imap3": 220, "esro-gen": 259, "bgmp": 264, "http-mgmt": 280, "pkix-timestamp": 318,
    "ptp-event": 319, "ptp-general": 320, "matip-type-a": 350, "matip-type-b": 351, "odmr": 366,
    "rpc2portmap": 369, "clearcase": 371, "hp-alarm-mgr": 383, "arns": 384, "aurp": 387,
    "ldap": 389, "ups": 401, "svrloc": 427, "mobile-ip": 434, "snpp": 444, "kpasswd": 464,
    "tcpnethaspsrv": 475, "pim-auto-rp": 496, "isakmp": 500, "citadel": 504, "biff": 512,
    "who": 513, "syslog": 514, "talk": 517, "rip": 520, "ncp": 524, "timed": 525, "courier": 530,
    "netwall": 533, "commerce": 542, "dhcpv6-client": 546, "dhcpv6-server": 547, "new-rwho": 550,
    "rtsp": 554, "rmonitor": 560, "monitor": 561, "nntps": 563, "http-rpc-epmap": 593,
    "asf-rmcp": 623, "ipp": 631, "rlzdbase": 635, "ldaps": 636, "msdp": 639, "repcmd": 641,
    "ldp": 646, "rmc": 657, "ha-cluster": 694, "olsr": 698, "kerberos-adm": 749, "godi": 848,
    "ftps-data": 989, "ftps": 990, "nas": 991, "openvpn": 1194, "pkt-krb-ipsec": 1293,
    "ms-sql-m": 1434, "l2tp": 1701, "pptp": 1723, "radius": 1812, "radius-acct": 1813, "nfs": 2049,
    "gtp-c": 2123, "gtp-u": 2152, "gtp-prime": 3386, "lsp-ping": 3503, "bfd": 3784,
    "bfd-echo": 3785, "mlag": 4432, "non500-isakmp": 4500, "nat": 4532, "multihop-bfd": 4784,
    "micro-bfd": 6784, "sbfd": 7784, "sbfd-initiator": 51081,
}

# eos-icmp-names.tsv: ICMP name to (type, code); None is every code
ICMP4 = {
    "echo-reply": (0, None), "unreachable": (3, None), "net-unreachable": (3, 0),
    "host-unreachable": (3, 1), "protocol-unreachable": (3, 2), "port-unreachable": (3, 3),
    "packet-too-big": (3, 4), "source-route-failed": (3, 5), "network-unknown": (3, 6),
    "host-unknown": (3, 7), "host-isolated": (3, 8), "dod-net-prohibited": (3, 9),
    "dod-host-prohibited": (3, 10), "net-tos-unreachable": (3, 11),
    "host-tos-unreachable": (3, 12), "administratively-prohibited": (3, 13),
    "host-precedence-unreachable": (3, 14), "precedence-unreachable": (3, 15),
    "source-quench": (4, None), "redirect": (5, None), "net-redirect": (5, 0),
    "host-redirect": (5, 1), "net-tos-redirect": (5, 2), "host-tos-redirect": (5, 3),
    "alternate-address": (6, None), "echo": (8, None), "router-advertisement": (9, None),
    "router-solicitation": (10, None), "time-exceeded": (11, None), "ttl-exceeded": (11, 0),
    "reassembly-timeout": (11, 1), "parameter-problem": (12, None),
    "general-parameter-problem": (12, 0), "option-missing": (12, 1), "no-room-for-option": (12, 2),
    "timestamp-request": (13, None), "timestamp-reply": (14, None),
    "information-request": (15, None), "information-reply": (16, None), "mask-request": (17, None),
    "mask-reply": (18, None), "traceroute": (30, None), "conversion-error": (31, None),
    "mobile-host-redirect": (32, None), "extended-echo-request": (42, None),
    "extended-echo-reply": (43, None),
}

# eos-icmpv6-names.tsv: ICMPv6 name to (type, code); None is every code
ICMP6 = {
    "unreachable": (1, None), "no-route": (1, 0), "no-admin": (1, 1), "beyond-scope": (1, 2),
    "address-unreachable": (1, 3), "port-unreachable": (1, 4), "source-address-failed": (1, 5),
    "reject-route": (1, 6), "source-routing-error": (1, 7), "packet-too-big": (2, None),
    "time-exceeded": (3, None), "hop-limit-exceeded": (3, 0),
    "fragment-reassembly-exceeded": (3, 1), "parameter-problem": (4, None),
    "erroneous-header": (4, 0), "unrecognized-next-header": (4, 1),
    "unrecognized-ipv6-option": (4, 2), "echo-request": (128, None), "echo-reply": (129, None),
    "router-solicitation": (133, None), "router-advertisement": (134, None),
    "neighbor-solicitation": (135, None), "neighbor-advertisement": (136, None),
    "redirect-message": (137, None), "extended-echo-request": (160, None),
    "extended-echo-reply": (161, None),
}

# eos-protocol-numbers.tsv, ipv4 rows printed as a name
PROTOCOLS4 = {
    "icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "rsvp": 46, "gre": 47, "esp": 50, "ahp": 51,
    "ospf": 89, "pim": 103, "vrrp": 112, "sctp": 132,
}
NUMERIC4 = (4, 255)  # ipv4 rows printed as the number

# eos-protocol-numbers.tsv, ipv6 rows printed as a name
PROTOCOLS6 = {
    "tcp": 6, "udp": 17, "icmpv6": 58, "ospf": 89, "pim": 103, "sctp": 132,
}
NUMERIC6 = (0, 43, 44, 50, 51, 112)  # ipv6 rows printed as the number
