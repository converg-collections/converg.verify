# SPDX-License-Identifier: GPL-3.0-or-later
"""VRF read parsers for IOS-XE. Uncertified drafts.

Pure functions over command text. Nothing here is registered, and no parser here
may back a claim until it is re-run byte for byte on a lab capture with the
envelope. The grammars come from published samples only:
- `show vrf detail`: Genie ShowVrfDetail golden outputs and a published pyATS
  console capture from a cat8000v (see tests/unit/fixtures/CAPTURE-NOTES.md);
- `show ip vrf interfaces`: the ntc-templates IOS-XE sample;
- `show ip route vrf NAME connected`: the route line and header shapes of Genie
  ShowIpRoute golden outputs and the cat8000v capture;
- `show ipv6 route vrf NAME connected`: Genie ShowIpv6Route golden outputs;
- `show ip interface`: Genie ShowIpInterface golden outputs and ntc-templates
  samples;
- `show ipv6 interface`: Genie ShowIpv6Interface golden outputs, one of them a
  published csr1kv console capture.

Every parser fails closed: a line the grammar cannot place, a repeated key, a
repeated statement or a missing required statement is a PackError naming it.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Interface, ip_address

from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

_DETAIL_WHERE = f"{PLATFORM.pack_name} {f.DETAIL_READ}"
_INTERFACES_WHERE = f"{PLATFORM.pack_name} {f.INTERFACES_READ}"
_CONNECTED_WHERE = f"{PLATFORM.pack_name} {f.CONNECTED_READ}"
_CONNECTED6_WHERE = f"{PLATFORM.pack_name} {f.CONNECTED6_READ}"
_IP_WHERE = f"{PLATFORM.pack_name} {f.IP_INTERFACE_READ}"
_IP6_WHERE = f"{PLATFORM.pack_name} {f.IP_INTERFACE6_READ}"

_NOT_SET = "<not set>"
_AF = r"(?P<afi>ipv4|ipv6) (?P<safi>unicast|multicast)"
_VRF = re.compile(
    r"VRF (?P<name>\S+) \(VRF Id = (?P<id>\d+)\); default RD (?P<rd><not set>|\S+); "
    r"default VPNID (?P<vpn><not set>|[0-9A-Fa-f]+:[0-9A-Fa-f]+)(?P<deleting>; being deleted)?")
_AF_ACTIVE = re.compile(rf"Address family {_AF} \(Table ID = (?P<table>0x[0-9A-Fa-f]+)\)"
                        r"(?P<deleting>; being deleted)?:")
_AF_INACTIVE = re.compile(rf"Address family {_AF} not active")
_DESCRIPTION = re.compile(r"Description: (?P<text>.+)")
_FORMATS = {
    "New CLI format, supports multiple address-families": "new",
    "Old CLI format, supports IPv4 only": "old",
}
_FLAGS = re.compile(r"Flags: 0x[0-9A-Fa-f]+")
_VNID = re.compile(r"vnid: (?P<vnid>\d+) evpn-instance vni (?P<vni>\d+) core-vlan (?P<vlan>\d+)")
_RT_HEAD = re.compile(r"(?P<none>No )?(?P<way>Export|Import) VPN route-target communities")
_RT_ITEM = re.compile(r"RT:\S+")
_IMPORT_MAP = re.compile(r"Import route-map: (?P<map>\S+)")
_IMPORT_GLOBAL = re.compile(
    rf"Import route-map for {_AF}: (?P<map>\S+)(?: \(prefix limit: (?P<limit>\d+)\))?")
_EXPORT_GLOBAL = re.compile(
    rf"Global export route-map for {_AF}: (?P<map>\S+)(?: \(prefix limit: (?P<limit>\d+)\))?")
_EXPORT_MAP = re.compile(r"Export route-map: (?P<map>\S+)")
_NO_MAP = {
    "No import route-map": "no_import",
    "No global export route-map": "export_global",
    "No export route-map": "export",
}
# Route-map line slots. `import map NAME` and `import ipv4 unicast map NAME` are two
# slots; `No import route-map` states neither.
_SLOT_NAMES = {
    "import_map": "import route-map",
    "import_global": "import route-map for the family",
    "no_import": "no-import route-map",
    "export_global": "global export route-map",
    "export": "export route-map",
}
_IMPORT_SLOTS = ("import_map", "import_global", "no_import")
_ROUTE_WARNING = re.compile(r"Route warning limit (?P<limit>\d+), current count (?P<count>\d+)")
_ROUTE_LIMIT = re.compile(
    r"Route limit (?P<limit>\d+), warning limit (?P<percent>\d+)% \((?P<warning>\d+)\), "
    r"current count (?P<count>\d+)")
_LABEL = re.compile(r"VRF label (?P<what>distribution protocol|allocation mode): (?P<value>.+)")
_FOOTER = "* Being deleted"

_V_HEADER = re.compile(r"Interface\s+IP-Address\s+VRF\s+Protocol")
_PROTOCOLS = frozenset({"up", "down"})

_TABLE = re.compile(r"Routing Table: (?P<name>\S+)")
# Both wordings of the missing-table line are the refuting value: with `vrf` (a
# published CSR1000v 16.4.1 capture) and without it (the schema's wording). A 17.06
# baseline capture with the VRF absent shows which one 17.06 prints; the match stays
# exact.
_NO_TABLE = {
    "with_vrf": re.compile(r"% IP routing table vrf (?P<name>\S+) does not exist"),
    "without_vrf": re.compile(r"% IP routing table (?P<name>\S+) does not exist"),
}
_LEGEND = re.compile(r"(?:Codes: )?\S+ - [^,]+(?:, \S+ - [^,]+)*,?")
_GATEWAY = re.compile(
    r"Gateway of last resort is (?:not set|(?P<gateway>\S+) to network (?P<network>\S+))")
_SUBNETTED = re.compile(r"(?P<net>[\d.]+)/(?P<length>\d+) is subnetted, \d+ subnets?")
_VARIABLE = re.compile(r"(?P<net>[\d.]+)/(?P<length>\d+) is variably subnetted, "
                       r"\d+ subnets?, \d+ masks?")
_ROUTE = re.compile(r"(?P<code>[^\s\d][^\s]*(?: [^\s\d][^\s]*)?) +(?P<prefix>\d[\d.]*(?:/\d+)?) "
                    r"(?P<rest>.+)")
_DIRECT = re.compile(r"is directly connected, (?P<interface>\S+)")
_CONNECTED_CODES = {"C": "connected", "L": "local"}

_TABLE6 = re.compile(r"IPv6 Routing Table - (?P<name>\S+) - (?P<entries>\d+) entr(?:y|ies)")
_ROUTE6 = re.compile(r"(?P<code>[A-Za-z]+(?: [A-Za-z0-9]+)?) +(?P<prefix>[0-9A-Fa-f:.]+/\d+) "
                     r"\[(?P<distance>\d+)/(?P<metric>\d+)\](?P<rest>.*)")
_VIA6 = re.compile(r"via (?P<interface>[^\s,]+), (?P<kind>directly connected|receive)")
_CONNECTED6_CODES = {"C": ("connected", "directly connected"), "L": ("local", "receive"),
                     "LC": ("local", "receive")}


def _lines(raw: object, where: str) -> list[str]:
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    lines = [line.strip() for line in raw.splitlines()]
    if not any(lines):
        raise PackError(f"{where}: the output is empty, and no empty rendering of this read "
                        "is documented")
    return lines


def _int(text: str) -> int:
    return int(text)


# show vrf detail


class _Detail:
    """One pass over `show vrf detail`, one line at a time."""

    def __init__(self) -> None:
        self.vrfs: dict[str, dict] = {}
        self.families: dict[str, dict[str, dict]] = {}
        self.members: dict[str, str] = {}
        self.vrf: dict | None = None
        self.family: dict | None = None
        self.section = "none"
        self.rt_way: str | None = None
        self.deleting = False
        self.footer = False

    # Each handler returns True when it placed the line.
    def line(self, text: str) -> None:
        if self.footer:
            raise PackError(f"{_DETAIL_WHERE}: text after the being-deleted footer {text!r}")
        if self._vrf_header(text) or self._family_header(text) or self._footer(text):
            return
        if self.vrf is None:
            raise PackError(f"{_DETAIL_WHERE}: text before the first VRF {text!r}")
        where = self._where()
        if self.section == "rt" and self._rt_items(text):
            return
        if self.section in ("rt", "family"):
            self.section = "family"
            if self._family_line(text):
                return
        elif self.section == "vrf" and self._vrf_line(text):
            return
        elif self.section == "interfaces":
            self._interface_line(text)
            return
        raise PackError(f"{where}: unrecognized line {text!r}")

    def finish(self) -> dict:
        self._close_vrf()
        if not self.vrfs:
            raise PackError(f"{_DETAIL_WHERE}: the output lists no VRF")
        if self.deleting and not self.footer:
            raise PackError(f"{_DETAIL_WHERE}: a VRF is being deleted but the footer is missing")
        return {"vrfs": self.vrfs, "address_families": self.families,
                "interfaces": self.members}

    def _where(self) -> str:
        where = f"{_DETAIL_WHERE} VRF {self.vrf['name']}" if self.vrf else _DETAIL_WHERE
        if self.family is not None:
            where += f" address family {self.family['key']}"
        return where

    def _vrf_header(self, text: str) -> bool:
        match = _VRF.fullmatch(text)
        if match is None:
            return False
        self._close_vrf()
        name = match["name"]
        if name in self.vrfs:
            raise PackError(f"{_DETAIL_WHERE}: duplicate VRF {name}")
        where = f"{_DETAIL_WHERE} VRF {name}"
        rd = None
        if match["rd"] != _NOT_SET:
            rd = f.checked(where, f.route_distinguisher, match["rd"])
        self.deleting |= match["deleting"] is not None
        self.vrf = {
            "name": name, "vrf_id": _int(match["id"]), "rd": rd,
            "vpn_id": None if match["vpn"] == _NOT_SET else match["vpn"],
            "description": None, "cli_format": None, "vnid": None,
            "being_deleted": match["deleting"] is not None, "interfaces": None,
        }
        self.families[name] = {}
        self.section = "vrf"
        return True

    def _close_vrf(self) -> None:
        self._close_family()
        if self.vrf is None:
            return
        where = f"{_DETAIL_WHERE} VRF {self.vrf['name']}"
        if self.vrf["cli_format"] is None:
            raise PackError(f"{where} has no CLI format line")
        if self.vrf["interfaces"] is None:
            raise PackError(f"{where} states no interfaces line")
        if self.section == "interfaces" and not self.vrf["interfaces"]:
            raise PackError(f"{where}: the interfaces heading lists no interface")
        record = dict(self.vrf)
        name = record.pop("name")
        record["interfaces"] = tuple(record["interfaces"])
        self.vrfs[name] = record
        self.vrf = None

    def _vrf_line(self, text: str) -> bool:
        where = self._where()
        vrf = self.vrf
        if text in _FORMATS:
            _once(vrf, "cli_format", _FORMATS[text], where, "CLI format")
            return True
        match = _DESCRIPTION.fullmatch(text)
        if match is not None:
            _once(vrf, "description", match["text"], where, "description")
            return True
        match = _VNID.fullmatch(text)
        if match is not None:
            _once(vrf, "vnid", {"vnid": _int(match["vnid"]), "evpn_vni": _int(match["vni"]),
                                "core_vlan": _int(match["vlan"])}, where, "vnid")
            return True
        if _FLAGS.fullmatch(text):
            return True
        if text in ("No interfaces", "Interfaces:"):
            _once(vrf, "interfaces", [], where, "interfaces")
            self.section = "vrf" if text == "No interfaces" else "interfaces"
            return True
        return False

    def _interface_line(self, text: str) -> None:
        where = self._where()
        for token in text.split():
            name = f.interface(PLATFORM.platform, token, where)
            owner = self.members.get(name)
            if owner is not None:
                raise PackError(f"{where}: interface {name} is also listed in VRF {owner}")
            self.members[name] = self.vrf["name"]
            self.vrf["interfaces"].append(name)

    def _family_header(self, text: str) -> bool:
        active = _AF_ACTIVE.fullmatch(text)
        inactive = _AF_INACTIVE.fullmatch(text) if active is None else None
        match = active or inactive
        if match is None:
            return False
        if self.vrf is None:
            raise PackError(f"{_DETAIL_WHERE}: address family before the first VRF {text!r}")
        if self.vrf["interfaces"] is None:
            raise PackError(f"{self._where()} states no interfaces line before its "
                            "address families")
        if self.section == "interfaces" and not self.vrf["interfaces"]:
            raise PackError(f"{self._where()}: the interfaces heading lists no interface")
        self._close_family()
        key = f"{match['afi']} {match['safi']}"
        families = self.families[self.vrf["name"]]
        if key in families:
            raise PackError(f"{self._where()}: duplicate address family {key}")
        deleting = active is not None and active["deleting"] is not None
        self.deleting |= deleting
        self.family = {
            "key": key, "active": active is not None,
            "table_id": active["table"] if active is not None else None,
            "being_deleted": deleting,
            "rt_export": None, "rt_import": None,
            "import_map": None, "import_from_global": None, "export_to_global": None,
            "export_map": None, "route_limit": None, "route_count": None,
            "label_protocol": None, "label_mode": None,
            "_slots": set(),
        }
        self.section = "family" if active is not None else "inactive"
        return True

    def _close_family(self) -> None:
        family = self.family
        if family is None:
            return
        where = self._where()
        if self.section == "rt":
            self._close_rt(where)
        slots = family.pop("_slots")
        key = family.pop("key")
        if family["active"]:
            for way in ("export", "import"):
                if family[f"rt_{way}"] is None:
                    raise PackError(f"{where} states no {way} route-target line")
            if not slots & set(_IMPORT_SLOTS):
                raise PackError(f"{where} states no import route-map line")
            if "no_import" in slots and slots & {"import_map", "import_global"}:
                raise PackError(f"{where} states both no import route-map and an import "
                                "route-map")
            for slot in ("export_global", "export"):
                if slot not in slots:
                    raise PackError(f"{where} states no {_SLOT_NAMES[slot]} line")
        else:
            family["rt_export"] = family["rt_import"] = ()
        self.families[self.vrf["name"]][key] = family
        self.family = None

    def _close_rt(self, where: str) -> None:
        if not self.family[f"rt_{self.rt_way}"]:
            raise PackError(f"{where}: the {self.rt_way} route-target heading lists no value")
        self.family[f"rt_{self.rt_way}"] = tuple(self.family[f"rt_{self.rt_way}"])

    def _rt_items(self, text: str) -> bool:
        tokens = text.split()
        if not all(_RT_ITEM.fullmatch(token) for token in tokens):
            self._close_rt(self._where())
            return False
        values = self.family[f"rt_{self.rt_way}"]
        for token in tokens:
            value = f.checked(self._where(), f.route_target, token)
            if value in values:
                raise PackError(f"{self._where()}: duplicate {self.rt_way} route target {value}")
            values.append(value)
        return True

    def _slot(self, slot: str) -> None:
        if slot in self.family["_slots"]:
            raise PackError(f"{self._where()} repeats the {_SLOT_NAMES[slot]} line")
        self.family["_slots"].add(slot)

    def _family_line(self, text: str) -> bool:
        family, where = self.family, self._where()
        match = _RT_HEAD.fullmatch(text)
        if match is not None:
            way = match["way"].lower()
            if family[f"rt_{way}"] is not None:
                raise PackError(f"{where} repeats the {way} route-target line")
            family[f"rt_{way}"] = () if match["none"] else []
            if not match["none"]:
                self.section, self.rt_way = "rt", way
            return True
        if text in _NO_MAP:
            self._slot(_NO_MAP[text])
            return True
        for pattern, slot, field in ((_IMPORT_MAP, "import_map", "import_map"),
                                     (_EXPORT_MAP, "export", "export_map")):
            match = pattern.fullmatch(text)
            if match is not None:
                self._slot(slot)
                family[field] = match["map"]
                return True
        for pattern, slot, field in ((_IMPORT_GLOBAL, "import_global", "import_from_global"),
                                     (_EXPORT_GLOBAL, "export_global", "export_to_global")):
            match = pattern.fullmatch(text)
            if match is not None:
                if f"{match['afi']} {match['safi']}" != family["key"]:
                    raise PackError(f"{where}: route-map line names another address "
                                    f"family {text!r}")
                self._slot(slot)
                family[field] = {"map": match["map"], "prefix_limit":
                                 None if match["limit"] is None else _int(match["limit"])}
                return True
        return self._family_extra(text, family, where)

    @staticmethod
    def _family_extra(text: str, family: dict, where: str) -> bool:
        if _FLAGS.fullmatch(text):
            return True
        match = _ROUTE_WARNING.fullmatch(text)
        limit = None
        if match is not None:
            limit = {"limit": _int(match["limit"]), "warning_only": True,
                     "warning_percent": None}
        match = match or _ROUTE_LIMIT.fullmatch(text)
        if match is not None:
            if limit is None:
                limit = {"limit": _int(match["limit"]), "warning_only": False,
                         "warning_percent": _int(match["percent"])}
            _once(family, "route_limit", limit, where, "route limit")
            family["route_count"] = _int(match["count"])
            return True
        match = _LABEL.fullmatch(text)
        if match is not None:
            field = "label_protocol" if match["what"] == "distribution protocol" else "label_mode"
            _once(family, field, match["value"], where, f"label {match['what']}")
            return True
        return False

    def _footer(self, text: str) -> bool:
        if text != _FOOTER:
            return False
        if not self.deleting:
            raise PackError(f"{_DETAIL_WHERE}: being-deleted footer with no VRF being deleted")
        self._close_vrf()
        self.footer = True
        return True


def _once(record: dict, field: str, value: object, where: str, name: str) -> None:
    if record[field] is not None:
        raise PackError(f"{where} repeats the {name} line")
    record[field] = value


def parse_detail(raw: str) -> Mapping[str, dict]:
    """Parse `show vrf detail` (no VRF name) into VRF, address family and member records.

    Returns `vrfs` keyed by VRF name, `address_families` keyed by VRF name then
    `"afi safi"`, and `interfaces` mapping each canonical member to its VRF.
    `being_deleted` is True on a VRF (and a family) the device lists with
    `; being deleted`; the category decides what that means for each claim. Two
    import slots are read per family: `import_map` from `Import route-map: NAME`
    (`import map NAME`) and `import_from_global` from `Import route-map for <afi>
    <safi>: NAME` (`import <afi> <safi> map NAME`), which decode maps to the schema's
    `import_<afi>_<safi>`. Whether 17.06 prints both lines when both are configured
    needs a 17.06 capture with both configured; until then a family with both is
    uncertified. Only
    the address families the device prints are present: the published samples do
    not always print all four, so an unprinted family is not evidence of anything.
    Route targets are the ones printed under each family; a VRF-level route target
    cannot be told apart here until a 17.06 capture with VRF-level route targets
    shows how the device prints them.
    """
    state = _Detail()
    for text in _lines(raw, _DETAIL_WHERE):
        if text:
            state.line(text)
    return state.finish()


# show ip vrf interfaces


def parse_interfaces(raw: str) -> Mapping[str, dict]:
    """Parse `show ip vrf interfaces` into records keyed by canonical interface.

    The header alone is the published rendering of no member interface and
    returns an empty mapping. `unassigned` is a member with no IPv4 address:
    `ipv4_address=None`, `has_ipv4=False`. A 17.06 capture after an address removal
    confirms this. The read prints no prefix length, so `ipv4_address` is an
    address only; the length comes from `vrf.ip_interface`.
    """
    lines = [line for line in _lines(raw, _INTERFACES_WHERE) if line]
    if _V_HEADER.fullmatch(lines[0]) is None:
        raise PackError(f"{_INTERFACES_WHERE}: the output does not start with the column "
                        f"header {lines[0]!r}")
    members: dict[str, dict] = {}
    for text in lines[1:]:
        fields = text.split()
        if len(fields) != 4:
            raise PackError(f"{_INTERFACES_WHERE}: unrecognized line {text!r}")
        name = f.interface(PLATFORM.platform, fields[0], _INTERFACES_WHERE)
        where = f"{_INTERFACES_WHERE} interface {name}"
        if name in members:
            raise PackError(f"{_INTERFACES_WHERE}: duplicate interface {name}")
        address = fields[1]
        if address != "unassigned" and not is_canonical_ipv4(address):
            raise PackError(f"{where} has an invalid IP-Address {address!r}")
        if fields[3] not in _PROTOCOLS:
            raise PackError(f"{where} has an unknown protocol word {fields[3]!r}")
        members[name] = {"vrf": fields[2],
                         "ipv4_address": None if address == "unassigned" else address,
                         "has_ipv4": address != "unassigned",
                         "protocol": fields[3]}
    return members


# show ip route vrf NAME connected


def _classful(address: str) -> IPv4Network:
    first = int(address.split(".")[0])
    length = 8 if first < 128 else 16 if first < 192 else 24
    return IPv4Network(f"{address}/{length}", strict=False)


def _table_header(lines: list[str], pattern: re.Pattern, where: str) -> tuple[re.Match, int]:
    """Match the table line, then the legend; return (table match, next index)."""
    text = [(index, line) for index, line in enumerate(lines) if line]
    first = text[0][1]
    table = pattern.fullmatch(first)
    if table is None:
        raise PackError(f"{where}: the output does not start with the table line {first!r}")
    if len(text) < 2 or not text[1][1].startswith("Codes: ") or \
            _LEGEND.fullmatch(text[1][1]) is None:
        raise PackError(f"{where}: the table line is not followed by the codes legend")
    position = text[1][0] + 1
    return table, position


def parse_connected(raw: str) -> Mapping[str, object]:
    """Parse `show ip route vrf NAME connected` into connected and local routes.

    Returns the VRF name the device printed (decode checks it against the read's
    parameter), `table_exists`, `missing_form`, and `routes` keyed by canonical
    prefix. The error line `% IP routing table vrf NAME does not exist` or `% IP
    routing table NAME does not exist`, alone, gives `table_exists=False` and names
    the wording in `missing_form` (`with_vrf` or `without_vrf`), so the value can be
    tied to the wording a 17.06 baseline capture certifies. The first wording is from a
    published CSR1000v 16.4.1 capture; the second is the schema's. A table with a
    header and no route is an empty table. Any route code other than C or L is
    refused, because a connected read never prints one.
    """
    lines = _lines(raw, _CONNECTED_WHERE)
    body = [line for line in lines if line]
    for form, pattern in _NO_TABLE.items():
        missing = pattern.fullmatch(body[0])
        if missing is None:
            continue
        if len(body) != 1:
            raise PackError(f"{_CONNECTED_WHERE}: text after the missing-table line")
        return {"vrf": missing["name"], "table_exists": False, "missing_form": form,
                "gateway": None, "routes": {}}
    table, position = _table_header(lines, _TABLE, _CONNECTED_WHERE)
    where = f"{_CONNECTED_WHERE} VRF {table['name']}"
    gateway, routes, subnet = None, {}, None
    seen_gateway = False
    for text in lines[position:]:
        if not text:
            continue
        if not seen_gateway:
            gate = _GATEWAY.fullmatch(text)
            if gate is not None:
                seen_gateway = True
                gateway = None if gate["gateway"] is None else {
                    "gateway": gate["gateway"], "network": gate["network"]}
            elif _LEGEND.fullmatch(text) is None:
                raise PackError(f"{where}: unrecognized legend line {text!r}")
            continue
        header = _SUBNETTED.fullmatch(text) or _VARIABLE.fullmatch(text)
        if header is not None:
            if not is_canonical_ipv4(header["net"]):
                raise PackError(f"{where}: invalid network in {text!r}")
            subnet = (header["net"], _int(header["length"]), header.re is _SUBNETTED)
            continue
        prefix, record = _connected_route(text, subnet, where)
        if prefix in routes:
            raise PackError(f"{where}: duplicate route {prefix}")
        routes[prefix] = record
    if not seen_gateway:
        raise PackError(f"{where}: the legend is not followed by the gateway line")
    return {"vrf": table["name"], "table_exists": True, "missing_form": None,
            "gateway": gateway, "routes": routes}


def _connected_route(text: str, subnet, where: str) -> tuple[str, dict]:
    match = _ROUTE.fullmatch(text)
    if match is None:
        raise PackError(f"{where}: unrecognized line {text!r}")
    code = match["code"]
    if code not in _CONNECTED_CODES:
        raise PackError(f"{where}: route code {code!r} is not a connected or local route "
                        f"in {text!r}")
    direct = _DIRECT.fullmatch(match["rest"])
    if direct is None:
        raise PackError(f"{where}: unrecognized route line {text!r}")
    written = match["prefix"]
    if "/" in written:
        prefix = f.checked(where, f.prefix, written)
    else:
        if subnet is None or not subnet[2]:
            raise PackError(f"{where}: route {written} has no length and no single-mask "
                            "heading gives one")
        net, length = subnet[0], subnet[1]
        if not is_canonical_ipv4(written) or _classful(written) != _classful(net) or \
                IPv4Address(net) != _classful(net).network_address:
            raise PackError(f"{where}: route {written} is outside its heading {net}")
        prefix = f.checked(where, f.prefix, f"{written}/{length}")
    return prefix, {"code": code, "type": _CONNECTED_CODES[code],
                    "interface": f.interface(PLATFORM.platform, direct["interface"], where)}


# show ipv6 route vrf NAME connected


def parse_connected6(raw: str) -> Mapping[str, object]:
    """Parse `show ipv6 route vrf NAME connected` into connected and local routes.

    Each route is a code line and exactly one `via` line. Codes C, L and LC are
    admitted, C with `directly connected` and L or LC with `receive`. `entries` is
    the count the device printed; whether it counts the filtered or the whole table
    is not measured, so it is recorded and never checked.
    """
    lines = _lines(raw, _CONNECTED6_WHERE)
    table, position = _table_header(lines, _TABLE6, _CONNECTED6_WHERE)
    where = f"{_CONNECTED6_WHERE} VRF {table['name']}"
    routes: dict[str, dict] = {}
    pending: tuple[str, str] | None = None
    in_legend = True
    for text in lines[position:]:
        if not text:
            continue
        match = _ROUTE6.fullmatch(text)
        if in_legend and match is None:
            if _LEGEND.fullmatch(text) is None:
                raise PackError(f"{where}: unrecognized legend line {text!r}")
            continue
        in_legend = False
        if match is not None:
            if pending is not None:
                raise PackError(f"{where}: route {pending[0]} has no via line")
            pending = _route6(match, text, routes, where)
            continue
        via = _VIA6.fullmatch(text)
        if via is None or pending is None:
            raise PackError(f"{where}: unrecognized line {text!r}")
        prefix, code = pending
        kind, expected = _CONNECTED6_CODES[code]
        if via["kind"] != expected:
            raise PackError(f"{where}: route {prefix} code {code} is '{via['kind']}'")
        routes[prefix] = {"code": code, "type": kind,
                          "interface": f.interface(PLATFORM.platform, via["interface"], where)}
        pending = None
    if pending is not None:
        raise PackError(f"{where}: route {pending[0]} has no via line")
    return {"vrf": table["name"], "table_exists": True,
            "entries": _int(table["entries"]), "routes": routes}


def _route6(match: re.Match, text: str, routes: dict, where: str) -> tuple[str, str]:
    code = match["code"]
    if code not in _CONNECTED6_CODES:
        raise PackError(f"{where}: route code {code!r} is not a connected or local route "
                        f"in {text!r}")
    if match["rest"]:
        raise PackError(f"{where}: unrecognized route line {text!r}")
    prefix = f.checked(where, f.prefix, match["prefix"])
    if prefix in routes:
        raise PackError(f"{where}: duplicate route {prefix}")
    return prefix, code


# show ip interface and show ipv6 interface
#
# Both reads print one block per interface, opened by a header line. A header is
# the only line of its shape, so blocks are bounded by headers whatever the
# indentation (published samples differ). Inside a block, a line that starts with
# one of the prefixes the parser reads must match that field's grammar exactly, or
# the read is refused. Any other line is interface detail no claim reads and is
# placed as such; its text never enters a value.

_IF_HEADER = re.compile(r"(?P<name>\S+) is (?P<status>[^,]+), line protocol is (?P<protocol>.+)")
# Words from the published samples, and `down` from the IOS command reference.
_IF_STATUS = frozenset({"up", "down", "administratively down", "deleted"})
_IF_PROTOCOL = frozenset({"up", "down"})
_VRF_LINE = re.compile(r'VPN Routing/Forwarding "(?P<vrf>[^"\s]+)"')
# Lines that mention a VPN routing table but are not the interface's own VRF.
_OTHER_VRF_LINES = (re.compile(r'Tunnel VPN Routing/Forwarding "[^"\s]+"'),
                    re.compile(r"Downstream VPN Routing/Forwarding"))
_UNNUMBERED = re.compile(r"Interface is unnumbered\. Using address of (?P<from>\S+)"
                         r"(?: \((?P<address>[\d.]+)\))?")

_ADDRESS4 = re.compile(r"Internet address is (?P<address>[\d.]+)/(?P<length>\d+)")
_SECONDARY4 = re.compile(r"Secondary address (?P<address>[\d.]+)/(?P<length>\d+)")
_DISABLED4 = "Internet protocol processing disabled"
_NEGOTIATED4 = re.compile(r"Internet address will be negotiated using "
                          r"(?P<method>DHCP|IKEv2 Modeconfig)")
_FIELDS4 = ("Internet address", "Internet protocol", "Secondary address",
            "Interface is unnumbered", "VPN Routing/Forwarding")

_STATE6 = re.compile(r"IPv6 is (?P<state>enabled|tentative), link-local address is "
                     r"(?P<address>[0-9A-Fa-f:]+)(?: \[(?P<flags>[A-Z]+(?:/[A-Z]+)*)\])?")
_GLOBAL6_HEAD = "Global unicast address(es):"
_NO_GLOBAL6 = "No global unicast address is configured"
_GLOBAL6 = re.compile(r"(?P<address>[0-9A-Fa-f:.]+), subnet is (?P<network>[0-9A-Fa-f:.]+)/"
                      r"(?P<length>\d+)(?: \[(?P<flags>[A-Z]+(?:/[A-Z]+)*)\])?")
_LIFETIME6 = re.compile(r"valid lifetime \d+ preferred lifetime \d+")
# Address flags seen in the published samples; any other flag is refused until captured.
_FLAGS6 = frozenset({"TEN", "EUI", "ANY"})
_FIELDS6 = ("IPv6 is", "Global unicast", "No global unicast", "Interface is unnumbered",
            "VPN Routing/Forwarding")


def _blocks(raw: object, where: str) -> list[tuple[re.Match, list[str]]]:
    """Split the output into (header match, body lines), refusing error text."""
    blocks: list[tuple[re.Match, list[str]]] = []
    for text in _lines(raw, where):
        if not text:
            continue
        if text.startswith("%"):
            raise PackError(f"{where}: the device printed an error {text!r}")
        header = _IF_HEADER.fullmatch(text)
        if header is not None:
            blocks.append((header, []))
        elif not blocks:
            raise PackError(f"{where}: text before the first interface {text!r}")
        else:
            blocks[-1][1].append(text)
    return blocks


def _if_record(header: re.Match, seen: dict, where: str) -> tuple[str, str, dict]:
    printed = header["name"]
    name = f.interface(PLATFORM.platform, printed, where)
    at = f"{where} interface {name}"
    if name != printed:
        raise PackError(f"{at}: the header name {printed!r} is not in canonical form")
    if name in seen:
        raise PackError(f"{where}: duplicate interface {name}")
    if header["status"] not in _IF_STATUS:
        raise PackError(f"{at} has an unknown interface status {header['status']!r}")
    if header["protocol"] not in _IF_PROTOCOL:
        raise PackError(f"{at} has an unknown line protocol {header['protocol']!r}")
    return name, at, {"status": header["status"], "protocol": header["protocol"], "vrf": None,
                      "unnumbered_from": None}


def _common_line(text: str, record: dict, at: str) -> bool:
    """The VRF and unnumbered lines, shared by both reads."""
    match = _VRF_LINE.fullmatch(text)
    if match is not None:
        if record["vrf"] is not None:
            raise PackError(f"{at} repeats the VPN Routing/Forwarding line")
        record["vrf"] = match["vrf"]
        return True
    if "VPN Routing/Forwarding" in text:
        if any(pattern.fullmatch(text) for pattern in _OTHER_VRF_LINES):
            return True
        raise PackError(f"{at}: unrecognized VPN Routing/Forwarding line {text!r}")
    match = _UNNUMBERED.fullmatch(text)
    if match is not None:
        if record["unnumbered_from"] is not None:
            raise PackError(f"{at} repeats the unnumbered line")
        record["unnumbered_from"] = f.interface(PLATFORM.platform, match["from"], at)
        if match["address"] is not None and not is_canonical_ipv4(match["address"]):
            raise PackError(f"{at} has an invalid unnumbered address in {text!r}")
        return True
    return False


def _address4(match: re.Match, at: str) -> str:
    address, length = match["address"], match["length"]
    if not is_canonical_ipv4(address) or length != str(int(length)) or not 0 < int(length) <= 32:
        raise PackError(f"{at} has an invalid address {address}/{length}")
    return f.checked(at, f.interface_address, address, int(length))


def _ip_block(body: list[str], record: dict, at: str) -> dict:
    record.update(ipv4=None, ipv4_secondary=[], negotiated_by=None)
    sources: list[str] = []
    for text in body:
        unnumbered = record["unnumbered_from"]
        if _common_line(text, record, at):
            if unnumbered is None and record["unnumbered_from"] is not None:
                sources.append("unnumbered")
            continue
        match = _ADDRESS4.fullmatch(text)
        if match is not None:
            sources.append("address")
            record["ipv4"] = _address4(match, at)
            continue
        match = _SECONDARY4.fullmatch(text)
        if match is not None:
            value = _address4(match, at)
            if value in record["ipv4_secondary"]:
                raise PackError(f"{at} repeats the secondary address {value}")
            record["ipv4_secondary"].append(value)
            continue
        if text == _DISABLED4:
            sources.append("disabled")
            continue
        match = _NEGOTIATED4.fullmatch(text)
        if match is not None:
            sources.append("negotiated")
            record["negotiated_by"] = match["method"]
            continue
        if text.startswith(_FIELDS4):
            raise PackError(f"{at}: unrecognized line {text!r}")
    if len(sources) != 1:
        stated = ", ".join(sources) if sources else "none"
        raise PackError(f"{at} must state exactly one IPv4 address line; it states {stated}")
    source = sources[0]
    if record["ipv4_secondary"] and source != "address":
        raise PackError(f"{at} has a secondary address but no primary address")
    if record["ipv4"] in record["ipv4_secondary"]:
        raise PackError(f"{at} lists its primary address as a secondary")
    record["ipv4_secondary"] = tuple(record["ipv4_secondary"])
    record["ipv4_source"] = source
    record["has_ipv4"] = {"address": True, "disabled": False}.get(source)
    return record


def parse_ip_interface(raw: str) -> Mapping[str, dict]:
    """Parse `show ip interface` into records keyed by canonical interface.

    The IPv4 address and line-protocol read: the source of `ipv4` (address and
    length, host bits kept), `has_ipv4` and `protocol` for `vrf_interface`, beside
    the membership read `vrf.interfaces`. Each record states:
    - `status` and `protocol` from the header, each from its documented vocabulary;
    - `vrf`: the name in `VPN Routing/Forwarding "NAME"`, or None when the block
      prints no such line. None is not `default`: IOS prints no VRF line for an
      interface with IP processing disabled whatever its VRF, so decode takes
      membership from `vrf.interfaces` and refuses a disagreement;
    - `ipv4_source`: exactly one of `address` (`Internet address is A/L`),
      `disabled` (`Internet protocol processing disabled`), `negotiated`
      (`Internet address will be negotiated using DHCP|IKEv2 Modeconfig`) or
      `unnumbered` (`Interface is unnumbered. Using address of NAME (A)`);
    - `has_ipv4`: True for `address`, False for `disabled`, None for `negotiated`
      and `unnumbered`, where the read shows no address of the interface's own and
      the schema has no value yet;
    - `ipv4_secondary`, `negotiated_by`, `unnumbered_from` (canonical).
    """
    records: dict[str, dict] = {}
    for header, body in _blocks(raw, _IP_WHERE):
        name, at, record = _if_record(header, records, _IP_WHERE)
        records[name] = _ip_block(body, record, at)
    return records


def _address6(match: re.Match, at: str) -> tuple[str, tuple[str, ...]]:
    address, network, length = match["address"], match["network"], match["length"]
    try:
        if not isinstance(ip_address(address), IPv6Address) or length != str(int(length)):
            raise ValueError(address)
        value = IPv6Interface(f"{address}/{length}")
        printed = f.prefix(f"{network}/{length}")
    except (ValueError, f.FieldFormError) as error:
        raise PackError(f"{at} has an invalid address {address}, subnet {network}/{length}") \
            from error
    if str(value.network) != printed:
        raise PackError(f"{at}: address {address} is not in its printed subnet {printed}")
    return str(value), _flags6(match["flags"], at)


def _flags6(flags: str | None, at: str) -> tuple[str, ...]:
    words = tuple(flags.split("/")) if flags else ()
    unknown = sorted(set(words) - _FLAGS6)
    if unknown or len(set(words)) != len(words):
        raise PackError(f"{at} has unknown or repeated address flags {flags!r}")
    return words


def _ip6_block(body: list[str], record: dict, at: str) -> dict:
    record.update(ipv6_state=None, link_local=None, link_local_flags=(), ipv6=[],
                  ipv6_flags={})
    globals_state = None      # None, "heading" (open list), "listed", "none"
    for text in body:
        if globals_state == "heading" or globals_state == "listed":
            match = _GLOBAL6.fullmatch(text)
            if match is not None:
                value, flags = _address6(match, at)
                if value in record["ipv6_flags"]:
                    raise PackError(f"{at} repeats the global address {value}")
                record["ipv6"].append(value)
                record["ipv6_flags"][value] = flags
                globals_state = "listed"
                continue
            if globals_state == "listed" and _LIFETIME6.fullmatch(text):
                continue
            if globals_state == "heading":
                raise PackError(f"{at}: the global unicast heading lists no address")
            globals_state = "closed"
        if _common_line(text, record, at):
            continue
        match = _STATE6.fullmatch(text)
        if match is not None:
            if record["ipv6_state"] is not None:
                raise PackError(f"{at} repeats the IPv6 state line")
            record["ipv6_state"] = match["state"]
            try:
                link_local = IPv6Address(match["address"])
            except ValueError as error:
                raise PackError(f"{at} has an invalid link-local address") from error
            if not link_local.is_link_local:
                raise PackError(f"{at}: {match['address']} is not a link-local address")
            record["link_local"] = str(link_local)
            record["link_local_flags"] = _flags6(match["flags"], at)
            continue
        if text in (_GLOBAL6_HEAD, _NO_GLOBAL6):
            if globals_state is not None:
                raise PackError(f"{at} states its global unicast addresses twice")
            globals_state = "heading" if text == _GLOBAL6_HEAD else "none"
            continue
        if _GLOBAL6.fullmatch(text):
            raise PackError(f"{at}: global address line outside its heading {text!r}")
        if text.startswith(_FIELDS6):
            raise PackError(f"{at}: unrecognized line {text!r}")
    if globals_state == "heading":
        raise PackError(f"{at}: the global unicast heading lists no address")
    if record["ipv6_state"] is None:
        raise PackError(f"{at} states no IPv6 state line")
    if globals_state is None:
        raise PackError(f"{at} states no global unicast address line")
    record["ipv6"] = tuple(record["ipv6"])
    if record["unnumbered_from"] is not None:
        if record["ipv6"]:
            raise PackError(f"{at} is unnumbered and lists a global address")
        record["has_ipv6"] = None
    else:
        record["has_ipv6"] = bool(record["ipv6"])
    return record


def parse_ipv6_interface(raw: str) -> Mapping[str, dict]:
    """Parse `show ipv6 interface` into records keyed by canonical interface.

    The IPv6 address read: the source of the IPv6 address
    length in the `(ipv6, unicast)` cell. Each record states `status`, `protocol`
    and `vrf` as `parse_ip_interface` does, `ipv6_state` (`enabled` or
    `tentative`), `link_local`, and `ipv6`: every global unicast address with its
    length, host bits kept, in the order printed, each checked against the subnet
    the device prints beside it. `ipv6_flags` keeps the printed flags per address
    (`TEN`, `EUI`, `ANY`; a tentative address is not yet usable). `has_ipv6` is
    False when the device prints `No global unicast address is configured`, and
    None for an unnumbered interface.

    Whether the read lists interfaces with IPv6 disabled, and in what words, is
    needs a 17.06 capture of a VRF member; until then any other `IPv6 is` line is
    refused. An empty output is
    not a documented rendering and is refused.
    """
    records: dict[str, dict] = {}
    for header, body in _blocks(raw, _IP6_WHERE):
        name, at, record = _if_record(header, records, _IP6_WHERE)
        records[name] = _ip6_block(body, record, at)
    return records
