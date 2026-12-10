# SPDX-License-Identifier: GPL-3.0-or-later
"""VRF read parsers for IOS-XE.

Pure functions over command text. Nothing here is registered. Every parser here
has been re-run byte for byte on the converg lab captures of 2026-09-28 (c8000v,
IOS XE 17.06.05; tests/unit/fixtures/CAPTURE-NOTES.md, "VRF captures") and passes
on every capture of its read; each docstring names the renderings those captures
certify and the ones that stay uncertified. The grammars were first written from
published samples:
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

A record whose key was read but one of whose values is outside the certified
tables is not a refusal of the read: the parser returns `contract.ParseResult`
with one `contract.Unreadable` part per such value, keeps the record's other
fields, and reads every other record. The cases are an interface name of an
undeclared type (`vrf_fields.UnknownInterfacePart`, reason `uncertified_name`), a
status, protocol or address-flag word outside its vocabulary (`unknown_word`), and
a family printing two export route-maps where one slot is modelled
(`unmodelled_kind`). A parser with no part returns the bare mapping. `KEY_DOMAINS`
names the key space of each read's parts.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Interface, ip_address

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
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
    "No import route-map": "import",
    "No global export route-map": "export_global",
    "No export route-map": "export",
}
# Route-map line slots. IOS 17.06 keeps one import route-map per address family:
# `import map NAME` and `import ipv4 unicast map NAME` write the same device object
# and the later line replaces the earlier (the `LI5__` VRF captures, files 006 and
# 007). Its three renderings, `Import route-map for <afi> <safi>: NAME`, `Import
# route-map: NAME` and `No import route-map`, are therefore one slot, printed once.
_SLOT_NAMES = {
    "import": "import route-map",
    "export_global": "global export route-map",
    "export": "export route-map",
}
# How the import slot was printed. Only `for_family` and `none` are certified on
# 17.06; `plain` is the form without the family suffix, accepted as the same slot
# and uncertified until a capture of `import map NAME` alone.
IMPORT_FORMS = frozenset({"for_family", "plain", "none"})
# The export slot mirrors the import slot: one export route-map per family, from the
# family spelling (`export ipv4 unicast PREFIX map NAME`, printed `Global export
# route-map for <afi> <safi>: NAME (prefix limit: N)` in the published Genie
# sample), the plain spelling (`export map NAME`, printed `Export route-map: NAME`),
# or neither. 17.06 prints both lines for every active family (`No global export
# route-map` and `No export route-map` in every capture); `none` is certified, the
# other two forms are uncertified until the capture of both export spellings on one
# family.
EXPORT_FORMS = frozenset({"for_family", "plain", "none"})
_EXPORT_CLOSES = "the capture of both export spellings on one family"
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
_NO_TABLE6 = re.compile(r"% IPv6 routing table (?P<name>\S+) does not exist")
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

    def __init__(self, *, allow_missing_format=False) -> None:
        self.allow_missing_format = allow_missing_format
        self.vrfs: dict[str, dict] = {}
        self.families: dict[str, dict[str, dict]] = {}
        self.members: dict[str, str] = {}
        self.vrf: dict | None = None
        self.family: dict | None = None
        # Members of an undeclared type, by printed name, and the parts they make.
        self.unknown: dict[str, str] = {}
        self.parts: list[c.Unreadable] = []
        self.section = "none"
        self.rt_way: str | None = None
        self.deleting = False
        self.footer = False

    # Each handler returns True when it placed the line.
    def line(self, text: str) -> None:
        if self.footer:
            raise PackError(f"{_DETAIL_WHERE}: text after the being-deleted footer (type {type(text).__name__})")
        if self._vrf_header(text) or self._family_header(text) or self._footer(text):
            return
        if self.vrf is None:
            raise PackError(f"{_DETAIL_WHERE}: text before the first VRF (type {type(text).__name__})")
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
        raise PackError(f"{where}: unrecognized line (type {type(text).__name__})")

    def finish(self) -> dict | c.ParseResult:
        self._close_vrf()
        if not self.vrfs:
            raise PackError(f"{_DETAIL_WHERE}: the output lists no VRF")
        if self.deleting and not self.footer:
            raise PackError(f"{_DETAIL_WHERE}: a VRF is being deleted but the footer is missing")
        return f.result({"vrfs": self.vrfs, "address_families": self.families,
                         "interfaces": self.members}, self.parts)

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
            "_listed": 0, "_unread": False,
        }
        self.families[name] = {}
        self.section = "vrf"
        return True

    def _close_vrf(self) -> None:
        self._close_family()
        if self.vrf is None:
            return
        where = f"{_DETAIL_WHERE} VRF {self.vrf['name']}"
        if self.vrf["cli_format"] is None and not self.allow_missing_format:
            raise PackError(f"{where} has no CLI format line")
        if self.vrf["interfaces"] is None:
            raise PackError(f"{where} states no interfaces line")
        if self.section == "interfaces" and not self.vrf["_listed"]:
            raise PackError(f"{where}: the interfaces heading lists no interface")
        record = dict(self.vrf)
        name = record.pop("name")
        record.pop("_listed")
        record["interfaces"] = tuple(record["interfaces"])
        if record.pop("_unread"):
            # A member of an undeclared type was listed: the list is a part.
            del record["interfaces"]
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
            _once(vrf, "description", f.description_digest(match["text"]), where, "description")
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
            self.vrf["_listed"] += 1
            try:
                name = f.interface(PLATFORM.platform, token, where, key=self.vrf["name"],
                                   fields=("interfaces",), text=text)
            except f.UnknownInterfacePart as part:
                # The member is kept by its printed name only to refuse a repeat.
                owner = self.unknown.get(token)
                if owner is not None:
                    raise PackError(f"{where}: interface {token} is also listed in VRF "
                                    f"{owner}") from part
                self.unknown[token] = self.vrf["name"]
                self.vrf["_unread"] = True
                self.parts.append(part.unreadable())
                continue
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
            raise PackError(f"{_DETAIL_WHERE}: address family before the first VRF (type {type(text).__name__})")
        if self.vrf["interfaces"] is None:
            raise PackError(f"{self._where()} states no interfaces line before its "
                            "address families")
        if self.section == "interfaces" and not self.vrf["_listed"]:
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
            import_field(match["afi"], match["safi"]): None, "import_form": None,
            export_field(match["afi"], match["safi"]): None, "export_form": None,
            "route_limit": None, "route_count": None,
            "label_protocol": None, "label_mode": None,
            "_slots": set(), "_exports": [],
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
        exports = family.pop("_exports")
        key = family.pop("key")
        if family["active"]:
            for way in ("export", "import"):
                if family[f"rt_{way}"] is None:
                    raise PackError(f"{where} states no {way} route-target line")
            for slot in ("import", "export_global", "export"):
                if slot not in slots:
                    raise PackError(f"{where} states no {_SLOT_NAMES[slot]} line")
            self._export_slot(family, key, exports)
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

    def _export_slot(self, family: dict, key: str, exports: list) -> None:
        """Preserve the legacy combined slot and expose independently read slots.

        When both export lines name maps, the old combined field remains a part.
        The operational category projection consumes export_plain and
        export_global independently, as the device prints them.
        """
        field = export_field(*key.split())
        if not exports:
            family["export_form"] = "none"
        elif len(exports) == 1:
            family["export_form"], family[field] = exports[0][:2]
        else:
            family["export_plain"] = next(value for form, value, _text in exports if form == "plain")
            family["export_global"] = next(value for form, value, _text in exports if form == "for_family")
            del family[field], family["export_form"]
            self.parts.append(f.part(self.vrf["name"], (field,), f.UNMODELLED_KIND,
                                     exports[-1][2], _EXPORT_CLOSES))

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
            if _NO_MAP[text] == "import":
                family["import_form"] = "none"
            return True
        match = _IMPORT_MAP.fullmatch(text)
        if match is not None:
            self._slot("import")
            family[import_field(*family["key"].split())] = {"map": match["map"],
                                                            "limit_or_prefix": None}
            family["import_form"] = "plain"
            return True
        match = _EXPORT_MAP.fullmatch(text)
        if match is not None:
            self._slot("export")
            family["_exports"].append(("plain", {"map": match["map"], "limit_or_prefix": None},
                                       text))
            return True
        for pattern, slot in ((_IMPORT_GLOBAL, "import"), (_EXPORT_GLOBAL, "export_global")):
            match = pattern.fullmatch(text)
            if match is not None:
                if f"{match['afi']} {match['safi']}" != family["key"]:
                    raise PackError(f"{where}: route-map line names another address "
                                    f"family (type {type(text).__name__})")
                self._slot(slot)
                limit = None if match["limit"] is None else _int(match["limit"])
                if slot == "import":
                    family[import_field(match["afi"], match["safi"])] = {
                        "map": match["map"], "limit_or_prefix": limit}
                    family["import_form"] = "for_family"
                else:
                    family["_exports"].append(
                        ("for_family", {"map": match["map"], "limit_or_prefix": limit}, text))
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


def import_field(afi: str, safi: str) -> str:
    """The family record field that holds the one import route-map slot of a family.

    `import_ipv4_unicast` for the ipv4 unicast family; the other families follow the same pattern
    (`import_ipv4_multicast`, `import_ipv6_unicast`, ...), which the module's
    `import_config.map` under those families and `import_config.ipv4.multicast`
    express. No capture prints a route-map in those families yet.
    """
    return f"import_{afi}_{safi}"


def export_field(afi: str, safi: str) -> str:
    """The family record field that holds the one export route-map slot of a family.

    `export_<afi>_<safi>`, value `{"map", "limit_or_prefix"}` or None, beside
    `export_form` (`EXPORT_FORMS`), as `import_field` is beside `import_form`.
    """
    return f"export_{afi}_{safi}"


def af_record(parsed: Mapping, vrf: str, afi: str, safi: str) -> dict | None:
    """The `vrf_af` record of one VRF in the `(afi, safi)` cell.

    The parser names the route-map slots per family (`import_ipv4_unicast`,
    `export_ipv4_unicast`); in the cell's record they are the schema's one `import`
    and one `export` field, so a row is `Row(vrf, import)` in that cell and never a
    family-suffixed field on the `vrf` record. Every other family field is kept as
    parsed. None when the read does not print the family (no evidence either way);
    KeyError when the read does not list the VRF, which decode checks first.
    """
    family = parsed["address_families"][vrf].get(f"{afi} {safi}")
    if family is None:
        return None
    record = dict(family)
    for way, name in (("import", import_field(afi, safi)), ("export", export_field(afi, safi))):
        if name in record:
            record[way] = record.pop(name)
    return record


def af_unreadable(fields: frozenset | None, afi: str, safi: str) -> frozenset | None:
    """The fields a `vrf.detail` part leaves unread in the `(afi, safi)` cell's record.

    A slot part names the family's suffixed field; in its own cell that is `import`
    or `export` with its form. A part on another family, or on a VRF-level field such
    as `interfaces`, leaves nothing of this cell unread. None (the whole record)
    stays None.
    """
    if fields is None:
        return None
    unread = set()
    for way, name in (("import", import_field(afi, safi)), ("export", export_field(afi, safi))):
        if name in fields:
            unread |= {way, f"{way}_form"}
    return frozenset(unread)


def _once(record: dict, field: str, value: object, where: str, name: str) -> None:
    if record[field] is not None:
        raise PackError(f"{where} repeats the {name} line")
    record[field] = value


def parse_detail(raw: str, *, allow_missing_format=False) -> Mapping[str, dict] | c.ParseResult:
    """Parse `show vrf detail` (no VRF name) into VRF, address family and member records.

    Returns `vrfs` keyed by VRF name, `address_families` keyed by VRF name then
    `"afi safi"`, and `interfaces` mapping each canonical member to its VRF.
    Certified on c8000v 17.06.05 by the 2026-09-28 VRF captures
    (tests/unit/fixtures/vrf-captures-2026-09-28/, CAPTURE-NOTES.md). What the
    captures fixed:

    - Every VRF the device holds is listed, the containerlab management VRF
      `clab-mgmt` (Gi1) included; it is an ordinary VRF. IOS never lists `default`.
    - 17.06 prints all four address families of every VRF, active ones with a
      table id and the others as `not active`, so `active` reads from this read
      alone. Older published samples print fewer; a family the output does not
      print is missing from `address_families[vrf]`, which is no evidence either
      way, never `active=False`.
    - `being_deleted` is True on a VRF line and a family line that end with `;
      being deleted`, and the `* Being deleted` footer is then required (the VRF
      deletion capture).
    - `rt_export` and `rt_import` are the effective route targets of the family:
      its own, or, for a family with none of its own, the VRF-level ones it
      inherits (the VRF-level route target captures). The configured sets
      (`rt_export_configured`, `rt_import_configured`) are not printed here; they
      come from the `vrf.config` read, so this read never carries them.
      `vrf_level_route_targets` gives the one VRF-level value this read proves.
    - One import route-map slot per family: the field
      `import_<afi>_<safi>` (see `import_field`) holds `{"map", "limit_or_prefix"}`
      from `Import route-map for <afi> <safi>: NAME (prefix limit: N)`, or from the
      plain `Import route-map: NAME` with `limit_or_prefix` None, and is None after
      `No import route-map`. `import_form` records which line filled it; `plain` is
      uncertified. `allow_evpn` is not printed by this read and is left out.
    - One export route-map slot per family, the same way: `export_<afi>_<safi>` and
      `export_form` (see `export_field` and `EXPORT_FORMS`) from the two export lines
      17.06 prints. Two export route-maps in one family are a part on the VRF
      (`unmodelled_kind`), the slot fields left out. `af_record` places both slots in
      a cell's record.
    - A member whose type no table declares is a part on the VRF that listed it
      (`interfaces`, reason `uncertified_name`): that VRF's `interfaces` field is
      left out, its other fields and its known members are read. A printed name
      listed twice is still refused.
    - Membership is this read's; `membership` joins it with the IPv4 reads.
    """
    state = _Detail(allow_missing_format=allow_missing_format)
    for text in _lines(raw, _DETAIL_WHERE):
        if text:
            state.line(text)
    return state.finish()


def vrf_level_route_targets(parsed: Mapping, vrf: str) -> dict[str, frozenset]:
    """The VRF-level route targets this read proves, per direction.

    IOS inherits a VRF-level route target into every active family that has no
    route target of its own in that direction (the VRF-level route target
    captures). So an active family that prints no route target in a direction proves no
    VRF-level route target exists in that direction: the value is `frozenset()`.
    When every active family prints one, this read cannot tell own from inherited,
    and the direction is left out, an absent field for decode until the `vrf.config`
    read exists. Families that are not active say nothing and are skipped.

    Keys are `rt_export` and `rt_import`. A VRF the read does not list raises
    KeyError; decode checks presence first.
    """
    families = [family for family in parsed["address_families"][vrf].values()
                if family["active"]]
    result: dict[str, frozenset] = {}
    for way in ("export", "import"):
        if any(not family[f"rt_{way}"] for family in families):
            result[f"rt_{way}"] = frozenset()
    return result


# show ip vrf interfaces


def parse_interfaces(raw: str) -> Mapping[str, dict] | c.ParseResult:
    """Parse `show ip vrf interfaces` into records keyed by canonical interface.

    The header alone is the published rendering of no member interface and
    returns an empty mapping. `unassigned` is a member with no IPv4 address:
    `ipv4_address=None`, `has_ipv4=False` (certified on 17.06 by a capture of
    `vl1`, vasileft1, in CV_A with no address, protocol `down`). The read prints no
    prefix length, so `ipv4_address` is an address only; the length comes from
    `vrf.ip_interface`.

    The read is not a complete membership list on 17.06. A member of a VRF with no
    IPv4 address family is not printed at all: in the membership capture,
    Loopback102 in CV_B (no address family) is absent here while `show vrf detail`
    lists it under CV_B and `show ip interface` prints it with `Internet protocol
    processing disabled`. `vrf.detail` is the read that lists every member.

    A row whose interface type no table declares is a whole-record part keyed by the
    name as printed (`uncertified_name`); none of its columns is read. A protocol
    word other than `up` and `down` is a part on that row's `protocol` field
    (`unknown_word`). A name printed twice is refused, known type or not.
    """
    lines = [line for line in _lines(raw, _INTERFACES_WHERE) if line]
    if _V_HEADER.fullmatch(lines[0]) is None:
        raise PackError(f"{_INTERFACES_WHERE}: the output does not start with the column "
                        f"header (type {type(lines[0]).__name__})")
    members: dict[str, dict] = {}
    printed: set[str] = set()
    parts: list[c.Unreadable] = []
    for text in lines[1:]:
        fields = text.split()
        if len(fields) != 4:
            raise PackError(f"{_INTERFACES_WHERE}: unrecognized line (type {type(text).__name__})")
        if fields[0] in printed:
            raise PackError(f"{_INTERFACES_WHERE}: duplicate interface {fields[0]}")
        printed.add(fields[0])
        try:
            name = f.interface(PLATFORM.platform, fields[0], _INTERFACES_WHERE, text=text)
        except f.UnknownInterfacePart as part:
            parts.append(part.unreadable())
            continue
        where = f"{_INTERFACES_WHERE} interface {name}"
        if name in members:
            raise PackError(f"{_INTERFACES_WHERE}: duplicate interface {name}")
        address = fields[1]
        if address != "unassigned" and not is_canonical_ipv4(address):
            raise PackError(f"{where} has an invalid IP-Address (type {type(address).__name__})")
        record = {"vrf": fields[2],
                  "ipv4_address": None if address == "unassigned" else address,
                  "has_ipv4": address != "unassigned",
                  "protocol": fields[3]}
        if fields[3] not in _PROTOCOLS:
            del record["protocol"]
            parts.append(f.unknown_word(name, ("protocol",), text))
        members[name] = record
    return f.result(members, parts)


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
        raise PackError(f"{where}: the output does not start with the table line (type {type(first).__name__})")
    if len(text) < 2 or not text[1][1].startswith("Codes: ") or \
            _LEGEND.fullmatch(text[1][1]) is None:
        raise PackError(f"{where}: the table line is not followed by the codes legend")
    position = text[1][0] + 1
    return table, position


def parse_connected(raw: str) -> Mapping[str, object] | c.ParseResult:
    """Parse `show ip route vrf NAME connected` into connected and local routes.

    Returns the VRF name the device printed (decode checks it against the read's
    parameter), `table_exists`, `missing_form`, and `routes` keyed by canonical
    prefix. The error line `% IP routing table vrf NAME does not exist` or `% IP
    routing table NAME does not exist`, alone, gives `table_exists=False` and names
    the wording in `missing_form` (`with_vrf` or `without_vrf`). c8000v 17.06.05
    prints `with_vrf` (certified by the capture before any VRF change);
    `without_vrf` is the schema's wording and stays uncertified. A table with a
    header and no route is an empty table (certified by a capture with the member
    shut). Any route code other than C or L is refused, because a connected read
    never prints one. The connected and local routes of a new member were present
    one second after the change. A route whose interface type no table declares is
    a part on that prefix's `interface` field (`uncertified_name`); its code and
    type are read.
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
    parts: list[c.Unreadable] = []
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
                raise PackError(f"{where}: unrecognized legend line (type {type(text).__name__})")
            continue
        header = _SUBNETTED.fullmatch(text) or _VARIABLE.fullmatch(text)
        if header is not None:
            if not is_canonical_ipv4(header["net"]):
                raise PackError(f"{where}: invalid network in (type {type(text).__name__})")
            subnet = (header["net"], _int(header["length"]), header.re is _SUBNETTED)
            continue
        prefix, record = _connected_route(text, subnet, where, parts)
        if prefix in routes:
            raise PackError(f"{where}: duplicate route {prefix}")
        routes[prefix] = record
    if not seen_gateway:
        raise PackError(f"{where}: the legend is not followed by the gateway line")
    return f.result({"vrf": table["name"], "table_exists": True, "missing_form": None,
                     "gateway": gateway, "routes": routes}, parts)


def _route_interface(record: dict, printed: str, where: str, prefix: str, text: str,
                     parts: list) -> dict:
    """Set a route's canonical `interface`, or leave it out and add the part."""
    try:
        record["interface"] = f.interface(PLATFORM.platform, printed, where, key=prefix,
                                          fields=("interface",), text=text)
    except f.UnknownInterfacePart as part:
        parts.append(part.unreadable())
    return record


def _connected_route(text: str, subnet, where: str, parts: list) -> tuple[str, dict]:
    match = _ROUTE.fullmatch(text)
    if match is None:
        raise PackError(f"{where}: unrecognized line (type {type(text).__name__})")
    code = match["code"]
    if code not in _CONNECTED_CODES:
        raise PackError(f"{where}: route code (type {type(code).__name__}) is not a connected or local route "
                        f"in (type {type(text).__name__})")
    direct = _DIRECT.fullmatch(match["rest"])
    if direct is None:
        raise PackError(f"{where}: unrecognized route line (type {type(text).__name__})")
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
    return prefix, _route_interface({"code": code, "type": _CONNECTED_CODES[code]},
                                    direct["interface"], where, prefix, text, parts)


# show ipv6 route vrf NAME connected


def parse_connected6(raw: str) -> Mapping[str, object] | c.ParseResult:
    """Parse `show ipv6 route vrf NAME connected` into connected and local routes.

    Each route is a code line and exactly one `via` line. Codes C, L and LC are
    admitted, C with `directly connected` and L or LC with `receive`. `entries` is
    the count the device printed: it counts the whole table, not the connected
    routes shown (an IPv6 capture prints `1 entries` above no route), so it is recorded and
    never checked.

    When the family is not active in the VRF, 17.06 prints only `% IPv6 routing
    table NAME does not exist` (certified by the capture before the family was
    added): `table_exists=False`, `entries`
    None, no route. A route whose interface type no table declares is a part on
    that prefix's `interface` field, as in `parse_connected`.
    """
    lines = _lines(raw, _CONNECTED6_WHERE)
    body = [line for line in lines if line]
    missing = _NO_TABLE6.fullmatch(body[0])
    if missing is not None:
        if len(body) != 1:
            raise PackError(f"{_CONNECTED6_WHERE}: text after the missing-table line")
        return {"vrf": missing["name"], "table_exists": False, "entries": None, "routes": {}}
    table, position = _table_header(lines, _TABLE6, _CONNECTED6_WHERE)
    where = f"{_CONNECTED6_WHERE} VRF {table['name']}"
    routes: dict[str, dict] = {}
    parts: list[c.Unreadable] = []
    pending: tuple[str, str] | None = None
    in_legend = True
    for text in lines[position:]:
        if not text:
            continue
        match = _ROUTE6.fullmatch(text)
        if in_legend and match is None:
            if _LEGEND.fullmatch(text) is None:
                raise PackError(f"{where}: unrecognized legend line (type {type(text).__name__})")
            continue
        in_legend = False
        if match is not None:
            if pending is not None:
                raise PackError(f"{where}: route {pending[0]} has no via line")
            pending = _route6(match, text, routes, where)
            continue
        via = _VIA6.fullmatch(text)
        if via is None or pending is None:
            raise PackError(f"{where}: unrecognized line (type {type(text).__name__})")
        prefix, code = pending
        kind, expected = _CONNECTED6_CODES[code]
        if via["kind"] != expected:
            raise PackError(f"{where}: route {prefix} code {code} is '{via['kind']}'")
        routes[prefix] = _route_interface({"code": code, "type": kind}, via["interface"],
                                          where, prefix, text, parts)
        pending = None
    if pending is not None:
        raise PackError(f"{where}: route {pending[0]} has no via line")
    return f.result({"vrf": table["name"], "table_exists": True,
                     "entries": _int(table["entries"]), "routes": routes}, parts)


def _route6(match: re.Match, text: str, routes: dict, where: str) -> tuple[str, str]:
    code = match["code"]
    if code not in _CONNECTED6_CODES:
        raise PackError(f"{where}: route code (type {type(code).__name__}) is not a connected or local route "
                        f"in (type {type(text).__name__})")
    if match["rest"]:
        raise PackError(f"{where}: unrecognized route line (type {type(text).__name__})")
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

# Flags are captured whole, whatever their letters, so `_flags6` names an unknown
# flag instead of the line silently failing the grammar.
_STATE6 = re.compile(r"IPv6 is (?P<state>enabled|tentative), link-local address is "
                     r"(?P<address>[0-9A-Fa-f:]+)(?: \[(?P<flags>[^\]]*)\])?")
_GLOBAL6_HEAD = "Global unicast address(es):"
_NO_GLOBAL6 = "No global unicast address is configured"
_GLOBAL6 = re.compile(r"(?P<address>[0-9A-Fa-f:.]+), subnet is (?P<network>[0-9A-Fa-f:.]+)/"
                      r"(?P<length>\d+)(?: \[(?P<flags>[^\]]*)\])?")
# The one line that closes the global address list in every sample and capture.
# The list must end on it: a list cut short, or followed by anything else, is
# refused, so a truncated enumeration never reads as a complete shorter one.
_GLOBAL6_END = "Joined group address(es):"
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
            raise PackError(f"{where}: the device printed an error (type {type(text).__name__})")
        header = _IF_HEADER.fullmatch(text)
        if header is not None:
            blocks.append((header, []))
        elif not blocks:
            raise PackError(f"{where}: text before the first interface (type {type(text).__name__})")
        else:
            blocks[-1][1].append(text)
    return blocks


def _interface_blocks(raw: object, where: str, read_block) -> Mapping[str, dict] | c.ParseResult:
    """Records keyed by canonical interface, one per block, and the parts of the read.

    A header whose interface type no table declares is keyed by the name as printed:
    the whole block is one part (`uncertified_name`) and none of its lines is read,
    because nothing keyed by an uncanonical name can be joined. A known type printed
    in a short form is still refused (no capture shows that rendering), as is a
    name printed twice. A status or line-protocol word outside its vocabulary is a
    part on that field of the record (`unknown_word`); the block is read.
    """
    records: dict[str, dict] = {}
    printed: set[str] = set()
    parts: list[c.Unreadable] = []
    for header, body in _blocks(raw, where):
        shown = header["name"]
        if shown in printed:
            raise PackError(f"{where}: duplicate interface {shown}")
        printed.add(shown)
        try:
            name = f.interface(PLATFORM.platform, shown, where, text=header.group(0))
        except f.UnknownInterfacePart as part:
            parts.append(part.unreadable())
            continue
        at = f"{where} interface {name}"
        if name != shown:
            raise PackError(f"{at}: the header name (type {type(shown).__name__}) is not in canonical form")
        record = {"status": header["status"], "protocol": header["protocol"], "vrf": None,
                  "unnumbered_from": None, "_unnumbered": False}
        unread: set[str] = set()
        for field, words in (("status", _IF_STATUS), ("protocol", _IF_PROTOCOL)):
            if header[field] not in words:
                parts.append(f.unknown_word(name, (field,), header.group(0)))
                unread.add(field)
        record = read_block(body, record, at, name, parts, unread)
        del record["_unnumbered"]
        for field in unread:
            record.pop(field, None)
        records[name] = record
    return f.result(records, parts)


def _common_line(text: str, record: dict, at: str, name: str, parts: list,
                 unread: set) -> str | None:
    """The VRF and unnumbered lines, shared by both reads: which one, or None."""
    match = _VRF_LINE.fullmatch(text)
    if match is not None:
        if record["vrf"] is not None:
            raise PackError(f"{at} repeats the VPN Routing/Forwarding line")
        record["vrf"] = match["vrf"]
        return "vrf"
    if "VPN Routing/Forwarding" in text:
        if any(pattern.fullmatch(text) for pattern in _OTHER_VRF_LINES):
            return "other"
        raise PackError(f"{at}: unrecognized VPN Routing/Forwarding line (type {type(text).__name__})")
    match = _UNNUMBERED.fullmatch(text)
    if match is not None:
        if record["_unnumbered"]:
            raise PackError(f"{at} repeats the unnumbered line")
        record["_unnumbered"] = True
        try:
            record["unnumbered_from"] = f.interface(PLATFORM.platform, match["from"], at,
                                                    key=name, fields=("unnumbered_from",),
                                                    text=text)
        except f.UnknownInterfacePart as part:
            # Unnumbered is read; only the source interface's name is not.
            parts.append(part.unreadable())
            unread.add("unnumbered_from")
        if match["address"] is not None and not is_canonical_ipv4(match["address"]):
            raise PackError(f"{at} has an invalid unnumbered address in (type {type(text).__name__})")
        return "unnumbered"
    return None


def _address4(match: re.Match, at: str) -> str:
    address, length = match["address"], match["length"]
    if not is_canonical_ipv4(address) or length != str(int(length)) or not 0 < int(length) <= 32:
        raise PackError(f"{at} has an invalid address (type {type(address).__name__})/(type {type(length).__name__})")
    return f.checked(at, f.interface_address, address, int(length))


def _ip_block(body: list[str], record: dict, at: str, name: str, parts: list,
              unread: set) -> dict:
    record.update(ipv4=None, ipv4_secondary=[], negotiated_by=None)
    sources: list[str] = []
    for text in body:
        line = _common_line(text, record, at, name, parts, unread)
        if line is not None:
            if line == "unnumbered":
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
            raise PackError(f"{at}: unrecognized line (type {type(text).__name__})")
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


def parse_ip_interface(raw: str) -> Mapping[str, dict] | c.ParseResult:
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

    Certified on c8000v 17.06.05 by the membership capture (`show ip interface`): the `address` and
    `disabled` sources, `VPN Routing/Forwarding "clab-mgmt"` on Gi1 and `"CV_A"` on
    Loopback101, no VRF line on interfaces in the default VRF, and Loopback102 in
    CV_B (no IPv4 address family) printed with `Internet protocol processing
    disabled` and no VRF line. `negotiated` and `unnumbered` stay uncertified.

    Parts (`_interface_blocks`): a header of an undeclared interface type is a
    whole-record part keyed by the printed name; an unknown status or protocol word
    is a part on that field; an unnumbered source of an undeclared type is a part
    on `unnumbered_from` (the record is still unnumbered).
    """
    return _interface_blocks(raw, _IP_WHERE, _ip_block)


def _address6(match: re.Match, at: str) -> tuple[str, tuple[str, ...], list[str]]:
    address, network, length = match["address"], match["network"], match["length"]
    try:
        if not isinstance(ip_address(address), IPv6Address) or length != str(int(length)):
            raise ValueError(address)
        value = IPv6Interface(f"{address}/{length}")
        printed = f.prefix(f"{network}/{length}")
    except (ValueError, f.FieldFormError):
        raise PackError(f"{at} has an invalid address or subnet (type {type(address).__name__})") from None
    if str(value.network) != printed:
        raise PackError(f"{at}: address {address} is not in its printed subnet {printed}")
    return (str(value), *_flags6(match["flags"], at))


def _flags6(flags: str | None, at: str) -> tuple[tuple[str, ...], list[str]]:
    """The printed flags, and the words outside `_FLAGS6`, which the caller makes a part.

    An empty or repeated flag is not a word of any vocabulary: it is refused.
    """
    words = () if flags is None else tuple(flags.split("/"))
    if "" in words or len(set(words)) != len(words):
        raise PackError(f"{at} has empty or repeated address flags (type {type(flags).__name__})")
    return words, sorted(set(words) - _FLAGS6)


# A global address flag outside `_FLAGS6` leaves these fields of the record unread:
# whether the address is usable depends on its flags.
_GLOBAL6_FIELDS = ("ipv6", "has_ipv6", "ipv6_flags")


def _ip6_block(body: list[str], record: dict, at: str, name: str, parts: list,
               unread: set) -> dict:
    record.update(ipv6_state=None, link_local=None, link_local_flags=(), ipv6=[],
                  ipv6_flags={})
    globals_state = None      # None, "heading" (open list), "listed", "none", "closed"
    for text in body:
        if globals_state == "heading" or globals_state == "listed":
            match = _GLOBAL6.fullmatch(text)
            if match is not None:
                value, flags, unknown = _address6(match, at)
                if unknown:
                    parts.append(f.unknown_word(name, _GLOBAL6_FIELDS, text))
                    unread.update(_GLOBAL6_FIELDS)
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
            if text != _GLOBAL6_END:
                raise PackError(f"{at}: the global unicast address list is not closed by "
                                f"{_GLOBAL6_END!r}; unrecognized line (type {type(text).__name__})")
            globals_state = "closed"
            continue
        if _common_line(text, record, at, name, parts, unread) is not None:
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
            record["link_local_flags"], unknown = _flags6(match["flags"], at)
            if unknown:
                parts.append(f.unknown_word(name, ("link_local_flags",), text))
                unread.add("link_local_flags")
            continue
        if text in (_GLOBAL6_HEAD, _NO_GLOBAL6):
            if globals_state is not None:
                raise PackError(f"{at} states its global unicast addresses twice")
            globals_state = "heading" if text == _GLOBAL6_HEAD else "none"
            continue
        if _GLOBAL6.fullmatch(text):
            raise PackError(f"{at}: global address line outside its heading (type {type(text).__name__})")
        if text.startswith(_FIELDS6):
            raise PackError(f"{at}: unrecognized line (type {type(text).__name__})")
    if globals_state == "heading":
        raise PackError(f"{at}: the global unicast heading lists no address")
    if globals_state == "listed":
        raise PackError(f"{at}: the global unicast address list ends without "
                        f"{_GLOBAL6_END!r}; the output may be cut")
    if record["ipv6_state"] is None:
        raise PackError(f"{at} states no IPv6 state line")
    if globals_state is None:
        raise PackError(f"{at} states no global unicast address line")
    record["ipv6"] = tuple(record["ipv6"])
    if record["_unnumbered"]:
        if record["ipv6"]:
            raise PackError(f"{at} is unnumbered and lists a global address")
        record["has_ipv6"] = None
    else:
        record["has_ipv6"] = bool(record["ipv6"])
    return record


def parse_ipv6_interface(raw: str) -> Mapping[str, dict] | c.ParseResult:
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

    Certified on c8000v 17.06.05 by the membership capture: the read lists only
    interfaces with IPv6 enabled (Gi1 in `clab-mgmt`, with its VPN line and a global
    address); every interface without IPv6 was left out, Loopback101 in CV_A
    included, so any other `IPv6 is` line stays refused. An empty output is not a
    documented rendering and is refused.

    Parts as in `parse_ip_interface`, and one more: an address flag outside `TEN`,
    `EUI`, `ANY` is a part. On a global address it leaves `ipv6`, `has_ipv6` and
    `ipv6_flags` unread; on the link-local address, `link_local_flags`. The global
    list is still bounded by its closing line, so a cut list stays refused.
    """
    return _interface_blocks(raw, _IP6_WHERE, _ip6_block)


# show running-config | include ^interface|ipv6 address
#
# The configured IPv6 link-local address of each interface. `show ipv6 interface` prints
# the address in use, and IOS supplies one to every IPv6 interface that has none
# configured, so only the configuration says whether one was set. The include filter
# prints every interface header and every line that contains `ipv6 address`.
#
# This is configuration text, so the rule above `vrf_fields.CONFIG_CLOSES` applies: no
# line is stored. A value is kept only through the grammar below, and an error or a part
# names line and block numbers only. Interface blocks are numbered from 1 in the order
# printed; lines are numbered from 1 over the whole output.

_CONFIG6_WHERE = f"{PLATFORM.pack_name} {f.IPV6_CONFIG_READ}"
_CONFIG6_HEADER = re.compile(r"interface (?P<name>\S+)(?: (?:point-to-point|multipoint))?")
# The interface statements the grammar models, one space in as IOS prints them. Only the
# link-local form sets the value. A global address, plain or with an eui-64 prefix, is
# modelled so that it is not mistaken for a gap; `show ipv6 interface` reads it.
_CONFIG6_LINK_LOCAL = re.compile(r" ipv6 address (?P<address>[0-9A-Fa-f:.]+) link-local")
_CONFIG6_GLOBAL = re.compile(r" ipv6 address (?P<address>[0-9A-Fa-f:.]+)/(?P<length>\d{1,3})(?: eui-64)?")


def _config6_address(text: str) -> tuple[bool, str | None]:
    """Whether the grammar models the line, and the link-local address it sets.

    A link-local line must name one address in fe80::/10. A global line must name an
    address outside it with a length from 1 to 128. Any other line is not modelled.
    """
    for pattern in (_CONFIG6_LINK_LOCAL, _CONFIG6_GLOBAL):
        match = pattern.fullmatch(text)
        if match is None:
            continue
        try:
            address = IPv6Address(match["address"])
        except ValueError:
            return False, None
        if pattern is _CONFIG6_LINK_LOCAL:
            return (True, str(address)) if address.is_link_local else (False, None)
        length = match["length"]
        return (not address.is_link_local and length == str(int(length)) and 0 < int(length) <= 128), None
    return False, None


def parse_ipv6_config(raw: object) -> Mapping[str, dict] | c.ParseResult:
    """Parse `show running-config | include ^interface|ipv6 address` into link-local addresses.

    One record per interface header, keyed by canonical name: `ipv6_link_local` is the
    address of its `ipv6 address <address> link-local` line, compressed lower case as
    `show ipv6 interface` writes it, or None when the block has no such line. The read
    prints every interface, so an interface it omits did not exist when it ran.

    Certified on c8000v 17.06.05 by the lab captures of 2026-12-09 (`CERTIFIED`): a
    block with no line, a plain global address, an `eui-64` prefix, and a link-local
    line printed as `ipv6 address FE80::206 link-local`.

    It fails closed. In a block, any other line leaves that interface's
    `ipv6_link_local` unread (`unmodelled_kind`): an `ipv6 address` form the grammar
    does not model (`autoconfig`, `dhcp`, a general-prefix name, `anycast`, `cga`), a
    second link-local line, a line indented other than one space, or a line that only
    contains the words. A header of an undeclared interface type is a whole-record part
    (`uncertified_name`) and its lines are not read. An indented line before the first
    header is in no interface block and is not read. Output that is not text, prints no
    interface, prints an unindented line that is not an interface header, prints a name
    twice or in short form, is refused.
    """
    where = _CONFIG6_WHERE
    if not isinstance(raw, str):
        raise PackError(f"{where}: line 0, block 0: the output is not text")
    records: dict[str, dict] = {}
    parts: list[c.Unreadable] = []
    printed: set[str] = set()
    current, block = None, 0
    for number, line in enumerate(raw.splitlines(), 1):
        text = line.rstrip()
        if not text:
            continue
        if not text[:1].isspace():
            header = _CONFIG6_HEADER.fullmatch(text)
            if header is None:
                raise PackError(f"{where}: line {number}, block {block}: a line outside any interface block")
            block += 1
            shown, current = header["name"], None
            if shown in printed:
                raise PackError(f"{where}: line {number}, block {block}: the interface is printed twice")
            printed.add(shown)
            try:
                name = f.interface(PLATFORM.platform, shown, where,
                                   text=f"an interface of an undeclared type, block {block} line {number}")
            except f.UnknownInterfacePart as part:
                parts.append(part.unreadable())
                continue
            if name != shown:
                raise PackError(f"{where}: line {number}, block {block}: the interface name is not in "
                                "canonical form")
            current = name
            records[name] = {"key": name, "present": True, "ipv6_link_local": None}
            continue
        record = records.get(current, {})
        if "ipv6_link_local" not in record:
            continue  # no named block is open, or its link-local address is already unread
        modelled, link_local = _config6_address(text)
        if modelled and (link_local is None or record["ipv6_link_local"] is None):
            if link_local is not None:
                record["ipv6_link_local"] = link_local
            continue
        del record["ipv6_link_local"]
        parts.append(c.Unreadable(current, frozenset({"ipv6_link_local"}), f.UNMODELLED_KIND,
                                  f"an interface line this read does not model, block {block} line {number}",
                                  f.CONFIG_CLOSES))
    if not block:
        raise PackError(f"{where}: line 0, block 0: the output prints no interface")
    return f.result(records, parts)


# The membership join: `vrf.detail`, cross-checked by the IPv4 reads


class MembershipDisagreement(ValueError):
    """Two VRF reads of one device disagree on which VRF an interface is in.

    Raised by `membership`; a decode that raises it makes the cell
    INTEGRITY_FAILED, because one of the reads is not what the device holds.
    """


def membership(values: Mapping[str, Mapping],
               unreadable: Mapping[str, tuple] | None = None) -> dict:
    """Join `vrf.detail` with `vrf.interfaces` and `vrf.ip_interface`, by read id.

    `vrf.detail` is the membership read: it lists every member, a member of a VRF
    with no IPv4 family included (Loopback102 in CV_B, the membership capture).
    `vrf.interfaces` is the IPv4 cross-check. The rules:

    - every interface `vrf.interfaces` lists must be in `vrf.detail`'s list for the
      same VRF;
    - a member `vrf.detail` lists that `vrf.interfaces` omits is a member with no
      IPv4 family, so `vrf.ip_interface` must print its block with `Internet protocol
      processing disabled`;
    - an interface whose `vrf.ip_interface` block names a VRF must be `vrf.detail`'s
      member of that VRF.

    A break of any rule is `MembershipDisagreement`. Parts are read first
    (`unreadable`, the parts of each read by read id): when `vrf.detail` could not
    read a VRF's member list (a member of an undeclared type), an interface the
    other reads put in that VRF and the list does not show is `undetermined`, not a
    disagreement; a record the other reads could not read is skipped.

    Returns `members`, canonical interface to VRF from `vrf.detail`, and
    `undetermined`, the interfaces whose VRF the reads cannot settle.
    """
    parts = unreadable or {}
    detail = values[f.DETAIL_READ]
    members = dict(detail["interfaces"])
    unread_vrfs = {part.key for part in parts.get(f.DETAIL_READ, ())
                   if part.fields is None or "interfaces" in part.fields}
    ipv4 = values[f.INTERFACES_READ]
    blocks = values[f.IP_INTERFACE_READ]
    skipped = {read: {part.key for part in parts.get(read, ()) if part.fields is None}
               for read in (f.INTERFACES_READ, f.IP_INTERFACE_READ)}
    undetermined: set[str] = set()

    def check(name: str, vrf: str, read: str) -> None:
        held = members.get(name)
        if held == vrf:
            return
        if held is None and vrf in unread_vrfs:
            undetermined.add(name)
            return
        where = "no VRF" if held is None else f"VRF {held}"
        raise MembershipDisagreement(
            f"{read} puts {name} in VRF {vrf}; {f.DETAIL_READ} lists it in {where}")

    for name, row in ipv4.items():
        if name not in skipped[f.INTERFACES_READ]:
            check(name, row["vrf"], f.INTERFACES_READ)
    for name, record in blocks.items():
        if name not in skipped[f.IP_INTERFACE_READ] and record.get("vrf") is not None:
            check(name, record["vrf"], f.IP_INTERFACE_READ)
    for name, vrf in members.items():
        if name in ipv4:
            continue
        record = blocks.get(name)
        if record is None or record.get("ipv4_source") != "disabled":
            shown = "prints no block" if record is None else \
                f"prints IPv4 source {record.get('ipv4_source')!r}"
            raise MembershipDisagreement(
                f"{f.DETAIL_READ} lists {name} in VRF {vrf} and {f.INTERFACES_READ} omits it, "
                f"so it has no IPv4 family; but {f.IP_INTERFACE_READ} {shown}, not "
                f"{_DISABLED4!r}")
    return {"members": members, "undetermined": frozenset(undetermined)}


# show running-config | section ^vrf definition
#
# The line forms are those of the cisco.ios rendering templates for vrf_global and
# vrf_address_family (11.4.2), spelled as the templates' own fact parsers read them back.
# `CERTIFIED` names the captures that print each certified form; every other form is
# parsed the same way and stays template-only until a capture prints it.

_CONFIG_WHERE = f"{PLATFORM.pack_name} {f.CONFIG_READ}"
_CONFIG_HEADER = re.compile(r"vrf definition (?P<name>\S+)")
_CONFIG_FAMILY = re.compile(r"address-family (?P<afi>ipv4|ipv6)(?: (?P<safi>unicast|multicast))?")
_CONFIG_TARGET = re.compile(r"route-target (?P<way>export|import|both) (?P<value>\S+)(?P<stitching> stitching)?")
# (pattern, ((key, converter), ...)): each named group of the pattern, in order, gives one
# key through its converter; a key paired with None is set to True when the line matches.
_VRF_FORMS = (
    (re.compile(r"description (?P<v>.+)"), (("description_digest", f.description_digest),)),
    (re.compile(r"rd (?P<v>\S+)"), (("rd", f.config_rd),)),
    (re.compile(r"vpn id (?P<v>\S+)"), (("vpn_id", f.config_vpn_id),)),
    (re.compile(r"vnet tag (?P<v>\S+)"), (("vnet_tag", f.config_number),)),
    *((re.compile(re.escape(f"{afi} multicast multitopology")), ((f"{afi}_multicast_multitopology", None),))
      for afi in ("ipv4", "ipv6")),
)
_MDT_FLAGS = {
    "auto-discovery ingress-replication inter-as mdt-hello-enable":
        "auto_discovery_ingress_replication_inter_as_mdt_hello_enable",
    "auto-discovery ingress-replication mdt-hello-enable": "auto_discovery_ingress_replication_mdt_hello_enable",
    "auto-discovery mldp": "auto_discovery_mldp",
    "auto-discovery pim inter-as mdt-hello-enable": "auto_discovery_pim_inter_as_mdt_hello_enable",
    "auto-discovery pim inter-as pim-tlv-announce mdt-hello-enable":
        "auto_discovery_pim_inter_as_pim_tlv_announce_mdt_hello_enable",
    "auto-discovery pim mdt-hello-enable": "auto_discovery_pim_mdt_hello_enable",
    "auto-discovery pim pim-tlv-announce mdt-hello-enable": "auto_discovery_pim_pim_tlv_announce_mdt_hello_enable",
    "auto-discovery receiver-site": "auto_discovery_receiver_site",
    "data ingress-replication immediate-switch": "data_ingress_replication_immediate_switch",
    "default ingress-replication": "default_ingress_replication",
    "direct": "direct",
    "log-reuse": "log_reuse",
    "mode gre": "mode_gre",
    "overlay use-bgp": "overlay_use_bgp_set",
    "overlay use-bgp spt-only": "overlay_use_bgp_spt_only",
    "partitioned ingress-replication": "partitioned_ingress_replication",
    "partitioned mldp p2mp": "partitioned_mldp_p2mp",
    "strict-rpf interface": "strict_rpf_interface",
}
_MDT_NUMBERS = {
    "data threshold": "data_threshold",
    "data mpls mldp": "data_mpls_mldp",
    "mtu": "mtu",
    "overlay bgp shared-tree-prune-delay": "overlay_bgp_shared_tree_prune_delay",
    "overlay bgp source-tree-prune-delay": "overlay_bgp_source_tree_prune_delay",
}
# The protocols of `route-replicate from [vrf NAME] unicast PROTOCOL [ARGUMENT] route-map NAME`,
# with the key and converter of the protocol's argument.
_REPLICATE = {
    "all": None, "connected": None, "mobile": None, "odr": None, "rip": None, "static": None,
    "bgp": ("as_number", f.config_number), "eigrp": ("as_number", f.config_number),
    "isis": ("iso_tag", f.config_name), "ospf": ("process_id", f.config_number),
}
_REPLICATE_LINE = re.compile(
    r"route-replicate from (?:vrf (?P<vrf>\S+) )?unicast (?P<protocol>[a-z]+)(?: (?P<argument>\S+))? "
    r"route-map (?P<map>\S+)")


def _vrf_name(text: str) -> str:
    if not f.vrf_key(text):
        raise f.FieldFormError("a VRF name is outside its grammar")
    return f.config_name(text)


_AF_FORMS = (
    (re.compile(r"bgp next-hop Loopback ?(?P<v>\S+)"), (("bgp_next_hop_loopback", f.config_number),)),
    (re.compile(r"export map (?P<v>\S+)"), (("export_map", f.config_name),)),
    (re.compile(r"import map (?P<v>\S+)"), (("import_map", f.config_name),)),
    (re.compile(r"export ipv4 unicast (?P<p>\S+) map (?P<m>\S+)(?P<e> allow-evpn)?"),
     (("export_ipv4_unicast_prefix", f.config_number), ("export_ipv4_unicast_map", f.config_name),
      ("export_ipv4_unicast_allow_evpn", None))),
    (re.compile(r"export ipv4 multicast (?P<p>\S+) map (?P<m>\S+)"),
     (("export_ipv4_multicast_prefix", f.config_number), ("export_ipv4_multicast_map", f.config_name))),
    (re.compile(r"import ipv4 unicast(?: (?P<p>[0-9]\S*))? map (?P<m>\S+)(?P<e> allow-evpn)?"),
     (("import_config_ipv4_unicast_limit", f.config_number), ("import_config_ipv4_unicast_map", f.config_name),
      ("import_config_ipv4_unicast_allow_evpn", None))),
    (re.compile(r"import ipv4 multicast(?: (?P<p>[0-9]\S*))? map (?P<m>\S+)"),
     (("import_config_ipv4_multicast_prefix", f.config_number), ("import_config_ipv4_multicast_map", f.config_name))),
    (re.compile(r"inter-as-hybrid csc next-hop (?P<v>\S+)"), (("inter_as_hybrid_csc_next_hop", f.config_ipv4),)),
    (re.compile(r"inter-as-hybrid next-hop (?P<v>\S+)"), (("inter_as_hybrid_next_hop", f.config_ipv4),)),
    *((re.compile(re.escape(f"mdt {words}")), ((f"mdt_{key}", None),)) for words, key in _MDT_FLAGS.items()),
    *((re.compile(re.escape(f"mdt {words}") + r" (?P<v>\S+)"), ((f"mdt_{key}", f.config_number),))
      for words, key in _MDT_NUMBERS.items()),
    (re.compile(r"mdt data ingress-replication (?P<n>[0-9]\S*)(?P<s> immediate-switch)?"),
     (("mdt_data_ingress_replication_number", f.config_number),
      ("mdt_data_ingress_replication_immediate_switch", None))),
    (re.compile(r"mdt data list (?P<n>[0-9]\S*)"), (("mdt_data_list_access_list_number", f.config_number),)),
    (re.compile(r"mdt data list (?P<v>[^0-9\s]\S*)"), (("mdt_data_list_access_list_name", f.config_name),)),
    (re.compile(re.escape("protection local-prefixes")), (("protection_local_prefixes", None),)),
    (re.compile(re.escape("route-replicate recursion-policy destination")),
     (("route_replicate_recursion_policy_destination", None),)),
)


def _form_values(forms, text: str) -> dict | None:
    """The keys one modelled line sets, or None when no form matches the line.

    A value outside its grammar raises `vrf_fields.FieldFormError`, whose text names no
    value. An optional group that did not match sets nothing.
    """
    for pattern, keys in forms:
        match = pattern.fullmatch(text)
        if match is None:
            continue
        groups = match.groups()
        values = {}
        for (key, convert), group in zip(keys, groups or (None,)):
            if convert is None:
                if not groups or group is not None:
                    values[key] = True
            elif group is not None:
                values[key] = convert(group)
        return values
    return None


def _replicate_values(text: str) -> dict | None:
    match = _REPLICATE_LINE.fullmatch(text)
    if match is None or match["protocol"] not in _REPLICATE:
        return None
    argument = _REPLICATE[match["protocol"]]
    if (argument is None) != (match["argument"] is None):
        raise f.FieldFormError("a route-replicate line is outside its grammar")
    values = {"route_map": f.config_name(match["map"])}
    if argument is not None:
        values[argument[0]] = argument[1](match["argument"])
    source = _vrf_name(match["vrf"]) if match["vrf"] is not None else None
    return {"route_replicate": [{"vrf": source, "unicast": {match["protocol"]: values}}]}


class _ConfigBlock:
    """One `vrf definition` block: the VRF record, its family records and its parts."""

    def __init__(self, name: str, block: int) -> None:
        self.name, self.block = name, block
        self.record: dict = {"key": name, "present": True}
        self.families: dict[str, dict] = {}
        self.family: dict | None = None
        self.parts: list[c.Unreadable] = []

    def unread(self, line: int) -> None:
        self.parts.append(f.config_part(self.name, self.block, line))

    def line(self, number: int, indent: int, text: str) -> None:
        if indent == 1:
            self._top(number, text)
        elif indent == 2 and self.family is not None:
            self._set(number, self.family, text, _AF_FORMS)
        else:
            self.unread(number)

    def _top(self, number: int, text: str) -> None:
        if text == "!":
            return
        if text == "exit-address-family":
            if self.family is None:
                self.unread(number)
            self.family = None
            return
        match = _CONFIG_FAMILY.fullmatch(text)
        if match is not None:
            if self.family is not None:
                self.unread(number)
            key = f"{match['afi']} {match['safi'] or 'unicast'}"
            if key in self.families:
                raise PackError(f"{_CONFIG_WHERE}: VRF definition block {self.block} repeats an address "
                                f"family at line {number}")
            self.family = self.families[key] = {"key": self.name, "present": True}
            return
        if self.family is not None:
            self.unread(number)
            return
        self._set(number, self.record, text, _VRF_FORMS)

    def _set(self, number: int, record: dict, text: str, forms) -> None:
        try:
            values = _target_values(text, record)
            if values is None:
                values = _form_values(forms, text)
            if values is None and forms is _AF_FORMS:
                values = _replicate_values(text)
        except f.FieldFormError:
            values = None
        if values is None or any(_repeats(record, key, value) for key, value in values.items()):
            self.unread(number)
            return
        if "route_replicate" in values:
            entry = values["route_replicate"][0]
            held = {item["vrf"]: item for item in record.get("route_replicate", [])}
            if entry["vrf"] in held:
                source = held[entry["vrf"]]
                if set(source["unicast"]) & set(entry["unicast"]):
                    self.unread(number)
                    return
                source["unicast"].update(entry["unicast"])
            else:
                held[entry["vrf"]] = entry
            values["route_replicate"] = sorted(held.values(), key=lambda item: item["vrf"] or "")
        record.update(values)

    def finish(self, last: int) -> None:
        if self.family is not None:
            # A family the output never closed is not known to be complete.
            self.unread(last)


def _repeats(record: dict, key: str, value: object) -> bool:
    """Whether a line sets a scalar slot an earlier line of the block already set."""
    return key in record and not isinstance(value, list)


def _target_values(text: str, record: dict) -> dict | None:
    """The route-target sets after one `route-target` line, or None for another line.

    `both` adds the value to both directions; `stitching` targets are their own sets. A
    value already in its set is a second line for one slot, refused by the caller as a
    repeated key.
    """
    match = _CONFIG_TARGET.fullmatch(text)
    if match is None:
        return None
    value = f.config_target(match["value"])
    suffix = "_stitching" if match["stitching"] else ""
    ways = ("export", "import") if match["way"] == "both" else (match["way"],)
    values = {}
    for way in ways:
        key = f"configured_rt_{way}{suffix}"
        held = record.get(key, [])
        if value in held:
            raise f.FieldFormError("a route target is printed twice")
        values[key] = sorted([*held, value])
    return values


def parse_config(raw: str) -> Mapping[str, dict] | c.ParseResult:
    """Parse the VRF definition blocks of the configuration into the stored projection.

    The command is `show running-config | section ^vrf definition`. It cannot print a
    credential: the section filter selects `vrf definition` blocks, which hold no
    credential line in the IOS grammar, and the projection below drops every line its
    grammar does not model. The wide `show running-config vrf NAME` form (the 2026-09-28
    captures) also prints interface and routing blocks; this parser drops them unread, so
    both framings parse, with or without the `Building configuration...` and `Current
    configuration` header lines and with `!` separators.

    Returns `vrfs` keyed by VRF name and `address_families` keyed by VRF name then
    `"afi safi"` (`address-family ipv4` is ipv4 unicast), each record holding only the
    keys its lines set (`vrf.validate_config` names them). A description is kept as its
    digest. `route-target both` adds to both directions; a `stitching` target goes to the
    stitching set of its direction.

    A line inside a block that no form places, a value outside its grammar, or a second
    line for one slot is a part on the VRF (`vrf_fields.config_part`), and nothing from
    that line is stored. An indented line outside any block, a block header this parser
    cannot key, a repeated block name or a repeated family refuses the read with numbers
    only. No block at all is an empty, complete read.
    """
    vrfs: dict[str, dict] = {}
    families: dict[str, dict] = {}
    parts: list[c.Unreadable] = []
    for block, name, body in f.config_blocks(raw, _CONFIG_WHERE, ("vrf", "definition"), _CONFIG_HEADER):
        state = _ConfigBlock(name, block)
        last = 0
        for last, indent, text in body:
            state.line(last, indent, text)
        state.finish(last)
        vrfs[name] = state.record
        families[name] = {family: category.config_schema.structured(record) for family, record in state.families.items()}
        parts.extend(state.parts)
    return f.result({"vrfs": vrfs, "address_families": families}, parts)


# What each read is, for the declarations that register them.

PARSERS = {
    f.DETAIL_READ: parse_detail,
    f.INTERFACES_READ: parse_interfaces,
    f.CONNECTED_READ: parse_connected,
    f.CONNECTED6_READ: parse_connected6,
    f.IP_INTERFACE_READ: parse_ip_interface,
    f.IP_INTERFACE6_READ: parse_ipv6_interface,
    f.CONFIG_READ: parse_config,
    f.IPV6_CONFIG_READ: parse_ipv6_config,
}
# The key space of each read's parts (contract.Read.key_domain).
KEY_DOMAINS = {
    f.DETAIL_READ: f.vrf_key,
    f.INTERFACES_READ: f.interface_key,
    f.CONNECTED_READ: f.prefix_key,
    f.CONNECTED6_READ: f.prefix_key,
    f.IP_INTERFACE_READ: f.interface_key,
    f.IP_INTERFACE6_READ: f.interface_key,
    f.CONFIG_READ: f.vrf_key,
    f.IPV6_CONFIG_READ: f.interface_key,
}
# The captures each parser passes on byte for byte, for the reads whose certification is
# not stated above. `vrf.config`: the wide `show running-config vrf` form, whose VRF
# definition blocks are printed verbatim; the narrow `section ^vrf definition` framing
# is uncertified until a capture of it (lab capture V5).
CERTIFIED = {
    f.CONFIG_READ: (
        "vrf-captures-2026-09-28/LI5__ios__007__LI5-c-01-show-running-config-vrf-cv-a.txt",
        "vrf-captures-2026-09-28/LI6__ios__003__LI6-01-show-running-config-vrf-cv-a.txt",
        "vrf-captures-2026-09-28/LI8-0__ios__008__ios_vrf_address_family-replaced-CV_A-iread-06-show-running-config-vrf.txt",
        "vrf-captures-2026-09-28/LI8-1__ios__008__ios_vrf_global-merged-both-rt-iread-06-show-running-config-vrf.txt",
    ),
    f.IPV6_CONFIG_READ: (
        "ios-ipv6-2026-12-09/generated-config.txt",
        "ios-ipv6-2026-12-09/explicit-config.txt",
        "ios-ipv6-2026-12-09/link-local-config.txt",
    ),
}


# Registered projections have typed schemas and keep the parser's public shape intact.
from types import SimpleNamespace

from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf as category


def parse_table_evidence(raw):
    try:
        return f.table_evidence(parse_detail(raw, allow_missing_format=True), ios=True)
    except PackError:
        # Decoder diagnostics can quote a misplaced description line.
        raise PackError("IOS VRF table could not be decoded") from None


def parse_interface_evidence(raw):
    return f.interface_evidence(parse_ip_interface(raw))


def parse_ipv6_interface_evidence(raw):
    return f.ipv6_interface_evidence(parse_ipv6_interface(raw))


def parse_membership_evidence(raw):
    return f.interface_evidence(parse_interfaces(raw))


def parse_connected_evidence(raw):
    return f.ios_connected_evidence(parse_connected(raw))


def parse_connected6_evidence(raw):
    return f.ios_connected_evidence(parse_connected6(raw))


def parse_config_evidence(raw):
    """The configuration projection, checked against its schema before it is returned."""
    parsed = parse_config(raw)
    category.validate_config(getattr(parsed, 'value', parsed))
    return parsed


TABLE_READS = tuple(c.Read(f.TABLE_READ, cell, 'show vrf detail', parse_table_evidence, True, enumerates=True,
                           key_domain=category.CATEGORY.key_domain, schema=category.validate_table)
                    for cell in (category.EMPTY, *category.AF_CELLS))
IP_READ = c.Read(f.IP_INTERFACE_READ, category.EMPTY, 'show ip interface', parse_interface_evidence, True, enumerates=True,
                 key_domain=category.INTERFACE_CATEGORY.key_domain, schema=category.validate_interfaces)
# Every interface with IPv6 enabled; an interface it omits holds no IPv6 address.
IP6_READ = c.Read(f.IP_INTERFACE6_READ, category.EMPTY, 'show ipv6 interface', parse_ipv6_interface_evidence, True,
                  enumerates=True, key_domain=category.INTERFACE_CATEGORY.key_domain,
                  schema=category.validate_interfaces)
# Every interface header with its IPv6 address lines; an interface it omits did not exist.
CONFIG6_READ = c.Read(f.IPV6_CONFIG_READ, category.EMPTY, 'show running-config | include ^interface|ipv6 address',
                      parse_ipv6_config, True, enumerates=True, key_domain=category.INTERFACE_CATEGORY.key_domain,
                      schema=category.validate_interfaces)
MEMBERS_READ = c.Read(f.INTERFACES_READ, category.EMPTY, 'show ip vrf interfaces', parse_membership_evidence, True,
                      enumerates=True,
                      key_domain=category.INTERFACE_CATEGORY.key_domain, schema=category.validate_interfaces)
# Parameterised by the VRF the sealed vrf_interface intent names; held by the vrf binding.
CONNECTED_READS = tuple(
    c.Read(read_id, category.EMPTY, command, parse, True, enumerates=False, key_domain=f.prefix_key,
           schema=f.connected_schema(version), parameters=('vrf',), domains={'vrf': f.vrf_parameter},
           sources={'vrf': 'attribute:vrf'})
    for read_id, command, parse, version in (
        (f.CONNECTED_READ, 'show ip route vrf {vrf} connected', parse_connected_evidence, 4),
        (f.CONNECTED6_READ, 'show ipv6 route vrf {vrf} connected', parse_connected6_evidence, 6)))
# The VRF definition blocks; one object per cell, all sending one command (baseline.read_set).
CONFIG_READS = tuple(c.Read(f.CONFIG_READ, cell, 'show running-config | section ^vrf definition', parse_config_evidence,
                            True, enumerates=True, key_domain=category.CATEGORY.key_domain,
                            schema=category.validate_config)
                     for cell in (category.EMPTY, *category.AF_CELLS))
# Forms printed in the committed configuration captures. Narrow framing awaits a capture.
CERTIFIED_FORMS = {'vrf.description_digest', 'vrf.configured_rt_export',
                   'vrf_af.configured_rt_export', 'vrf_af.configured_rt_import',
                   'vrf_af.import_config_ipv4_unicast_map'}

GLOBAL_ADAPTER = f.VrfAdapter(PLATFORM.platform, 'vrf_global', category.CATEGORY)
LEGACY_ADAPTER = f.VrfAdapter(PLATFORM.platform, 'vrf', category.CATEGORY)
AF_ADAPTER = f.VrfAdapter(PLATFORM.platform, 'vrf_address_family', category.AF_CATEGORY)
INTERFACE_ADAPTER = f.VrfAdapter(PLATFORM.platform, 'vrf_interfaces', category.INTERFACE_CATEGORY)
L3_ADAPTER = f.L3Adapter(PLATFORM.platform, category.INTERFACE_CATEGORY)
BINDING = c.Binding(
    'vrf', PLATFORM.platform,
    (*TABLE_READS, *CONFIG_READS, MEMBERS_READ, IP_READ, IP6_READ, CONFIG6_READ, *CONNECTED_READS),
    (*category.admissions(category.CATEGORY, ('present', 'rd', 'description', 'vpn_id', 'cli_format'), f.TABLE_READ),
     *category.config_admissions(category.CATEGORY)),
    {a.action: a for a in (GLOBAL_ADAPTER, LEGACY_ADAPTER)})
AF_BINDING = c.Binding(
    'vrf_af', PLATFORM.platform, (*TABLE_READS[1:], *CONFIG_READS[1:]),
    (*category.admissions(category.AF_CATEGORY,
                          tuple(a.name for a in category.AF_ATTRIBUTES
                                if a.name not in category.AF_CONFIG_NAMES | {'configured_rt_comparison'}), f.TABLE_READ),
     *category.config_admissions(category.AF_CATEGORY)),
    {AF_ADAPTER.action: AF_ADAPTER})
AF = SimpleNamespace(__name__=__name__ + '.af', BINDING=AF_BINDING)
# Address slots whose `replaced` form passed on a device: the lab runs of 2026-12-09
# replaced an EUI-64 prefix, an explicit address and an explicit link-local address on
# c8000v 17.06.05 with cisco.ios 11.4.2.
REPLACED_CONFIRMED = {name: 'live replacement confirmed on IOS-XE 17.06.05 on 2026-12-09'
                      for name in ('ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes')}
ADDRESS_READS = {'ipv4': f.IP_INTERFACE_READ, 'ipv4_secondary': f.IP_INTERFACE_READ,
                 'ipv6_addresses': f.IP_INTERFACE6_READ, 'ipv6_link_local': f.IPV6_CONFIG_READ,
                 'ipv6_eui_prefixes': f.IP_INTERFACE6_READ}
ADDRESS_DEFAULTS = {
    name: c.DefaultFill(PLATFORM.platform, value, 'replaced removes this address slot when the task does not name it.')
    for name, value in (('ipv4', None), ('ipv4_secondary', ()), ('ipv6_addresses', ()),
                        ('ipv6_link_local', None), ('ipv6_eui_prefixes', ()))
}
INTERFACE_BINDING = f.InterfaceBinding(
    'vrf_interface', PLATFORM.platform,
    (TABLE_READS[0], IP_READ, IP6_READ, CONFIG6_READ, *CONNECTED_READS), category.interface_admissions(ADDRESS_READS, REPLACED_CONFIRMED),
    {adapter.action: adapter for adapter in (INTERFACE_ADAPTER, L3_ADAPTER)},
    kind_reads={**{name: (f.IP_INTERFACE_READ,) for name in category.MEMBERSHIP_KINDS},
                'vrf_interface.member': (f.IP_INTERFACE_READ, f.TABLE_READ),
                category.ADDRESS: (f.IP_INTERFACE_READ, f.IP_INTERFACE6_READ, f.IPV6_CONFIG_READ),
                category.ROUTED: (f.IP_INTERFACE_READ, f.IP_INTERFACE6_READ, f.IPV6_CONFIG_READ, f.TABLE_READ)},
    address_defaults=ADDRESS_DEFAULTS)
category.register_interface_defaults(INTERFACE_BINDING)
INTERFACE = SimpleNamespace(__name__=__name__ + '.interface', BINDING=INTERFACE_BINDING)
