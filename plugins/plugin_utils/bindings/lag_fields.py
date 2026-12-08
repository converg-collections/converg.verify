# SPDX-License-Identifier: GPL-3.0-or-later
"""Neutral EtherChannel and LACP field vocabulary shared by the vendor LAG parsers.

Shared normalization, evidence schemas, and LAG resource-module intake. The read ids and commands are
chosen from what the lab devices print in the captures of 2026-09-28: ios-01 is a c8000v on IOS XE 17.06.05 and eos-01 is cEOS
4.32.0F. Each table names the committed capture that certifies it.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import interfaces
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    ParseResult,
    Unreadable,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

SUMMARY_READ = "lag.summary"
LACP_INTERNAL_READ = "lag.lacp_internal"
LACP_NEIGHBOR_READ = "lag.lacp_neighbor"
SYS_ID_READ = "lag.sys_id"
COUNTERS_READ = "lag.counters"
BUNDLE_MEMBERS_READ = "lag.bundle_members"
MEMBER_RESETS_READ = "lag.member_resets"
PLATFORM_INTERFACES_READ = "platform.interfaces"

# The declared commands. `{bundle}` and `{member}`
# are parameters: those two reads are parameterised (`Read.parameters`).
# `lag.member_resets` is the `interface resets` counter of one member, the IOS
# interval evidence: a plain `Role.COUNTER` field whose positive delta refutes
# stability. Its read id is confirmed; the binding declares it with the other
# parameterised read.
IOS_COMMANDS: Mapping[str, str] = {
    SUMMARY_READ: "show etherchannel summary",
    LACP_INTERNAL_READ: "show lacp internal detail",
    LACP_NEIGHBOR_READ: "show lacp neighbor detail",
    SYS_ID_READ: "show lacp sys-id",
    COUNTERS_READ: "show lacp counters",
    BUNDLE_MEMBERS_READ: "show interfaces {bundle} etherchannel",
    MEMBER_RESETS_READ: "show interfaces {member}",
}
EOS_COMMANDS: Mapping[str, str] = {
    SUMMARY_READ: "show port-channel detailed | json",
    LACP_INTERNAL_READ: "show lacp interface detailed | json",
    LACP_NEIGHBOR_READ: "show lacp peer detailed | json",
    SYS_ID_READ: "show lacp sys-id detailed | json",
    COUNTERS_READ: "show lacp counters all-ports | json",
}

# Commands the lab devices refuse. None may ever be declared. Each refusal is a
# committed negative fixture: c8000v 17.06.05 prints `% Invalid input` for the
# three IOS forms, cEOS 4.32.0F prints `% Unavailable command (This command is
# deprecated by 'show lacp peer')` for every `show lacp neighbor` form, and
# vEOS-lab 4.36.1F prints `% Invalid input` for `show port-channel summary`.
REFUSED_COMMANDS: Mapping[str, tuple[str, ...]] = {
    "ios": ("show etherchannel detail", "show etherchannel {group} detail",
            "show etherchannel {group} port-channel"),
    "eos": ("show lacp neighbor", "show lacp neighbor | json",
            "show lacp neighbor detailed | json", "show port-channel summary"),
}

# IEEE 802.1AX actor and partner state bits, bit 0 first. Confirmed on c8000v:
# `SA` with 0x3D, `SP` with 0x3C, `FA` with 0xF and 0x3F, and the zeroed
# partner `SP` with 0x0 (fixtures `ios_lacp_*`).
STATE_BITS = (
    "activity",
    "timeout",
    "aggregation",
    "synchronization",
    "collecting",
    "distributing",
    "defaulted",
    "expired",
)

# The member state vocabulary of the `lag` category. Each vendor
# token maps into it and the raw token is kept beside it.
MEMBER_STATES = frozenset({
    "bundled", "hot_standby", "suspended", "individual", "waiting", "down",
    "unsuitable", "inactive",
})

# IOS `show etherchannel summary` member tokens. The router form prints words
# and some letters; the Catalyst form prints letters (published Catalyst
# sample). The token table takes both forms. A token not listed here is an
# unknown word on that member.
_IOS_MEMBER_TOKENS = {
    "bndl": "bundled",
    "P": "bundled",
    "hot-sby": "hot_standby",
    "H": "hot_standby",
    "susp": "suspended",
    "s": "suspended",
    "I": "individual",
    "D": "down",
    "w": "waiting",
    "u": "unsuitable",
}

# Member tokens c8000v 17.06.05 printed in a member row, with the fixture that
# printed each.
CERTIFIED_IOS_MEMBER_TOKENS: Mapping[str, str] = {
    "P": "lag_registered/ios_static_1.txt",
    "bndl": "ios_etherchannel_summary_bndl_susp.txt",
    "susp": "ios_etherchannel_summary_bndl_susp.txt",
    "D": "ios_etherchannel_summary_down.txt",
    "hot-sby": "ios_etherchannel_summary_hot_standby.txt",
}

# The flag legend c8000v 17.06.05 prints above `show etherchannel summary`. It
# is the device's own list of the tokens it may print. `f` and `d` are in it
# but map to no member state: printed in a row, each is an unknown word.
# `hot-sby` is not in it, yet c8000v prints it in a row.
IOS_C8000V_LEGEND_TOKENS = frozenset({
    "D", "P", "bndl", "I", "s", "susp", "H", "R", "S", "U", "f", "M", "u", "w", "d",
})

# Port-channel flags c8000v printed, with the fixture: `RU` a layer 3 bundle in
# use, `RD` a layer 3 bundle with no member.
CERTIFIED_IOS_BUNDLE_FLAGS: Mapping[str, str] = {
    "RU": "ios_etherchannel_summary_bndl_susp.txt",
    "RD": "ios_etherchannel_summary_empty_group.txt",
}

# EOS `actorPortStatus` words and whether each says the member is bundled.
# Certified on cEOS 4.32.0F by the counters read, which lists every member:
# `bundled` and `negotiation` (`eos_lacp_counters_negotiation.json`),
# `mismatchAgg` (`eos_lacp_counters_mismatch.json`, a passive member facing a
# passive partner).
EOS_ACTOR_PORT_STATUS: Mapping[str, bool] = {
    "bundled": True,
    "negotiation": False,
    "mismatchAgg": False,
}

# Member modes (schema 4.4). `mode_source` values are read ids on both vendors,
# so a finding names the read that gave the value.
MODES = frozenset({"active", "passive", "on"})
MODE_SOURCES = (SUMMARY_READ, LACP_INTERNAL_READ, BUNDLE_MEMBERS_READ, PLATFORM_INTERFACES_READ)

# Fields of the `lag` category that no declared read carries yet, on at least
# one platform, and the text each one's `FactField.lands_in` will carry. A
# record without such a field has it absent, which the engine evaluates as
# `UNKNOWN(field_missing)`; this text is the detail that names what adds the
# read. It is never an unreadable part: a part is something a declared read
# printed and the parser could not read. Documentation data until the
# category declares its fields.
LANDS_IN: Mapping[str, str] = {
    "mode": ("a static member's mode has no read source yet (an IOS `on` member and an "
             "inactive EOS static member are absent from every LACP read); the "
             "channel-group configuration read supplies it"),
    "actor_port_priority": ("a static member's LACP port priority has no read source yet; "
                            "the interface configuration read supplies it"),
    "link": "link has no read source on ios yet; the interface configuration read supplies it",
    "partner_age": ("partner_age has no read source on eos yet; the device clock read "
                    "anchors actorLastRxTime"),
    "member_since": ("member_since has no read source yet: on eos the device clock read "
                     "anchors timeBecameActive; c8000v prints no member state age, and the "
                     "interface resets counter carries the interval evidence"),
}

# EOS `lacpMode` and `protocol` pairs on an active port, and the mode each
# means. All three are printed by cEOS 4.32.0F:
# `active` (`eos_port_channel_detailed_static.json`), `passive`
# (`eos_port_channel_detailed_passive.json`), and `off` with `static` for a
# `channel-group N mode on` member (`eos_port_channel_detailed_static.json`).
EOS_SUMMARY_MODES: Mapping[tuple[str, str], str] = {
    ("active", "lacp"): "active",
    ("passive", "lacp"): "passive",
    ("off", "static"): "on",
}
EOS_LACP_MODE_WORDS = frozenset(pair[0] for pair in EOS_SUMMARY_MODES)
EOS_PROTOCOL_WORDS = frozenset(pair[1] for pair in EOS_SUMMARY_MODES)

# IOS `LACP Mode:` words in `show interfaces Port-channelN etherchannel`, both
# printed by c8000v (`ios_interfaces_po5_etherchannel_hot_standby.txt`).
IOS_BUNDLE_MEMBER_MODES: Mapping[str, str] = {"Active": "active", "Passive": "passive"}

# The partner IOS prints once the partner information has expired: priority,
# MAC, port and state all zero (`ios_lacp_neighbor_detail_partner_cleared.txt`).
ZERO_SYSTEM = (0, "00:00:00:00:00:00")

# Detail sentences for `partner_fresh`.
IOS_PARTNER_CLEARED = ("partner cleared by the device after LACP expiry; "
                       "last LACPDU {age} s ago")
EOS_FRESH_WITHOUT_CLOCK = ("partner freshness is presence in activePorts and in the peer read; "
                           "the age bound needs the device clock read, so a silent "
                           "partner can read as fresh until the device drops it")

_TEXT_LIMIT = 200

_HEX = re.compile(r"0x(?P<digits>[0-9A-Fa-f]+)")
_DOTTED_MAC = re.compile(r"(?P<a>[0-9A-Fa-f]{4})\.(?P<b>[0-9A-Fa-f]{4})\.(?P<c>[0-9A-Fa-f]{4})")
_DASHED_MAC = re.compile(r"[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}")
_IOS_SYSTEM = re.compile(r"(?P<priority>[0-9]{1,5}),\s?(?P<mac>\S+)")
_EOS_SYSTEM = re.compile(r"(?P<priority>[0-9A-Fa-f]{4}),(?P<mac>\S+)")
_IOS_DHMS = re.compile(
    r"(?P<days>0|[1-9][0-9]*)d:(?P<hours>[0-9]{2})h:(?P<minutes>[0-9]{2})m:(?P<seconds>[0-9]{2})s"
)

# LACP timers, IEEE 802.1AX: a partner asked for the short timeout sends every
# second, otherwise every 30 seconds. Information expires after three periods.
# Measured on the lab: IOS cleared a silent partner at about 88 s, EOS dropped
# the member between 86 s and 91 s.
FAST_PERIODIC_SECONDS = 1
SLOW_PERIODIC_SECONDS = 30
TIMEOUT_PERIODS = 3


def key_domain(platform: str) -> Callable[[object], bool]:
    """The key domain every LAG read declares on `platform` (`Read.key_domain`).

    Records and unreadable parts are keyed by canonical interface name or the
    literal `system`. One
    more key is admitted: a well-formed name, as the device printed it, whose
    interface type is in no table entry of the platform. That is the key of a
    whole-record `uncertified_name` part (`uncertified_member`): the parser
    read the name in full by the rule that keys every record, and only its
    canonical spelling is unknown. A known type printed in another form (`Gi3`
    where the key is `GigabitEthernet3`), a malformed name, a name with a
    space and the empty key are outside the domain: the normaliser refuses a
    part keyed so.
    """
    def domain(key: object) -> bool:
        if key == "system":
            return True
        if not isinstance(key, str) or not key or any(char.isspace() for char in key):
            return False
        try:
            return interfaces.canonical(platform, key) == key
        except interfaces.UnknownInterfaceType:
            return True
        except interfaces.InterfaceNameError:
            return False

    return domain


UNCERTIFIED_NAME = "uncertified_name"
_NEW_TYPE = ("a lab capture that prints the interface type, added to the interface name "
             "table with its fixture")


def interface_key(platform: str, printed: Any, where: str) -> str | None:
    """The canonical name of a member, or None for a well-formed name of an unknown type.

    None tells the parser to report the member as `uncertified_member` and
    read none of its fields. Any other name the table cannot read (malformed,
    ambiguous, a bad number) refuses the read, as `interface_name` does.
    """
    try:
        return interfaces.canonical(platform, printed)
    except interfaces.UnknownInterfaceType as error:
        if any(char.isspace() for char in printed):
            raise PackError(f"{where}: {error}; a device never prints a space in a name") \
                from error
        return None
    except interfaces.InterfaceNameError as error:
        raise PackError(f"{where}: {error}") from error


def uncertified_member(parts: list[Unreadable], printed: str, text: str, where: str) -> None:
    """Report a member of unknown interface type as a whole-record part, once.

    The part is keyed on the name as printed and covers the whole record
    (`fields=None`): no field of a subject whose canonical name is unknown can
    be joined to anything, so none is read. A second record with the same
    printed name is a duplicate and refuses the read.
    """
    if any(part.key == printed and part.fields is None for part in parts):
        raise PackError(f"{where}: duplicate member {printed}")
    parts.append(Unreadable(printed, None, UNCERTIFIED_NAME, text[:_TEXT_LIMIT], _NEW_TYPE))


def members_unlisted(parts: list[Unreadable], bundle: str, fields: tuple[str, ...],
                     text: str) -> None:
    """Mark a bundle's member fields unreadable, once, when it lists an uncertified member.

    The bundle's member set cannot be stated in canonical names, so it is not
    read; the bundle's other fields are.
    """
    fields = frozenset(fields)
    if not any(part.key == bundle and part.fields == fields for part in parts):
        parts.append(Unreadable(bundle, fields, UNCERTIFIED_NAME, text[:_TEXT_LIMIT], _NEW_TYPE))


def unknown_age(parts: list[Unreadable], key: str, fields: tuple[str, ...], rendering: str,
                text: str, where: str) -> None:
    """Report an `Age` rendering outside the certified `<n>s` form as an unknown word."""
    parts.append(UnknownWord(where, key=key, fields=fields, what="age", word=rendering,
                             text=text, closes=_NEW_WORD).part())


def parse_result(value: Mapping, parts: list[Unreadable]) -> Mapping | ParseResult:
    """The parser's result: the value alone, or the value with its unreadable parts."""
    return ParseResult(value, tuple(parts)) if parts else value


def interface_name(platform: str, printed: Any, where: str) -> str:
    """Canonical interface name for a parser key, or PackError.

    Records are keyed by canonical name so the decode join meets the task's
    names and every read's names in one form (`Gi3` and `GigabitEthernet3` are
    one member). The printed name stays on the record.
    """
    try:
        return interfaces.canonical(platform, printed)
    except interfaces.InterfaceNameError as error:
        raise PackError(f"{where}: {error}") from error


def decode_state(value: Any, where: str) -> dict[str, bool]:
    """Decode an LACP state byte into the eight named bits."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF:
        raise PackError(f"{where} has an invalid LACP state byte (type {type(value).__name__})")
    return {name: bool(value >> bit & 1) for bit, name in enumerate(STATE_BITS)}


def state_byte(raw: Any, where: str) -> int:
    """Read an IOS port state rendering such as `0x3D` or `0xF` into an int."""
    match = _HEX.fullmatch(raw) if isinstance(raw, str) else None
    if match is None or len(match["digits"]) > 2:
        raise PackError(f"{where} has an invalid LACP port state (type {type(raw).__name__})")
    return int(match["digits"], 16)


def state_from_booleans(raw: Any, where: str) -> dict[str, bool]:
    """Read an EOS state object that names each bit with a boolean.

    All eight bits must be present and boolean. A missing `defaulted` or
    `expired` bit is refused, never assumed false, because those two bits are
    what makes partner data admissible.
    """
    if not isinstance(raw, Mapping):
        raise PackError(f"{where} has an LACP state that is not an object")
    missing = [name for name in STATE_BITS if name not in raw]
    extra = sorted(str(name) for name in raw if name not in STATE_BITS)
    if missing or extra:
        raise PackError(
            f"{where} has an LACP state with missing bits {missing} and unknown bits (type {type(extra).__name__})")
    if not all(isinstance(raw[name], bool) for name in STATE_BITS):
        raise PackError(f"{where} has an LACP state bit that is not a boolean")
    return {name: raw[name] for name in STATE_BITS}


def hex_number(raw: Any, where: str, field: str, *, bits: int = 16) -> int:
    """Read a `0x`-prefixed key or port number, as both vendors print them."""
    match = _HEX.fullmatch(raw) if isinstance(raw, str) else None
    value = int(match["digits"], 16) if match is not None else None
    if value is None or value >= 1 << bits:
        raise PackError(f"{where} has an invalid {field} (type {type(raw).__name__})")
    return value


def unsigned(raw: Any, where: str, field: str, *, limit: int = 1 << 16) -> int:
    """Read a decimal number: an int from JSON, or a string of digits from text."""
    if isinstance(raw, str) and raw.isascii() and raw.isdigit():
        value = int(raw)
    elif isinstance(raw, int) and not isinstance(raw, bool):
        value = raw
    else:
        raise PackError(f"{where} has an invalid {field} (type {type(raw).__name__})")
    if not 0 <= value < limit:
        raise PackError(f"{where} has an out of range {field} (type {type(raw).__name__})")
    return value


def canonical_mac(raw: Any, where: str) -> str:
    """Return a MAC address as six lower case colon-separated octets.

    Accepts the IOS dotted form (`001e.49ac.f400`) and the EOS dashed form
    (`00-1c-73-e5-fa-09`), as each prints them inside a system id. Any other
    form is refused.
    """
    if isinstance(raw, str):
        dotted = _DOTTED_MAC.fullmatch(raw)
        if dotted is not None:
            digits = "".join(dotted.groups())
        elif _DASHED_MAC.fullmatch(raw):
            digits = raw.replace("-", "")
        else:
            digits = None
        if digits is not None:
            digits = digits.lower()
            return ":".join(digits[i:i + 2] for i in range(0, 12, 2))
    raise PackError(f"{where} has an invalid MAC address (type {type(raw).__name__})")


def system_id(raw: Any, platform: str, where: str) -> tuple[int, str]:
    """Canonicalize an LACP system id to `(priority, mac)`.

    Certified renderings. IOS prints a decimal priority
    and a dotted MAC: zero padded to five digits in `show lacp neighbor detail`
    (`32768,001c.73e5.fa09`, `00200,001c.73e5.fa09`, `00000,0000.0000.0000`)
    and unpadded after a comma and a space in `show lacp sys-id`
    (`100, 001e.49ac.f400`). EOS prints four hex digits and a dashed MAC:
    `8000,` is 32768, `0064,` is 100, and its own id prints upper case
    (`00C8,00-1c-73-e5-fa-09` is 200).
    """
    forms = {"ios": (_IOS_SYSTEM, _DOTTED_MAC), "eos": (_EOS_SYSTEM, _DASHED_MAC)}.get(platform)
    if forms is None:
        raise PackError(f"{where}: no system id rendering is known for platform {platform!r}")
    pattern, mac_form = forms
    match = pattern.fullmatch(raw) if isinstance(raw, str) else None
    if match is None or mac_form.fullmatch(match["mac"]) is None:
        raise PackError(f"{where} has an invalid LACP system id (type {type(raw).__name__})")
    priority = int(match["priority"], 16 if platform == "eos" else 10)
    if priority > 0xFFFF:
        raise PackError(f"{where} has an out of range LACP system priority (type {type(raw).__name__})")
    return priority, canonical_mac(match["mac"], where)


class UnknownWord(PackError):
    """A word outside its vocabulary table, on a subject whose key was read.

    An unknown word is an unreadable field on its own subject, never None and
    never a guess. It carries the subject key, the fields not read, the exact
    device text (at most 200 characters) and the capture that closes the gap.
    The LAG parsers catch it at the record boundary and report `part()` in
    their `ParseResult`: the record keeps every field it read and omits the
    ones named here, and every other record is read as usual. Raised anywhere
    else (a decode helper handed a word no parser admitted), it is a
    `PackError` and refuses the whole read.
    """

    reason = "unknown_word"

    def __init__(self, where: str, *, key: str, fields: tuple[str, ...], what: str,
                 word: object, text: str, closes: str):
        if not key:
            raise ValueError("an unknown word needs the key of the subject it belongs to")
        if not fields:
            raise ValueError("an unknown word needs the fields it leaves unread")
        self.key = key
        self.fields = frozenset(fields)
        self.word = word
        self.text = text[:_TEXT_LIMIT]
        self.closes = closes
        super().__init__(
            f"{where} has an unknown {what} (type {type(word).__name__}) on {key}; "
            f"{', '.join(sorted(self.fields))} not read until {closes}")

    def part(self) -> Unreadable:
        """The unreadable part this word makes of its subject."""
        return Unreadable(self.key, self.fields, self.reason, self.text, self.closes)


_NEW_WORD = "a lab capture that prints the word, added to the table with its fixture"


def ios_member_state(token: str, where: str, *, key: str, text: str) -> str:
    """Map an IOS summary member token into the member state vocabulary."""
    state = _IOS_MEMBER_TOKENS.get(token)
    if state is None:
        raise UnknownWord(where, key=key, fields=("member_state",), what="member state",
                          word=token, text=text, closes=_NEW_WORD)
    return state


def eos_actor_port_status(word: object, where: str, *, key: str) -> bool:
    """Check an EOS `actorPortStatus` word against the table; say if it means bundled."""
    bundled = EOS_ACTOR_PORT_STATUS.get(word) if isinstance(word, str) else None
    if bundled is None:
        raise UnknownWord(where, key=key, fields=("member_state",), what="actorPortStatus",
                          word=word, text=_json_text("actorPortStatus", word),
                          closes=_NEW_WORD)
    return bundled


def eos_member_state(listed: str, actor_port_status: str | None, where: str, *,
                     key: str) -> str:
    """Derive an EOS member's `member_state`.

    `listed` is the port-channel list the member appears in (`active` or
    `inactive`); `actor_port_status` is an LACP read's word, or None for a
    member the LACP read does not list (a static member, or any member that
    is not bundled: cEOS lists only bundled members in `show lacp interface
    detailed | json`). The listing is the device's own statement: an active
    member is `bundled`, an inactive one is `inactive`. The word must agree
    with the listing. A disagreement between the two reads is refused (the
    decode join reports it as INTEGRITY_FAILED). Two reads taken 0.27 s apart
    while a member rejoined did disagree on cEOS 4.32.0F
    (`eos_port_channel_detailed_rejoin.json` lists Ethernet3 inactive,
    `eos_lacp_interface_detailed_rejoin.json` says `bundled`): that round is
    refused and a later round decides.
    """
    if listed not in {"active", "inactive"}:
        raise ValueError(f"listed must be 'active' or 'inactive', not (type {type(listed).__name__})")
    if actor_port_status is not None:
        bundled = eos_actor_port_status(actor_port_status, where, key=key)
        if bundled != (listed == "active"):
            raise PackError(
                f"{where}: {key} is listed {listed} in the port-channel read but the LACP "
                f"read says {actor_port_status!r}")
    return "bundled" if listed == "active" else "inactive"


def eos_summary_mode(lacp_mode: object, protocol: object, where: str, *, key: str) -> str:
    """Read the mode an EOS active port prints as `lacpMode` and `protocol`.

    `off` with `static` is a `channel-group N mode on` member and reads as
    `on`. A word outside the tables is an unknown word
    on `mode`. A known pair the device should never print (`off` with `lacp`,
    `active` or `passive` with `static`) is refused as a disagreement.
    """
    if not isinstance(lacp_mode, str) or lacp_mode not in EOS_LACP_MODE_WORDS:
        raise UnknownWord(where, key=key, fields=("mode", "mode_source"), what="lacpMode",
                          word=lacp_mode, text=_json_text("lacpMode", lacp_mode),
                          closes=_NEW_WORD)
    if not isinstance(protocol, str) or protocol not in EOS_PROTOCOL_WORDS:
        raise UnknownWord(where, key=key, fields=("mode", "mode_source"), what="protocol",
                          word=protocol, text=_json_text("protocol", protocol),
                          closes=_NEW_WORD)
    mode = EOS_SUMMARY_MODES.get((lacp_mode, protocol))
    if mode is None:
        raise PackError(f"{where}: {key} prints lacpMode {lacp_mode!r} with protocol "
                        f"{protocol!r}, which disagree")
    return mode


def _config_mode(config_mode: str, where: str, key: str) -> str:
    if config_mode not in MODES:
        raise UnknownWord(where, key=key, fields=("mode", "mode_source"),
                          what="channel-group mode", word=config_mode,
                          text=f"channel-group mode {config_mode}"[:_TEXT_LIMIT],
                          closes="the channel-group configuration read exists")
    return config_mode


def _first_source(where: str, key: str, found: list[tuple[str, str]]) -> dict | None:
    """Take the first present source, name it, and refuse any source that disagrees."""
    if not found:
        return None
    source, mode = found[0]
    for other, value in found[1:]:
        if value != mode:
            raise PackError(
                f"{where}: {key} mode sources disagree: {source} says {mode}, "
                f"{other} says {value}")
    return {"mode": mode, "mode_source": source}


def eos_member_mode(where: str, *, key: str, summary_mode: str | None = None,
                    actor_state: Mapping[str, bool] | None = None,
                    config_mode: str | None = None) -> dict | None:
    """Read an EOS member's `mode` and name the read that gave it.

    Sources, in order: `lag.summary`, the mode `eos_summary_mode` read from an
    active port; `lag.lacp_internal`, the actor Activity bit of an LACP member
    (`True` is active, `False` is passive, IEEE 802.1AX), the source for an
    LACP member the summary prints no `lacpMode` for; `platform.interfaces`,
    the `channel-group N mode X` line, which the decode join passes once that
    read exists, and is the only source for an inactive static member.
    The first present source gives the value; every other present source must
    agree.

    Returns None when no source read the mode. None means "not read": the
    decode join records `mode` as an optional field absent from the record,
    which is `UNKNOWN(field_missing)` with `LANDS_IN["mode"]` as the detail.
    It never reaches `Equals("on")`. A source whose word was an unreadable
    part is passed as None: the part already makes `mode` and `mode_source`
    unreadable on that member, so no value from the other sources is claimed.
    """
    found: list[tuple[str, str]] = []
    if summary_mode is not None:
        if summary_mode not in MODES:
            raise ValueError(f"summary_mode must be one of {sorted(MODES)}, not (type {type(summary_mode).__name__})")
        found.append((SUMMARY_READ, summary_mode))
    if actor_state is not None:
        activity = actor_state.get("activity")
        if not isinstance(activity, bool):
            raise PackError(f"{where}: {key} has no Activity bit in its actor state")
        found.append((LACP_INTERNAL_READ, "active" if activity else "passive"))
    if config_mode is not None:
        found.append((PLATFORM_INTERFACES_READ, _config_mode(config_mode, where, key)))
    return _first_source(where, key, found)


def ios_member_mode(where: str, *, key: str, internal_flags: str | None = None,
                    bundle_members_mode: str | None = None,
                    config_mode: str | None = None) -> dict | None:
    """Read an IOS member's `mode` and name the read that gave it.

    Sources, in order: `lag.lacp_internal`, the second letter of the Flags
    column (`A` active, `P` passive; `SA` and `FA` certified active, `SP`
    passive); `lag.bundle_members`, the `LACP Mode:` word, which is also the
    cross-check for the first; `platform.interfaces`, the `channel-group N
    mode X` line (once the configuration read exists), the only source for `on`: an `on` member is absent
    from the LACP reads by design. Returns None when no source read the mode,
    with the meaning `eos_member_mode` gives it; an unreadable `LACP Mode:`
    word is passed as None, as there.
    """
    found: list[tuple[str, str]] = []
    if internal_flags is not None:
        if not isinstance(internal_flags, str) or len(internal_flags) != 2 \
                or internal_flags[1] not in "AP":
            raise PackError(f"{where}: {key} has invalid LACP flags (type {type(internal_flags).__name__})")
        found.append((LACP_INTERNAL_READ, "active" if internal_flags[1] == "A" else "passive"))
    if bundle_members_mode is not None:
        if bundle_members_mode not in {"active", "passive"}:
            raise ValueError("bundle_members_mode must be 'active' or 'passive', "
                             f"not (type {type(bundle_members_mode).__name__})")
        found.append((BUNDLE_MEMBERS_READ, bundle_members_mode))
    if config_mode is not None:
        found.append((PLATFORM_INTERFACES_READ, _config_mode(config_mode, where, key)))
    return _first_source(where, key, found)


def _json_text(name: str, value: object) -> str:
    """The device text of one JSON field, as a line of the document would print it."""
    try:
        rendered = json.dumps({name: value})[1:-1]
    except (TypeError, ValueError):
        rendered = f"{name!r}: (type {type(value).__name__})"
    return rendered[:_TEXT_LIMIT]


def ios_member_duration(rendering: Any, where: str) -> dict:
    """Read the IOS `0d:00h:03m:14s` duration of a member's current state.

    This is the "Age of the port in the current state" line of `show
    etherchannel detail` on the Catalyst family (one published sample). c8000v
    17.06.05 has no such command and prints no such line, so this reader is
    uncertified and unused on the lab platform. On
    c8000v the member record has no witness; the interval evidence is the
    `interface resets` counter (`lag.member_resets`) and a device log read.
    """
    match = _IOS_DHMS.fullmatch(rendering) if isinstance(rendering, str) else None
    if match is None:
        raise PackError(f"{where} has an unknown member duration (type {type(rendering).__name__})")
    days, hours, minutes, seconds = (int(match[name])
                                     for name in ("days", "hours", "minutes", "seconds"))
    if hours >= 24 or minutes >= 60 or seconds >= 60:
        raise PackError(f"{where} has an out of range member duration (type {type(rendering).__name__})")
    return {
        "seconds": ((days * 24 + hours) * 60 + minutes) * 60 + seconds,
        "semantics": "member_state_duration",
        "granularity_seconds": 1,
        "certified": False,
        "basis": "ios_dhms_duration",
        "transition_epoch": None,
    }


def _check_slack(slack: Any) -> None:
    if not isinstance(slack, (int, float)) or isinstance(slack, bool) \
            or not math.isfinite(slack) or slack < 0:
        raise ValueError(f"slack must be a finite non-negative number, not (type {type(slack).__name__})")


def partner_fresh(actor_state: Mapping[str, bool] | None,
                  partner_state: Mapping[str, bool] | None,
                  partner_age: float | None, slack: float) -> bool:
    """The bound shared by both vendors: bits admissible and age within the window.

    The partner sends at the rate the actor asked for, so the actor's Timeout
    bit sets the bound: three periods of 1 s when short, of 30 s when long,
    plus the read bracket length as slack. A defaulted or expired partner is
    never fresh. The bits alone never prove freshness on either vendor: the
    vendor functions below decide what stands in
    for the age when none is read.
    """
    _check_slack(slack)
    if actor_state is None or partner_state is None:
        return False
    if partner_state["defaulted"] or partner_state["expired"]:
        return False
    if partner_age is None:
        return True
    period = FAST_PERIODIC_SECONDS if actor_state["timeout"] else SLOW_PERIODIC_SECONDS
    return partner_age <= TIMEOUT_PERIODS * period + slack


# The partner fields of a member record, as both LACP partner reads name them.
PARTNER_FIELDS = ("partner_system", "partner_port", "partner_port_priority",
                  "partner_oper_key", "partner_state", "partner_age")
IOS_NO_PARTNER = "no partner learned: the partner read has no record for this member"


def ios_member_partner(actor_state: Mapping[str, bool] | None,
                       neighbor: Mapping[str, Mapping], member: str,
                       slack: float) -> dict:
    """The partner fields and `partner_fresh` of one IOS member.

    `neighbor` is the parsed `lag.lacp_neighbor` read of the same round. A
    member with no record in it, including every member of an empty partner
    read, is a device statement: no partner learned. That is a value, never
    an unreadable part and never a refusal. c8000v printed an empty partner
    read beside LACP group 5 while both members were down
    (`ios_lacp_neighbor_detail_no_partner.txt`). The partner fields are None
    and `partner_fresh` is False, the meaning of the cleared partner as well,
    so `lag.partner.in_sync` refutes on that member (`IOS_NO_PARTNER` is the
    detail). Only the actor read must list every LACP member the summary lists
    (`ios_lag.lacp_internal_covers_summary`).

    A partner record whose `Age` was an unreadable part has no `partner_age`:
    the result then omits `partner_age`, and `partner_fresh` too unless the
    partner was cleared (a cleared partner is never fresh, whatever its age).
    The part makes the omitted fields unreadable on the member.
    """
    record = neighbor.get(member)
    values = {name: None if record is None else record.get(name) for name in PARTNER_FIELDS}
    if record is not None and "partner_age" not in record:
        del values["partner_age"]
        if record["partner_cleared"]:
            values["partner_fresh"] = False
        return values
    values["partner_fresh"] = ios_partner_fresh(actor_state, record, slack)
    return values


def ios_partner_fresh(actor_state: Mapping[str, bool] | None, partner: Mapping | None,
                      slack: float) -> bool:
    """IOS `partner_fresh` from the member's `show lacp neighbor detail` record.

    c8000v keeps the partner bits in sync while the partner is silent and
    counts `Age` from the last LACPDU; at expiry it clears the partner to the
    zero id and keeps counting. So a cleared
    partner is never fresh, and otherwise the age must be within the bound.
    A member with no neighbor record is not fresh.
    """
    _check_slack(slack)
    if partner is None or partner["partner_cleared"]:
        return False
    if "partner_age" not in partner:
        raise ValueError("the partner age was not read; its part makes partner_fresh unreadable")
    return partner_fresh(actor_state, partner["partner_state"], partner["partner_age"], slack)


def eos_partner_age(clock_utc: float, last_rx: Mapping, where: str) -> float:
    """Seconds since the last LACPDU, from one acquisition round.

    `clock_utc` is `utcTime` of `show clock | json` (the device clock read) and
    `last_rx` is the member's `details.actorLastRxTime` as the parser reads
    it. A partner never heard from is infinitely old. A clock that reads
    before the last LACPDU is refused: one device clock cannot do that.
    """
    if not isinstance(clock_utc, (int, float)) or isinstance(clock_utc, bool) \
            or not math.isfinite(clock_utc):
        raise PackError(f"{where} has an invalid clock reading (type {type(clock_utc).__name__})")
    if last_rx["never"]:
        return math.inf
    age = clock_utc - last_rx["epoch"]
    if age < 0:
        raise PackError(f"{where}: the device clock {clock_utc} reads before the last "
                        f"LACPDU {last_rx['epoch']}")
    return age


def eos_partner_fresh(actor_state: Mapping[str, bool] | None,
                      partner_state: Mapping[str, bool] | None, *,
                      in_active_ports: bool, in_peer_read: bool,
                      partner_age: float | None, slack: float) -> bool:
    """EOS `partner_fresh`.

    cEOS keeps the partner bits in sync and not expired for the whole silence
    and drops the member from `activePorts` and from the peer read at expiry.
    So the member must be in both, and once the device clock read supplies
    `partner_age` (see `eos_partner_age`) the age must be within the bound.
    Until then,
    `partner_age` is None and freshness reduces to the two presences and the
    bits; `EOS_FRESH_WITHOUT_CLOCK` is the sentence the summary prints then.
    """
    _check_slack(slack)
    if not (in_active_ports and in_peer_read):
        return False
    return partner_fresh(actor_state, partner_state, partner_age, slack)


# Exact types keep stored booleans distinct from numeric fields.
# pylint: disable=unidiomatic-typecheck


def json_value(value):
    """Keep parser meaning while making declared read values JSON-native."""
    if isinstance(value, ParseResult):
        return ParseResult(json_value(value.value), value.unreadable)
    if isinstance(value, Mapping):
        return {key: json_value(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_value(child) for child in value]
    return value


_READ_TEXT = frozenset(
    {
        "raw",
        "raw_name",
        "raw_flags",
        "raw_protocol",
        "raw_member_state",
        "raw_lacp_mode",
        "raw_reason",
        "raw_actor_system",
        "raw_partner_system",
        "raw_actor_age",
        "raw_partner_age",
        "raw_port_state",
        "raw_partner_port_state",
        "partner_flags",
        "system_mac",
        "bundle",
        "layer",
        "protocol",
        "member_state",
        "mode",
        "rate",
        "listed",
        "summary_mode",
        "actor_port_status",
        "fallback_state",
        "actor_churn_state",
        "partner_churn_state",
    }
)
_READ_NUMBERS = frozenset(
    {
        "group",
        "active_members",
        "min_links",
        "current_weight",
        "max_weight",
        "system_priority",
        "actor_age",
        "partner_age",
        "port_number",
        "port_priority",
        "oper_key",
        "actor_port",
        "actor_port_priority",
        "actor_oper_key",
        "partner_port",
        "partner_port_priority",
        "partner_oper_key",
        "lacpdus_sent",
        "lacpdus_received",
        "markers_sent",
        "markers_received",
        "marker_responses_sent",
        "marker_responses_received",
        "lacpdu_errors",
        "illegal_received",
    }
)


def validate_record(value):
    """Closed typed storage vocabulary for normalized operational LAG records."""
    if not isinstance(value, Mapping):
        raise ValueError("LAG record must be an object")  # noqa: TRY004
    for field, item in value.items():
        valid = False
        if field in _READ_TEXT:
            valid = item is None or isinstance(item, str) and len(item) <= 1024
        elif field in _READ_NUMBERS:
            valid = item is None or type(item) is int and item >= 0
        elif field in {"oper_up", "inactive_lag", "partner_cleared"}:
            valid = item is None or type(item) is bool
        elif field == "members":
            valid = isinstance(item, (list, tuple)) and all(isinstance(name, str) for name in item)
        elif field in {"state", "actor_state", "partner_state"}:
            valid = isinstance(item, Mapping) and set(item) == set(STATE_BITS) and all(type(bit) is bool for bit in item.values())
        elif field in {"actor_system", "partner_system"}:
            valid = item is None or (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and type(item[0]) is int
                and 0 <= item[0] <= 65535
                and isinstance(item[1], str)
                and re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", item[1])
            )
        elif field in {"time_became_active", "time_became_inactive", "actor_last_rx"}:
            valid = item is None or (
                isinstance(item, Mapping)
                and set(item) == {"epoch", "never"}
                and type(item["never"]) is bool
                and (item["epoch"] is None or type(item["epoch"]) in (int, float) and math.isfinite(item["epoch"]) and item["epoch"] >= 0)
            )
        if not valid:
            raise ValueError(f"invalid LAG read field {field}")


def bundle_parameter(value):
    """Only the canonical IOS bundle name sealed by the adapter is a command argument."""
    match = re.fullmatch(r"Port-channel([1-9][0-9]{0,2})", value) if isinstance(value, str) else None
    return bool(match and int(match[1]) <= 255)


def validate_bundle_members(value, domain):
    if set(value) != {"configured", "members"}:
        raise ValueError("invalid LAG bundle member fields")
    configured, members = value["configured"], value["members"]
    if (not isinstance(configured, (tuple, list)) or not all(domain(name) for name in configured)
            or len(set(configured)) != len(configured) or not isinstance(members, Mapping) or set(members) != set(configured)):
        raise ValueError("invalid LAG configured members")
    for record in members.values():
        required = {"raw_name", "listed", "bundled", "raw_lacp_mode"}
        if not isinstance(record, Mapping) or not required <= set(record) or set(record) - required - {"lacp_mode"}:
            raise ValueError("invalid LAG bundle member record")
        if (not isinstance(record["raw_name"], str) or len(record["raw_name"]) > 1024
                or record["listed"] not in {"active", "passive"} or type(record["bundled"]) is not bool
                or record["bundled"] != (record["listed"] == "active")
                or record["raw_lacp_mode"] is not None and (not isinstance(record["raw_lacp_mode"], str)
                                                            or len(record["raw_lacp_mode"]) > 1024)
                or record["raw_lacp_mode"] is None and "lacp_mode" in record
                or "lacp_mode" in record and record["lacp_mode"] not in {"active", "passive"}):
            raise ValueError("invalid LAG bundle member value")


def validate_read(value, *, read_id, domain):
    if not isinstance(value, Mapping):
        raise ValueError("LAG read must be an object")  # noqa: TRY004
    if read_id == BUNDLE_MEMBERS_READ:
        validate_bundle_members(value, domain)
        return
    if read_id == SYS_ID_READ:
        if set(value) != {"system_priority", "system_mac", "raw"}:
            raise ValueError("invalid LAG system fields")
        validate_record(value)
        return
    if read_id == SUMMARY_READ:
        if not {"bundles", "members"} <= set(value) or set(value) - {"bundles", "members", "groups_in_use", "aggregators"}:
            raise ValueError("invalid LAG summary fields")
        for field in ("groups_in_use", "aggregators"):
            if value.get(field) is not None and (type(value[field]) is not int or value[field] < 0):
                raise ValueError("invalid LAG summary count")
        groups = (value["bundles"], value["members"])
    else:
        groups = (value,)
    for records in groups:
        if not isinstance(records, Mapping):
            raise ValueError("LAG records must be an object")  # noqa: TRY004
        for key, record in records.items():
            if not domain(key):
                raise ValueError("invalid LAG read key")
            validate_record(record)


def declared_reads(platform, parsers, commands):
    """Five literal reads; parameterized bundle and reset reads are separate claims."""
    from functools import partial

    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import lag

    def parse(parser, raw):
        return json_value(parser(raw))

    return tuple(
        c.Read(
            read_id,
            lag.CELL,
            commands[read_id],
            partial(parse, parsers[read_id]),
            True,
            enumerates=True,
            key_domain=lag.key_domain,
            schema=partial(validate_read, read_id=read_id, domain=key_domain(platform)),
        )
        for read_id in (SUMMARY_READ, LACP_INTERNAL_READ, LACP_NEIGHBOR_READ, SYS_ID_READ, COUNTERS_READ)
    )


def admissions(fixture):
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

    return tuple(
        c.Admission(attribute, field, "LAG operational read proves this field", "tests/unit/fixtures/" + fixture, "LAG / " + field, None)
        for attribute, field in (
            ("bundle", "bundle"),
            ("mode", "mode"),
            ("members", "members"),
            ("system_priority", "system_priority"),
            ("actor_port_priority", "actor_port_priority"),
            ("rate", "rate"),
        )
    )


from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    AdapterFieldError,
    UnclaimedReasons,
    coverage_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories.lag import (
    CATEGORY,
    CELL,
    number,
)

IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'


class LagAdapter:
    """Six resource modules share intake, with exact written-leaf diagnostics."""

    states = frozenset({"merged", "replaced"})
    state_reasons = MappingProxyType({})

    def __init__(self, platform, resource):
        self.platform, self.resource, self.category = platform, resource, CATEGORY
        vendor = "ios" if platform == IOS else "eos"
        self.action = f"{'cisco.ios' if platform == IOS else 'arista.eos'}.{vendor}_{resource}"
        namespace = "cisco.ios" if platform == IOS else "arista.eos"
        self.argspec_module = (
            f"ansible_collections.{namespace}.plugins.module_utils.network.{vendor}.argspec.{resource}.{resource}"
        )
        self.argspec_class = (resource.title() if platform == IOS else resource.capitalize()) + "Args"
        leaves = {
            "lag_interfaces": ("name", "members[].member", "members[].mode"),
            "lacp": ("system.priority",),
            "lacp_interfaces": ("name", "port_priority", "timer") if platform == EOS else ("name", "port_priority", "max_bundle", "fast_switchover"),
        }
        prefix = "config." if resource == "lacp" else "config[]."
        self.claimed_fields = ("state", *(prefix + leaf for leaf in leaves[resource]))
        self.proof = True
        self.proof_state_paths = frozenset({"state"})
        self.proof_entry_paths = frozenset({"name"}) if resource == "lacp_interfaces" else frozenset()
        self.proof_entry_pattern = r"config\[\d+\]"
        if resource == "lacp":
            self.proof_entry_pattern = "config"
            self.proof_feeds = {"system.priority": "system_priority"}
        elif resource == "lacp_interfaces":
            self.proof_feeds = {"port_priority": "actor_port_priority"}
            if platform == IOS:
                self.proof_feeds.update({"max_bundle": "max_bundle", "fast_switchover": "fast_switchover"})
            else:
                self.proof_feeds["timer"] = "rate"
        else:
            self.proof_entry_pattern = r"config\[\d+\](?:\.members\[\d+\])?"
            self.proof_feeds = {}

    def extract(self, args, written=None):
        shape, paths = coverage_paths(args, (), written)
        config = args.get("config")
        entries = [config] if self.resource == "lacp" else config
        projected = []
        for item in entries if isinstance(entries, (list, tuple)) else ():
            if not isinstance(item, Mapping):
                projected.append({})
                continue
            keys = {
                "lag_interfaces": ("name", "members"),
                "lacp": ("system",),
                "lacp_interfaces": (("name", "port_priority", "timer", "max_bundle", "fast_switchover") if self.platform == EOS
                                    else ("name", "port_priority", "max_bundle", "fast_switchover")),
            }[self.resource]
            entry = {key: item[key] for key in keys if item.get(key) is not None}
            if "system" in entry:
                system = entry["system"]
                entry["system"] = {"priority": system["priority"]} if isinstance(system, Mapping) and system.get("priority") is not None else {}
            if "members" in entry:
                entry["members"] = [
                    {key: member[key] for key in ("member", "mode") if member.get(key) is not None} if isinstance(member, Mapping) else {}
                    for member in entry["members"]
                ]
            projected.append(entry)
        result = {"state": args.get("state", "merged"), "config": projected, "shape": shape, "leaf_paths": paths}
        result["proof"] = self._proof(result)
        return result

    def _proof(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils.proof import (
            CAPTURE_PROOF_VERSION,
        )

        entries, links = [], {}
        gaps = self.unclaimed_reasons(fields).leaf_reasons
        if self.resource == "lag_interfaces":
            if not self.invalid_fields(fields):
                for entry, key, _values, sources in self._bundle_expressions(fields):
                    entries.append({"entry": entry, "category": "lag", "key": key, "cell": {}, "implicit": []})
                    links.update({path: {"role": "sources"} for path in sources})
        else:
            for index, item in enumerate(fields["config"]):
                if self.resource == "lacp":
                    path, key = "config", "system"
                else:
                    if not any(name in item and f"config[{index}].{name}" not in gaps for name in self.proof_feeds):
                        continue
                    path = f"config[{index}]"
                    try:
                        key = self._name(item.get("name"))
                    except AdapterFieldError:
                        continue
                position = len(entries)
                entries.append({"entry": path, "category": "lag", "key": key, "cell": {}, "implicit": []})
                for leaf in self.proof_entry_paths:
                    links[f"{path}.{leaf}"] = {"entry": position, "role": "entry"}
                for leaf, attribute in self.proof_feeds.items():
                    links[f"{path}.{leaf}"] = {"entry": position, "role": "value",
                                               "attribute": attribute, "component": None}
        leaves = []
        for path in fields["leaf_paths"]:
            if path == "state":
                leaves.append({"path": path, "role": "state"})
            elif path in gaps:
                reason = gaps[path]
                rules = {"no_subject_in_scope": "entry_without_effect", "no_reader_for_leaf": "unread_leaf",
                         "no_admission_for_leaf": "unadmitted_leaf", "mode_required": "mode_required",
                         "no_reader_for_mode": "lag_unread_mode", "wrong_interface_type": "wrong_interface_type"}
                leaves.append({"path": path, "no_claim": reason, "rule": rules[reason]})
            elif path in links:
                leaves.append({"path": path, **links[path]})
            elif self.resource == "lacp_interfaces" and re.fullmatch(r"config\[\d+\]\.name", path):
                leaves.append({"path": path, "no_claim": "no_subject_in_scope", "rule": "entry_without_effect"})
            elif self.proof_no_claim_holds("unadmitted_leaf", path):
                leaves.append({"path": path, "no_claim": "no_admission_for_leaf", "rule": "unadmitted_leaf"})
        return {"version": CAPTURE_PROOF_VERSION, "entries": entries, "leaves": leaves}

    def _bundle_expressions(self, fields):
        """Yield each member write and the replacement bundle with their written input paths."""
        for index, item in enumerate(fields["config"]):
            base = f"config[{index}]"
            bundle = self._name(item["name"], bundle=True)
            members = []
            for number_, member in enumerate(item.get("members", ())):
                path = f"{base}.members[{number_}]"
                if self.platform == EOS and member.get("mode") is None:
                    continue
                key = self._name(member["member"])
                members.append((path, key))
                sources = {base + ".name": [("bundle", None)], path + ".member": [("bundle", None)]}
                mode_path = path + (".mode" if "mode" in member else ".member")
                sources.setdefault(mode_path, []).append(("mode", None))
                yield path, key, {"bundle": bundle, "mode": member.get("mode") or "on"}, sources
            if fields["state"] == "replaced" and len(members) == len(item.get("members", ())):
                sources = {base + ".name": [("members", {"exact": True})]}
                for path, key in members:
                    sources[path + ".member"] = [("members", {"member": key})]
                yield base, bundle, {"members": sorted(key for _path, key in members)}, sources

    def proof_source_role(self, path):
        if self.resource == "lag_interfaces" and path != "state":
            return "sources" if re.sub(r"\[\d+\]", "[]", path) in self.claimed_fields else None
        return None

    def proof_source_links(self, path, fields):
        return [(entry, attribute, component) for entry, _key, _values, sources in self._bundle_expressions(fields)
                for attribute, component in sources.get(path, ())]

    def proof_no_claim_holds(self, rule, path, context=None):
        if self.resource == "lag_interfaces" and context and context.fields:
            reason = self.unclaimed_reasons(context.fields).leaf_reasons.get(path)
            gap = {"lag_unread_mode": "no_reader_for_mode", "mode_required": "mode_required",
                   "unread_leaf": "no_reader_for_leaf", "entry_without_effect": "no_subject_in_scope"}
            if rule == "unadmitted_leaf" and reason:
                return False
            if rule in gap:
                return gap[rule] == reason
        if rule == "wrong_interface_type" and self.resource == "lacp_interfaces" and context and context.fields:
            return self.unclaimed_reasons(context.fields).leaf_reasons.get(path) == "wrong_interface_type"
        if rule == "entry_without_effect" and self.resource == "lacp_interfaces" and context is not None:
            named = re.fullmatch(r"(config\[\d+\])\.name", path)
            return named is not None and named[1] not in context.entries
        return rule == "unadmitted_leaf" and re.sub(r"\[\d+\]", "[]", path) not in self.claimed_fields

    def _name(self, value, bundle=False):
        if bundle and (type(value) is int or isinstance(value, str) and value.isdigit()):
            value = ("Port-channel" if self.platform == IOS else "Port-Channel") + str(value)
        try:
            return interfaces.canonical(self.platform, value)
        except (interfaces.InterfaceNameError, TypeError):
            raise AdapterFieldError("name") from None

    def invalid_fields(self, fields):
        invalid = []
        for index, item in enumerate(fields.get("config", ())):
            prefix = f"config[{index}]"
            try:
                if self.resource != "lacp":
                    name = self._name(item.get("name"), self.resource == "lag_interfaces")
                    if self.resource == "lag_interfaces" and not name.lower().startswith("port-channel"):
                        raise AdapterFieldError("name")
                if self.resource == "lag_interfaces":
                    for member in item.get("members", ()):
                        self._name(member.get("member"))
                        if member.get("mode") not in {None, "on", "active", "passive", "auto", "desirable"}:
                            raise AdapterFieldError("mode")
                if self.resource == "lacp" and not number(item.get("system", {}).get("priority")):
                    raise AdapterFieldError("priority")
                if "port_priority" in item and not number(item["port_priority"]):
                    raise AdapterFieldError("port_priority")
                if "max_bundle" in item and (type(item["max_bundle"]) is not int or not 1 <= item["max_bundle"] <= 8):
                    raise AdapterFieldError("max_bundle")
                if "fast_switchover" in item and type(item["fast_switchover"]) is not bool:
                    raise AdapterFieldError("fast_switchover")
                if "timer" in item and item["timer"] not in {"fast", "normal", "slow"}:
                    raise AdapterFieldError("timer")
            except AdapterFieldError as error:
                invalid.append(f"{prefix}.{error.field}")
        return tuple(invalid)

    def unclaimed_reasons(self, fields):
        reasons, task = {}, None
        paths = fields.get("leaf_paths", ())
        for index, item in enumerate(fields.get("config", ())):
            prefix = f"config[{index}]"
            if self.resource == "lag_interfaces":
                members = item.get("members", ())
                if not members and fields["state"] == "merged" or (
                        members and self.platform == EOS and all(member.get("mode") is None for member in members)):
                    reasons[prefix + ".name"] = "no_subject_in_scope"
                for number_, member in enumerate(item.get("members", ())):
                    member_path = f"{prefix}.members[{number_}]"
                    reason = None
                    if member.get("mode") in {"auto", "desirable"}:
                        reason, task = "no_reader_for_mode", "no_reader_for_mode"
                    elif self.platform == EOS and member.get("mode") is None:
                        reason = "mode_required"
                    if reason:
                        reasons.update({path: reason for path in paths if path.startswith(member_path + ".")})
                    link = member_path + ".link"
                    if link in paths:
                        reasons[link] = "no_reader_for_leaf"
            if self.resource == "lacp_interfaces":
                for leaf in ("max_bundle", "fast_switchover"):
                    path = prefix + "." + leaf
                    if path in paths:
                        try:
                            bundle = self._name(item.get("name")).lower().startswith("port-channel")
                        except AdapterFieldError:
                            bundle = False
                        if self.platform == EOS:
                            reasons[path] = "no_admission_for_leaf"
                        elif not bundle:
                            reasons[path] = "wrong_interface_type"
                if not any(name in item and prefix + "." + name not in reasons for name in self.proof_feeds):
                    reasons[prefix + ".name"] = "no_subject_in_scope"
        if self.resource == "lag_interfaces" and self.platform == EOS:
            members = [member for entry in fields.get("config", ()) for member in entry.get("members", ())]
            if members and all(member.get("mode") is None for member in members):
                task = "mode_required"
        if self.resource == "lacp_interfaces" and reasons:
            admitted = any(
                "port_priority" in entry or self.platform == EOS and "timer" in entry
                or any(leaf in entry and f"config[{index}].{leaf}" not in reasons for leaf in ("max_bundle", "fast_switchover"))
                for index, entry in enumerate(fields.get("config", ())))
            if not admitted:
                task = next((reason for reason in reasons.values() if reason != "no_subject_in_scope"),
                            "no_subject_in_scope")
        return UnclaimedReasons(task, reasons)

    def supports(self, fields):
        return fields.get("state") in self.states and not self.invalid_fields(fields) and not self.unclaimed_reasons(fields).task_reason

    def subject_keys(self, device, fields):
        result = []
        for entry in fields.get("config", ()):
            try:
                name = "system" if self.resource == "lacp" else self._name(entry.get("name"), self.resource == "lag_interfaces")
                result.append(c.SubjectKey(device, CELL, name))
            except AdapterFieldError:
                continue
        return tuple(result)

    def to_assertions(self, device, fields, binding):
        if not self.supports(fields):
            raise AdapterFieldError("config")
        result = []

        def add(key, values, owned):
            if values:
                result.append(engine.assert_named(CATEGORY, binding, c.SubjectKey(device, CELL, key), values,
                                                  fields["state"], resets=frozenset(owned)))

        if self.resource == "lag_interfaces":
            for _entry, key, values, _sources in self._bundle_expressions(fields):
                add(key, values, values)
            return result

        for item in fields["config"]:
            if self.resource == "lacp":
                add("system", {"system_priority": item["system"]["priority"]}, {"system_priority"})
                continue
            name = self._name(item["name"], self.resource == "lag_interfaces")
            if self.resource == "lacp_interfaces":
                values = {}
                if "port_priority" in item:
                    values["actor_port_priority"] = item["port_priority"]
                if "timer" in item:
                    values["rate"] = "fast" if item["timer"] == "fast" else "slow"
                if self.platform == IOS and name.startswith("Port-channel"):
                    values.update({leaf: item[leaf] for leaf in ("max_bundle", "fast_switchover") if leaf in item})
                owned = {"actor_port_priority", "rate"} if self.platform == EOS else {"actor_port_priority"}
                if self.platform == IOS and name.startswith("Port-channel"):
                    owned.update({"max_bundle", "fast_switchover"})
                add(name, values, owned)
                continue
        return result

    to_intent = to_assertions
