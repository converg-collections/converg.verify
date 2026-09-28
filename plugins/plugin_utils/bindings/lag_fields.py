# SPDX-License-Identifier: GPL-3.0-or-later
"""Neutral EtherChannel and LACP field vocabulary shared by the vendor LAG parsers.

Pure functions. Nothing here is registered and nothing here is certified by a
lab capture yet. Each function names the capture that would certify it.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

SUMMARY_READ = "lag.summary"
LACP_INTERNAL_READ = "lag.lacp_internal"
LACP_NEIGHBOR_READ = "lag.lacp_neighbor"
SYS_ID_READ = "lag.sys_id"

# IEEE 802.1AX actor and partner state bits, bit 0 first. The order is confirmed
# on real output by the published IOS `show lacp neighbor detail` sample, which
# prints each byte next to its decoded words: 0x3F decodes to all six low bits
# set, and 0xF to Collecting and Distributing clear.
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

# IOS `show etherchannel summary` member tokens. The router form prints `bndl`
# and `hot-sby` (published csr1000v sample); the Catalyst form prints the legend
# letters `P`, `D` and `s` (published Catalyst sample). `susp` is printed only in
# the router legend (`s/susp`). Every other letter is from the legend alone.
# The token table takes both forms. No token has been printed in a member row on
# c8000v yet; c8000v captures of a healthy bundle and of one excluded member
# certify each one as it is printed. A token not listed here is an unknown word on
# that member.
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

# Member tokens printed by c8000v in a member row, with the capture that
# printed each. Empty until those captures exist.
CERTIFIED_IOS_MEMBER_TOKENS: Mapping[str, str] = {}

# The flag legend c8000v 17.06.05 prints above `show etherchannel summary`
# (read-only baseline, fixture `ios_etherchannel_summary_zero_groups.txt`). It is
# the device's own list of the tokens it may print. `f` and `d` are in it but
# map to no member state: printed in a row, each is an unknown word.
IOS_C8000V_LEGEND_TOKENS = frozenset({
    "D", "P", "bndl", "I", "s", "susp", "H", "R", "S", "U", "f", "M", "u", "w", "d",
})

# EOS `actorPortStatus` words and whether each says the member is bundled. Both
# are from published samples (NANOG 77 real output for `bundled`, ANTA test
# data for `negotiation`); a cEOS capture of a healthy bundle supplies the table.
EOS_ACTOR_PORT_STATUS: Mapping[str, bool] = {
    "bundled": True,
    "negotiation": False,
}

# Member modes and the sources EOS reads them from, in order of precedence: the
# printed `lacpMode`, then the actor Activity bit of an
# LACP member, then the `channel-group N mode X` line of `platform.interfaces`.
MODES = frozenset({"active", "passive", "on"})
MODE_SOURCES = ("lacpMode", "activity_bit", "config")

# EOS `lacpMode` words. `active` is printed in the published autonet sample.
# `passive` and `on` are the other two documented `channel-group N mode`
# keywords, which the field names; they are seeded uncertified, as any documented
# name is. cEOS captures of a healthy bundle and of a mode mismatch certify each as
# printed.
EOS_LACP_MODES = frozenset({"active", "passive", "on"})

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
FAST_PERIODIC_SECONDS = 1
SLOW_PERIODIC_SECONDS = 30
TIMEOUT_PERIODS = 3


def decode_state(value: Any, where: str) -> dict[str, bool]:
    """Decode an LACP state byte into the eight named bits."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF:
        raise PackError(f"{where} has an invalid LACP state byte {value!r}")
    return {name: bool(value >> bit & 1) for bit, name in enumerate(STATE_BITS)}


def state_byte(raw: Any, where: str) -> int:
    """Read an IOS port state rendering such as `0x3D` or `0xF` into an int."""
    match = _HEX.fullmatch(raw) if isinstance(raw, str) else None
    if match is None or len(match["digits"]) > 2:
        raise PackError(f"{where} has an invalid LACP port state {raw!r}")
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
            f"{where} has an LACP state with missing bits {missing} and unknown bits {extra}")
    if not all(isinstance(raw[name], bool) for name in STATE_BITS):
        raise PackError(f"{where} has an LACP state bit that is not a boolean")
    return {name: raw[name] for name in STATE_BITS}


def hex_number(raw: Any, where: str, field: str, *, bits: int = 16) -> int:
    """Read a `0x`-prefixed key or port number, as both vendors print them."""
    match = _HEX.fullmatch(raw) if isinstance(raw, str) else None
    value = int(match["digits"], 16) if match is not None else None
    if value is None or value >= 1 << bits:
        raise PackError(f"{where} has an invalid {field} {raw!r}")
    return value


def unsigned(raw: Any, where: str, field: str, *, limit: int = 1 << 16) -> int:
    """Read a decimal number: an int from JSON, or a string of digits from text."""
    if isinstance(raw, str) and raw.isascii() and raw.isdigit():
        value = int(raw)
    elif isinstance(raw, int) and not isinstance(raw, bool):
        value = raw
    else:
        raise PackError(f"{where} has an invalid {field} {raw!r}")
    if not 0 <= value < limit:
        raise PackError(f"{where} has an out of range {field} {raw!r}")
    return value


def canonical_mac(raw: Any, where: str) -> str:
    """Return a MAC address as six lower case colon-separated octets.

    Accepts the IOS dotted form (`6487.88ff.68ef`) and the EOS dashed form
    (`76-83-ef-ed-66-5d`). Any other form is refused.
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
    raise PackError(f"{where} has an invalid MAC address {raw!r}")


def system_id(raw: Any, platform: str, where: str) -> tuple[int, str]:
    """Canonicalize an LACP system id to `(priority, mac)`.

    IOS prints `00127,6487.88ff.68ef` in `show lacp neighbor detail` and
    `32768, 001e.49ff.3caf` in `show lacp sys-id`: a decimal priority, zero
    padded to five digits in the neighbor form, and a dotted MAC. EOS prints
    `8000,76-83-ef-ed-66-5d`: four hex digits, where `8000` is the default
    priority 32768, and a dashed MAC.

    Uncertified: the radix of each priority is read from published samples,
    not measured. A capture with `lacp system-priority 100` on ios-01 and 200
    on eos-01, each read on the far end, certifies both.
    """
    forms = {"ios": (_IOS_SYSTEM, _DOTTED_MAC), "eos": (_EOS_SYSTEM, _DASHED_MAC)}.get(platform)
    if forms is None:
        raise PackError(f"{where}: no system id rendering is known for platform {platform!r}")
    pattern, mac_form = forms
    match = pattern.fullmatch(raw) if isinstance(raw, str) else None
    if match is None or mac_form.fullmatch(match["mac"]) is None:
        raise PackError(f"{where} has an invalid LACP system id {raw!r}")
    priority = int(match["priority"], 16 if platform == "eos" else 10)
    if priority > 0xFFFF:
        raise PackError(f"{where} has an out of range LACP system priority {raw!r}")
    return priority, canonical_mac(match["mac"], where)


class UnknownWord(PackError):
    """A word outside its vocabulary table, on a subject whose key was read.

    An unknown word is an unreadable field on its own subject, never None and
    never a guess. Until the partial-read types exist, this refuses the whole
    read, like any PackError, which is the interim rule. It carries what the
    partial-read conversion needs to report one unreadable part instead: the subject
    key as printed, the fields not read, the exact device text (at most 200
    characters) and the capture that closes the gap.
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
            f"{where} has an unknown {what} {word!r} on {key}; "
            f"{', '.join(sorted(self.fields))} not read until {closes}")


def ios_member_state(token: str, where: str, *, key: str, text: str) -> str:
    """Map an IOS summary member token into the member state vocabulary."""
    state = _IOS_MEMBER_TOKENS.get(token)
    if state is None:
        raise UnknownWord(where, key=key, fields=("member_state",), what="member state",
                          word=token, text=text,
                          closes="c8000v captures of a healthy bundle and of one "
                                 "excluded member")
    return state


def eos_actor_port_status(word: object, where: str, *, key: str) -> bool:
    """Check an EOS `actorPortStatus` word against the table; say if it means bundled."""
    bundled = EOS_ACTOR_PORT_STATUS.get(word) if isinstance(word, str) else None
    if bundled is None:
        raise UnknownWord(where, key=key, fields=("member_state",), what="actorPortStatus",
                          word=word, text=_json_text("actorPortStatus", word),
                          closes="a cEOS capture of a healthy bundle")
    return bundled


def eos_member_state(listed: str, actor_port_status: str | None, where: str, *,
                     key: str) -> str:
    """Derive an EOS member's `member_state`.

    `listed` is the port-channel list the member appears in (`active` or
    `inactive`); `actor_port_status` is the LACP read's word, or None for a
    member the LACP read does not list (a static member). The listing is the
    device's own statement: an active member is `bundled`, an inactive one is
    `inactive`. The word must agree with the listing. A disagreement between
    the two reads is refused (the decode join reports it as INTEGRITY_FAILED).
    The raw word stays on the record for the detail.
    """
    if listed not in {"active", "inactive"}:
        raise ValueError(f"listed must be 'active' or 'inactive', not {listed!r}")
    if actor_port_status is not None:
        bundled = eos_actor_port_status(actor_port_status, where, key=key)
        if bundled != (listed == "active"):
            raise PackError(
                f"{where}: {key} is listed {listed} in the port-channel read but the LACP "
                f"read says {actor_port_status!r}")
    return "bundled" if listed == "active" else "inactive"


def eos_lacp_mode(word: object, where: str, *, key: str) -> str:
    """Check a printed EOS `lacpMode` word against the table."""
    if not isinstance(word, str) or word not in EOS_LACP_MODES:
        raise UnknownWord(where, key=key, fields=("mode", "mode_source"), what="lacpMode",
                          word=word, text=_json_text("lacpMode", word),
                          closes="cEOS captures of a healthy bundle and of a mode "
                                 "mismatch")
    return word


def eos_member_mode(where: str, *, key: str, lacp_mode: str | None = None,
                    actor_state: Mapping[str, bool] | None = None,
                    config_mode: str | None = None) -> dict | None:
    """Read an EOS member's `mode` and say which source gave it.

    Sources, in order: the printed `lacpMode`; the actor Activity bit of an
    LACP member (`True` is active, `False` is passive, IEEE 802.1AX); the
    `channel-group N mode X` line from `platform.interfaces`, which the decode
    join passes once that read exists. The first present
    source gives the value and `mode_source` names it. Every other present
    source must agree; a disagreement is refused (INTEGRITY_FAILED at decode).
    An unknown word in any source is an unknown word on `mode`.

    Returns None when no source read the mode, for example a static member
    that is not bundled before the configuration read exists. None here means
    "not read": the decode join must record `mode` as unreadable, never as a
    value, because a None mode would refute `Equals("on")` on evidence that
    was never read.
    """
    found: list[tuple[str, str]] = []
    if lacp_mode is not None:
        found.append(("lacpMode", eos_lacp_mode(lacp_mode, where, key=key)))
    if actor_state is not None:
        activity = actor_state.get("activity")
        if not isinstance(activity, bool):
            raise PackError(f"{where}: {key} has no Activity bit in its actor state")
        found.append(("activity_bit", "active" if activity else "passive"))
    if config_mode is not None:
        if config_mode not in MODES:
            raise UnknownWord(where, key=key, fields=("mode", "mode_source"),
                              what="channel-group mode", word=config_mode,
                              text=f"channel-group mode {config_mode}"[:_TEXT_LIMIT],
                              closes="the channel-group configuration read exists")
        found.append(("config", config_mode))
    if not found:
        return None
    source, mode = found[0]
    for other, value in found[1:]:
        if value != mode:
            raise PackError(
                f"{where}: {key} mode sources disagree: {source} says {mode}, "
                f"{other} says {value}")
    return {"mode": mode, "mode_source": source}


def _json_text(name: str, value: object) -> str:
    """The device text of one JSON field, as a line of the document would print it."""
    try:
        rendered = json.dumps({name: value})[1:-1]
    except (TypeError, ValueError):
        rendered = f"{name!r}: {value!r}"
    return rendered[:_TEXT_LIMIT]


def ios_member_duration(rendering: Any, where: str) -> dict:
    """Read the IOS `0d:00h:03m:14s` duration of a member's current state.

    This is the "Age of the port in the current state" line of
    `show etherchannel detail`, the candidate `member_since` witness. The only
    published sample is from a Catalyst switch. It is a rendering class of its
    own, not one of the BGP or OSPF renderings in `age.py`, and it is always
    uncertified here. It becomes certifiable only through its own capture
    series on c8000v: the line must exist on the router in a healthy bundle, and
    a series across the minute, hour and day boundaries must show the field
    widths and that the value resets when the member changes state (an excluded
    member and its recovery, then a day-long series like the BGP one).
    """
    match = _IOS_DHMS.fullmatch(rendering) if isinstance(rendering, str) else None
    if match is None:
        raise PackError(f"{where} has an unknown member duration {rendering!r}")
    days, hours, minutes, seconds = (int(match[name])
                                     for name in ("days", "hours", "minutes", "seconds"))
    if hours >= 24 or minutes >= 60 or seconds >= 60:
        raise PackError(f"{where} has an out of range member duration {rendering!r}")
    return {
        "seconds": ((days * 24 + hours) * 60 + minutes) * 60 + seconds,
        "semantics": "member_state_duration",
        "granularity_seconds": 1,
        "certified": False,
        "basis": "ios_dhms_duration",
        "transition_epoch": None,
    }


def partner_fresh(actor_state: Mapping[str, bool] | None,
                  partner_state: Mapping[str, bool] | None,
                  partner_age: float | None, slack: float) -> bool:
    """Derive `partner_fresh` for one member.

    The partner sends at the rate the actor asked for, so the actor's Timeout
    bit sets the bound: three periods of 1 s when short, of 30 s when long,
    plus the read bracket length as slack. A defaulted or expired partner is
    never fresh. With no age (EOS, until an age field is found) the bound
    reduces to the two bits, and the sampling span carries the rest.
    """
    if not isinstance(slack, (int, float)) or isinstance(slack, bool) \
            or not math.isfinite(slack) or slack < 0:
        raise ValueError(f"slack must be a finite non-negative number, not {slack!r}")
    if actor_state is None or partner_state is None:
        return False
    if partner_state["defaulted"] or partner_state["expired"]:
        return False
    if partner_age is None:
        return True
    period = FAST_PERIODIC_SECONDS if actor_state["timeout"] else SLOW_PERIODIC_SECONDS
    return partner_age <= TIMEOUT_PERIODS * period + slack
