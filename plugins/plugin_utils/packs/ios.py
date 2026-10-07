# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS platform identity and transport metadata."""
import re
from collections.abc import Mapping
from datetime import UTC, datetime

from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell, Platform, Read
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import (
    PackError,
    PlatformPack,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

CLOCK_READ = "platform.clock"
CLOCK_PATTERN = re.compile(
    r"^(?P<marker>[*.]?)(?P<time>[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}) "
    r"(?P<zone>\S+) (?P<dow>Mon|Tue|Wed|Thu|Fri|Sat|Sun) "
    r"(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    r"(?P<day>[0-9]{1,2}) (?P<year>[0-9]{4})$")


def parse_clock(raw: str) -> dict:
    """Retain a device calendar value and its zone, without mapping it to controller time."""
    match = CLOCK_PATTERN.fullmatch(raw.strip()) if isinstance(raw, str) else None
    if match is None:
        raise PackError("converg.verify.ios could not read platform.clock: invalid clock rendering")
    try:
        stamp = datetime.strptime(
            f"{match['year']} {match['month']} {match['day']} {match['time']}",
            "%Y %b %d %H:%M:%S.%f").replace(tzinfo=UTC).timestamp()
        value = {"device_time": stamp, "authoritative": not bool(match['marker']), "timezone": match['zone']}
        validate_clock(value)
    except ValueError as error:
        raise PackError("converg.verify.ios could not read platform.clock: invalid calendar value") from error
    return value


def validate_clock(value):
    if not isinstance(value, Mapping) or set(value) != {"device_time", "authoritative", "timezone"}:
        raise ValueError("clock has invalid fields")
    if not finite_nonnegative(value["device_time"]):
        raise ValueError("device time is not a finite nonnegative epoch")
    if not isinstance(value["authoritative"], bool):
        raise ValueError("authoritative is not a boolean")  # noqa: TRY004
    zone = value["timezone"]
    if not isinstance(zone, str) or not zone or len(zone) > 128 or any(c.isspace() for c in zone):
        raise ValueError("timezone is not a zone name")


CLOCK = Read(CLOCK_READ, Cell(), "show clock", parse_clock, True, (),
             enumerates=False, schema=validate_clock)

INTERFACES = Read(interface_blocks.PLATFORM_INTERFACES, Cell(),
                  "show running-config | section ^interface", interface_blocks.parse_ios_blocks,
                  True, (), enumerates=False, key_domain=interface_blocks.interface_key,
                  schema=interface_blocks.validate_projection, unreadable_reasons=frozenset())

PLATFORM = Platform(
    platform="cisco.ios.ios",
    aliases=("ios",),
    module_prefix="cisco.ios.",
    pack_name="converg.verify.ios",
    version="0.1.0",
    read_module="cisco.ios.ios_command",
    read_only_actions=("cisco.ios.ios_facts",),
    shared_reads=(CLOCK, INTERFACES),
)

PACK = PlatformPack(PLATFORM)
