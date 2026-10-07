# SPDX-License-Identifier: GPL-3.0-or-later
"""EOS platform identity and transport metadata."""
import json
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell, Platform, Read
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import (
    PackError,
    PlatformPack,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

CLOCK_READ = "platform.clock"


def parse_clock(raw: str) -> dict:
    """The device clock as an epoch. Only the device clock anchors a device epoch."""
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError) as error:
        raise PackError(f"converg.verify.eos could not read {CLOCK_READ}: the device did not return valid JSON") from error
    if not isinstance(payload, dict):
        raise PackError(f"converg.verify.eos could not read {CLOCK_READ}: not an object")
    source = payload.get("clockSource")
    value = {"utc_time": payload.get("utcTime"),
             "clock_source_local": source.get("local") if isinstance(source, dict) else None,
             "timezone": payload.get("timezone")}
    try:
        validate_clock(value)
    except ValueError as error:
        raise PackError(f"converg.verify.eos could not read {CLOCK_READ}: {error}") from error
    value["utc_time"] = float(value["utc_time"])
    return value


def validate_clock(value):
    """Validate normalized clock evidence wherever its declared read is consumed."""
    if not isinstance(value, Mapping) or set(value) != {"utc_time", "clock_source_local", "timezone"}:
        raise ValueError("clock has invalid fields")
    if not finite_nonnegative(value["utc_time"]) or value["utc_time"] <= 0:
        raise ValueError("utcTime is not a positive finite epoch")
    if not isinstance(value["clock_source_local"], bool):
        raise ValueError("clockSource.local is not a boolean")  # noqa: TRY004
    zone = value["timezone"]
    if not isinstance(zone, str) or not zone or len(zone) > 128 or any(c.isspace() for c in zone):
        raise ValueError("timezone is not a zone name")


CLOCK = Read(CLOCK_READ, Cell(), "show clock | json", parse_clock, True, (), enumerates=False, schema=validate_clock)

INTERFACES = Read(interface_blocks.PLATFORM_INTERFACES, Cell(),
                  "show running-config section ^interface", interface_blocks.parse_eos_blocks,
                  True, (), enumerates=False, key_domain=interface_blocks.interface_key,
                  schema=interface_blocks.validate_projection, unreadable_reasons=frozenset())

PLATFORM = Platform(
    platform="arista.eos.eos",
    aliases=("eos",),
    module_prefix="arista.eos.",
    pack_name="converg.verify.eos",
    version="0.1.0",
    read_module="arista.eos.eos_command",
    read_only_actions=("arista.eos.eos_facts",),
    shared_reads=(CLOCK, INTERFACES),
)

PACK = PlatformPack(PLATFORM)
