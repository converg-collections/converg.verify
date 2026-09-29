# SPDX-License-Identifier: GPL-3.0-or-later
"""The shared interface-block read, `platform.interfaces`, on IOS-XE and EOS.

Nothing here is registered yet. The read is a platform shared read, admitted as a
configuration read through the shared-read mechanism once both exist.

| Platform | Command |
| --- | --- |
| IOS | `show running-config | section ^interface` |
| EOS | `show running-config section ^interface` |

One parser yields `{interface name: tuple of indented lines}`. Consumers read their own
lines from the block (`acl_attachment`, `lag`, `vrf_interface`); a line no consumer
reads is other interface configuration, and the raw text never enters a value.

Column-zero lines must be an interface header or a bare `!`. Anything else refuses the
read, because a line outside a known block cannot be placed. Inside a block, the first
indented line sets the block's indentation (one space on IOS, three on EOS); deeper
lines belong to a sub-mode and are not top-level interface configuration; a line
indented less than the first one refuses the read. A repeated interface refuses the
read. Interface names stay as the device printed them, and the shared canonicalizer
(`interfaces.canonical`) is never applied here. The read is shared by categories with
different key domains (interfaces, service points), and a block whose header names an
interface type no table knows must still be a placed block. So the parser keys by the
printed name, and each consumer canonicalizes at its own join and reports an unknown
type as a part on its own record.

Certified renderings (tests/unit/test_acl_real_captures.py): on
ios-01 17.06.05 the P-I9, N-I6, M6a and M6b captures, and on vEOS-lab 4.36.1F the BASE,
P-E9, P-E9u, MA and Vxlan captures. Neither vendor prints `!` separators in this read. EOS
prints an unconfigured interface as a bare header, which is an empty block. The LAG
lab captures of the same read are tested with the LAG parsers.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

PLATFORM_INTERFACES = "platform.interfaces"

# IOS prints `point-to-point` or `multipoint` after a serial subinterface name in its
# configuration. The word is interface configuration that no consumer reads.
_IOS_HEADER = re.compile(r"interface (?P<name>\S+)(?: (?:point-to-point|multipoint))?")
_EOS_HEADER = re.compile(r"interface (?P<name>\S+)")


def parse_ios_blocks(raw: str) -> Mapping[str, tuple[str, ...]]:
    """Parse `show running-config | section ^interface` on IOS-XE."""
    return _blocks(raw, _IOS_HEADER, f"{ios.PLATFORM.pack_name} {PLATFORM_INTERFACES}")


def parse_eos_blocks(raw: str) -> Mapping[str, tuple[str, ...]]:
    """Parse `show running-config section ^interface` on EOS."""
    return _blocks(raw, _EOS_HEADER, f"{eos.PLATFORM.pack_name} {PLATFORM_INTERFACES}")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _blocks(raw, header_pattern, where) -> dict[str, tuple[str, ...]]:
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    blocks: dict[str, list[str]] = {}
    current = None
    base = None
    for line in raw.splitlines():
        if not line.strip():
            continue
        text = line.rstrip()
        if not line[:1].isspace():
            if text == "!":
                current = None
                continue
            header = header_pattern.fullmatch(text)
            if header is None:
                raise PackError(f"{where}: line outside any interface block {text!r}")
            current = header.group("name")
            if current in blocks:
                raise PackError(f"{where}: duplicate interface {current}")
            blocks[current] = []
            base = None
            continue
        if current is None:
            raise PackError(f"{where}: indented line outside any interface block "
                            f"{text.strip()!r}")
        if base is None:
            base = _indent(text)
        elif _indent(text) < base:
            raise PackError(f"{where}: interface {current} has a line indented less than its "
                            f"first line {text.strip()!r}")
        blocks[current].append(text)
    return {name: tuple(lines) for name, lines in blocks.items()}


def top_level(lines: tuple[str, ...]) -> tuple[str, ...]:
    """The block's top-level configuration lines, stripped; sub-mode lines are left out."""
    if not lines:
        return ()
    base = _indent(lines[0])
    return tuple(line.strip() for line in lines if _indent(line) == base)


PARSERS = {
    ios.PLATFORM.platform: parse_ios_blocks,
    eos.PLATFORM.platform: parse_eos_blocks,
}
