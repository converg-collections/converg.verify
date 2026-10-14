# SPDX-License-Identifier: GPL-3.0-or-later
"""Project shared interface configuration before it enters observations or evidence.

Only declared fields survive. Unclaimed lines and sub-mode contents are discarded.
Errors name a line and block number, never configuration text. Printed interface
names remain keys; consuming categories canonicalize them at their own joins.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult, Unreadable
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

PLATFORM_INTERFACES = "platform.interfaces"
IOS = "cisco.ios.ios"
EOS = "arista.eos.eos"
_IOS_HEADER = re.compile(r"interface (?P<name>\S+)(?: (?:point-to-point|multipoint))?")
_EOS_HEADER = re.compile(r"interface (?P<name>\S+)")
_NAME = re.compile(r"[^\s{}\x00-\x1f\x7f]+")
MODES = frozenset({"active", "passive", "on", "auto", "desirable"})
SLOTS = ("access_group_in", "access_group_out", "traffic_filter_in", "traffic_filter_out")
FIELDS = frozenset({"admin_down", "channel_group", "channel_mode", "vrf_forwarding", "lacp_max_bundle", "lacp_fast_switchover", *SLOTS})


def empty_record():
    return {"admin_down": False, "channel_group": None, "channel_mode": None,
            "vrf_forwarding": None, "lacp_max_bundle": None, "lacp_fast_switchover": False, **dict.fromkeys(SLOTS)}


def interface_key(value):
    return isinstance(value, str) and bool(_NAME.fullmatch(value))


def validate_projection(value):
    """Reject unknown fields and invalid projected types on live and stored reads."""
    if not isinstance(value, Mapping):
        raise ValueError("interface projection is not a mapping")  # noqa: TRY004
    for key, record in value.items():
        if not interface_key(key) or not isinstance(record, Mapping) or set(record) != FIELDS:
            raise ValueError("interface projection has invalid fields")
        if type(record['admin_down']) is not bool:  # pylint: disable=unidiomatic-typecheck
            raise ValueError("interface admin_down is not boolean")
        maximum = record['lacp_max_bundle']
        if maximum is not None and (type(maximum) is not int or not 1 <= maximum <= 8):  # pylint: disable=unidiomatic-typecheck
            raise ValueError("interface lacp_max_bundle is not an integer from 1 to 8")
        if type(record['lacp_fast_switchover']) is not bool:  # pylint: disable=unidiomatic-typecheck
            raise ValueError("interface lacp_fast_switchover is not boolean")
        group = record['channel_group']
        if group is not None and (type(group) is not int or group <= 0):  # pylint: disable=unidiomatic-typecheck
            raise ValueError("interface channel_group is not a positive integer")
        mode = record['channel_mode']
        if mode is not None and (not isinstance(mode, str) or mode not in MODES or group is None):
            raise ValueError("interface channel_mode is invalid")
        for field in ('vrf_forwarding', *SLOTS):
            if record[field] is not None and not interface_key(record[field]):
                raise ValueError("interface projected name is invalid")


def parse_ios_blocks(raw: str, *, where=PLATFORM_INTERFACES, allow_unplaced=False):
    """Parse the IOS `show running-config | section ^interface` capture grammar."""
    return _blocks(raw, _IOS_HEADER, IOS, where=where, allow_unplaced=allow_unplaced)


def parse_eos_blocks(raw: str):
    """Parse the EOS `show running-config section ^interface` capture grammar."""
    return _blocks(raw, _EOS_HEADER, EOS)


def _indent(line):
    return len(line) - len(line.lstrip())


def _blocks(raw, header_pattern, platform, *, where=PLATFORM_INTERFACES, allow_unplaced=False):
    if not isinstance(raw, str):
        raise PackError(f"{platform} {where}: line 0, block 0: the output is not text")
    blocks = {}
    parts = []
    current = None
    base = None
    seen = set()
    block = 0
    for number, line in enumerate(raw.splitlines(), 1):
        def refuse(reason, number=number, block=block):
            raise PackError(f"{platform} {where}: line {number}, block {block}: {reason}")

        if not line.strip():
            continue
        text = line.rstrip()
        if not line[:1].isspace():
            if text == '!':
                current = None
                continue
            header = header_pattern.fullmatch(text)
            if header is None or not interface_key(header['name']):
                refuse('line outside any interface block')
            current = header['name']
            block += 1
            if current in blocks:
                refuse('duplicate interface')
            blocks[current] = empty_record()
            base, seen = None, set()
            continue
        if current is None:
            if allow_unplaced and block == 0:
                parts.append(Unreadable('', None, 'unmodelled_kind',
                                        f'line {number}, block 0: indented line before the first interface',
                                        'a read that places the line under its configuration header'))
                continue
            refuse('indented line outside any interface block')
        if base is None:
            base = _indent(text)
        elif _indent(text) < base:
            refuse('line indented less than its first line')
        if _indent(text) != base:
            continue

        def unread(fields, description, current=current):
            parts.append(Unreadable(current, frozenset(fields), 'unmodelled_kind', description,
                                    'a parser for the interface field grammar'))

        _project(text.strip(), blocks[current], seen, platform, unread)
    validate_projection(blocks)
    if parts:
        return ParseResult(blocks, tuple(dict.fromkeys(parts)))
    return blocks


def _project(text, record, seen, platform, unread):
    fields = {}
    if text in ('shutdown', 'no shutdown'):
        fields = {'admin_down': text == 'shutdown'}
    elif re.match(r'(?:no )?shutdown\b', text):
        unread(('admin_down',), 'unreadable admin state')
        return
    elif platform == IOS and re.match(r'(?:no )?lacp max-bundle\b', text):
        if text == 'no lacp max-bundle':
            fields = {'lacp_max_bundle': None}
        elif match := re.fullmatch(r'lacp max-bundle ([1-8])', text):
            fields = {'lacp_max_bundle': int(match[1])}
        else:
            unread(('lacp_max_bundle',), 'unreadable lacp_max_bundle')
            return
    elif platform == IOS and re.match(r'(?:no )?lacp fast-switchover\b', text):
        if text not in ('lacp fast-switchover', 'no lacp fast-switchover'):
            unread(('lacp_fast_switchover',), 'unreadable lacp_fast_switchover')
            return
        fields = {'lacp_fast_switchover': text == 'lacp fast-switchover'}
    elif re.match(r'channel-group\b', text):
        match = re.fullmatch(r'channel-group ([1-9][0-9]*)(?: mode (active|passive|on|auto|desirable))?', text)
        if match is None:
            unread(('channel_group', 'channel_mode'), 'unreadable channel-group')
            return
        fields = {'channel_group': int(match[1]), 'channel_mode': match[2]}
    elif re.match(r'(?:ip )?vrf forwarding\b', text) or platform == EOS and text.startswith('vrf '):
        pattern = r'(?:ip )?vrf forwarding (\S+)' if platform == IOS else r'vrf(?: forwarding)? (\S+)'
        match = re.fullmatch(pattern, text)
        if match is None or not interface_key(match[1]):
            unread(('vrf_forwarding',), 'unreadable VRF forwarding')
            return
        fields = {'vrf_forwarding': match[1]}
    else:
        ipv6 = 'ipv6 traffic-filter' if platform == IOS else 'ipv6 access-group'
        for prefix, field in (('ip access-group', 'access_group'), (ipv6, 'traffic_filter')):
            if re.match(re.escape(prefix) + r'\b', text):
                match = re.fullmatch(re.escape(prefix) + r' (\S+) (in|out)', text)
                if match is None or not interface_key(match[1]):
                    direction = text.rsplit(' ', 1)[-1]
                    slots = (f'{field}_{direction}',) if direction in ('in', 'out') else (f'{field}_in', f'{field}_out')
                    unread(slots, 'unreadable attachment line')
                    return
                fields = {f'{field}_{match[2]}': match[1]}
                break
    if seen.intersection(fields):
        unread(seen.intersection(fields), 'duplicate projected field (two configuration lines)')
        record.update({name: empty_record()[name] for name in seen.intersection(fields)})
        return
    seen.update(fields)
    record.update(fields)


def attachment_slots(blocks):
    """The declared ACL slots, without re-reading or retaining configuration text."""
    validate_projection(blocks)
    result = {}
    for afi, prefix in (('ipv4', 'access_group'), ('ipv6', 'traffic_filter')):
        result[afi] = {}
        for name, record in blocks.items():
            result[afi][name] = {f'{direction}_acl': record[f'{prefix}_{direction}']
                                 for direction in ('in', 'out')}
    return result


PARSERS = {IOS: parse_ios_blocks, EOS: parse_eos_blocks}
