# SPDX-License-Identifier: GPL-3.0-or-later
"""Neutral OSPF field vocabulary shared by the vendor OSPF parsers."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    ParseResult,
    Unreadable,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

NEIGHBOR_READ = ospf.NEIGHBOR_READ
INTERFACE_READ = ospf.INTERFACE_READ
PROCESS_READ = ospf.PROCESS_READ

# RFC 2328 section 10.1 neighbor states, in the spelling the neutral records use.
STATES = ospf.STATES
ROLES = ospf.ROLES
NETWORK_TYPES = ospf.NETWORK_TYPES
NO_ROUTER = "0.0.0.0"
# EOS prints its one OSPFv3 instance under the instList key "0", and the
# eos_ospfv3 module takes no process id, so every EOS OSPFv3 cell names process
# "0". IOS OSPFv3 cells keep the task's process id.
EOS_OSPFV3_INSTANCE = "0"
TEMPLATE_CELL = c.Cell.from_dict({'vrf': '{vrf}', 'protocol': 'ospfv2', 'process': '{process}'})


def vrf_parameter(value):
    """The BGP VRF token domain: one command token, never the `all` keyword."""
    return isinstance(value, str) and c.READ_PARAMETER_TOKEN.fullmatch(value) is not None and value != 'all'


def process_parameter(value):
    """An OSPF process id: decimal 1 to 65535 with no leading zero."""
    return (isinstance(value, str) and value.isascii() and value.isdecimal()
            and not value.startswith('0') and len(value) <= 5 and 1 <= int(value) <= 65535)


# Reasons an OSPF part carries, from the partial-read vocabulary.
UNKNOWN_WORD = "unknown_word"
UNPLACEABLE_LINE = "unplaceable_line"
# A part's text is one line or one word of device output, at most this long.
_TEXT_LIMIT = 200
# The printed shape of an interface name: letters, then a number. The OSPF reads
# key records by the name as the device printed it.


class UnknownWord(PackError):
    """A device word outside the vocabulary admitted for one field.

    An unknown role, state or network type word is an unreadable field. It is
    never read as None, because None has its own meaning (the device printed no
    role) and a guess could turn a real counterexample into a pass. The parsers
    catch it for one record through `Record.word` and `Record.state`, which make
    that field an unreadable part with the reason unknown_word while every other
    record still verifies. A non-text or empty value stays a whole-read refusal.
    """

    def __init__(self, where: str, field: str, word: str) -> None:
        self.field = field
        self.word = word
        super().__init__(f"{where} has an unknown OSPF {field} (type {type(word).__name__})")


class UnreadText(PackError):
    """Device text after the last field of a line the parser reads.

    Each read line is read to its end. Text after the last field, in a rendering no
    capture shows, may carry a claim the parser never read, so it is never dropped.
    On a line whose fields belong to one record, the parser makes those fields an
    unreadable part with the reason unplaceable_line instead. This error is raised
    only where the line cannot be a part: a line that carries the record key, a
    count line a whole-block check reads, and a copy beside another copy of the
    same line.
    """

    def __init__(self, where: str, line: str, text: str) -> None:
        self.line = line
        self.text = text
        super().__init__(
            f"{where} has a malformed {line} line with unread trailing text (type {type(text).__name__})")


def word(raw: Any, table: dict[str, str], where: str, field: str) -> str:
    """Map one device word through its admitted table, or refuse it by name.

    A non-text or empty value is a structural break, refused as invalid. A text
    word missing from the table raises UnknownWord.
    """
    if not isinstance(raw, str) or not raw:
        raise PackError(f"{where} has an invalid OSPF {field} (type {type(raw).__name__})")
    if raw not in table:
        raise UnknownWord(where, field, raw)
    return table[raw]


def state(raw: Any, where: str, aliases: dict[str, str] | None = None) -> str:
    """Map a device state word to the neutral vocabulary, or refuse it.

    The eight RFC names are admitted, compared without case. A vendor spelling
    that is not an RFC name (EOS `2Ways`, `exchStart`) is admitted only through
    `aliases`, which holds words a capture printed. Any other word is refused,
    because the state is the claim field and a guessed alias could turn a real
    counterexample into a pass.
    """
    if not isinstance(raw, str) or not raw:
        raise PackError(f"{where} has an invalid OSPF state (type {type(raw).__name__})")
    if aliases is not None and raw in aliases:
        return aliases[raw]
    if raw.upper() in STATES:
        return raw.upper()
    raise UnknownWord(where, "state", raw)


def area(raw: Any, where: str) -> str:
    """Return an area id as a dotted quad. Accepts the decimal and dotted forms."""
    try:
        return ospf.normalize_area(raw)
    except ValueError:
        raise PackError(f"{where} has an invalid OSPF area (type {type(raw).__name__})") from None


def ipv4(raw: Any, where: str, field: str) -> str:
    if not is_canonical_ipv4(raw):
        raise PackError(f"{where} has an invalid {field} (type {type(raw).__name__})")
    return raw


def counter(raw: Any, where: str, field: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise PackError(f"{where} has an invalid {field} (type {type(raw).__name__})")
    return raw


def link_local(raw: Any, where: str, field: str) -> str:
    """Return an IPv6 link-local address in its compressed lower-case form, or refuse it.

    OSPFv3 prints link-local addresses, IOS in upper case and EOS in lower case. A
    zone suffix, a global address or any other text is refused.
    """
    try:
        address = ipaddress.IPv6Address(raw) if isinstance(raw, str) and raw.isascii() else None
    except ValueError:
        address = None
    if address is None or not address.is_link_local or address.scope_id is not None:
        raise PackError(f"{where} has an invalid {field} (type {type(raw).__name__})")
    return address.compressed


def elected_role(own: str, dr: str, bdr: str) -> str | None:
    """Derive a router's role on a segment from the DR and BDR router ids.

    OSPFv3 names the elected routers by router id on both vendors and prints no
    role word for a neighbor, so the role of `own` (a router id) is derived. With
    no DR elected the role is None, which selects the strict FULL expectation,
    never the 2-Way allowance.
    """
    if dr == NO_ROUTER:
        return None
    if own == dr:
        return "DR"
    if own == bdr:
        return "BDR"
    return "DROTHER"


def neighbor_key(router_id: str, interface: str) -> str:
    """Return the neighbor subject key, `<router id>/<interface>`.

    An OSPF adjacency is per link, so two parallel links to one router are two
    records. The router id is a dotted quad and holds no slash, so the key splits
    on its first slash even when the interface name holds one.
    """
    return f"{router_id}/{interface}"


def duplicate_neighbor(router_id: str, interface: str, where: str) -> PackError:
    """Name a neighbor router id seen twice on one interface: a corrupt enumeration."""
    return PackError(f"{where}: duplicate neighbor {router_id} on {interface}")


def check_role(role: str | None, own: str, dr: str | None, bdr: str | None, where: str,
               printed: str) -> None:
    """Refuse a role that disagrees with the DR and BDR printed in the same read.

    `own` is the address or router id the role belongs to, in the same form as
    `dr` and `bdr`. A DR must be the DR, a BDR the BDR, a DROTHER neither, and no
    role (None) needs no elected DR. The role word and the addresses come from one
    device read, so a disagreement is refused rather than resolved by picking one.
    """
    if role is None:
        agrees = dr == NO_ROUTER
    elif role == "DR":
        agrees = own == dr
    elif role == "BDR":
        agrees = own == bdr
    else:
        agrees = own not in (dr, bdr)
    if not agrees:
        raise PackError(f"{where} has {printed} but the DR is {dr} and the BDR is {bdr}")


class _Unread:
    """The value of a field the parser could not read. It never reaches a record."""

    def __repr__(self) -> str:
        return "UNREAD"


UNREAD = _Unread()


def closes_word(field: str, word: Any) -> str:
    return f"a capture that prints the {field} word (type {type(word).__name__}), which adds it to the word table"


def closes_line(line: str) -> str:
    return f"a capture that prints this rendering of the {line} line, which adds it to its grammar"


class Record:
    """The unreadable parts of one record, collected while its fields are read.

    The record key is read in full by the header rule before this is built. A part
    names the record fields it covers; `values` drops exactly those fields, so a
    record never carries a value for a field it could not read, and a field that
    is None still means the device printed nothing for it.
    """

    def __init__(self, key: str) -> None:
        self.key = key
        self.parts: list[Unreadable] = []

    @property
    def unread(self) -> frozenset[str]:
        return frozenset(name for part in self.parts for name in part.fields)

    def add(self, fields: Iterable[str], reason: str, text: str, closes: str) -> _Unread:
        self.parts.append(Unreadable(self.key, frozenset(fields), reason,
                                     text[:_TEXT_LIMIT], closes))
        return UNREAD

    def word(self, raw: Any, table: dict[str, str], where: str, field: str,
             fields: Iterable[str], closes: Mapping[str, str] | None = None) -> Any:
        """Map a word through its table, or make `fields` a part if the word is unknown."""
        try:
            return word(raw, table, where, field)
        except UnknownWord:
            closing = (closes or {}).get(raw) or closes_word(field, raw)
            return self.add(fields, UNKNOWN_WORD, f"{field}: {raw}", closing)

    def state(self, raw: Any, where: str, aliases: dict[str, str] | None = None) -> Any:
        """Map a state word, or make the state field a part if the word is unknown."""
        try:
            return state(raw, where, aliases)
        except UnknownWord:
            return self.add(("state",), UNKNOWN_WORD, f"state: {raw}", closes_word("state", raw))

    def values(self, record: dict, where: str) -> dict:
        """Return the record without its unread fields.

        A field left UNREAD outside every part is a parser fault, refused rather
        than published.
        """
        unread = self.unread
        values = {name: value for name, value in record.items() if name not in unread}
        if any(value is UNREAD for value in values.values()):
            raise PackError(f"{where} left a field unread outside its parts")
        return values


def result(records: dict[str, dict], parts: Iterable[Unreadable]) -> ParseResult:
    return ParseResult(records, tuple(parts))


SCHEMA_FIELDS = ospf.SCHEMA_FIELDS
is_interface_key = ospf.is_interface_key
is_neighbor_key = ospf.is_neighbor_key
ospf_key = ospf.ospf_key
schema = ospf.schema
CATEGORY = ospf.CATEGORY


class OspfAdapter:
    """Project only readable OSPF leaves; retain other leaves as value-free gaps."""

    states = frozenset({'merged', 'replaced'})
    state_reasons = MappingProxyType({})

    proof_state_paths = frozenset({'state'})
    proof_entry_pattern = r'config(?:\.processes)?\[\d+\](?:\.[a-z_]+(?:\[\d+\])?)*'

    def __init__(self, platform, module):
        self.platform, self.module, self.category = platform, module, CATEGORY
        self.proof = True
        self.ios = platform == 'cisco.ios.ios'
        vendor = 'ios' if self.ios else 'eos'
        collection = 'cisco' if self.ios else 'arista'
        self.action = f'{collection}.{vendor}.{vendor}_{module}'
        self.argspec_module = f'ansible_collections.{collection}.{vendor}.plugins.module_utils.network.{vendor}.argspec.{module}.{module}'
        self.argspec_class = f'{module.capitalize()}Args'

    @property
    def claimed_fields(self):
        if self.module == 'ospfv3':
            base = 'config.processes[]'
            fields = ('process_id', 'address_family[].afi', 'address_family[].unicast',
                      'address_family[].passive_interface') if self.ios else ('vrf',)
            return ('state', *(f'{base}.{p}' for p in (*fields, 'router_id', 'areas[].area_id')))
        if self.module == 'ospfv2':
            base = 'config.processes[]'
            passive = (('passive_interface', 'passive_interfaces.interface.name[]', 'passive_interfaces.interface.set_interface')
                       if self.ios else ('passive_interface.interface_list',))
            process_fields = ('router_id', 'areas[].area_id') + (() if self.ios else ('max_lsa.count',))
            return ('state', f'{base}.process_id', f'{base}.vrf',
                    *(f'{base}.{p}' for p in (*passive, *process_fields)))
        base = 'config[].address_family[]'
        fields = ('afi', 'priority', 'cost.interface_cost' if self.ios else 'cost')
        fields += ('process.id', 'process.area_id', 'network.broadcast') if self.ios else (
            'area.area_id', 'network', 'passive_interface')
        return ('state', 'config[].name', *(f'{base}.{p}' for p in fields))

    def extract(self, args, written=None):
        from ansible_collections.converg.verify.plugins.plugin_utils.adapting import coverage_paths
        shape, leaves = coverage_paths(args, frozenset(), written)
        result = {'state': args.get('state', 'merged'), 'shape': shape, 'leaf_paths': leaves,
                  'entries': [], 'claimed': [], 'invalid': []}

        def entry(name, process, vrf, protocol, values, paths, location, area_sources=None):
            from ansible_collections.converg.verify.plugins.plugin_utils.interfaces import (
                InterfaceNameError,
                canonical,
            )
            try:
                key = 'process' if name == 'process' else canonical(self.platform, name)
                if not self.ios and protocol == 'ospfv3':
                    if process != EOS_OSPFV3_INSTANCE:
                        raise ValueError('process')
                elif not ospf.integer(process) or not 1 <= process <= 65535:
                    raise ValueError('process')
                if not ospf._text(vrf):
                    raise ValueError('vrf')
                for field, value in values.items():
                    if not CATEGORY.attribute(field).domain(value) or value is None:
                        raise ValueError('field')
            except (ValueError, InterfaceNameError):
                result['invalid'].extend(paths)
                return
            cell = {'vrf': vrf, 'protocol': protocol, 'process': str(process)}
            projected = {'key': key, 'cell': cell, 'values': values}
            projected.update(location=location, paths=[path for path in paths if path in leaves],
                             area_sources=area_sources or {})
            result['entries'].append(projected)
            result['claimed'].extend(paths)

        if self.module == 'ospf_interfaces':
            for index, config in enumerate(args.get('config') or []):
                base = f'config[{index}]'
                for number, af in enumerate(config.get('address_family') or []):
                    path = f'{base}.address_family[{number}]'
                    values, paths = {}, [f'{base}.name', f'{path}.afi']
                    process = af.get('process') or {} if self.ios else {}
                    raw_area = process.get('area_id') if self.ios else (af.get('area') or {}).get('area_id')
                    if raw_area is not None:
                        try:
                            values['area'] = area(str(raw_area), 'intent')
                        except PackError:
                            result['invalid'].append(f'{path}.area')
                        paths.append(f'{path}.process.area_id' if self.ios else f'{path}.area.area_id')
                    if self.ios and 'id' in process:
                        paths.append(f'{path}.process.id')
                    for field in ('cost', 'priority'):
                        value = (af.get('cost') or {}).get('interface_cost') if self.ios and field == 'cost' else af.get(field)
                        if value is not None:
                            values[field] = value
                            paths.append(f'{path}.cost.interface_cost' if self.ios and field == 'cost' else f'{path}.{field}')
                    network = af.get('network')
                    if (self.ios and isinstance(network, Mapping) and network.get('broadcast') is True
                            and not any(v for k, v in network.items() if k != 'broadcast')) or network == 'broadcast':
                        values['network_type'] = 'broadcast'
                        paths.append(f'{path}.network.broadcast' if self.ios else f'{path}.network')
                    if not self.ios and af.get('passive_interface') is not None:
                        values['passive'] = af['passive_interface']
                        paths.append(f'{path}.passive_interface')
                    if 'area' in values and values.get('passive') is not True:
                        values['adjacency'] = True
                    if values:
                        protocol = 'ospfv2' if af.get('afi') == 'ipv4' else 'ospfv3'
                        instance = process.get('id', 1) if self.ios or protocol == 'ospfv2' else EOS_OSPFV3_INSTANCE
                        entry(config.get('name'), instance, 'default', protocol, values, paths, path)
        elif self.module == 'ospfv3':
            for index, process in enumerate((args.get('config') or {}).get('processes') or []):
                base = f'config.processes[{index}]'
                if not isinstance(process, Mapping):
                    result['invalid'].append(base)
                    continue
                if not self.ios and process.get('vrf') is None:
                    result['invalid'].append(base + '.vrf')
                    continue
                instance = process.get('process_id') if self.ios else EOS_OSPFV3_INSTANCE
                if self.ios and instance != 1 or not self.ios and process['vrf'] != 'default':
                    continue
                selectors = [base + ('.process_id' if self.ios else '.vrf')]
                paths = list(selectors)
                values = {}
                if process.get('router_id') is not None:
                    values['router_id'] = process['router_id']
                    paths.append(base + '.router_id')
                areas = {}
                for number, item in enumerate(process.get('areas') or []):
                    if item.get('area_id') is None:
                        continue
                    path = f'{base}.areas[{number}].area_id'
                    try:
                        areas[path] = area(str(item['area_id']), 'intent')
                        paths.append(path)
                    except PackError:
                        result['invalid'].append(path)
                if areas:
                    values['areas'] = sorted(set(areas.values()))
                if values:
                    entry('process', instance, 'default', 'ospfv3', values, paths, base, areas)
                if self.ios:
                    for number, family in enumerate(process.get('address_family') or []):
                        af = f'{base}.address_family[{number}]'
                        name = family.get('passive_interface')
                        if (family.get('afi') == 'ipv6' and family.get('unicast') is True
                                and not family.get('vrf') and name not in (None, 'default')):
                            entry(name, instance, 'default', 'ospfv3', {'passive': True},
                                  [*selectors, af + '.afi', af + '.unicast', af + '.passive_interface'], af)
        else:
            for index, process in enumerate((args.get('config') or {}).get('processes') or []):
                base = f'config.processes[{index}]'
                paths = [f'{base}.process_id', f'{base}.vrf']
                values, process_paths = {}, list(paths)
                if process.get('router_id') is not None:
                    values['router_id'] = process['router_id']
                    process_paths.append(f'{base}.router_id')
                expressed_areas = process.get('areas') or []
                area_values = {}
                for number, configured_area in enumerate(expressed_areas):
                    if configured_area.get('area_id') is None:
                        continue
                    path = f'{base}.areas[{number}].area_id'
                    try:
                        area_values[path] = area(str(configured_area['area_id']), 'intent')
                    except PackError:
                        result['invalid'].append(path)
                    process_paths.append(path)
                if area_values:
                    values['areas'] = sorted(set(area_values.values()))
                if not self.ios and (process.get('max_lsa') or {}).get('count') is not None:
                    values['max_lsa'] = process['max_lsa']['count']
                    process_paths.append(f'{base}.max_lsa.count')
                if values:
                    entry('process', process.get('process_id', 1), process.get('vrf') or 'default',
                          'ospfv2', values, process_paths, base, area_values)
                passive = process.get('passive_interfaces') or {} if self.ios else process.get('passive_interface') or {}
                if self.ios:
                    interface = passive.get('interface') or {}
                    names = interface.get('name') or []
                    passive_value = interface.get('set_interface')
                    if not isinstance(passive_value, bool):
                        names = []
                    named = [(name, f'{base}.passive_interfaces.interface.name[{i}]', passive_value) for i, name in enumerate(names)]
                    if process.get('passive_interface') not in (None, 'default'):
                        named.append((process['passive_interface'], f'{base}.passive_interface', True))
                else:
                    named = [(passive['interface_list'], f'{base}.passive_interface.interface_list', True)] if passive.get('interface_list') else []
                for name, path, passive_value in named:
                    sources = [*paths, path]
                    if '.passive_interfaces.interface.name[' in path:
                        sources.append(f'{base}.passive_interfaces.interface.set_interface')
                    entry(name, process.get('process_id', 1), process.get('vrf') or 'default', 'ospfv2',
                          {'passive': passive_value}, sources, path)
        result['claimed'] = sorted(set(result['claimed']) & set(leaves))
        result['proof'] = self._proof(result)
        return result

    def _proof(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils.proof import (
            CAPTURE_PROOF_VERSION,
        )
        entries = []
        for item in fields['entries']:
            implicit = ([{'attribute': 'areas', 'component': {'exact': True}, 'rule': 'replaced_assigns_set'}]
                        if fields['state'] == 'replaced' and 'areas' in item['values'] else [])
            entries.append({'entry': item['location'], 'category': 'ospf', 'key': item['key'],
                            'cell': item['cell'], 'implicit': implicit})
        leaves = []
        for path in fields['leaf_paths']:
            if path == 'state':
                leaves.append({'path': path, 'role': 'state'})
            elif path not in fields['claimed']:
                leaves.append({'path': path, 'no_claim': 'no_reader_for_leaf', 'rule': 'unread_leaf'})
            else:
                leaves.append({'path': path, 'role': self.proof_source_role(path)})
        return {'version': CAPTURE_PROOF_VERSION, 'entries': entries, 'leaves': leaves}

    def proof_no_claim_holds(self, rule, path, context=None):
        return (rule == 'unread_leaf' and context is not None and context.fields is not None
                and path != 'state' and path not in context.fields['claimed'])

    def proof_source_role(self, path):
        if path == 'state' or re.sub(r'\[\d+\]', '[]', path) not in self.claimed_fields:
            return None
        if path.endswith(('.vrf', '.process_id', '.afi', '.unicast', '.name', '.process.id')):
            return 'entry_state'
        return 'sources'

    def proof_source_links(self, path, fields):
        links = []
        for item in fields['entries']:
            if path not in item['paths']:
                continue
            location = item['location']
            if self.proof_source_role(path) == 'entry_state':
                links.append((location, None, None))
            elif path in item['area_sources']:
                links.append((location, 'areas', {'member': item['area_sources'][path]}))
            elif path.endswith('.router_id'):
                links.append((location, 'router_id', None))
            elif path.endswith('.max_lsa.count'):
                links.append((location, 'max_lsa', None))
            elif self.module == 'ospf_interfaces':
                field = {'priority': 'priority', 'cost': 'cost', 'interface_cost': 'cost',
                         'area_id': 'area', 'network': 'network_type', 'broadcast': 'network_type',
                         'passive_interface': 'passive'}.get(path.rsplit('.', 1)[-1])
                if field in item['values']:
                    links.append((location, field, None))
                if field == 'area' and item['values'].get('adjacency') is True:
                    links.append((location, 'adjacency', None))
            elif 'passive' in item['values']:
                links.append((location, 'passive', None))
        return links

    def invalid_fields(self, fields):
        return tuple(fields.get('invalid', ())) + tuple(fields.get('alias_conflicts', ()))

    def withhold_invalid(self, fields):
        """Return the fields unchanged: they never hold a value that failed validation.

        Arguments rebuilt from a task cannot see the device secrets a module masks
        while it runs, so the callback stores rebuilt fields only through this rule.
        It may pass the fields through because `extract` stores a value only after
        `entry()` validates it: a canonical interface name, an integer process id or
        the EOS OSPFv3 instance "0", a safe-text VRF, and the category domain of each
        field value. An invalid value is dropped and only its option path is named
        in `invalid`; it is never stored. `shape`, `leaf_paths`, `claimed` and
        `invalid` hold option paths only. A change that stores a raw argument value
        anywhere in the fields breaks this rule and must withhold that value here.
        """
        return fields

    def supports(self, fields):
        return fields.get('state') in self.states and not self.invalid_fields(fields)

    def unclaimed_reasons(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
            UnclaimedReasons,
        )
        claimed = set(fields.get('claimed', ())) | {'state'}
        return UnclaimedReasons(None, {path: 'no_reader_for_leaf' for path in fields.get('leaf_paths', ())
                                       if path not in claimed})

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, c.Cell.from_dict(entry['cell']), entry['key'])
                     for entry in fields.get('entries', ()))

    def to_assertions(self, device, fields, binding):
        from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
            AdapterFieldError,
        )
        if not self.supports(fields):
            raise AdapterFieldError('OSPF fields')
        return [engine.assert_named(CATEGORY, binding, subject,
                                    {name: frozenset(value) if name == 'areas' else value
                                     for name, value in entry['values'].items()}, fields['state'],
                                    resets=frozenset({'passive'}) if self.module in {'ospfv2', 'ospfv3'}
                                    and subject.key != 'process' else None)
                for subject, entry in zip(self.subject_keys(device, fields), fields['entries'])]
