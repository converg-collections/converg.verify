# SPDX-License-Identifier: GPL-3.0-or-later
"""ACL interface slots, projected read schemas and module intake."""
# Exact types reject booleans where a sequence length is required.
# pylint: disable=unidiomatic-typecheck
import re
from collections.abc import Mapping
from types import MappingProxyType

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine, interfaces
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    AdapterFieldError,
    UnclaimedReasons,
    _argspec_alias_paths,
    coverage_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.vrf_fields import (
    interface_key,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories.acl_attachment_records import (
    SLOTS,
    SLOTS_READ,
    SOURCE_FIELDS,
    SUMMARY4,
    SUMMARY6,
    project_slots,
    slot_name,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib

__all__ = ['SLOTS', 'SLOTS_READ', 'SOURCE_FIELDS', 'SUMMARY4', 'SUMMARY6', 'interface_key', 'project_slots', 'slot_name']


def validate_slots(value):
    if not isinstance(value, Mapping):
        raise ValueError('attachment slots projection is not a mapping')  # noqa: TRY004
    for key, record in value.items():
        if (not interface_key(key) or not isinstance(record, Mapping) or set(record) != set(SLOTS)
                or not all(slot_name(item) for item in record.values())):
            raise ValueError('attachment slots projection has invalid fields')


def validate_summary(value):
    if not isinstance(value, Mapping):
        raise ValueError('attachment summary is not a mapping')  # noqa: TRY004
    required = {'key', 'type', 'system', 'sequence_length', 'hardware_partial',
                'configured_in', 'configured_out', 'active_in', 'active_out'}
    for name, record in value.items():
        if (not ib.interface_key(name) or not isinstance(record, Mapping)
                or not required <= set(record) or set(record) - required - {'raw_warnings'}
                or record['key'] != name or record['type'] not in ('standard', 'extended', None)
                or type(record['system']) is not bool or type(record['hardware_partial']) is not bool
                or type(record['sequence_length']) is not int or record['sequence_length'] < 0):
            raise ValueError('attachment summary has invalid fields')
        for field in ('configured_in', 'configured_out', 'active_in', 'active_out'):
            points = record[field]
            if not isinstance(points, (list, tuple)) or not all(
                    isinstance(point, (list, tuple)) and len(point) == 2 and ib.interface_key(point[0])
                    and slot_name(point[1]) for point in points):
                raise ValueError('attachment summary has invalid points')
        warnings = record.get('raw_warnings', ())
        if not isinstance(warnings, (list, tuple)) or not all(isinstance(text, str) for text in warnings):
            raise ValueError('attachment summary has invalid warnings')


class AclInterfacesAdapter:
    """Claim each expressed family and direction and clear unexpressed replaced slots."""

    proof = True
    proof_entry_pattern = r'config\[\d+\]'
    proof_entry_paths = frozenset({'name'})
    proof_state_paths = frozenset({'state'})
    states = frozenset({'merged', 'replaced'})
    state_reasons = MappingProxyType({
        'deleted': 'attachment deletion needs absence claims',
        'overridden': 'attachment replacement across interfaces needs absence claims',
        'gathered': 'gathering expresses no change and misses measured EOS attachments',
        'rendered': 'rendering applies no attachment',
        'parsed': 'parsing applies no attachment',
    })
    claimed_fields = ('state', 'config[].name', 'config[].access_groups[].afi',
                      'config[].access_groups[].acls[].name', 'config[].access_groups[].acls[].direction')

    def __init__(self, vendor):
        self.vendor = vendor
        namespace = 'cisco' if vendor == 'ios' else 'arista'
        self.platform = f'{namespace}.{vendor}.{vendor}'
        self.action = f'{namespace}.{vendor}.{vendor}_acl_interfaces'
        self.argspec_module = (f'ansible_collections.{namespace}.{vendor}.plugins.module_utils.network.'
                               f'{vendor}.argspec.acl_interfaces.acl_interfaces')
        self.argspec_class = 'Acl_interfacesArgs'

    @property
    def category(self):
        from ansible_collections.converg.verify.plugins.plugin_utils.categories.acl_attachment import (
            CATEGORY,
        )
        return CATEGORY

    def extract(self, args, written=None):
        shape, leaves = coverage_paths(args, _argspec_alias_paths(self.argspec_module, self.argspec_class), written)
        result = {'state': args.get('state'), 'shape': shape, 'leaf_paths': leaves, 'interfaces': [], 'invalid': []}
        config = args.get('config') or []
        if not isinstance(config, list):
            result['invalid'].append('config')
            return result
        seen = set()
        for number, item in enumerate(config):
            path = f'config[{number}]'
            try:
                if not isinstance(item, Mapping):
                    raise TypeError('interface shape')
                name = interfaces.canonical(self.platform, item.get('name'))
                if name in seen:
                    raise ValueError('duplicate canonical interface')
                seen.add(name)
                slots, group_slots = {}, []
                groups = item.get('access_groups') or []
                if not isinstance(groups, list):
                    raise TypeError('access groups shape')
                for group in groups:
                    if not isinstance(group, Mapping) or group.get('afi') not in ('ipv4', 'ipv6'):
                        raise ValueError('family shape')
                    acls = group.get('acls') or []
                    if not isinstance(acls, list):
                        raise TypeError('access lists shape')
                    group_slots.append([])
                    for acl in acls:
                        if (not isinstance(acl, Mapping) or acl.get('direction') not in ('in', 'out')
                                or not ib.interface_key(acl.get('name'))):
                            raise ValueError('attachment shape')
                        slot = f"{group['afi']}_{acl['direction']}"
                        if slot in slots:
                            raise ValueError('duplicate slot')
                        slots[slot] = acl['name']
                        group_slots[-1].append(slot)
                result['interfaces'].append({'name': name, 'slots': slots, 'groups': group_slots})
            except (ValueError, TypeError):
                result['invalid'].append(path)
        result['proof'] = self._proof(result)
        return result

    def _proof(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils.proof import (
            CAPTURE_PROOF_VERSION,
        )
        entries, names = [], {}
        for index, item in enumerate(fields['interfaces']):
            if not self._certified(item['name']) or (not item['slots'] and fields['state'] != 'replaced'):
                continue
            base = f'config[{index}]'
            names[base + '.name'] = len(entries)
            implicit = [{'attribute': slot, 'component': None, 'rule': 'replaced_resets_unnamed'}
                        for slot in SLOTS if fields['state'] == 'replaced' and slot not in item['slots']]
            entries.append({'entry': base, 'category': 'acl_attachment', 'key': item['name'],
                            'cell': {}, 'implicit': implicit})
        reasons = self.unclaimed_reasons(fields).leaf_reasons
        leaves = []
        for path in fields['leaf_paths']:
            reason = reasons.get(path)
            if reason:
                rule = {'uncertified_read': 'uncertified_form', 'no_subject_in_scope': 'entry_without_effect'}[reason]
                leaves.append({'path': path, 'no_claim': reason, 'rule': rule})
            elif path == 'state':
                leaves.append({'path': path, 'role': 'state'})
            elif path in names:
                leaves.append({'path': path, 'role': 'entry', 'entry': names[path]})
            elif self.proof_source_role(path):
                leaves.append({'path': path, 'role': 'sources'})
            elif re.sub(r'\[\d+\]', '[]', path) not in self.claimed_fields:
                leaves.append({'path': path, 'no_claim': 'no_admission_for_leaf', 'rule': 'unadmitted_leaf'})
        return {'version': CAPTURE_PROOF_VERSION, 'entries': entries, 'leaves': leaves}

    def proof_source_role(self, path):
        if '.access_groups[' in path and re.sub(r'\[\d+\]', '[]', path) in self.claimed_fields:
            return 'sources'
        return None

    def proof_source_links(self, path, fields):
        indexes = re.fullmatch(r'(config\[(\d+)\])\.access_groups\[(\d+)\]\.(?:afi|acls\[(\d+)\]\.(?:direction|name))', path)
        if indexes is None:
            return []
        base, interface, group, acl = indexes.groups()
        slots = fields['interfaces'][int(interface)]['groups'][int(group)]
        return [(base, slot, None) for slot in (slots if acl is None else [slots[int(acl)]])]

    def proof_no_claim_holds(self, rule, path, context=None):
        if rule == 'unadmitted_leaf':
            return re.sub(r'\[\d+\]', '[]', path) not in self.claimed_fields
        if context is None or context.fields is None:
            return False
        reason = self.unclaimed_reasons(context.fields).leaf_reasons.get(path)
        return ((rule == 'uncertified_form' and reason == 'uncertified_read')
                or (rule == 'entry_without_effect' and reason == 'no_subject_in_scope'))

    def invalid_fields(self, fields):
        return tuple(fields.get('invalid', ())) + tuple(fields.get('alias_conflicts', ()))

    def _certified(self, name):
        from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl
        return self.vendor == 'ios' or (
            eos_acl.ATTACHMENT_CERTIFIED and re.fullmatch(r'Ethernet\d+(?:/\d+)*', name) is not None)

    def supports(self, fields):
        return (fields.get('state') in self.states and not self.invalid_fields(fields)
                and not self.unclaimed_reasons(fields).task_reason)

    def unclaimed_reasons(self, fields):
        if self.invalid_fields(fields) or fields.get('state') not in self.states:
            return UnclaimedReasons(None, {})
        withheld = [index for index, item in enumerate(fields['interfaces']) if not self._certified(item['name'])]
        if withheld and len(withheld) == len(fields['interfaces']):
            return UnclaimedReasons('uncertified_read', {})
        prefixes = tuple(f'config[{index}].' for index in withheld)
        gaps = {path: 'uncertified_read' for path in fields['leaf_paths'] if path.startswith(prefixes)}
        for index, item in enumerate(fields['interfaces']):
            if index in withheld:
                continue
            base = f'config[{index}]'
            if fields['state'] == 'merged' and not item['slots']:
                gaps[base + '.name'] = 'no_subject_in_scope'
            for number, slots in enumerate(item.get('groups', ())):
                if not slots:
                    gaps[f'{base}.access_groups[{number}].afi'] = 'no_subject_in_scope'
        return UnclaimedReasons(None, gaps)

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, c.Cell(), item['name']) for item in fields.get('interfaces', ()))

    def to_assertions(self, device, fields, binding):
        if not self.supports(fields):
            raise AdapterFieldError('config')
        result = []
        for item, subject in zip(fields['interfaces'], self.subject_keys(device, fields)):
            if not self._certified(item['name']):
                continue
            slots = dict(item['slots'])
            if fields['state'] == 'replaced':
                slots = {name: slots.get(name) for name in SLOTS}
            if slots:
                result.append(engine.assert_named(self.category, binding, subject, slots, fields['state']))
        return result

    to_intent = to_assertions
