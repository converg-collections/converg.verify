# SPDX-License-Identifier: GPL-3.0-or-later
"""ACL interface slots, projected read schemas and module intake."""
# Exact types reject booleans where a sequence length is required.
# pylint: disable=unidiomatic-typecheck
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
                slots = {}
                groups = item.get('access_groups') or []
                if not isinstance(groups, list):
                    raise TypeError('access groups shape')
                for group in groups:
                    if not isinstance(group, Mapping) or group.get('afi') not in ('ipv4', 'ipv6'):
                        raise ValueError('family shape')
                    acls = group.get('acls') or []
                    if not isinstance(acls, list):
                        raise TypeError('access lists shape')
                    for acl in acls:
                        if (not isinstance(acl, Mapping) or acl.get('direction') not in ('in', 'out')
                                or not ib.interface_key(acl.get('name'))):
                            raise ValueError('attachment shape')
                        slot = f"{group['afi']}_{acl['direction']}"
                        if slot in slots:
                            raise ValueError('duplicate slot')
                        slots[slot] = acl['name']
                result['interfaces'].append({'name': name, 'slots': slots})
            except (ValueError, TypeError):
                result['invalid'].append(path)
        return result

    def invalid_fields(self, fields):
        return tuple(fields.get('invalid', ())) + tuple(fields.get('alias_conflicts', ()))

    def supports(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl
        return (fields.get('state') in self.states and not self.invalid_fields(fields)
                and (self.vendor == 'ios' or eos_acl.ATTACHMENT_CERTIFIED))

    def unclaimed_reasons(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl
        reason = ('uncertified_read' if self.vendor == 'eos' and not eos_acl.ATTACHMENT_CERTIFIED
                  and not self.invalid_fields(fields) and fields.get('state') in self.states else None)
        return UnclaimedReasons(reason, {})

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, c.Cell(), item['name']) for item in fields.get('interfaces', ()))

    def to_assertions(self, device, fields, binding):
        if not self.supports(fields):
            raise AdapterFieldError('config')
        result = []
        for item, subject in zip(fields['interfaces'], self.subject_keys(device, fields)):
            slots = dict(item['slots'])
            if fields['state'] == 'replaced':
                slots = {name: slots.get(name) for name in SLOTS}
            if slots:
                result.append(engine.assert_named(self.category, binding, subject, slots, fields['state']))
        return result

    to_intent = to_assertions
