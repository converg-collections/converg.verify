# SPDX-License-Identifier: GPL-3.0-or-later
"""Interface ACL bindings and sampled EOS activation."""
import hashlib
from dataclasses import replace

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import interfaces
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    acl_attachment_records as f,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib
from ansible_collections.converg.verify.plugins.plugin_utils.proof import Recipe

BOUND = 'acl_attachment.bound'
EMPTY = 'acl_attachment.slot_empty'
ACTIVE = 'acl_attachment.active'
CELL = c.Cell()
SLOTS = f.SLOTS
key_domain = f.interface_key
slot_name = f.slot_name

FIELDS = (
    c.FactField('key', c.Role.KEY, key_domain),
    c.FactField('present', c.Role.CONFIG, lambda value: isinstance(value, bool)),
    *(c.FactField(slot, c.Role.CONFIG, slot_name, optional=True) for slot in SLOTS),
    *(c.FactField(slot + '_active', c.Role.STATE, lambda value: value in ('active', 'inactive', None), optional=True)
      for slot in SLOTS),
)
ATTRIBUTES = tuple(c.Attribute(field.name, c.Kind.SCALAR, field.domain, field.name)
                   for field in FIELDS if field.name in SLOTS)


def rows_for(item):
    expected = item.expected
    active = item.kind == ACTIVE
    allowed = {slot + '_active' for slot in f.SLOTS} if active else set(f.SLOTS)
    if item.kind not in (BOUND, EMPTY, ACTIVE) or not expected or set(expected) - allowed:
        raise ValueError('invalid attachment expectation')
    if any((value != 'active' if active else value is not None if item.kind == EMPTY
            else value is None or not f.slot_name(value)) for value in expected.values()):
        raise ValueError('invalid attachment slot value')
    return tuple(c.Row(item.subject, slot, c.Equals(value), c.Polarity.ASSERTED,
                       'stable' if active else 'point', 'points' if active else 'point',
                       f'interface ACL attachment / {slot}',
                       'CONVERGENCE_TIMEOUT' if active else 'STATE_MISMATCH',
                       f'ACL attachment {item.peer} {slot} differs from the expressed slot',
                       missing_detail=f'interface {item.peer} is absent from the interface read')
                 for slot, value in sorted(expected.items()))


def omega(intents):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    result = []
    for intent in intents:
        values = {assertion.attribute: assertion.value for assertion in intent.assertions}
        claims = {BOUND: {}, EMPTY: {}, ACTIVE: {}}
        for slot, value in values.items():
            kind = EMPTY if value is None else BOUND
            claims[kind][slot] = value
            if kind == BOUND and intent.platform == ib.EOS:
                claims[ACTIVE][slot + '_active'] = 'active'
        for kind, expected in claims.items():
            if not expected:
                continue
            if kind == EMPTY and intent.state != 'replaced':
                raise ValueError('empty slots require replaced intent')
            identity = repr((intent.device, intent.cell.dimensions, intent.peer, kind)).encode()
            item = Obligation(hashlib.sha256(identity).hexdigest()[:16], intent.device, kind, intent.peer,
                              expected, category='acl_attachment', cell=intent.cell)
            result.append(replace(item, rows=rows_for(item)))
    return result


def canonical_records(platform, records):
    result = {}
    for name, record in records.items():
        try:
            key = interfaces.canonical(platform, name)
        except interfaces.UnknownInterfaceType:
            key = name
        if key in result:
            raise ValueError('duplicate canonical interface')
        result[key] = record
    return result


def slot_disagreements(shared, slots):
    """Return the interfaces whose two reads disagree in this observation round."""
    return {name for name in shared.keys() | slots.keys() if shared.get(name) != slots.get(name)}


def decode(device, values, cell, *, unreadable):
    has_slots_read = f.SLOTS_READ in values
    platform = ib.IOS if has_slots_read else ib.EOS
    blocks = canonical_records(platform, values[ib.PLATFORM_INTERFACES])
    shared = f.project_slots(blocks)
    records = {name: dict(record) for name, record in shared.items()}
    reasons = {name: {} for name in shared}
    if has_slots_read:
        slots = canonical_records(platform, values[f.SLOTS_READ])
        for name in slot_disagreements(shared, slots):
            records.setdefault(name, dict(slots.get(name, {})))
            reasons.setdefault(name, {}).update(dict.fromkeys(f.SLOTS, 'slot_disagreement'))
        records.update({name: dict(record) for name, record in slots.items()})
    else:
        for afi, read in (('ipv4', f.SUMMARY4), ('ipv6', f.SUMMARY6)):
            joined = f.attachments(values[read])
            for name, record in joined.items():
                if record['kind'] == 'service':
                    continue
                name = interfaces.canonical(platform, name)
                target = records.setdefault(name, {})
                causes = reasons.setdefault(name, {})
                for direction in ('in', 'out'):
                    slot = f'{afi}_{direction}'
                    listed = record.get(f'{direction}_acl')
                    if listed is not None and target.get(slot) != listed:
                        causes[slot] = causes[slot + '_active'] = 'slot_disagreement'
                    target[slot + '_active'] = record.get(f'{direction}_active')
            for record in records.values():
                for direction in ('in', 'out'):
                    slot = f'{afi}_{direction}'
                    record[slot + '_active'] = record.get(slot + '_active') or ('inactive' if record.get(slot) else None)
    for read, parts in unreadable.items():
        for part in parts:
            # Unplaced include lines are retained as parts and belong to no named interface.
            if read == f.SLOTS_READ and not part.key:
                continue
            names = canonical_records(platform, {part.key: None}) if part.key else reasons
            for name in names:
                if name not in reasons:
                    continue
                if read == ib.PLATFORM_INTERFACES:
                    affected = {f.SOURCE_FIELDS[source] for source in (part.fields or f.SOURCE_FIELDS)
                                if source in f.SOURCE_FIELDS}
                elif read == f.SLOTS_READ:
                    affected = set(part.fields or f.SLOTS)
                else:
                    affected = {slot for slot in f.SLOTS if slot.startswith('ipv4' if read == f.SUMMARY4 else 'ipv6')}
                reasons[name].update(dict.fromkeys(affected, part.reason))
                if not has_slots_read:
                    reasons[name].update({slot + '_active': part.reason for slot in affected})
    facts = tuple(c.FactRecord(c.SubjectKey(device, cell, name), FIELDS,
                               {'key': name, 'present': True, **record}, frozenset(reasons[name]),
                               unreadable_reasons=reasons[name])
                  for name, record in sorted(records.items()))
    return c.FamilyFacts(facts)


def describe(cell):
    return ('interface ACL attachment intent; list existence is not checked; '
            'on IOS an undefined list passes all traffic')


def describe_preservation(cell, count=None):
    return ('interface attachment presence only; configured slots and recorded activation do not establish health; '
            'interfaces must keep their slots unless the play sets them')


CATEGORY = c.Category(
    name='acl_attachment', cells=(), attributes=ATTRIBUTES, fields=FIELDS,
    kinds=(c.ClaimKind(BOUND, (ib.PLATFORM_INTERFACES,)),
           c.ClaimKind(EMPTY, (ib.PLATFORM_INTERFACES,)),
           c.ClaimKind(ACTIVE, (ib.PLATFORM_INTERFACES,), temporal=True)),
    omega=omega, rows=rows_for, decode=decode, describe=describe, key_domain=key_domain,
    preservation=c.PreservationSpec(c.Health('present', c.Equals(True)), None, describe_preservation, kept=SLOTS),
)


PROOF_RECIPE_VERSION = 'acl_attachment.v1'
PROOF_RECIPES = tuple(Recipe(f'acl_attachment.{slot}', 'acl_attachment', {BOUND, EMPTY}, slot, 'equals')
                      for slot in SLOTS)
