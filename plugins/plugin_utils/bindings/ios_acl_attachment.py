# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS attachment read, with configuration projected before retention."""
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_attachment_fields as f,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    acl_attachment as category,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib

COMMAND = 'show running-config | include ^interface|ip access-group|ipv6 traffic-filter'
CERTIFIED = {f.SLOTS_READ: 'A3 and P-I9 on IOS XE 17.06.05; the include command prints interface headers '
             'and lines containing the attachment phrases, including descriptions, remarks and indented '
             'lines under non-interface headers; projection discards unrelated fields and raw text. '
             'Unplaced leading lines remain whole-read parts; both reads must agree on named slots'}


def parse_slots(raw):
    parsed = ib.parse_ios_blocks(raw, where=f.SLOTS_READ, allow_unplaced=True)
    value = f.project_slots(getattr(parsed, 'value', parsed))
    parts = []
    for part in getattr(parsed, 'unreadable', ()):
        if part.key == '' and part.fields is None:
            parts.append(part)
            continue
        fields = frozenset(f.SOURCE_FIELDS[source] for source in (part.fields or f.SOURCE_FIELDS) if source in f.SOURCE_FIELDS)
        if fields:
            parts.append(c.Unreadable(part.key, fields, part.reason, part.text, part.closes))
    return c.ParseResult(value, tuple(parts)) if parts else value


# Printed keys precede canonicalization. The decoder maps parts onto canonical interfaces.
READS = (c.Read(f.SLOTS_READ, category.CELL, COMMAND, parse_slots, True, enumerates=True,
                key_domain=ib.interface_key, schema=f.validate_slots),)
BINDING = c.Binding(
    'acl_attachment', ib.IOS, READS,
    tuple(c.Admission(slot, slot, 'A3 interface attachment include capture',
                      'tests/unit/fixtures/ios_acl_attachment_a3_before.txt',
                      'interface attachment slots projection; list existence is not checked; '
                      'on IOS an undefined list passes all traffic')
          for slot in f.SLOTS),
    {'cisco.ios.ios_acl_interfaces': f.AclInterfacesAdapter('ios')},
    kind_reads={kind: (f.SLOTS_READ,) for kind in (category.BOUND, category.EMPTY)},
)
