# SPDX-License-Identifier: GPL-3.0-or-later
"""EOS attachment reads for routed ports and switchports."""
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_attachment_fields as f,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl
from ansible_collections.converg.verify.plugins.plugin_utils.categories import acl
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    acl_attachment as category,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib

READS = (
    c.Read(f.SUMMARY4, category.CELL, 'show ip access-lists summary | json', eos_acl.parse_ipv4_summary,
           True, enumerates=True, key_domain=acl.key_domain, schema=f.validate_summary),
    c.Read(f.SUMMARY6, category.CELL, 'show ipv6 access-lists summary | json', eos_acl.parse_ipv6_summary,
           True, enumerates=True, key_domain=acl.key_domain, schema=f.validate_summary),
)
BINDING = c.Binding(
    'acl_attachment', ib.EOS, READS,
    tuple(c.Admission(field.name, field.name, 'A4 routed-port and switchport summaries and interface projection',
                      'tests/unit/fixtures/eos_acl_ipv4_summary_veos_a4_2.json',
                      'routed ports and switchports on vEOS-lab 4.36.1F')
          for field in category.FIELDS if field.name in f.SLOTS),
    {'arista.eos.eos_acl_interfaces': f.AclInterfacesAdapter('eos')},
    kind_reads={kind: (f.SUMMARY4, f.SUMMARY6) for kind in (category.BOUND, category.EMPTY, category.ACTIVE)},
)
