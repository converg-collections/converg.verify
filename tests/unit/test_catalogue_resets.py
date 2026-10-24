# SPDX-License-Identifier: GPL-3.0-or-later
"""The catalogue names reset attributes it does not claim."""
from dataclasses import replace
from types import SimpleNamespace

from ansible_collections.converg.verify.plugins.plugin_utils import bindings, catalogue, categories
from test_contract import declaration, probe_binding

HEADER = 'category | platform | action | reset attribute | coverage'


def reset_lines(name):
    lines = catalogue.render(name).splitlines()
    start = lines.index(HEADER) + 1
    end = next(index for index in range(start, len(lines)) if lines[index].startswith('category |'))
    return lines[start:end]


def test_catalogue_names_only_each_platforms_unadmitted_process_resets():
    assert reset_lines('bgp') == [
        'bgp | cisco.ios.ios | cisco.ios.ios_bgp_global | default_ipv4_unicast | unclaimed',
        'bgp | cisco.ios.ios | cisco.ios.ios_bgp_global | log_neighbor_changes | unclaimed',
        'bgp | cisco.ios.ios | cisco.ios.ios_bgp_global | router_id | unclaimed',
        'bgp | arista.eos.eos | arista.eos.eos_bgp_global | router_id | unclaimed',
    ]
    assert 'evidence ceiling' not in HEADER
    assert all(len(line.split(' | ')) == 5 and line.endswith(' | unclaimed') for line in reset_lines('bgp'))


def test_catalogue_reset_rows_follow_category_adapter_and_admission_declarations(monkeypatch):
    # SYNTHETIC category: one admitted reset, two unadmitted resets and a name
    # outside the category. Repeating a reset in both declarations yields one row.
    category = declaration()
    binding = probe_binding()
    adapter = SimpleNamespace(states={'merged', 'replaced'}, state_reasons={},
                              resets={'enabled', 'members', 'outside_category'},
                              process_resets={'members', 'present'})
    binding = replace(binding, admissions=tuple(item for item in binding.admissions if item.attribute == 'enabled'),
                      adapters={'example.resource': adapter})
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), binding)
    assert reset_lines('probe') == [
        'probe | platform | example.resource | members | unclaimed',
        'probe | platform | example.resource | present | unclaimed',
    ]
    adapter.process_resets = frozenset()
    assert reset_lines('probe') == ['probe | platform | example.resource | members | unclaimed']
    adapter.resets = frozenset()
    assert HEADER not in catalogue.render('probe')
