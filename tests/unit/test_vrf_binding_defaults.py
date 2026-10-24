# SPDX-License-Identifier: GPL-3.0-or-later
"""Address defaults and their evidence belong to the platform bindings."""
import subprocess
import sys
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf


@pytest.mark.parametrize('platform,expected', [
    ('cisco.ios.ios', {'ipv4': None, 'ipv4_secondary': (), 'ipv6_addresses': (),
                       'ipv6_link_local': None, 'ipv6_eui_prefixes': ()}),
    ('arista.eos.eos', {'ipv4': None, 'ipv4_secondary': ()}),
])
def test_address_defaults_are_declared_only_for_admitted_slots(platform, expected):
    binding = bindings.get('vrf_interface', platform)
    assert {name: rule.value for name, rule in binding.address_defaults.items()} == expected
    assert {item.attribute for item in binding.admissions} == {'vrf', *expected}
    actual = {}
    for attribute in vrf.INTERFACE_ATTRIBUTES:
        for rule in attribute.defaults:
            if rule.platform == platform:
                assert rule == binding.address_defaults[attribute.name]
                actual[attribute.name] = rule.value
    assert actual == expected


@pytest.mark.parametrize('first', ['categories.vrf', 'bindings.ios_vrf', 'bindings.eos_vrf'])
def test_address_defaults_resolve_after_a_cold_import(first):
    root = Path(__file__).resolve().parents[2]
    code = f"""
import importlib
import sys
sys.path.insert(0, {str(root / '.collections')!r})
prefix = 'ansible_collections.converg.verify.plugins.plugin_utils.'
importlib.import_module(prefix + {first!r})
category = importlib.import_module(prefix + 'categories.vrf')
attributes = category.INTERFACE_CATEGORY
if {first!r} == 'categories.vrf':
    assert tuple(attributes.attribute('ipv4').defaults) == ()
    assert prefix + 'bindings' not in sys.modules
importlib.import_module(prefix + 'bindings')
assert {{rule.platform for rule in attributes.attribute('ipv4').defaults}} == {{'cisco.ios.ios', 'arista.eos.eos'}}
assert {{rule.platform for rule in attributes.attribute('ipv6_addresses').defaults}} == {{'cisco.ios.ios'}}
assert tuple(attributes.attribute('ipv4_secondary').defaults) == tuple(attributes.attribute('ipv4_secondary').defaults)
"""
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
