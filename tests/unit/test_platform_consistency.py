"""Platform consistency is per device and independent of category/proof fields."""
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings

IOS = 'cisco.ios.ios'
EOS = 'arista.eos.eos'


def intent(device, platform):
    return {'subject': {'device': device}, 'platform': platform}


def read(device, platform):
    # The helper consumes identity-validated reads; only these fields matter here.
    return SimpleNamespace(device=device, platform=platform)


@pytest.mark.parametrize('intents,reads,platforms', [
    ([intent('a', IOS), intent('a', EOS)], [], None),
    ([intent('a', IOS)], [read('a', EOS)], None),
    ([intent('a', EOS)], [read('a', IOS)], {'a': IOS}),
    ([], [read('a', IOS), read('a', EOS)], None),
    ([], [read('a', EOS)], {'a': IOS}),
], ids=['intent-intent', 'intent-read', 'pack-intent', 'read-read', 'pack-read'])
def test_conflicting_platform_sources_are_rejected(intents, reads, platforms):
    with pytest.raises(ValueError, match='conflicting platform declarations'):
        bindings.validate_platform_consistency(intents, reads, platforms)


def test_distinct_devices_may_have_distinct_platforms():
    bindings.validate_platform_consistency(
        [intent('a', IOS), intent('b', EOS)], [read('a', IOS), read('b', EOS)], {'a': IOS, 'b': EOS})


def test_repeated_matching_declarations_and_empty_intents_are_valid():
    bindings.validate_platform_consistency([intent('a', IOS)] * 2, [read('a', IOS)] * 2, {'a': IOS})
    bindings.validate_platform_consistency([], [read('a', IOS)], {'a': IOS})
    bindings.validate_platform_consistency([], [])


@pytest.mark.parametrize('intents,platforms', [(None, None), ({}, None), ([{}], None), ([], [])])
def test_malformed_declaration_containers_fail_closed(intents, platforms):
    with pytest.raises(TypeError):
        bindings.validate_platform_consistency(intents, [], platforms)
