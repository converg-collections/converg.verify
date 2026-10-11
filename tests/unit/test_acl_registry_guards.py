"""Registry invariants remain test failures when a declaration cannot import."""
from dataclasses import fields


def test_admission_platform_stays_on_binding():
    from ansible_collections.converg.verify.plugins.plugin_utils import contract

    assert 'platform' not in {field.name for field in fields(contract.Admission)}


def test_each_read_namespace_resolves_with_multiple_categories():
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import acl, bgp

    declarations = list(bindings.REGISTRY.items())
    for ordered in (declarations, list(reversed(declarations))):
        reads = bindings._build_read_registry(dict(ordered))
        for platform in ('cisco.ios.ios', 'arista.eos.eos'):
            for read_id, cell in [('bgp.summary', bgp.CELL), *((acl.LIST, cell) for cell in acl.CELLS)]:
                assert reads[(platform, read_id, cell)] is bindings.read_for(platform, read_id, cell)
