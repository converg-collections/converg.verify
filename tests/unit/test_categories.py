"""Categories are explicit declarations with their own printable domains."""
import runpy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    catalogue,
    categories,
    obligations,
    packs,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Obligation,
)
from test_contract import declaration, probe_binding


def test_registry_resolves_names_without_a_pack_category_alias(monkeypatch):
    probe = declaration()
    monkeypatch.setitem(categories.REGISTRY, probe.name, probe)
    assert categories.get('probe') is probe
    assert categories.get('bgp') is bgp.CATEGORY
    assert categories.names() == ('acl', 'acl_attachment', 'advertisement', 'bgp', 'lag', 'ospf', 'probe', 'vrf', 'vrf_af', 'vrf_interface')
    assert packs.for_pack('converg.verify.ios').platform == ios.PLATFORM.platform
    assert packs.for_pack('converg.verify.eos').platform == eos.PLATFORM.platform
    assert not hasattr(categories, 'for_pack')
    with pytest.raises(ValueError, match='unknown intent category'):
        categories.get('missing')
    with pytest.raises(ValueError, match='unknown certified pack'):
        packs.for_pack('missing')


def test_catalogue_main_renders_every_registered_category(monkeypatch, capsys):
    probe = declaration()
    monkeypatch.setitem(categories.REGISTRY, probe.name, probe)
    binding = probe_binding()
    monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), binding)
    runpy.run_path(catalogue.__file__, run_name='__main__')
    output = capsys.readouterr().out
    assert catalogue.render('bgp') in output
    assert catalogue.render('probe') in output
    with pytest.raises(TypeError):
        catalogue.render()


def test_bgp_describes_the_cell_dimensions():
    assert bgp.CATEGORY.describe_domain(bgp.CELL) == (
        'transcript intent in ipv4 unicast (default vrf)')
    cell = Cell.from_dict({'afi': 'ipv6', 'safi': 'multicast', 'vrf': 'blue'})
    assert bgp.CATEGORY.describe_domain(cell) == (
        'transcript intent in ipv6 multicast (blue vrf)')


@pytest.mark.parametrize('required', ['rows', 'describe', 'kinds', 'key_domain'])
def test_category_requires_rows_description_kinds_and_key_domain(required):
    from dataclasses import fields

    from ansible_collections.converg.verify.plugins.plugin_utils import contract

    declared = {field.name: getattr(declaration(), field.name) for field in fields(contract.Category)}
    del declared[required]
    with pytest.raises(TypeError, match=required):
        contract.Category(**declared)


@pytest.mark.parametrize('description', ['', ' ', None, 1])
def test_category_cannot_return_an_empty_or_nontext_description(description):
    category = replace(declaration(), describe=lambda cell: description)
    with pytest.raises(ValueError, match='invalid intent domain description'):
        category.describe_domain(Cell.from_dict({'partition': 'one'}))


@pytest.mark.parametrize('category', [None, ''])
def test_derivation_requires_a_named_category(category):
    item = SimpleNamespace(device='named-device', category=category)
    with pytest.raises(obligations.ObligationDerivationError, match='intent \\(type SimpleNamespace\\) has no category'):
        obligations.derive([item])


def test_derivation_names_an_item_that_has_no_category():
    item = SimpleNamespace(device='named-device')
    with pytest.raises(obligations.ObligationDerivationError, match='intent \\(type SimpleNamespace\\) has no category'):
        obligations.derive([item])


@pytest.mark.parametrize('missing', ['category', 'cell'])
def test_obligations_require_explicit_category_and_cell(missing):
    fields = {'obligation_id': 'id', 'device': 'device', 'kind': 'kind', 'peer': 'peer',
              'category': bgp.CATEGORY.name, 'cell': bgp.CELL}
    fields.pop(missing)
    with pytest.raises(TypeError, match=missing):
        Obligation(**fields)


def test_subject_key_requires_an_explicit_cell():
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import SubjectKey
    with pytest.raises(TypeError, match='cell'):
        SubjectKey(device='device', key='peer')
