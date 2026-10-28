"""Bindings register one category and platform pair with consistent declarations."""
import runpy
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, categories, engine
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_acl,
    eos_acl_attachment,
    eos_advertisement,
    eos_bgp,
    eos_lag,
    eos_ospf,
    eos_vrf,
    ios_acl,
    ios_acl_attachment,
    ios_bgp,
    ios_lag,
    ios_ospf,
    ios_vrf,
    openshift_advertisement,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Cell,
    ReadUnavailableError,
)
from test_contract import declaration, probe_binding, subject


def test_binding_declarations_and_lookup_preserve_order():
    declared = (ios_bgp.BINDING, eos_bgp.BINDING)
    assert bindings.for_category(bgp.CATEGORY.name) == declared
    assert bindings.declared() == (*declared, ios_ospf.BINDING, eos_ospf.BINDING, ios_acl.BINDING, eos_acl.BINDING,
                                   ios_acl_attachment.BINDING, eos_acl_attachment.BINDING, ios_lag.BINDING, eos_lag.BINDING, openshift_advertisement.BINDING,
                                   eos_advertisement.BINDING,
                                   ios_vrf.BINDING, ios_vrf.AF.BINDING, ios_vrf.INTERFACE.BINDING,
                                   eos_vrf.BINDING, eos_vrf.INTERFACE.BINDING)
    assert bindings.for_category("unknown") == ()
    assert bindings.get("unknown", declared[0].platform) is None
    assert bindings.get(bgp.CATEGORY.name, "unknown") is None
    assert bindings.readable_cells() == frozenset({Cell(), *(read.cell for binding in bindings.declared() for read in binding.reads)})
    for binding in declared:
        assert bindings.get(binding.category, binding.platform) is binding
        assert bindings.read_for(binding.platform, "bgp.summary", bgp.CELL) is binding.reads[0]
        assert binding.read("bgp.summary", bgp.CELL) is binding.reads[0]
        with pytest.raises(FrozenInstanceError):
            binding.platform = "other"


@pytest.mark.parametrize("change", ["category", "platform"])
def test_unregistered_binding_identity_fails_at_import(monkeypatch, change):
    original = ios_bgp.BINDING
    binding = replace(original, **{change: "unregistered"}, adapters={})
    monkeypatch.setattr(ios_bgp, "BINDING", binding)
    with pytest.raises(ValueError, match=f"unregistered {change}"):
        runpy.run_path(bindings.__file__)


def test_duplicate_binding_fails_at_import_and_names_both_modules(monkeypatch):
    # Identical reads prevent the read-conflict check from masking pair uniqueness.
    monkeypatch.setattr(eos_bgp, "BINDING", ios_bgp.BINDING)
    with pytest.raises(ValueError, match="duplicate binding") as error:
        runpy.run_path(bindings.__file__)
    assert ios_bgp.__name__ in str(error.value)
    assert eos_bgp.__name__ in str(error.value)


def test_binding_platform_drift_fails_at_import(monkeypatch):
    binding = ios_bgp.BINDING
    other = eos_bgp.BINDING.platform
    binding = replace(binding, adapters={"probe": SimpleNamespace(platform=other, category=bgp.CATEGORY)})
    monkeypatch.setattr(ios_bgp, "BINDING", binding)
    with pytest.raises(ValueError, match="adapter for a different platform"):
        runpy.run_path(bindings.__file__)


@pytest.mark.parametrize("kind", ["Read", "Admission"])
def test_platform_is_owned_by_the_binding(kind):
    from dataclasses import fields

    from ansible_collections.converg.verify.plugins.plugin_utils import contract

    assert "platform" not in {field.name for field in fields(getattr(contract, kind))}


def test_conflicting_read_fails_at_import_and_names_both_binding_owners(monkeypatch):
    first = ios_bgp.BINDING
    second = replace(first, category="probe", adapters={},
                     reads=(replace(first.reads[0], command="show different"),))
    monkeypatch.setitem(categories.REGISTRY, second.category, declaration())
    monkeypatch.setattr(eos_bgp, "BINDING", second)
    with pytest.raises(ValueError, match="conflicting read") as error:
        runpy.run_path(bindings.__file__)
    assert repr((first.category, first.platform)) in str(error.value)
    assert repr((second.category, second.platform)) in str(error.value)


@pytest.mark.parametrize("read_id,platform,cell", [
    ("bgp.summary", "unknown", bgp.CELL),
    ("unknown.read", ios_bgp.BINDING.platform, bgp.CELL),
    ("bgp.summary", ios_bgp.BINDING.platform, Cell()),
])
def test_missing_binding_or_cell_keeps_the_read_error(read_id, platform, cell):
    with pytest.raises(ReadUnavailableError) as error:
        bindings.read_for(platform, read_id, cell)
    assert str(error.value) == f"uncertified read cell or platform: {platform}, {cell!r}"
    with pytest.raises(ReadUnavailableError) as error:
        bindings.require_cell("bgp" if read_id == "bgp.summary" else "unknown", platform, cell)
    assert str(error.value) == f"uncertified read cell or platform: {platform}, {cell!r}"


def test_missing_binding_keeps_admission_and_assertion_errors():
    category = declaration()
    with pytest.raises(ValueError, match="unadmitted attribute enabled on other"):
        engine.admission(category, None, "enabled", platform="other")
    item = engine.assert_named(category, probe_binding(), subject(), {"enabled": True})
    with pytest.raises(ValueError, match="unadmitted attribute enabled on platform"):
        engine.compose(category, [item], {})
    with pytest.raises(ReadUnavailableError) as error:
        engine.validate_assertions(category, None, item)
    assert str(error.value) == f"uncertified read cell or platform: {item.platform}, {item.cell!r}"


@pytest.mark.parametrize("module", [ios_bgp, eos_bgp], ids=["ios", "eos"])
def test_normalizer_owner_is_selected_by_platform(monkeypatch, module):
    from read_fixtures import substitute_parse

    binding = substitute_parse(
        monkeypatch, module.BINDING.platform,
        lambda raw: {"platform": module.BINDING.platform, "read_id": "bgp.summary", "raw": raw})
    assert bindings.declared_read(binding.platform, "bgp.summary") is binding.reads[0]
    assert bindings.normalize(binding.platform, "bgp.summary", "device reply") == {
        "platform": binding.platform, "read_id": "bgp.summary", "raw": "device reply"}
    assert bindings.declared_read("unknown", "bgp.summary") is None


def test_normalize_dispatches_to_the_declared_read_owner(monkeypatch):
    from read_fixtures import substitute_parse

    original = ios_bgp.BINDING
    probe = replace(original, category="probe", adapters={}, reads=(
        replace(original.reads[0], read_id="probe.read", command="show probe"),))
    monkeypatch.setitem(categories.REGISTRY, probe.category, replace(bgp.CATEGORY, name=probe.category))
    monkeypatch.setitem(bindings.REGISTRY, (probe.category, probe.platform), probe)
    probe = substitute_parse(monkeypatch, probe.platform,
        lambda raw: {"probe": ["probe.read", raw]}, category=probe.category)
    assert bindings.declared_read(probe.platform, "probe.read") is probe.reads[0]
    assert bindings.declared_read(original.platform, "bgp.summary") is original.reads[0]
    assert bindings.normalize(probe.platform, "probe.read", "probe reply") == {
        "probe": ["probe.read", "probe reply"]}


def test_shared_read_keeps_the_first_declared_normalizer_owner(monkeypatch):
    from read_fixtures import substitute_parse

    original = ios_bgp.BINDING
    probe = replace(original, category="probe", adapters={})
    monkeypatch.setitem(categories.REGISTRY, probe.category, replace(bgp.CATEGORY, name=probe.category))
    monkeypatch.setitem(bindings.REGISTRY, (probe.category, probe.platform), probe)
    changed = substitute_parse(monkeypatch, probe.platform, original.reads[0].parse,
                               category=probe.category)
    first = bindings.get(original.category, original.platform)
    assert bindings.declared_read(original.platform, "bgp.summary") is first.reads[0]
    assert changed.reads[0] is first.reads[0]


@pytest.mark.parametrize("binding", [ios_bgp.BINDING, eos_bgp.BINDING], ids=["ios", "eos"])
def test_unknown_normalizer_read_preserves_the_pack_error(binding):
    from ansible_collections.converg.verify.plugins.plugin_utils import packs
    from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

    assert bindings.declared_read(binding.platform, "running_bgp") is None
    with pytest.raises(PackError) as dispatched:
        bindings.normalize(binding.platform, "running_bgp", "device reply")
    expected = f"{packs.get(binding.platform).pack_name} was asked for an unknown read 'running_bgp'"
    assert str(dispatched.value) == expected


def test_platform_packs_only_expose_their_metadata():
    from ansible_collections.converg.verify.plugins.plugin_utils import packs
    from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PlatformPack

    for binding in bindings.declared():
        pack = packs.for_platform(binding.platform)
        assert type(pack) is PlatformPack
        assert not hasattr(pack, "normalize")


def test_shared_read_requires_object_identity_at_import(monkeypatch):
    first = ios_bgp.BINDING
    second = replace(first, category="probe", adapters={},
                     reads=tuple(replace(read) for read in first.reads))
    # Equal values and the same parser isolate identity from command conflicts.
    assert second.reads == first.reads
    assert second.reads[0] is not first.reads[0]
    monkeypatch.setitem(categories.REGISTRY, second.category, declaration())
    monkeypatch.setattr(eos_bgp, "BINDING", second)
    with pytest.raises(ValueError, match="conflicting read identity"):
        runpy.run_path(bindings.__file__)


@pytest.mark.parametrize("read_id", ["summary", "bgpsummary", "other.summary"])
def test_read_id_requires_category_prefix_at_import(monkeypatch, read_id):
    first = ios_bgp.BINDING
    # One new declaration cannot trigger the identity or command-conflict checks.
    changed = replace(first, reads=(replace(first.reads[0], read_id=read_id),))
    monkeypatch.setattr(ios_bgp, "BINDING", changed)
    with pytest.raises(ValueError, match="must start with"):
        runpy.run_path(bindings.__file__)


def test_adapter_category_must_match_its_binding_at_import(monkeypatch):
    first = ios_bgp.BINDING
    second = replace(first, category="probe")
    monkeypatch.setitem(categories.REGISTRY, second.category, declaration())
    monkeypatch.setattr(ios_bgp, "BINDING", second)
    with pytest.raises(ValueError, match="adapter for a different category"):
        runpy.run_path(bindings.__file__)
