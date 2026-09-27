"""Bindings register one category and platform pair with consistent declarations."""
import runpy
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, categories, engine
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp, ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Cell,
    ReadUnavailableError,
)
from test_contract import declaration, probe_binding, subject


def test_binding_declarations_and_lookup_preserve_order():
    declared = (ios_bgp.BINDING, eos_bgp.BINDING)
    assert bindings.declared() == bindings.for_category(bgp.CATEGORY.name) == declared
    assert bindings.for_category("unknown") == ()
    assert bindings.get("unknown", declared[0].platform) is None
    assert bindings.get(bgp.CATEGORY.name, "unknown") is None
    assert bindings.readable_cells() == frozenset({bgp.CELL})
    for binding in declared:
        assert bindings.get(binding.category, binding.platform) is binding
        assert bindings.read(binding.category, binding.platform, bgp.CELL) is binding.reads[0]
        with pytest.raises(FrozenInstanceError):
            binding.platform = "other"


@pytest.mark.parametrize("change", ["category", "platform"])
def test_unregistered_binding_identity_fails_at_import(monkeypatch, change):
    original = ios_bgp.BINDING
    binding = replace(original, **{change: "unregistered"}, adapters={})
    if change == "platform":
        # Match every per-pair field so a drift check cannot mask registry membership.
        binding = replace(binding,
            reads=tuple(replace(read, platform=binding.platform) for read in binding.reads),
            admissions=tuple(replace(a, platform=binding.platform) for a in binding.admissions))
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


@pytest.mark.parametrize("part", ["read", "admission", "adapter"])
def test_binding_platform_drift_fails_at_import(monkeypatch, part):
    binding = ios_bgp.BINDING
    other = eos_bgp.BINDING.platform
    if part == "read":
        # A separate id isolates the platform check from conflicting commands.
        binding = replace(binding, reads=(replace(binding.reads[0], platform=other, read_id="probe"),))
    elif part == "admission":
        binding = replace(binding, admissions=(replace(binding.admissions[0], platform=other),))
    else:
        binding = replace(binding, adapters={"probe": SimpleNamespace(platform=other, category=bgp.CATEGORY)})
    monkeypatch.setattr(ios_bgp, "BINDING", binding)
    with pytest.raises(ValueError, match=f"{part} for a different platform"):
        runpy.run_path(bindings.__file__)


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


@pytest.mark.parametrize("category,platform,cell", [
    ("bgp", "unknown", bgp.CELL),
    ("unknown", ios_bgp.BINDING.platform, bgp.CELL),
    ("bgp", ios_bgp.BINDING.platform, Cell()),
])
def test_missing_binding_or_cell_keeps_the_read_error(category, platform, cell):
    with pytest.raises(ReadUnavailableError) as error:
        bindings.read(category, platform, cell)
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
    from read_fixtures import substitute_normalizer

    binding = substitute_normalizer(
        monkeypatch, module.BINDING.platform,
        lambda read_id, raw: {"platform": module.BINDING.platform, "read_id": read_id, "raw": raw})
    assert bindings.owner(binding.platform, "bgp_summary") is binding
    assert bindings.normalize(binding.platform, "bgp_summary", "device reply") == {
        "platform": binding.platform, "read_id": "bgp_summary", "raw": "device reply"}
    assert bindings.owner("unknown", "bgp_summary") is None


def test_normalize_dispatches_to_the_declared_read_owner(monkeypatch):
    from read_fixtures import substitute_normalizer

    original = ios_bgp.BINDING
    probe = replace(original, category="probe", adapters={}, reads=(
        replace(original.reads[0], read_id="probe_read", command="show probe"),))
    monkeypatch.setitem(categories.REGISTRY, probe.category, replace(bgp.CATEGORY, name=probe.category))
    monkeypatch.setitem(bindings.REGISTRY, (probe.category, probe.platform), probe)
    probe = substitute_normalizer(monkeypatch, probe.platform,
        lambda read_id, raw: {"probe": [read_id, raw]}, category=probe.category)
    assert bindings.owner(probe.platform, "probe_read") is probe
    assert bindings.owner(original.platform, "bgp_summary") is original
    assert bindings.normalize(probe.platform, "probe_read", "probe reply") == {
        "probe": ["probe_read", "probe reply"]}


def test_shared_read_keeps_the_first_declared_normalizer_owner(monkeypatch):
    from read_fixtures import substitute_normalizer

    original = ios_bgp.BINDING
    probe = replace(original, category="probe", adapters={})
    monkeypatch.setitem(categories.REGISTRY, probe.category, replace(bgp.CATEGORY, name=probe.category))
    monkeypatch.setitem(bindings.REGISTRY, (probe.category, probe.platform), probe)
    substitute_normalizer(monkeypatch, probe.platform, original.normalize,
                          category=probe.category)
    assert bindings.declared_read(original.platform, "bgp_summary") is original.reads[0]
    assert bindings.owner(original.platform, "bgp_summary") is original


@pytest.mark.parametrize("binding", [ios_bgp.BINDING, eos_bgp.BINDING], ids=["ios", "eos"])
def test_unknown_normalizer_read_preserves_the_pack_error(binding):
    from ansible_collections.converg.verify.plugins.plugin_utils import packs
    from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

    assert bindings.owner(binding.platform, "running_bgp") is None
    with pytest.raises(PackError) as direct:
        binding.normalize("running_bgp", "device reply")
    with pytest.raises(PackError) as dispatched:
        bindings.normalize(binding.platform, "running_bgp", "device reply")
    expected = f"{packs.get(binding.platform).pack_name} was asked for an unknown read 'running_bgp'"
    assert str(direct.value) == str(dispatched.value) == expected


def test_platform_packs_only_expose_their_metadata():
    from ansible_collections.converg.verify.plugins.plugin_utils import packs
    from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PlatformPack

    for binding in bindings.declared():
        pack = packs.for_platform(binding.platform)
        assert type(pack) is PlatformPack
        assert not hasattr(pack, "normalize")


def test_shared_read_refuses_different_normalizers_at_import(monkeypatch):
    first = ios_bgp.BINDING
    second = replace(first, category="probe", adapters={},
                     reads=tuple(replace(read) for read in first.reads),
                     normalize=lambda read_id, raw: {})
    assert second.reads == first.reads
    monkeypatch.setitem(categories.REGISTRY, second.category, declaration())
    monkeypatch.setattr(eos_bgp, "BINDING", second)
    with pytest.raises(ValueError, match="conflicting normalizer"):
        runpy.run_path(bindings.__file__)


def test_adapter_category_must_match_its_binding_at_import(monkeypatch):
    first = ios_bgp.BINDING
    second = replace(first, category="probe")
    monkeypatch.setitem(categories.REGISTRY, second.category, declaration())
    monkeypatch.setattr(ios_bgp, "BINDING", second)
    with pytest.raises(ValueError, match="adapter for a different category"):
        runpy.run_path(bindings.__file__)
