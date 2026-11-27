"""Platform identity belongs to explicit declarations, with no core vendor tables."""
import re
import runpy
import subprocess
import sys
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    classify,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios, openshift
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import (
    PackError,
    PlatformPack,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

ROOT = Path(__file__).resolve().parents[2]
PLATFORM_LITERAL_EXEMPTIONS = (
    Path("plugin_utils/packs"),
    Path("plugin_utils/bindings"),
    Path("plugin_utils/services"),
    Path("plugin_utils/platforms"),
    Path("plugin_utils/manifest.py"),
    # The transition builder retains old module order. Only the device-form table
    # may name platforms inside the new value types; the rest of the kit stays neutral.
    Path("plugin_utils/kit/manifest_build.py"),
    Path("plugin_utils/kit/types/tables.py"),
)


def test_platform_literals_stay_in_declaration_directories():
    forbidden = []
    for declaration in packs.REGISTRY.values():
        for value in (declaration.platform, declaration.pack_name):
            forbidden.append((value, re.compile(re.escape(value))))
        for alias in declaration.aliases:
            # Match the alias as a name, preserving witness fields such as ios_duration.
            forbidden.append((alias, re.compile(rf"\b{re.escape(alias)}\b")))
    violations = []
    for path in sorted((ROOT / "plugins").rglob("*.py")):
        relative = path.relative_to(ROOT / "plugins")
        if any(relative.is_relative_to(exempt) for exempt in PLATFORM_LITERAL_EXEMPTIONS):
            continue
        source = path.read_text()
        # The transport name also happens to be a platform alias. Permit only its
        # closed declaration and explicit dispatch, keeping vendor lookups checked.
        source = source.replace('transport not in ("cliconf", "kubernetes")', 'transport not in ()')
        source = source.replace('transport == "kubernetes"', 'transport == ""')
        violations.extend(f"{path.relative_to(ROOT)}: {value!r}" for value, pattern in forbidden
                          if pattern.search(source))
    assert not violations, "Platform literals outside declarations:\n" + "\n".join(violations)


@pytest.mark.parametrize("module", [ios, eos], ids=["ios", "eos"])
def test_pack_metadata_comes_from_its_frozen_declaration(module):
    declaration = module.PLATFORM
    pack = packs.for_platform(declaration.platform)
    assert pack is module.PACK
    assert pack.declaration is declaration
    assert packs.get(declaration.platform) is declaration
    assert packs.for_pack(declaration.pack_name) is declaration
    with pytest.raises(FrozenInstanceError):
        declaration.version = "99.0.0"
    changed = replace(declaration, platform="example.router.os", pack_name="example.pack",
                      version="9.8.7", read_module="example.router.command")
    other = type(pack)(changed)
    assert (other.platform, other.name, other.version, other.read_module) == (
        changed.platform, changed.pack_name, changed.version, changed.read_module)
    assert packs.PackError is PackError


def test_registry_lists_canonical_names_and_preserves_pack_selection_order():
    assert packs.names() == (eos.PLATFORM.platform, ios.PLATFORM.platform, openshift.PLATFORM.platform)
    assert packs.supported_platforms() == (ios.PLATFORM.platform, eos.PLATFORM.platform, openshift.PLATFORM.platform)


@pytest.mark.parametrize("unknown", ["missing", "ios", None, []])
def test_strict_lookups_refuse_unknown_names(unknown):
    with pytest.raises(ValueError, match="unknown platform"):
        packs.get(unknown)
    with pytest.raises(TypeError if isinstance(unknown, list) else ValueError):
        packs.for_pack(unknown)
    assert packs.for_platform(unknown) is None


@pytest.mark.parametrize("value,error", [
    ("missing", artifact.ArtifactError), (None, artifact.ArtifactError),
    ([], artifact.ArtifactError), ({}, artifact.ArtifactError),
])
def test_artifact_preserves_invalid_pack_failure_type(value, error):
    from test_artifact import a_body

    body = a_body()
    reads = {(read["device"], read["read"]) for read in body["reads"]}
    with pytest.raises(error):
        artifact._validate_observation({**body["observations"][0], "pack": value}, 0, reads)


@pytest.mark.parametrize("module", [ios, eos], ids=["ios", "eos"])
def test_aliases_and_canonical_names_share_the_same_declaration(module):
    declaration = module.PLATFORM
    for name in (declaration.platform, *declaration.aliases):
        assert packs.canonical(name) == declaration.platform
        assert packs.canonical(f"  {name}\n") == declaration.platform
        assert planning.network_hosts({"device": {"ansible_network_os": name}}) == {
            "device": declaration.platform}
    for name in ("missing", declaration.pack_name, declaration.platform.upper(), None, []):
        assert packs.canonical(name) is None


@pytest.mark.parametrize("module", [ios, eos], ids=["ios", "eos"])
def test_prefix_dispatch_and_read_only_actions_come_from_the_declaration(module):
    declaration = module.PLATFORM
    assert packs.for_action(declaration.read_module) is declaration
    assert packs.for_action(declaration.module_prefix + "future_service") is declaration
    assert packs.for_action(declaration.module_prefix[:-1] + "other.action") is None
    for action in declaration.read_only_actions:
        assert action in packs.read_only_actions()
        result = classify.classify(CapturedTask(1, action, "device", check_mode=True),
                                   {"device": declaration.platform})
        assert result.klass == classify.READ_ONLY
    assert packs.for_action("unknown.action") is None


@pytest.mark.parametrize("reverse", [False, True])
def test_action_uses_longest_prefix_independent_of_declaration_order(monkeypatch, reverse):
    broad = replace(ios.PLATFORM, platform="example.router.os", module_prefix="example.")
    narrow = replace(eos.PLATFORM, platform="example.special.os", module_prefix="example.special.")
    declarations = (narrow, broad) if reverse else (broad, narrow)
    monkeypatch.setattr(packs, "REGISTRY", {item.platform: item for item in declarations})
    assert packs.for_action("example.special.configure") is narrow
    assert packs.for_action("example.configure") is broad


@pytest.mark.parametrize("field,value,message", [
    ("platform", ios.PLATFORM.platform, "platform name or alias"),
    ("aliases", ios.PLATFORM.aliases, "platform name or alias"),
    ("aliases", (ios.PLATFORM.platform,), "platform name or alias"),
    ("platform", ios.PLATFORM.aliases[0], "platform name or alias"),
    ("aliases", ("repeated", "repeated"), "platform name or alias"),
    ("pack_name", ios.PLATFORM.pack_name, "certified pack name"),
    ("module_prefix", ios.PLATFORM.module_prefix, "platform module prefix"),
], ids=["canonical", "alias", "alias-canonical", "canonical-alias", "own-alias", "pack", "prefix"])
def test_duplicate_platform_identity_fails_at_import(monkeypatch, field, value, message):
    monkeypatch.setattr(eos, "PLATFORM", replace(eos.PLATFORM, **{field: value}))
    monkeypatch.setattr(eos, "PACK", PlatformPack(eos.PLATFORM))
    with pytest.raises(ValueError, match="duplicate " + message):
        runpy.run_path(packs.__file__)


def test_alias_cannot_shadow_a_later_canonical_name_at_import(monkeypatch):
    monkeypatch.setattr(ios, "PLATFORM", replace(ios.PLATFORM, aliases=(eos.PLATFORM.platform,)))
    monkeypatch.setattr(ios, "PACK", PlatformPack(ios.PLATFORM))
    with pytest.raises(ValueError, match="duplicate platform name or alias"):
        runpy.run_path(packs.__file__)


@pytest.mark.parametrize("first", [
    "contract", "packs.base", "packs.ios", "packs.eos", "packs", "categories.bgp",
    "classify", "artifact", "observing",
])
def test_cold_imports_populate_the_same_explicit_platform_registry(first):
    code = f"""
import importlib
import sys
sys.path.insert(0, {str(ROOT / '.collections')!r})
prefix = 'ansible_collections.converg.verify.plugins.plugin_utils.'
importlib.import_module(prefix + {first!r})
registry = importlib.import_module(prefix + 'packs')
base = importlib.import_module(prefix + 'packs.base')
assert registry.PackError is base.PackError
assert len(registry.REGISTRY) == 3
for name in ('ios', 'eos'):
    module = sys.modules[prefix + 'packs.' + name]
    assert registry.get(module.PLATFORM.platform) is module.PLATFORM
    assert registry.for_platform(module.PLATFORM.platform).declaration is module.PLATFORM
"""
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("module,host_platform", [(ios, eos.PLATFORM), (eos, ios.PLATFORM)])
def test_unsupported_delegated_actions_keep_their_availability_result(module, host_platform):
    task = CapturedTask(1, module.PLATFORM.module_prefix + "unsupported_config", "device",
                        inventory_host="localhost", delegated_to="device")
    result = classify.classify(task, {"device": host_platform.platform})
    assert result.klass == classify.UNSUPPORTED
    assert result.availability_reason == "no_adapter_for_action"


def test_pack_must_use_the_declared_platform_object_at_import(monkeypatch):
    # Equal values still leave two sources of platform metadata.
    monkeypatch.setattr(ios, "PACK", PlatformPack(replace(ios.PLATFORM)))
    with pytest.raises(ValueError, match="pack does not use its platform declaration"):
        runpy.run_path(packs.__file__)
