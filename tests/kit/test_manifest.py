"""The manifest preserves the pre-migration registry objects and ordering."""

import importlib
import subprocess
import sys
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.kit import manifest_build as build

ROOT = Path(__file__).resolve().parents[2]
UTILS = ROOT / "plugins/plugin_utils"
PACKAGE = "ansible_collections.converg.verify.plugins.plugin_utils"
# Exact _MODULES order from the three registries at 0d916b4.
LEGACY = {
    "categories": [
        "bgp",
        "ospf",
        "acl",
        "acl_attachment",
        "lag",
        "advertisement",
        "vrf",
        "vrf.AF",
        "vrf.INTERFACE",
    ],
    "bindings": [
        "ios_bgp",
        "eos_bgp",
        "ios_ospf",
        "eos_ospf",
        "ios_acl",
        "eos_acl",
        "ios_acl_attachment",
        "eos_acl_attachment",
        "ios_lag",
        "eos_lag",
        "openshift_advertisement",
        "eos_advertisement",
        "ios_vrf",
        "ios_vrf.AF",
        "ios_vrf.INTERFACE",
        "eos_vrf",
        "eos_vrf.INTERFACE",
    ],
    "packs": ["ios", "eos", "openshift"],
}


def original_modules(package):
    result = []
    for name in LEGACY[package]:
        module, _, member = name.partition(".")
        value = importlib.import_module(f"{PACKAGE}.{package}.{module}")
        result.append(getattr(value, member) if member else value)
    return tuple(result)


def test_registry_identity_and_order():
    from ansible_collections.converg.verify.plugins.plugin_utils import (
        bindings,
        categories,
        manifest,
        packs,
    )

    for package, registry, attribute in (
        ("categories", categories, "CATEGORY"),
        ("bindings", bindings, "BINDING"),
        ("packs", packs, "PLATFORM"),
    ):
        expected = original_modules(package)
        assert len(registry._MODULES) == len(expected)
        assert all(before is after for before, after in zip(expected, registry._MODULES))
        actual = tuple(registry.REGISTRY.values())
        assert len(actual) == len(expected)
        assert all(value is getattr(module, attribute) for module, value in zip(expected, actual))
    assert len(manifest.SERVICES) == 1
    assert manifest.SERVICES[0].category_modules is categories._MODULES
    assert manifest.SERVICES[0].binding_modules is bindings._MODULES
    assert all(a is b for a, b in zip(manifest.PLATFORMS, packs.REGISTRY.values()))


@pytest.mark.parametrize(
    "first", ["manifest", "categories", "bindings", "packs", "packs.ios", "categories.bgp"]
)
def test_fresh_import_orders(first):
    code = (
        f"import sys; sys.path.insert(0, {str(ROOT / '.collections')!r}); "
        f"import {PACKAGE}.{first}; from {PACKAGE} import bindings; "
        "assert len(bindings.declared()) == 17"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


def test_committed_manifest_and_write_only_if_changed(tmp_path):
    assert (UTILS / "manifest.py").read_bytes() == build.render(UTILS)
    target = tmp_path / "manifest.py"
    assert build.build(UTILS, output=target)
    stamp = target.stat().st_mtime_ns
    assert not build.build(UTILS, output=target)
    assert target.stat().st_mtime_ns == stamp
    assert not build.build(UTILS, output=target, check=True)


def test_stale_manifest_is_refused_without_values(tmp_path):
    target = tmp_path / "manifest.py"
    target.write_text("SYNTHETIC_PRIVATE_VALUE")
    with pytest.raises(build.ManifestError, match="^stale_manifest$"):
        build.build(UTILS, output=target, check=True)
    assert target.read_text() == "SYNTHETIC_PRIVATE_VALUE"


def plant(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n")
    return path


def test_scan_is_sorted_and_gates_every_module_before_import(tmp_path, monkeypatch):
    for path in (
        "services/z/model.py",
        "services/a/model.py",
        "services/a/effects/ios.py",
        "services/a/intake/ios.py",
        "services/a/reads/ios.py",
        "services/a/hooks/common.py",
        "services/a/__init__.py",
        "platforms/z.py",
        "platforms/a.py",
        "platforms/a_hooks.py",
    ):
        plant(tmp_path, path, '"""Synthetic declaration or hook."""')
    checked = []
    for kind in ("declaration", "hooks"):
        monkeypatch.setattr(
            build.ast_gate, "check_" + kind, lambda path, k=kind: checked.append((k, path))
        )
    rendered = build.render(tmp_path).decode()
    assert [path for _, path in checked] == sorted(tmp_path.rglob("*.py"))
    assert {str(p.relative_to(tmp_path)) for kind, p in checked if kind == "hooks"} == {
        "services/a/hooks/common.py",
        "platforms/a_hooks.py",
    }
    assert rendered.index("services.a") < rendered.index("services.z")
    assert rendered.index("platforms import a") < rendered.index("platforms import z")
    assert "import_module" not in rendered and "glob(" not in rendered


@pytest.mark.parametrize(
    "path", ["services/a/model.py", "services/a/hooks/common.py", "services/a/__init__.py"]
)
def test_bad_source_is_never_imported_or_written(tmp_path, path):
    marker = tmp_path / "executed"
    plant(tmp_path, path, f"open({str(marker)!r}, 'w').write('bad')")
    with pytest.raises(build.ast_gate.DeclarationError):
        build.build(tmp_path)
    assert not marker.exists()
    assert not (tmp_path / "manifest.py").exists()


@pytest.mark.parametrize("path", ["services/probe/effects/ios_hooks.py", "services/hooks/model.py"])
def test_declaration_cannot_select_hook_rules_by_its_name(tmp_path, path):
    plant(tmp_path, path, "def executable(): return 1")
    with pytest.raises(build.ast_gate.DeclarationError, match="FunctionDef"):
        build.build(tmp_path)
