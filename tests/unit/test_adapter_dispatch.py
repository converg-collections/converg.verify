"""Bindings own action adapters; dispatch only joins their declarations."""

import ast
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, bindings, categories


def test_registry_exposes_the_modules_that_supply_its_categories():
    modules = categories.modules()
    assert isinstance(modules, tuple)
    assert tuple(sorted(module.CATEGORY.name for module in modules)) == categories.names()
    assert all(categories.get(module.CATEGORY.name) is module.CATEGORY for module in modules)


def test_another_category_adds_its_actions_without_changing_dispatch(monkeypatch):
    first, second = object(), object()
    probe = SimpleNamespace(
        category="probe", platform="probe_platform",
        adapters={"example.probe.configure": first, "example.probe.update": second},
    )
    declared = bindings.declared()
    monkeypatch.setattr(bindings, "declared", lambda: (*declared, probe))

    dispatch = runpy.run_path(adapters.__file__)

    assert dispatch["for_action"]("example.probe.configure") is first
    assert dispatch["for_action"]("example.probe.update") is second
    assert dispatch["supported_actions"]() == adapters.supported_actions() | frozenset({
        "example.probe.configure", "example.probe.update",
    })
    for action in adapters.supported_actions():
        assert dispatch["for_action"](action) is adapters.for_action(action)
    for unknown in ("configure", "example.probe.configure.extra", "EXAMPLE.PROBE.CONFIGURE"):
        assert dispatch["for_action"](unknown) is None


@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_action_fails_at_import_and_names_both_categories(monkeypatch, reverse):
    owner = bindings.declared()[0]
    action, adapter = next(iter(owner.adapters.items()))
    probe = SimpleNamespace(category="probe", platform="probe_platform", adapters={action: adapter})
    declared = (probe, owner) if reverse else (owner, probe)
    monkeypatch.setattr(bindings, "declared", lambda: declared)

    with pytest.raises(ValueError) as raised:
        runpy.run_path(adapters.__file__)

    assert action in str(raised.value)
    assert repr((owner.category, owner.platform)) in str(raised.value)
    assert repr((probe.category, probe.platform)) in str(raised.value)


@pytest.mark.parametrize("first", ["adapting", "categories.bgp", "adapters", "bindings", "engine", "packs"])
def test_cold_imports_preserve_the_helper_boundary_and_public_names(first):
    collection_root = Path(__file__).resolve().parents[2] / ".collections"
    code = f"""
import importlib
import sys
sys.path.insert(0, {str(collection_root)!r})
prefix = 'ansible_collections.converg.verify.plugins.plugin_utils.'
importlib.import_module(prefix + {first!r})
if {first!r} == 'adapting':
    assert prefix + 'categories' not in sys.modules
    assert prefix + 'adapters' not in sys.modules
if {first!r} in ('adapting', 'categories.bgp', 'engine', 'packs'):
    assert prefix + 'bindings' not in sys.modules
shared = importlib.import_module(prefix + 'adapting')
dispatch = importlib.import_module(prefix + 'adapters')
registry = importlib.import_module(prefix + 'bindings')
categories = importlib.import_module(prefix + 'categories')
assert dispatch.AdapterFieldError is shared.AdapterFieldError
assert not hasattr(shared, 'SUPPORTED_STATES') and not hasattr(dispatch, 'SUPPORTED_STATES')
assert dispatch.supported_states() == frozenset(
    state for adapter in map(dispatch.for_action, dispatch.supported_actions()) for state in adapter.states)
for binding in registry.declared():
    for action, adapter in binding.adapters.items():
        assert dispatch.for_action(action) is adapter
        assert adapter.category is categories.get(binding.category)
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("source", ["engine.py", "contract.py", "packs", "categories", "records.py"])
def test_lower_layers_never_import_bindings(source):
    root = Path(adapters.__file__).parent
    target = root / source
    paths = sorted(target.rglob("*.py")) if target.is_dir() else [target]
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [alias.name for alias in node.names]
                if isinstance(node, ast.ImportFrom):
                    names.append(node.module or "")
                assert all("bindings" not in name.split(".") for name in names), path
