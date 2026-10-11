#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Import every vendor plugin that converg runs through.

A vendor collection can declare a dependency floor that is too low. The
collection then installs cleanly and fails only when a play loads the
module. This check imports each vendor module that converg names, plus each
platform's action, cliconf and terminal plugins and the network_cli
connection. A broken pair then fails here instead of on a device.

The module list comes from converg's own platform and binding registries, so
a new binding is checked without editing this file.

Usage: check_vendor_imports.py [COLLECTIONS_PATH ...]
Without arguments it reads ANSIBLE_COLLECTIONS_PATH, then falls back to
~/.ansible/collections.
"""
from __future__ import annotations

import importlib
import os
import sys
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
OWN_TREE = REPO_ROOT / ".collections"
OWN_LINK = OWN_TREE / "ansible_collections" / "converg" / "verify"
SHARED_PLUGINS = ("ansible.netcommon.plugins.connection.network_cli",)


def _search_paths(arguments: list[str]) -> list[Path]:
    if arguments:
        return [Path(value) for value in arguments]
    configured = os.environ.get("ANSIBLE_COLLECTIONS_PATH", "")
    if configured:
        return [Path(value) for value in configured.split(os.pathsep) if value]
    return [Path.home() / ".ansible" / "collections"]


def _link_own_collection() -> None:
    OWN_LINK.parent.mkdir(parents=True, exist_ok=True)
    if OWN_LINK.is_symlink():
        if OWN_LINK.resolve() == REPO_ROOT:
            return
        OWN_LINK.unlink()
    elif OWN_LINK.exists():
        raise SystemExit(f"{OWN_LINK} exists and is not a symlink")
    OWN_LINK.symlink_to(REPO_ROOT, target_is_directory=True)


def _plugin_paths() -> list[str]:
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings, packs

    names = set(SHARED_PLUGINS)
    for platform in packs.REGISTRY.values():
        if platform.transport == "cliconf":
            namespace, collection, short = platform.platform.split(".")
            prefix = f"{namespace}.{collection}.plugins"
            for kind in ("action", "cliconf", "terminal"):
                names.add(f"{prefix}.{kind}.{short}")
        for action in (platform.read_module, *platform.read_only_actions):
            names.add(_module_path(action))
    for binding in bindings.REGISTRY.values():
        for adapter in binding.adapters.values():
            names.add(_module_path(adapter.action))
    return sorted(names)


def _module_path(action: str) -> str:
    namespace, collection, module = action.split(".")
    return f"{namespace}.{collection}.plugins.modules.{module}"


def main(arguments: list[str]) -> int:
    paths = _search_paths(arguments)
    _link_own_collection()
    for path in reversed([OWN_TREE, *paths]):
        sys.path.insert(0, str(path))

    failures = 0
    for name in _plugin_paths():
        try:
            importlib.import_module(f"ansible_collections.{name}")
        except Exception:  # noqa: BLE001 (every import error is a finding)
            failures += 1
            print(f"FAIL {name}")
            print(traceback.format_exc(limit=2), end="")
        else:
            print(f"ok   {name}")
    searched = ", ".join(str(path) for path in paths)
    if failures:
        print(f"{failures} vendor plugin(s) failed to import from {searched}")
        return 1
    print(f"all vendor plugins imported from {searched}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
