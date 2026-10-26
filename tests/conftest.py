"""Make the repository importable as the collection it is.

Collection code must import through `ansible_collections.converg.verify...`
because that is the only path that resolves inside Ansible at runtime. Tests
therefore need the same path to resolve. A symlink tree under `.collections`
provides it without copying the source, and pytest is told not to walk back
into it.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
COLLECTION_ROOT = REPO_ROOT / ".collections" / "ansible_collections" / "converg"
COLLECTION_LINK = COLLECTION_ROOT / "verify"


def _ensure_collection_tree() -> None:
    COLLECTION_ROOT.mkdir(parents=True, exist_ok=True)
    if COLLECTION_LINK.is_symlink():
        if COLLECTION_LINK.resolve() == REPO_ROOT:
            return
        # Keep the link present while other workers may be importing through it.
        with tempfile.TemporaryDirectory(dir=COLLECTION_ROOT) as temporary:
            replacement = Path(temporary) / "verify"
            replacement.symlink_to(REPO_ROOT, target_is_directory=True)
            replacement.replace(COLLECTION_LINK)
        return
    elif COLLECTION_LINK.exists() and not COLLECTION_LINK.is_symlink():
        raise RuntimeError(f"{COLLECTION_LINK} exists and is not a symlink")
    try:
        COLLECTION_LINK.symlink_to(REPO_ROOT, target_is_directory=True)
    except FileExistsError:
        # Another test worker may have created the same link after our check.
        if not COLLECTION_LINK.is_symlink() or COLLECTION_LINK.resolve() != REPO_ROOT:
            raise


_ensure_collection_tree()

_SEARCH_PATH = str(REPO_ROOT / ".collections")
if _SEARCH_PATH not in sys.path:
    sys.path.insert(0, _SEARCH_PATH)


import pytest


@pytest.fixture
def synthetic_negative_witness(monkeypatch):
    """A test-only duration for the negative state, for preservation and replay guards."""
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp

    source = replace(ios_bgp.AGE, certified=ios_bgp.AGE.certified + (
        c.Certified(1, 0, 86400, c.FieldIn("state", {"Idle", "Idle (Admin)"}), "since_last_established"),))
    binding = bindings.get("bgp", ios_bgp.BINDING.platform)
    changed = replace(binding, witnesses=(source,))
    monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), changed)
    monkeypatch.setattr(ios_bgp, "BINDING", changed)
