"""Make the repository importable as the collection it is.

Collection code must import through `ansible_collections.converg.verify...`
because that is the only path that resolves inside Ansible at runtime. Tests
therefore need the same path to resolve. A symlink tree under `.collections`
provides it without copying the source, and pytest is told not to walk back
into it.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
COLLECTION_ROOT = REPO_ROOT / ".collections" / "ansible_collections" / "converg"
COLLECTION_LINK = COLLECTION_ROOT / "verify"


def _ensure_collection_tree() -> None:
    COLLECTION_ROOT.mkdir(parents=True, exist_ok=True)
    if COLLECTION_LINK.is_symlink():
        if COLLECTION_LINK.resolve() == REPO_ROOT:
            return
        COLLECTION_LINK.unlink()
    elif COLLECTION_LINK.exists():
        raise RuntimeError(f"{COLLECTION_LINK} exists and is not a symlink")
    COLLECTION_LINK.symlink_to(REPO_ROOT, target_is_directory=True)


_ensure_collection_tree()

_SEARCH_PATH = str(REPO_ROOT / ".collections")
if _SEARCH_PATH not in sys.path:
    sys.path.insert(0, _SEARCH_PATH)
