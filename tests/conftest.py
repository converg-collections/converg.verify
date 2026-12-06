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

# Files that take 20 seconds or more in a full run, slowest first, from the summed
# test times of a full run with four workers. Under --dist loadfile each file runs
# on one worker, and a file handed out late keeps one worker busy after the others
# stop. Handing these out first lets the workers finish together.
SLOW_FILES = (
    "tests/integration/test_persistent_replay_integration.py",
    "tests/integration/test_evidence_integrity_integration.py",
    "tests/integration/test_molecule_example.py",
    "tests/integration/test_cluster_replay_integration.py",
    "tests/integration/test_vrf_role.py",
    "tests/integration/test_templated_arguments_integration.py",
    "tests/integration/test_persistent_replay_fleet_integration.py",
    "tests/integration/test_persistent_replay_worker_integration.py",
    "tests/integration/test_evidence_witness_integration.py",
    "tests/unit/test_guard_runner.py",
    "tests/unit/test_vendor_fingerprint.py",
    "tests/integration/test_templated_loop_items_integration.py",
    "tests/integration/test_baseline_replay.py",
    "tests/unit/test_guard_parallel.py",
    "tests/integration/test_capture_integration.py",
    "tests/unit/test_select_gates.py",
    "tests/integration/test_templated_wrong_peer_integration.py",
    "tests/unit/test_guard_warm.py",
)


def _distributes_by_file(config):
    workerinput = getattr(config, "workerinput", None)
    if workerinput is not None:
        # An xdist worker always sees dist "no"; the controller tells it the mode.
        return workerinput.get("slow_files_first", False)
    return getattr(config.option, "dist", "no") == "loadfile"


def slow_files_first(nodeids):
    """Order test ids so the files in SLOW_FILES come first, in that order.

    The other files follow in the order xdist itself would use: most tests first,
    then collection order. Tests inside a file keep their order. Returns the
    positions of the ids in the new order.
    """
    files = [nodeid.split("::", 1)[0] for nodeid in nodeids]
    counts, first = {}, {}
    for index, name in enumerate(files):
        counts[name] = counts.get(name, 0) + 1
        first.setdefault(name, index)
    rank = {name: position for position, name in enumerate(SLOW_FILES)}

    def key(index):
        name = files[index]
        return (rank.get(name, len(SLOW_FILES)), -counts[name], first[name], index)

    return sorted(range(len(nodeids)), key=key)


def pytest_configure(config):
    if _distributes_by_file(config):
        # xdist would sort files by test count; keep the order set below instead.
        config.option.loadscopereorder = False


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node):
    node.workerinput["slow_files_first"] = _distributes_by_file(node.config)


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    if _distributes_by_file(config):
        order = slow_files_first([item.nodeid for item in items])
        items[:] = [items[index] for index in order]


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
