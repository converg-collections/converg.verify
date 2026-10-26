# SPDX-License-Identifier: GPL-3.0-or-later
"""Concurrent test workers can initialize the collection import tree."""
from __future__ import annotations

import runpy
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

FIXTURE = Path(__file__).resolve().parents[1] / "conftest.py"


def _load_fixture(tmp_path, monkeypatch):
    source = tmp_path / "tests/conftest.py"
    source.parent.mkdir()
    source.write_text(FIXTURE.read_text())
    # Loading the fixture adds its temporary collection tree to the import path.
    monkeypatch.setattr(sys, "path", list(sys.path))
    fixture = runpy.run_path(str(source))
    fixture["COLLECTION_LINK"].unlink()
    return fixture


def test_workers_can_create_the_collection_link_together(tmp_path, monkeypatch):
    for initial in ("missing", "stale"):
        root = tmp_path / initial
        root.mkdir()
        fixture = _load_fixture(root, monkeypatch)
        link = fixture["COLLECTION_LINK"]
        if initial == "stale":
            link.symlink_to(tmp_path / "foreign", target_is_directory=True)
        barrier = threading.Barrier(2)
        symlink_to = Path.symlink_to

        def create(path, target, *, root=root, initial=initial, link=link, barrier=barrier, symlink_to=symlink_to, **kwargs):
            if target == root:
                if initial == "stale":
                    assert link.is_symlink(), "replacing a stale link must not leave an import gap"
                barrier.wait(timeout=20)
            return symlink_to(path, target, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(Path, "symlink_to", create)
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(fixture["_ensure_collection_tree"]) for _ in range(2)]
                for future in futures:
                    future.result()
        assert link.is_symlink()
        assert link.resolve() == root

    root = tmp_path / "between_checks"
    root.mkdir()
    fixture = _load_fixture(root, monkeypatch)
    link = fixture["COLLECTION_LINK"]
    is_symlink = Path.is_symlink
    created = False

    def check(path):
        nonlocal created
        result = is_symlink(path)
        if path == link and not result and not created:
            created = True
            path.symlink_to(root, target_is_directory=True)
        return result

    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_symlink", check)
        fixture["_ensure_collection_tree"]()
    assert created
    assert link.is_symlink()
    assert link.resolve() == root


@pytest.mark.parametrize("collision", ["file", "foreign_link"])
def test_worker_does_not_accept_an_unrelated_creation(tmp_path, monkeypatch, collision):
    fixture = _load_fixture(tmp_path, monkeypatch)
    link = fixture["COLLECTION_LINK"]
    symlink_to = Path.symlink_to

    def create(path, target, **kwargs):
        if path == link:
            if collision == "file":
                path.write_text("unrelated file\n")
            else:
                symlink_to(path, tmp_path / "foreign", target_is_directory=True)
        return symlink_to(path, target, **kwargs)

    monkeypatch.setattr(Path, "symlink_to", create)
    with pytest.raises(FileExistsError):
        fixture["_ensure_collection_tree"]()
