# SPDX-License-Identifier: GPL-3.0-or-later
"""Full runs hand the slowest test files to workers first."""
from __future__ import annotations

import re
import runpy
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIXTURE = REPO / "tests/conftest.py"


def _load_fixture(tmp_path, monkeypatch):
    source = tmp_path / "tests/conftest.py"
    source.parent.mkdir(parents=True)
    source.write_text(FIXTURE.read_text())
    # Loading the fixture adds its temporary collection tree to the import path.
    monkeypatch.setattr(sys, "path", list(sys.path))
    return runpy.run_path(str(source))


def test_listed_slow_files_come_first_and_tests_keep_their_order(tmp_path, monkeypatch):
    fixture = _load_fixture(tmp_path, monkeypatch)
    first, second = fixture["SLOW_FILES"][:2]
    nodeids = [
        "tests/unit/test_few.py::test_a", "tests/unit/test_few.py::test_b",
        f"{second}::test_c[x]", f"{second}::test_c[y]",
        "tests/unit/test_many.py::test_d[1::2]", "tests/unit/test_many.py::test_e",
        "tests/unit/test_many.py::test_f",
        f"{first}::test_g",
        "tests/unit/test_also_few.py::test_h", "tests/unit/test_also_few.py::test_i",
    ]
    order = [nodeids[index] for index in fixture["slow_files_first"](nodeids)]
    assert order == [
        f"{first}::test_g",
        f"{second}::test_c[x]", f"{second}::test_c[y]",
        # The rest as xdist orders them: most tests first, ties in collection order.
        "tests/unit/test_many.py::test_d[1::2]", "tests/unit/test_many.py::test_e",
        "tests/unit/test_many.py::test_f",
        "tests/unit/test_few.py::test_a", "tests/unit/test_few.py::test_b",
        "tests/unit/test_also_few.py::test_h", "tests/unit/test_also_few.py::test_i",
    ]


def test_every_listed_slow_file_exists_once(tmp_path, monkeypatch):
    listed = _load_fixture(tmp_path, monkeypatch)["SLOW_FILES"]
    assert len(set(listed)) == len(listed)
    assert [name for name in listed if not (REPO / name).is_file()] == []


def _tree(root, files):
    (root / "pytest.ini").write_text("[pytest]\n")
    (root / "tests").mkdir()
    (root / "tests/conftest.py").write_text(FIXTURE.read_text())
    for name, count in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"def test_{number}():\n    pass\n\n\n" for number in range(count)))


def _started(root, *options):
    process = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-v", *options, "tests"],
        cwd=root, capture_output=True, text=True, timeout=120, check=False,
    )
    assert process.returncode == 0, process.stdout + process.stderr
    files = []
    for line in process.stdout.splitlines():
        # xdist prints "PASSED <id>"; a run without it prints "<id> PASSED".
        found = re.search(r"PASSED (tests/\S+?)::|^(tests/\S+?)::\S+ PASSED", line)
        name = found and (found.group(1) or found.group(2))
        if name and name not in files:
            files.append(name)
    return files


def test_one_loadfile_worker_runs_the_listed_file_before_larger_files(tmp_path, monkeypatch):
    listed = _load_fixture(tmp_path / "fixture", monkeypatch)["SLOW_FILES"]
    slow = next(name for name in listed if name.startswith("tests/unit/"))
    many, few = "tests/unit/test_0_many.py", "tests/unit/test_1_few.py"
    root = tmp_path / "tree"
    root.mkdir()
    _tree(root, {many: 5, few: 2, slow: 1})
    # One worker runs files in the order xdist hands them out. By test count alone,
    # xdist would hand out the listed file last.
    assert _started(root, "-n", "1", "--dist", "loadfile") == [slow, many, few]
    # Without file distribution the collection order is left alone.
    assert _started(root, "-p", "no:xdist") == [many, few, slow]
