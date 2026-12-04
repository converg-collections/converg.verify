# SPDX-License-Identifier: GPL-3.0-or-later
"""Warm parents fork every guard run, load the tree's current bytes, and refuse when tainted."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from test_guard_parallel import _write, source  # noqa: F401
from test_guard_runner import RUNNER, _load_runner

PROBE = "ansible_collections.converg.verify.plugins.plugin_utils.worker_probe"


def _probe_test(root, record):
    # Each run names the process that started it, so the test can tell a fork from a cold start.
    _write(root, "tests/test_probe.py", f"""import os
from pathlib import Path

from ansible_collections.converg.verify.plugins.plugin_utils import worker_probe


def test_value():
    parent = Path(f'/proc/{{os.getppid()}}/cmdline').read_bytes().split(b'\\0')
    with open({str(record)!r}, 'a') as stream:
        stream.write(repr(worker_probe.VALUE) + ' ' + ('warm' if b'--warm-parent' in parent else 'cold') + '\\n')
    assert worker_probe.VALUE == 2
""")
    return "tests/test_probe.py::test_value"


@pytest.mark.parametrize("workers", [1, 2])
def test_every_warm_child_loads_the_mutated_converg_module(source, tmp_path, monkeypatch, capsys, workers):  # noqa: F811
    runner = _load_runner()
    monkeypatch.chdir(source)
    record = tmp_path / "values.txt"
    node = _probe_test(source, record)
    # Same length as the original, written within seconds of the unmutated run: only a fresh
    # load of the source, never cached bytecode or a module the parent kept, sees each value.
    spec = _write(source, "spec.json", json.dumps([
        ["three", "plugins/plugin_utils/worker_probe.py", "VALUE = 2", "VALUE = 3", node],
        ["seven", "plugins/plugin_utils/worker_probe.py", "VALUE = 2", "VALUE = 7", node],
    ]))
    assert runner.main([str(spec), "--workers", str(workers)]) == 0
    output = capsys.readouterr().out
    assert output.splitlines()[:-1] == ["three CAUGHT", "seven CAUGHT"]
    assert sorted(record.read_text().splitlines()) == ["2 warm", "3 warm", "7 warm"]
    assert (source / "plugins/plugin_utils/worker_probe.py").read_text() == "VALUE = 2\n"


def test_a_runner_inside_the_tree_it_mutates_runs_warm(source, tmp_path):  # noqa: F811
    # The runner's own module is under the tree here; it is not project code.
    shutil.copyfile(RUNNER, source / "tests/guard_proofs/run.py")
    record = tmp_path / "values.txt"
    node = _probe_test(source, record)
    spec = _write(source, "spec.json", json.dumps([
        ["three", "plugins/plugin_utils/worker_probe.py", "VALUE = 2", "VALUE = 3", node],
    ]))
    result = subprocess.run([".venv-dev/bin/python", "tests/guard_proofs/run.py", str(spec)], cwd=source,
                            capture_output=True, text=True, timeout=240, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines()[0] == "three CAUGHT"
    assert sorted(record.read_text().splitlines()) == ["2 warm", "3 warm"]


@pytest.mark.parametrize("module", [PROBE, "tests.guard_proofs.baseline_plugin"])
def test_a_warm_parent_that_imported_project_code_runs_nothing(source, tmp_path, monkeypatch, capsys, module):  # noqa: F811
    runner = _load_runner()
    monkeypatch.chdir(source)
    link = source / ".collections/ansible_collections/converg/verify"
    link.parent.mkdir(parents=True)
    link.symlink_to(source, target_is_directory=True)
    monkeypatch.setenv("PYTHONPATH", str(source / ".collections"))
    monkeypatch.setattr(runner, "WARM_IMPORTS", (*runner.WARM_IMPORTS, module))
    record = tmp_path / "values.txt"
    node = _probe_test(source, record)
    spec = _write(source, "spec.json", json.dumps([
        ["three", "plugins/plugin_utils/worker_probe.py", "VALUE = 2", "VALUE = 3", node],
    ]))
    assert runner.main([str(spec)]) == 1
    output = capsys.readouterr().out
    assert output.splitlines()[:-1] == ["three BASELINE FAILED NOT CAUGHT"]
    evidence = Path(output.rsplit("Evidence: ", 1)[1].strip())
    assert f"NOT RUN: warm parent imported {module.split('.')[0]}" in (evidence / "baseline.log").read_text()
    assert not record.exists()
    assert (source / "plugins/plugin_utils/worker_probe.py").read_text() == "VALUE = 2\n"


def test_a_refused_guard_run_is_not_caught_and_restores_the_source(source, monkeypatch):  # noqa: F811
    runner = _load_runner()
    monkeypatch.chdir(source)

    def refuse(command, **kwargs):
        assert (source / "source.txt").read_text() == "changed\n"
        raise runner.WarmParentError("warm parent imported test_example")

    monkeypatch.setattr(runner, "_run_test", refuse)
    result, line = runner._guard(["refused", "source.txt", "original", "changed", "probe"], source)
    assert result == {"guard": "refused", "caught": False, "exit": None, "note": "warm parent imported test_example"}
    assert line == "refused NOT CAUGHT (warm parent imported test_example)"
    assert (source / "source.txt").read_text() == "original\n"
    assert not list(source.glob("*.guard-proof-restore"))


def test_only_the_guard_command_shape_runs_warm():
    runner = _load_runner()
    cache, arguments = runner._pytest_arguments(runner._test_command("a.py::t", Path("/cache")))
    assert (cache, arguments) == ("/cache", ["-o", "addopts=", "-q", "a.py::t"])
    with pytest.raises(ValueError, match="not a guard test command"):
        runner._pytest_arguments(["python", "-m", "pytest", "a.py::t"])
