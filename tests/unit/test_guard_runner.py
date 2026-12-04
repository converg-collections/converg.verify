"""The mutation proof runner reports a test that runs too long as not caught."""

import importlib.util
import json
import os
import signal
import sys
import time
from pathlib import Path

import pytest

RUNNER = Path(__file__).resolve().parents[1] / "guard_proofs" / "run.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("guard_proof_runner", RUNNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    status = Path(f"/proc/{pid}/status")
    return not (status.exists() and "State:\tZ" in status.read_text())


def _stop_leftover(pid_file):
    """Stop the sleeper's child if a broken runner left it running."""
    if pid_file.exists() and _alive(int(pid_file.read_text())):
        os.kill(int(pid_file.read_text()), signal.SIGKILL)


@pytest.mark.parametrize("mode", [[], ["--cold"]], ids=["warm", "cold"])
def test_a_test_past_the_limit_is_a_timeout_and_the_sweep_continues(tmp_path, monkeypatch, capsys, request, mode):
    runner = _load_runner()
    request.addfinalizer(lambda: _stop_leftover(tmp_path / "sleeper.pid"))
    # Far above a trivial pytest run on a loaded host, far below the sleeper.
    monkeypatch.setattr(runner, "TIMEOUT", 30)
    monkeypatch.chdir(tmp_path)
    python = tmp_path / ".venv-dev" / "bin" / "python"
    python.parent.mkdir(parents=True)
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    python.chmod(0o755)
    plugin = tmp_path / "tests/guard_proofs/baseline_plugin.py"
    plugin.parent.mkdir(parents=True)
    plugin.write_text(RUNNER.with_name("baseline_plugin.py").read_text())
    (tmp_path / "source.txt").write_text("value = 1\n")
    (tmp_path / "test_sleeps.py").write_text(
        "import pathlib, subprocess, sys\n\n\n"
        "def test_sleeps():\n"
        "    if pathlib.Path('source.txt').read_text() == 'value = 1\\n':\n"
        "        return\n"
        "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])\n"
        "    pathlib.Path('sleeper.pid').write_text(str(child.pid))\n"
        "    child.wait()\n"
    )
    (tmp_path / "test_reads.py").write_text(
        "import pathlib\n\n\n"
        "def test_reads():\n"
        "    assert pathlib.Path('source.txt').read_text() == 'value = 1\\n'\n"
    )
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps([
        ["sleeper", "source.txt", "value = 1", "value = 2", "test_sleeps.py::test_sleeps"],
        ["reader", "source.txt", "value = 1", "value = 2", "test_reads.py::test_reads"],
    ]))

    started = time.monotonic()
    code = runner.main([*mode, str(spec)])
    elapsed = time.monotonic() - started
    out = capsys.readouterr().out

    assert code == 1, out
    assert "sleeper TIMEOUT NOT CAUGHT" in out, out
    assert "reader CAUGHT" in out, out
    assert "1/2 caught." in out, out
    assert elapsed < 120, f"the sweep waited for the sleeping test: {elapsed:.0f} s"
    evidence = Path(out.rsplit("Evidence: ", 1)[1].strip())
    results = {entry["guard"]: entry for entry in json.loads((evidence / "results.json").read_text())}
    assert results["sleeper"]["caught"] is False
    assert results["sleeper"]["exit"] is None
    assert "TIMEOUT" in results["sleeper"]["note"]
    assert results["reader"]["caught"] is True
    pid = int((tmp_path / "sleeper.pid").read_text())
    deadline = time.monotonic() + 5
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not _alive(pid), "a process the timed out test started kept running after the runner moved on"
    assert (tmp_path / "source.txt").read_text() == "value = 1\n"
    assert not list(tmp_path.glob("*.guard-proof-restore"))


def _baseline_report(command):
    """Supply plugin evidence for mocked pytest processes."""
    if "--guard-baseline-report" not in command:
        return
    index = command.index("--guard-baseline-report")
    Path(command[index + 1]).write_text("".join(
        json.dumps({"nodeid": node, "outcomes": dict.fromkeys(("setup", "call", "teardown"), "passed")}) + "\n"
        for node in command[index + 2:]))
