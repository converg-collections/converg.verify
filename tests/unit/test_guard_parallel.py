# SPDX-License-Identifier: GPL-3.0-or-later
"""Guard workers use working-tree copies and stop their own processes on interruption."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
from pathlib import Path

import pytest
from test_guard_runner import RUNNER, _alive, _baseline_report, _load_runner

REPO = Path(__file__).resolve().parents[2]


def _git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True)


def _write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "commit.gpgsign", "false")
    _write(root, ".gitignore", ".venv*/\n.collections/\nignored/\n__pycache__/\n.pytest_cache/\n")
    _write(root, "tests/guard_proofs/baseline_plugin.py", RUNNER.with_name("baseline_plugin.py").read_text())
    _write(root, "source.txt", "original\n")
    _write(root, "extra.txt", "extra\n")
    _write(root, "deleted.txt", "deleted in the working tree\n")
    _write(root, "plugins/plugin_utils/worker_probe.py", "VALUE = 1\n")
    _write(root, "tests/conftest.py", (REPO / "tests/conftest.py").read_text())
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "fixture")
    (root / "deleted.txt").unlink()
    _write(root, "plugins/plugin_utils/worker_probe.py", "VALUE = 2\n")
    _write(root, "staged.txt", "staged working bytes\n")
    _git(root, "add", "staged.txt")
    _write(root, "untracked space\nfile.txt", "untracked bytes\n")
    _write(root, "ignored/secret.txt", "ignored bytes\n")
    (root / ".venv-dev").symlink_to((REPO / ".venv-dev").resolve(), target_is_directory=True)
    collections = root / ".collections/ansible_collections"
    collections.mkdir(parents=True)
    (collections / "kubernetes").symlink_to((REPO / ".collections/ansible_collections/kubernetes").resolve(), target_is_directory=True)
    return root


def test_worker_copy_uses_working_bytes_and_its_own_imports(source, tmp_path):
    runner = _load_runner()
    probe = _write(source, "tests/test_probe.py", """from pathlib import Path
from ansible_collections.converg.verify.plugins.plugin_utils import worker_probe


def test_local_import():
    assert worker_probe.VALUE == 2
    assert Path(worker_probe.__file__).resolve() == Path.cwd() / 'plugins/plugin_utils/worker_probe.py'
""")
    probe.chmod(0o755)
    copy = tmp_path / "copy"
    copy.mkdir()
    runner._copy_tree(source, copy)
    assert not (copy / ".git").exists()
    assert not (copy / "ignored").exists()
    assert not (copy / "deleted.txt").exists()
    assert (copy / "staged.txt").read_text() == "staged working bytes\n"
    assert (copy / "untracked space\nfile.txt").read_text() == "untracked bytes\n"
    assert (copy / "plugins/plugin_utils/worker_probe.py").read_text() == "VALUE = 2\n"
    assert (copy / "tests/test_probe.py").stat().st_mode == probe.stat().st_mode
    assert (copy / ".venv-dev").resolve() == (source / ".venv-dev").resolve()
    assert (copy / ".collections/ansible_collections/converg/verify").resolve() == copy
    assert ((copy / ".collections/ansible_collections/kubernetes").resolve()
            == (source / ".collections/ansible_collections/kubernetes").resolve())
    assert (copy / "source.txt").stat().st_ino != (source / "source.txt").stat().st_ino
    (copy / "source.txt").write_text("changed in the copy\n")
    assert (source / "source.txt").read_text() == "original\n"
    result = subprocess.run([".venv-dev/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_probe.py"],
                            cwd=copy, check=False, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr


def test_parallel_guards_use_distinct_copies_and_keep_spec_order(source, tmp_path, monkeypatch, capsys):
    runner = _load_runner()
    monkeypatch.chdir(source)
    _write(source, "source.txt.guard-proof-restore", "old interrupted bytes\n")
    first = _write(source, "first.json", json.dumps([
        ["slow", "source.txt", "original", "slow", "slow_test"],
        ["fast", "source.txt", "original", "fast", "fast_test"],
    ]))
    invalid = _write(source, "invalid.json", "{}")
    last = _write(source, "last.json", json.dumps([
        ["multi", ["source.txt", "extra.txt"], ["original", "extra"], ["multi", "both"], "multi_test"],
        ["missing", "source.txt", "absent", "changed", "unused_test"],
    ]))
    barrier = threading.Barrier(2)
    fast_done = threading.Event()
    finished = []
    roots = {}
    baseline_nodes = []

    def run(command, *, cwd, cancelled, timeout):
        assert cwd != source
        assert (source / "source.txt").read_text() == "original\n"
        assert (source / "extra.txt").read_text() == "extra\n"
        assert (source / "source.txt.guard-proof-restore").read_text() == "old interrupted bytes\n"
        assert timeout == runner.TIMEOUT * 2
        assert not cancelled.is_set()
        identity = threading.get_ident()
        assert roots.setdefault(identity, cwd) == cwd
        if (cwd / "source.txt").read_text() == "original\n":
            assert not finished
            baseline_nodes.append(command[-1])
            _baseline_report(command)
            return 0, "passed", ""
        assert sorted(baseline_nodes) == ["fast_test", "multi_test", "slow_test", "unused_test"]
        name = command[-1].removesuffix("_test")
        assert (cwd / "source.txt").read_text() == name + "\n"
        if name in {"slow", "fast"}:
            barrier.wait(timeout=20)
            if name == "slow":
                assert fast_done.wait(20)
            else:
                finished.append(name)
                fast_done.set()
        else:
            assert (cwd / "extra.txt").read_text() == "both\n"
        if name != "fast":
            finished.append(name)
        return (0, "passed", "") if name == "multi" else (1, "FAILED probe", "")

    monkeypatch.setattr(runner, "_run_test", run)
    assert runner.main([str(first), str(invalid), str(last), "--workers", "2"]) == 1
    output = capsys.readouterr().out
    assert output.splitlines()[:-1] == [
        "slow CAUGHT", "fast CAUGHT", f"{invalid}: not a mutation specification, skipped",
        "multi NOT CAUGHT", "missing ANCHOR MISSING",
    ]
    assert finished.index("fast") < finished.index("slow")
    assert len(set(roots.values())) == 2
    assert all(not root.exists() for root in roots.values())
    evidence = Path(output.rsplit("Evidence: ", 1)[1].strip())
    outcomes = json.loads((evidence / "results.json").read_text())
    assert json.loads((evidence / "baseline.json").read_text())["failing_nodes"] == []
    assert [{key: value for key, value in item.items() if key != "seconds"} for item in outcomes] == [
        {"guard": "slow", "caught": True, "exit": 1},
        {"guard": "fast", "caught": True, "exit": 1},
        {"guard": "multi", "caught": False, "exit": 0},
        {"guard": "missing", "caught": False, "exit": None, "note": "anchor missing or ambiguous"},
    ]
    assert (source / "source.txt").read_text() == "original\n"
    assert (source / "source.txt.guard-proof-restore").read_text() == "old interrupted bytes\n"


@pytest.mark.parametrize("kind", ["absolute", "parent", "symlink"])
def test_worker_rejects_targets_outside_its_copy(tmp_path, kind):
    runner = _load_runner()
    main = _write(tmp_path, "main.txt", "original\n")
    copy = tmp_path / "copy"
    copy.mkdir()
    filename = str(main) if kind == "absolute" else "../main.txt"
    if kind == "symlink":
        (copy / "link.txt").symlink_to(main)
        filename = "link.txt"
    with pytest.raises(ValueError, match="outside the worker copy"):
        runner._guard(["escape", filename, "original", "changed", "unused_test"], tmp_path, root=copy)
    assert main.read_text() == "original\n"
    assert not list(tmp_path.rglob("*.guard-proof-restore"))


@pytest.mark.parametrize("mode", [[], ["--cold"]], ids=["warm", "cold"])
@pytest.mark.parametrize("phase", ["baseline", "mutation"])
def test_ctrl_c_stops_worker_tests_and_removes_copies(source, tmp_path, phase, mode):
    markers = tmp_path / "started"
    markers.mkdir()
    _write(source, "tests/test_sleeps.py", f"""import json
import os
from pathlib import Path
import subprocess
import sys
import time


def sleep():
    if {phase!r} == 'mutation' and Path('source.txt').read_text() == 'original\\n':
        return
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])
    root = Path.cwd()
    marker = Path({str(markers)!r}) / (root.name + '.json')
    pending = marker.with_suffix('.tmp')
    pending.write_text(json.dumps([os.getpid(), child.pid, str(root)]))
    pending.replace(marker)
    time.sleep(600)


def test_sleeps_0():
    sleep()


def test_sleeps_1():
    sleep()
""")
    text = (source / "tests/test_sleeps.py").read_text()
    _write(source, "tests/test_sleeps_other.py", text)
    spec = _write(source, "spec.json", json.dumps([
        [f"sleeper-{number}", "source.txt", "original", "mutated", f"tests/test_sleeps{'_other' if number else ''}.py::test_sleeps_{number}"]
        for number in range(2)
    ]))
    process = subprocess.Popen([str(source / ".venv-dev/bin/python"), str(RUNNER), *mode, "--workers", "2", str(spec)],
                               cwd=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    records = []
    try:
        deadline = time.monotonic() + 90
        while len(list(markers.glob("*.json"))) < 2 and time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.05)
        records = [json.loads(path.read_text()) for path in markers.glob("*.json")]
        assert len(records) == 2, "both worker tests must start before the interrupt"
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=30)
        assert process.returncode != 0, stdout + stderr
        deadline = time.monotonic() + 5
        while any(_alive(pid) for parent, child, _ in records for pid in (parent, child)) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert all(not _alive(pid) for parent, child, _ in records for pid in (parent, child))
        assert all(not Path(root).exists() for _, _, root in records)
        assert (source / "source.txt").read_text() == "original\n"
        assert not list(source.glob("*.guard-proof-restore"))
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=10)
        for path in markers.glob("*.json"):
            parent, child, _ = json.loads(path.read_text())
            for pid in (parent, child):
                if _alive(pid):
                    os.kill(pid, signal.SIGKILL)


def test_serial_recovers_before_mutating(source, monkeypatch, capsys):
    runner = _load_runner()
    monkeypatch.chdir(source)
    _write(source, "source.txt", "left mutated\n")
    _write(source, "source.txt.guard-proof-restore", "original\n")
    spec = _write(source, "spec.json", json.dumps([["recovered", "source.txt", "original", "mutated", "probe"]]))
    calls = []

    def run(command, **kwargs):
        _baseline_report(command)
        calls.append(Path("source.txt").read_text())
        if len(calls) == 1:
            assert calls[-1] == "original\n"
            assert not Path("source.txt.guard-proof-restore").exists()
            return 0, "passed", ""
        assert calls[-1] == "mutated\n"
        return 1, "FAILED probe", ""

    monkeypatch.setattr(runner, "_run_test", run)
    assert runner.main([str(spec)]) == 0
    assert calls == ["original\n", "mutated\n"]
    assert "recovered source.txt from an interrupted run" in capsys.readouterr().out
    assert (source / "source.txt").read_text() == "original\n"
    assert not list(source.glob("*.guard-proof-restore"))


@pytest.mark.parametrize("workers", [1, 2])
def test_failing_baseline_skips_every_guard_for_the_node(source, monkeypatch, capsys, workers):
    runner = _load_runner()
    monkeypatch.chdir(source)
    _write(source, "tests/test_baseline.py", """from pathlib import Path


def test_bad():
    assert False, 'unrelated failure'


def test_good():
    assert Path('source.txt').read_text() == 'original\\n'
""")
    bad = "tests/test_baseline.py::test_bad"
    good = "tests/test_baseline.py::test_good"
    spec = _write(source, "spec.json", json.dumps([
        ["bad-first", "source.txt", "original", "changed", bad],
        ["good", "source.txt", "original", "changed", good],
        ["bad-again", "source.txt", "original", "changed", bad],
    ]))
    mutations = []
    baseline_nodes = []
    guard = runner._guard
    run_test = runner._run_test

    def mutate(entry, *args, **kwargs):
        mutations.append(entry[0])
        assert sorted(baseline_nodes) == sorted([bad, good])
        return guard(entry, *args, **kwargs)

    def run(command, **kwargs):
        if not mutations:
            root = kwargs.get("cwd") or source
            assert (root / "source.txt").read_text() == "original\n"
            assert not list(root.glob("*.guard-proof-restore"))
            baseline_nodes.extend(command[command.index("--guard-baseline-report") + 2:])
            assert command[:5] == ["setsid", "-w", ".venv-dev/bin/python", "-B", "-X"]
            assert command[5].startswith("pycache_prefix=")
            assert command[6:11] == ["-m", "pytest", "-o", "addopts=", "-q"]
        return run_test(command, **kwargs)

    monkeypatch.setattr(runner, "_guard", mutate)
    monkeypatch.setattr(runner, "_run_test", run)
    assert runner.main([str(spec), "--workers", str(workers)]) == 1
    output = capsys.readouterr().out
    assert output.splitlines()[:-1] == [
        "bad-first BASELINE FAILED NOT CAUGHT", "good CAUGHT", "bad-again BASELINE FAILED NOT CAUGHT",
    ]
    assert mutations == ["good"]
    assert sorted(baseline_nodes) == sorted([bad, good])
    evidence = Path(output.rsplit("Evidence: ", 1)[1].strip())
    results = json.loads((evidence / "results.json").read_text())
    for result in (results[0], results[2]):
        assert result == {"guard": result["guard"], "caught": False, "exit": None, "note": "test fails without the mutation"}
        assert not (evidence / (result["guard"] + ".log")).exists()
    assert results[1]["caught"] is True
    baseline = json.loads((evidence / "baseline.json").read_text())
    assert baseline["failing_nodes"] == [bad]
    assert baseline["seconds"] >= 0
    log = (evidence / "baseline.log").read_text()
    assert "unrelated failure" in log
    assert bad in log and good in log
    assert (source / "source.txt").read_text() == "original\n"
    assert not list(source.glob("*.guard-proof-restore"))


def test_baseline_detects_a_file_missing_from_worker_copies(source, monkeypatch, capsys):
    runner = _load_runner()
    monkeypatch.chdir(source)
    _write(source, "ignored/required.txt", "needed by the test\n")
    _write(source, "tests/test_file.py", """from pathlib import Path


def test_file():
    assert Path('ignored/required.txt').read_text() == 'needed by the test\\n'
    assert Path('source.txt').read_text() == 'original\\n'
""")
    node = "tests/test_file.py::test_file"
    passing = subprocess.run([".venv-dev/bin/python", "-B", "-m", "pytest", "-o", "addopts=", "-q", node],
                             check=False, capture_output=True, text=True, timeout=60)
    assert passing.returncode == 0, passing.stdout + passing.stderr
    spec = _write(source, "spec.json", json.dumps([["missing-file", "source.txt", "original", "changed", node]]))
    mutations = []
    guard = runner._guard

    def mutate(entry, *args, **kwargs):
        mutations.append(entry[0])
        return guard(entry, *args, **kwargs)

    monkeypatch.setattr(runner, "_guard", mutate)
    assert runner.main([str(spec), "--workers", "2"]) == 1
    output = capsys.readouterr().out
    assert "missing-file BASELINE FAILED NOT CAUGHT" in output
    assert mutations == []
    evidence = Path(output.rsplit("Evidence: ", 1)[1].strip())
    assert json.loads((evidence / "baseline.json").read_text())["failing_nodes"] == [node]
    assert "FileNotFoundError" in (evidence / "baseline.log").read_text()
    assert (source / "source.txt").read_text() == "original\n"


@pytest.mark.parametrize("workers", [1, 2])
@pytest.mark.parametrize("code", [None, 2, 5])
def test_unsuccessful_baseline_never_mutates(source, monkeypatch, capsys, workers, code):
    runner = _load_runner()
    monkeypatch.chdir(source)
    spec = _write(source, "spec.json", json.dumps([["bad", "source.txt", "original", "changed", "probe"]]))
    calls = []

    def run(command, **kwargs):
        root = kwargs.get("cwd") or source
        assert (root / "source.txt").read_text() == "original\n"
        assert not list(root.glob("*.guard-proof-restore"))
        calls.append(command[-1])
        return code, "FAILED probe", "TIMEOUT" if code is None else ""

    monkeypatch.setattr(runner, "_run_test", run)
    assert runner.main([str(spec), "--workers", str(workers)]) == 1
    assert "bad BASELINE FAILED NOT CAUGHT" in capsys.readouterr().out
    assert calls == ["probe", "probe"]


@pytest.mark.parametrize("workers", ["0", "-1", "many"])
def test_workers_must_be_positive(workers):
    with pytest.raises(SystemExit) as error:
        _load_runner().main(["--workers", workers])
    assert error.value.code == 2
