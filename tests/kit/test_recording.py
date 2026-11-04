"""Synthetic fixture containers and output checks for the integration recorder."""

import json
import os
import subprocess
import sys
from collections import namedtuple
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import kit_snapshot as snapshot
from tests.kit import recording


@dataclass
class Run:
    root: Path


class HelperRun:
    def __init__(self, root):
        self.root = root


class SlotRun:
    __slots__ = "root"  # noqa: PLC0205 (exercise the valid single-name slot form)

    def __init__(self, root):
        self.root = root


class InheritedRun(SlotRun):
    __slots__ = ("unused",)


NamedRun = namedtuple("NamedRun", "root")


@pytest.fixture
def dynamic_run(tmp_path_factory):
    return tmp_path_factory.mktemp("dynamic-run")


def test_dynamic_fixture_discovery(request):
    root = request.getfixturevalue("dynamic_run")
    assert "dynamic_run" not in request.node.funcargs
    assert recording.fixture_roots(request.node) == [root]


@pytest.fixture(
    params=[tuple, list, set, frozenset, dict, Run, NamedRun, HelperRun, SlotRun, InheritedRun]
)
def contained_run(request, tmp_path_factory):
    root = tmp_path_factory.mktemp("contained-run")
    if request.param in (tuple, list, set, frozenset):
        return request.param([root])
    if request.param is dict:
        return {"root": root}
    return request.param(root)


def test_fixture_containers_are_discovered(contained_run, request):
    roots = recording.fixture_roots(request.node)
    assert len(roots) == 1
    assert roots[0].name.startswith("contained-run")
    assert roots[0].parent == request.config._tmp_path_factory.getbasetemp()


@pytest.mark.parametrize("scope", ["module", "session"])
def test_scoped_fixture_used_by_a_second_test(tmp_path, scope):
    source = tmp_path / "test_shared.py"
    source.write_text(
        """
import pytest
from tests.kit.recording import fixture_roots

created = 0

@pytest.fixture(scope="module")
def shared_run(tmp_path_factory):
    global created
    created += 1
    return tmp_path_factory.mktemp("shared-run")

def test_first(shared_run, request):
    assert fixture_roots(request.node) == [shared_run]
    (shared_run / "used").touch()

def test_second(request):
    root = request.getfixturevalue("shared_run")
    assert created == 1 and (root / "used").exists()
    assert "shared_run" not in request.node.funcargs
    assert fixture_roots(request.node) == [root]
""".replace('scope="module"', f'scope="{scope}"')
    )
    environment = dict(os.environ, PYTHONPATH=str(snapshot.ROOT))
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(source)],
        cwd=tmp_path,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "2 passed" in result.stdout


def test_import_loader_reads_do_not_change_fixture_dependencies(tmp_path):
    integration = tmp_path / "tests/integration"
    integration.mkdir(parents=True)
    (integration / "capture.txt").write_text("captured")
    (integration / "test_shared.py").write_text(
        "from pathlib import Path\n"
        "CAPTURE = Path(__file__).with_name('capture.txt').read_bytes()\n"
        "def read_fixture():\n"
        "    return Path(__file__).with_name('capture.txt').read_text()\n"
    )
    source = integration / "test_consumer.py"
    source.write_text(
        "from pathlib import Path\n"
        "import test_shared\n"
        "def test_fixture_read():\n"
        "    assert test_shared.CAPTURE == b'captured'\n"
        "    assert test_shared.read_fixture() == 'captured'\n"
        "def test_explicit_source_read():\n"
        "    assert 'def read_fixture' in Path(test_shared.__file__).read_text()\n"
    )
    (tmp_path / "conftest.py").write_text(
        """import json
import os
import sys
from pathlib import Path
import pytest
from tests.kit import recording

root = Path(__file__).parent
sys.path.insert(0, str(root / 'tests/integration'))
pytest.register_assert_rewrite('test_shared')
cases = {}

def pytest_configure(config):
    recording.ROOT = root
    recording.READS = {}
    recording.ACTIVE = None
    Path.read_text = recording.tracked_read
    Path.read_bytes = recording.tracked_read_bytes

@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    recording.ACTIVE = {'fixtures': set()}
    yield
    fixtures = recording.ACTIVE['fixtures']
    fixtures.update(recording.READS.get(str(item.path), set()))
    cases[item.name] = sorted(fixtures)
    recording.ACTIVE = None

def pytest_sessionfinish(session):
    Path(os.environ['READ_REPORT']).write_text(json.dumps(cases))
"""
    )
    environment = dict(os.environ, PYTHONPATH=str(snapshot.ROOT))
    environment.pop("PYTHONDONTWRITEBYTECODE", None)
    environment.pop("PYTHONPYCACHEPREFIX", None)
    reports = []
    for state in ("cold", "warm"):
        report = tmp_path / (state + ".json")
        environment["READ_REPORT"] = str(report)
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(source)],
            cwd=tmp_path, env=environment, text=True, capture_output=True, check=False, timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        reports.append(json.loads(report.read_text()))
        assert list((integration / "__pycache__").glob("test_shared.*.pyc"))
    expected = {
        "test_fixture_read": ["tests/integration/capture.txt"],
        "test_explicit_source_read": [
            "tests/integration/capture.txt", "tests/integration/test_shared.py",
        ],
    }
    assert reports == [expected, expected]


def test_fixture_walk_keeps_depth_cycles_and_temporary_boundary(tmp_path):
    base = tmp_path / "base"
    inside = base / "inside"
    inside.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (base / "escape").symlink_to(outside, target_is_directory=True)
    nested = inside
    for _ in range(6):
        nested = [nested]
    cycle = {"outside": outside, "symlink": base / "escape", "deep": nested}
    cycle["worker_base"] = base
    base_link = tmp_path / "base_link"
    base_link.symlink_to(base, target_is_directory=True)
    cycle["worker_base_link"] = base_link
    cycle["cycle"] = cycle
    item = synthetic_item(base, {"cycle": cycle})
    assert recording.fixture_roots(item) == []
    cycle["root"] = inside
    assert recording.fixture_roots(item) == [inside]


def synthetic_item(base, values):
    return SimpleNamespace(
        path=snapshot.ROOT / "tests/integration/test_capture_integration.py",
        nodeid="test_capture_integration.py::test_synthetic",
        funcargs=values,
        _request=SimpleNamespace(
            _fixture_defs={
                name: SimpleNamespace(cached_result=(value, None, None))
                for name, value in values.items()
            }
        ),
        config=SimpleNamespace(_tmp_path_factory=SimpleNamespace(getbasetemp=lambda: base)),
    )


def test_output_inventory_keeps_dangling_symlinks(tmp_path):
    path = tmp_path / "converg-missing.json"
    path.symlink_to(tmp_path / "missing")
    before = recording.integration_outputs(tmp_path)
    assert set(before) == {path}
    assert recording.integration_outputs(tmp_path) == before


@pytest.mark.parametrize("phase", ["setup", "call", "teardown"])
def test_unreached_output_is_reported(tmp_path, monkeypatch, phase):
    base = tmp_path / "worker"
    base.mkdir()
    reached = base / "reached"
    reached.mkdir()
    source = tmp_path / "recorded"
    source.mkdir()
    (source / "registry.json").write_text("{}")
    item = synthetic_item(base, {"run": reached})
    item.config.getoption = lambda option: str(source) if option == "--kit-output" else False
    monkeypatch.setattr(recording, "ROOT", snapshot.ROOT)
    monkeypatch.setattr(recording, "start_profile", lambda: lambda: None)
    monkeypatch.setattr(recording, "ACTIVE", None)
    old = base / "old" / "tasks.jsonl"
    old.parent.mkdir()
    old.write_text("old")
    unchanged = base / "unchanged" / "plan.json"
    unchanged.parent.mkdir()
    unchanged.write_text("{}")
    protocol = recording.pytest_runtest_protocol(item, None)
    next(protocol)

    def output():
        old.write_text("changed output")
        for name in ("plan.json", "tasks.jsonl", "converg-synthetic.json", "ignored.json"):
            path = base / "unreached" / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("{}")
        (reached / "converg-owned.json").write_text("{}")

    if phase == "setup":
        output()
    call = recording.pytest_runtest_call(item)
    next(call)
    if phase == "call":
        output()
    with pytest.raises(StopIteration):
        next(call)
    if phase == "teardown":
        output()
    with pytest.raises(StopIteration):
        next(protocol)
    case = json.loads(next((source / "cases").rglob("*.json")).read_text())
    assert sorted(case["recordings"], key=lambda row: row["path"]) == [
        {"recording_error": "unreached_output", "path": name}
        for name in (
            "old/tasks.jsonl",
            "unreached/converg-synthetic.json",
            "unreached/plan.json",
            "unreached/tasks.jsonl",
        )
    ]


@pytest.mark.parametrize("error", ["unreached_output", "ValueError"])
def test_recording_errors_fail_write_and_comparison(tmp_path, error):
    source, target = tmp_path / "actual", tmp_path / "reference"
    (source / "cases").mkdir(parents=True)
    name = "cases/synthetic.json"
    valid = {"nodeid": "synthetic", "recordings": []}
    path = source / name
    path.write_bytes(snapshot.encoded(valid))
    snapshot.write_compact(source, target)
    reference = {p.relative_to(target): p.read_bytes() for p in target.rglob("*.json")}
    invalid = {**valid, "recordings": [{"recording_error": error, "path": "lost/plan.json"}]}
    path.write_bytes(snapshot.encoded(invalid))
    with pytest.raises(ValueError, match="recording_error.*synthetic"):
        snapshot.write_compact(source, target)
    assert {p.relative_to(target): p.read_bytes() for p in target.rglob("*.json")} == reference
    with pytest.raises(ValueError, match="recording_error.*synthetic"):
        list(snapshot.compare_reference(target, source))
