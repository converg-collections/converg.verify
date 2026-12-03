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


@pytest.mark.parametrize("reverse", [False, True])
def test_fixture_replay_order_is_independent_of_directory_enumeration(tmp_path, monkeypatch, reverse):
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding

    from tests.kit import fixtures

    root = tmp_path / "runs"
    root.mkdir()
    for name, sealed in (("z-sealed", True), ("a-sealed", True), ("z-capture", False), ("a-capture", False)):
        directory = root / name
        directory.mkdir()
        # Reversed task identities must remain in this order within each fixture.
        (directory / "tasks.jsonl").write_text(json.dumps({"task": 2, "fixture": name}) + "\n"
                                              + json.dumps({"task": 1, "fixture": name}) + "\n")
        if sealed:
            (directory / "plan.json").write_text(json.dumps({"fixture": name}))
    original = Path.rglob

    def enumerated(path, pattern):
        return iter(sorted(original(path, pattern), reverse=reverse))

    calls = []

    def compute(records, *args):
        calls.append([(row["fixture"], row["task"]) for row in records])
        return records

    monkeypatch.setattr(Path, "rglob", enumerated)
    monkeypatch.setattr(fixtures, "compute_tasks", compute)
    monkeypatch.setattr(deciding, "reconcile", lambda *args, **kwargs: {})
    monkeypatch.setattr(deciding, "build_body_and_counts", lambda *args: ({}, {}))
    monkeypatch.setattr(artifact, "recomputed_result", lambda *args: {})
    monkeypatch.setattr(recording, "ACTIVE", {})
    monkeypatch.setattr(recording, "ROOT", snapshot.ROOT)
    item = synthetic_item(tmp_path, {"run": root})
    hook = recording.pytest_runtest_call(item)
    next(hook)
    with pytest.raises(StopIteration):
        next(hook)
    assert calls == [[(name, 2), (name, 1)] for name in
                     ("a-sealed", "z-sealed", "a-capture", "z-capture")]
    assert len(recording.ACTIVE["recordings"]) == 4


@pytest.mark.parametrize("source,names", [
    ("test_evidence_witness_integration.py", ["ios-ignored_failure-enforce", "ios-witness-enforce", "ios-rescue-enforce"]),
    ("test_cluster_replay_integration.py", ["case-c10-stuck-stale", "case-c8-router-has-better-static-route", "baseline"]),
    ("test_evidence_integrity_integration.py", ["ios-role-enforce", "ios-clean-enforce"]),
    ("test_molecule_example.py", ["bgp-neighbor", "bgp-hidden-failure"]),
    ("test_templated_arguments_integration.py", ["ios-templated-enforce", "ios-clean-enforce", "ios-vault_plain_as-enforce", "ios-vault_matched-enforce", "ios-vault_unmatched-enforce"]),
])
def test_reference_fixture_order_keeps_unknown_directories_and_nested_runs(tmp_path, monkeypatch, source, names):
    from tests.kit.fixture_order import fixture_paths

    for name in [*reversed(names), "new-fixture"]:
        for run in ("second", "first"):
            path = tmp_path / name / "spool" / run / "plan.json"
            path.parent.mkdir(parents=True)
            path.write_text("{}")
    original = Path.rglob
    monkeypatch.setattr(Path, "rglob", lambda path, pattern: iter(sorted(original(path, pattern), reverse=True)))
    paths = fixture_paths(tmp_path, "plan.json", source)
    assert [(path.relative_to(tmp_path).parts[0], path.parent.name) for path in paths] == [
        (name, run) for name in [*names, "new-fixture"] for run in ("first", "second")]


@pytest.mark.parametrize("cached", [False, True])
@pytest.mark.parametrize("case,expected", [
    ("test_directory_mode_refuses_an_older_run_on_the_last_line", ("pass_run", "fail_run")),
    ("test_directory_mode_fail_line_last", ("fail_run", "pass_run")),
])
def test_copied_witness_runs_follow_fixture_identity_instead_of_random_ids(tmp_path, cached, case, expected):
    from tests.kit.fixture_order import copied_runs, fixture_paths

    names = {"pass_run": "f" * 32, "fail_run": "a" * 32}
    values = {name: SimpleNamespace(run=tmp_path / "original" / token) for name, token in names.items()}
    item = SimpleNamespace(
        path=Path("tests/integration/test_evidence_witness_integration.py"),
        nodeid="test_evidence_witness_integration.py::" + case,
        funcargs={} if cached else values,
        _request=SimpleNamespace(_fixture_defs={
            name: SimpleNamespace(cached_result=(value, None, None)) for name, value in values.items()
        } if cached else {}),
    )
    for token in [*names.values(), "0" * 32]:
        path = tmp_path / "copied" / ".converg" / token / "plan.json"
        path.parent.mkdir(parents=True)
        path.write_text("{}")
    copies = copied_runs(item)
    assert copies == tuple(names[name] for name in expected)
    paths = fixture_paths(tmp_path / "copied", "plan.json", item.path, copies=copies)
    assert [path.parent.name for path in paths] == [*copies, "0" * 32]


def publication_inputs():
    """A real decision and evidence body for the shared IOS neighbor plan."""
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_deciding import build_shared_plan, fragment, shared_plan

    build_shared_plan()
    plan = shared_plan()
    fragments = [fragment()]
    decision = deciding.reconcile(plan, fragments)
    body, _ = deciding.build_body_and_counts(plan, fragments)
    return decision, body


def test_a_function_behind_a_wrapping_decorator_is_recorded_under_its_area(tmp_path, monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact

    # The module attribute is the functools.wraps wrapper, not the function the recorder reads.
    assert artifact.write.__code__.co_name != "write"
    assert artifact.recomputed_result.__code__.co_name != "recomputed_result"
    decision, body = publication_inputs()
    captured = {}
    monkeypatch.setattr(recording, "ACTIVE", captured)
    stop = recording.start_profile()
    try:
        artifact.write(tmp_path, "kit-wrapped", decision, body, {})
        replay = artifact.recomputed_result(decision, body)
    finally:
        stop()
    assert [item["body"] for item in captured["published"]] == [recording.canonical(body)]
    assert captured["replay"][-1] == recording.canonical(replay)


def test_a_target_without_a_code_object_stops_the_recording(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact

    real = artifact.write

    def checked(*args, **kwargs):  # A wrapper that does not name the function it wraps.
        return real(*args, **kwargs)

    monkeypatch.setattr(artifact, "write", checked)
    monkeypatch.setattr(recording, "ACTIVE", {})
    with pytest.raises(RuntimeError, match=r"kit recorder cannot see artifact\.py:write$"):
        stop = recording.start_profile()
        stop()


def test_a_replay_the_recorder_built_must_also_be_recorded():
    replay = {"status": "PASS", "failure_codes": []}
    case = {"nodeid": "probe", "recordings": [{"sealed": {}, "replay": replay}]}
    with pytest.raises(ValueError, match="publication replay not recorded in probe"):
        snapshot.compact_case("cases/probe.json", case)
    snapshot.compact_case("cases/probe.json", {**case, "replay": [replay]})
    # A capture-only run builds no replay, so it needs no recorded one.
    snapshot.compact_case("cases/probe.json", {"nodeid": "probe", "recordings": [{"tasks": []}]})


def test_the_capture_digest_in_a_proof_source_is_runtime_metadata():
    # The digest covers the whole captured task stream, so it changes on every run.
    digest = "0" * 64
    source = {"capture": {"record_count": 3, "tasks_sha256": digest}}
    assert recording.canonical({"proof": {"source": source}}) == {
        "proof": {"source": {"capture": {"record_count": 3, "tasks_sha256": "<runtime>"}}}
    }
    assert recording.canonical({"tasks_sha256": None}) == {"tasks_sha256": None}
