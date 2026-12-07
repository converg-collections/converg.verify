"""The full recording tier and focused proofs of the comparison boundary.

Run this file separately from the ordinary suite: it recomputes that suite in
fresh processes. Set KIT_RECORDED only to an output produced in the current gate
when measuring the recorder inside the ordinary suite.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
from contextlib import contextmanager, nullcontext

import pytest

from scripts import kit_snapshot as snapshot


@pytest.mark.slow
def test_differential(request):
    recorded = os.environ.get("KIT_RECORDED")
    if not recorded and hasattr(request.config, "workerinput"):
        pytest.skip("Run the full snapshot through select_gates.py --kit, without outer xdist workers")
    command = [sys.executable, str(snapshot.ROOT / "scripts/kit_snapshot.py")]
    if recorded:
        command += ["--recorded", recorded]
    result = subprocess.run(command, cwd=snapshot.ROOT, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


def test_selector_runs_the_separate_tier_with_one_lock(monkeypatch, capsys):
    from types import SimpleNamespace

    from scripts import select_gates

    locks, calls = [], []

    @contextmanager
    def gate():
        locks.append(True)
        yield {"CONVERG_GATE_LOCK_HELD": "1"}

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(select_gates, "_git", lambda *args: str(snapshot.ROOT))
    monkeypatch.setattr(select_gates, "_gate_lock", gate)
    monkeypatch.setattr(select_gates.subprocess, "run", run)
    assert select_gates.main(["--base", snapshot.BASE, "--kit", "--run", "--json"]) == 1
    plan = json.loads(capsys.readouterr().out)
    assert plan["mode"] == "KIT"
    assert list(plan["commands"]) == ["kit"]
    assert calls[0][0] == [*select_gates.PYTEST[:3], "scripts/kit_snapshot.py", "--workers", "4"]
    assert calls[0][1]["env"]["CONVERG_GATE_LOCK_HELD"] == "1"
    assert locks == [True]


def test_registry_order():
    from tests.kit.recording import registry_snapshot

    actual = registry_snapshot()
    expected = json.loads((snapshot.REFERENCE / "registry.json").read_text())
    assert not list(snapshot.compare_compact("registry.json", expected, actual))


@pytest.mark.parametrize("source", snapshot.SOURCES)
@pytest.mark.parametrize("shape", ["jsonl", "single", "list", "wrapped"])
def test_new_fixture_enters_corpus(tmp_path, source, shape):
    root = tmp_path / "repo"
    suffix = ".jsonl" if shape == "jsonl" else ".json"
    fixture = root / source / ("newly-captured" + suffix)
    fixture.parent.mkdir(parents=True)
    row = {"sequence": 1, "action": "ansible.builtin.debug", "host": "router"}
    value = [row] if shape == "list" else {"tasks": [row]} if shape == "wrapped" else row
    fixture.write_text(json.dumps(value) + "\n")
    from tests.kit.fixtures import compute_tasks, task_streams

    assert str(fixture.relative_to(root)) in snapshot.corpus(root)
    discovered = list(task_streams(root))
    assert [path for path, _ in discovered] == [str(fixture.relative_to(root))]
    assert len(compute_tasks(discovered[0][1])["classification"]) == 1


def test_recording_cannot_be_reused_after_product_source_changes(tmp_path):
    product = tmp_path / "plugins/plugin_utils/probe.py"
    product.parent.mkdir(parents=True)
    product.write_text("result = 1\n")
    before = snapshot.source_fingerprint(tmp_path)
    product.write_text("result = 2\n")
    assert snapshot.source_fingerprint(tmp_path) != before


def test_coverage_leaf():
    from tests.kit.probes import snapshot as probes
    from tests.kit.recording import canonical

    expected = json.loads((snapshot.REFERENCE / "probes.json").read_text())
    assert not list(snapshot.compare_compact("probes.json", expected, canonical(probes())))


def test_row_field():
    from tests.kit.probes import snapshot as probes
    from tests.kit.recording import canonical

    expected = json.loads((snapshot.REFERENCE / "probes.json").read_text())
    assert not list(snapshot.compare_compact("probes.json", expected, canonical(probes())))


@pytest.mark.parametrize(
    "fixed,case,field,current,corrected,allowed",
    [
        (None, "case", "/rows/0/value", 1, 2, False),
        ("abc1234", "case", "/rows/0/value", 1, 2, True),
        ("abc1234", "other", "/rows/0/value", 1, 2, False),
        ("abc1234", "case", "/rows/*/value", 1, 2, False),
        ("abc1234", "case", "/rows/0/value", 0, 2, False),
        ("abc1234", "case", "/rows/0/value", 1, 3, False),
    ],
)
def test_correction_requires_exact_approved_transition(
    fixed, case, field, current, corrected, allowed
):
    before = {"case": {"rows": [{"value": 1}]}}
    after = {"case": {"rows": [{"value": 2}]}}
    ledger = [
        {
            "id": "example",
            "case": case,
            "field": field,
            "current": current,
            "corrected": corrected,
            "fixed_in": fixed,
        }
    ]
    ledger = [
        {
            "id": row["id"],
            "fixed_in": row["fixed_in"],
            "changes": [
                {key: value for key, value in row.items() if key not in ("id", "fixed_in")}
            ],
        }
        for row in ledger
    ]
    reference = snapshot.compact_case("case", before["case"])
    assert (
        bool(list(snapshot.compare_compact("case", reference, after["case"], ledger)))
        is not allowed
    )


def test_only_unordered_values_are_sorted():
    from tests.kit.recording import canonical

    assert canonical(["z", "a"]) == ["z", "a"]
    assert canonical(("z", "a")) == ["z", "a"]
    assert canonical({"z", "a"}) == ["a", "z"]
    assert list(canonical({"z": 1, "a": 2})) == ["z", "a"]


def test_reference_is_canonical():
    for path in snapshot.REFERENCE.rglob("*.json"):
        value = json.loads(path.read_text())
        assert path.read_bytes() == snapshot.stored(value), path
        for digest in value.get("sha256", {}).values():
            assert re.fullmatch(r"[0-9a-f]{32}", digest), path


def test_field_digest_keeps_the_first_128_bits():
    value = {"ordered": [2, 1], "empty": None}
    expected = hashlib.sha256(snapshot.encoded(value)).digest()[:16].hex()
    assert snapshot.field_fingerprint(value) == expected


def test_every_publication_has_replay():
    # Full values are validated before projection, including each publication's
    # nested replay. A fingerprint alone must not turn that check into a no-op.
    case = {
        "nodeid": "probe",
        "published": [
            {
                "decision": {"status": "passed", "codes": []},
                "replay": {"status": "failed", "failure_codes": []},
            }
        ],
    }
    with pytest.raises(ValueError, match="publication replay"):
        snapshot.compact_case("cases/probe.json", case)


def test_committed_size_budget():
    paths = [
        path
        for directory in (snapshot.ROOT / "scripts", snapshot.ROOT / "tests/kit")
        for path in directory.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    ]
    assert max(path.stat().st_size for path in paths) <= 1_000_000
    assert sum(path.stat().st_size for path in paths) <= 8_000_000


@pytest.mark.parametrize("approved", [False, True])
def test_compact_correction_cannot_hide_sibling_changes(approved):
    old = {"rows": [{"value": 1, "sibling": 7}]}
    new = {"rows": [{"value": 2, "sibling": 7}]}
    ledger = [
        {
            "fixed_in": "abc1234" if approved else None,
            "changes": [{"case": "probe", "field": "/rows/0/value", "current": 1, "corrected": 2}],
        }
    ]
    reference = snapshot.compact_case("probe", old)
    assert bool(list(snapshot.compare_compact("probe", reference, new, ledger))) is not approved
    new["rows"][0]["sibling"] = 8
    failures = list(snapshot.compare_compact("probe", reference, new, ledger))
    assert failures and "/rows" in failures[0] and "--explain probe /rows" in failures[0]


def test_compact_fields_do_not_drop_outputs_or_sort_lists():
    value = {"classification": ["b", "a"], "unexpected_new_field": {"nested": [2, 1]}}
    expected = snapshot.compact_case("probe", value)
    assert set(expected["sha256"]) == {"/classification", "/unexpected_new_field"}
    value["classification"].reverse()
    assert list(snapshot.compare_compact("probe", expected, value))


@pytest.mark.parametrize("wrong_base", [False, True])
def test_explain_checks_the_base_field_before_showing_a_nested_diff(
    tmp_path, monkeypatch, capsys, wrong_base
):
    reference = tmp_path / "reference"
    reference.mkdir()
    (reference / "format.json").write_bytes(snapshot.stored({"base_commit": snapshot.BASE}))
    old = {"rows": [{"value": 1}]}
    (reference / "probes.json").write_bytes(
        snapshot.stored(snapshot.compact_case("probes.json", old))
    )
    cleaned = []

    @contextmanager
    def checkout(commit):
        assert commit == snapshot.BASE
        try:
            yield tmp_path / "base"
        finally:
            cleaned.append(True)

    def record(output, root, **kwargs):
        output.mkdir(parents=True)
        number = 9 if wrong_base else 1
        value = {"rows": [{"value": 2 if root == snapshot.ROOT else number}]}
        (output / "probes.json").write_bytes(snapshot.encoded(value))
        return 0

    monkeypatch.setattr(snapshot, "base_checkout", checkout)
    monkeypatch.setattr(snapshot, "machine_gate", nullcontext)
    monkeypatch.setattr(snapshot, "record", record)
    monkeypatch.setattr(snapshot.tempfile, "mkdtemp", lambda **kwargs: str(tmp_path / "evidence"))
    if wrong_base:
        with pytest.raises(ValueError, match="base recomputation does not match"):
            snapshot.explain("probes.json", "/rows/0/value", reference=reference)
        assert "---" not in capsys.readouterr().out
    else:
        assert snapshot.explain("probes.json", "/rows/0/value", reference=reference) == 0
        output = capsys.readouterr().out
        assert "/rows/0/value" in output and "-1\n+2" in output
    assert cleaned == [True]


def test_unknown_correction_and_type_change_do_not_match():
    before, after = {"case": True}, {"case": None}
    change = {"case": "case", "field": "/", "current": True}
    ledger = [{"id": "unknown", "fixed_in": "abc1234", "changes": [change]}]
    assert list(
        snapshot.compare_compact(
            "case", snapshot.compact_case("case", before["case"]), after["case"], ledger
        )
    )
    change.update(current=1, corrected=None)
    assert list(
        snapshot.compare_compact(
            "case", snapshot.compact_case("case", before["case"]), after["case"], ledger
        )
    )


def test_container_correction_requires_the_entire_exact_transition():
    before = {"case": {"rows": [], "other": 1}}
    after = {"case": {"rows": [{"expected": False}], "other": 1}}
    ledger = [
        {
            "id": "rows",
            "fixed_in": "abc1234",
            "changes": [
                {
                    "case": "case",
                    "field": "/rows",
                    "current": [],
                    "corrected": [{"expected": False}],
                }
            ],
        }
    ]
    assert not list(
        snapshot.compare_compact(
            "case", snapshot.compact_case("case", before["case"]), after["case"], ledger
        )
    )
    after["case"]["rows"][0]["extra"] = "unapproved"
    assert list(
        snapshot.compare_compact(
            "case", snapshot.compact_case("case", before["case"]), after["case"], ledger
        )
    )
    after["case"]["rows"][0].pop("extra")
    after["case"]["other"] = 2
    failures = list(
        snapshot.compare_compact(
            "case", snapshot.compact_case("case", before["case"]), after["case"], ledger
        )
    )
    assert len(failures) == 1 and "/other: sha256" in failures[0]


def test_identical_inputs_keep_each_tasks_assertion_set(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import planning
    from test_seal_logic import HOSTVARS, bgp_task

    from tests.kit import recording

    captured = {}
    monkeypatch.setattr(recording, "ACTIVE", captured)
    stop = recording.start_profile()
    try:
        planning.build_plan(
            [
                bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
                bgp_task(2, "ios-01", "10.100.0.2", "65002", "65001"),
            ],
            HOSTVARS,
        )
    finally:
        stop()
    tasks = [item["task"] for item in captured["assertion_sets"]]
    assert tasks[:2] == [1, 2]
    assert set(tasks) == {1, 2}
    assert (
        captured["assertion_sets"][0]["assertions"] == captured["assertion_sets"][1]["assertions"]
    )


def test_binary_capture_keeps_its_fixture_dependency(monkeypatch):
    from test_vrf_parts import DETAIL, VRF, capture

    from tests.kit import recording

    recorded = {}
    monkeypatch.setattr(recording, "ROOT", snapshot.ROOT)
    monkeypatch.setattr(recording, "ACTIVE", recorded)
    monkeypatch.setattr(type(VRF), "read_bytes", recording.tracked_read_bytes)
    assert capture(DETAIL)
    assert recorded["fixtures"] == {str((VRF / DETAIL).relative_to(snapshot.ROOT))}


def test_worker_nodeids_use_the_source_path_and_reject_external_tests(monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace

    from tests.kit import recording

    monkeypatch.setattr(recording, "ROOT", snapshot.ROOT)
    item = SimpleNamespace(
        path=snapshot.ROOT / "tests/integration/test_capture_integration.py",
        nodeid="test_capture_integration.py::test_example",
    )
    assert (
        recording.case_nodeid(item) == "tests/integration/test_capture_integration.py::test_example"
    )
    item.path = Path("/tmp/external_test.py")
    with pytest.raises(ValueError):
        recording.case_nodeid(item)


def test_integration_capture_without_a_plan_is_computed(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from tests.kit import recording

    source = snapshot.ROOT / "tests/unit/fixtures/molecule-2026-10-21/bgp_neighbor_tasks.jsonl"
    (tmp_path / "tasks.jsonl").write_bytes(source.read_bytes())
    captured = {}
    monkeypatch.setattr(recording, "ACTIVE", captured)
    monkeypatch.setattr(recording, "ROOT", snapshot.ROOT)
    item = SimpleNamespace(
        path=snapshot.ROOT / "tests/integration/test_capture_integration.py",
        nodeid="test_capture_integration.py::test_example",
        funcargs={"tmp_path": tmp_path},
        config=SimpleNamespace(_tmp_path_factory=SimpleNamespace(getbasetemp=lambda: tmp_path.parent)),
    )
    hook = recording.pytest_runtest_call(item)
    next(hook)
    with pytest.raises(StopIteration):
        next(hook)
    tasks = captured["recordings"][0]["tasks"]
    assert len(tasks["classification"]) == len(source.read_text().splitlines())
    assert len(tasks["coverage"]) == len(tasks["classification"])
    assert tasks["plan"]["obligations"] == []
    assert tasks["plan"]["problems"]
    assert all(code == "INTEGRITY_FAILED" for code, _ in tasks["plan"]["problems"])


def test_repeated_output_folding_preserves_value_types(monkeypatch):
    from tests.kit import recording

    captured = {}
    monkeypatch.setattr(recording, "ACTIVE", captured)
    for value in [True, 1, 1.0, 1.0]:
        recording.append("row_outcomes", value)
    assert snapshot.encoded(captured["row_outcomes"]) == snapshot.encoded([True, 1, 1.0])


def test_fixture_tokens_are_repeatable_and_separate_by_case(monkeypatch):
    from tests.kit import recording

    monkeypatch.setattr(recording, "ROOT", snapshot.ROOT)
    monkeypatch.setattr(recording, "ACTIVE", {"nodeid": "first"})
    monkeypatch.setattr(recording, "NONCES", {})

    def sample():
        return [recording.fixture_token_hex(6) for _ in range(3)]

    first = sample()
    recording.NONCES.clear()
    assert sample() == first
    assert len(set(first)) == 3 and all(len(token) == 12 for token in first)
    recording.ACTIVE["nodeid"] = "second"
    recording.NONCES.clear()
    assert sample() != first


def test_fixture_token_seeding_leaves_product_calls_unchanged(monkeypatch):
    from tests.kit import recording

    monkeypatch.setattr(recording, "ROOT", snapshot.ROOT)
    monkeypatch.setattr(recording, "ORIGINAL_TOKEN_HEX", lambda count: "original-" + str(count))

    def generate():
        return recording.fixture_token_hex(6)

    generate.__code__ = generate.__code__.replace(
        co_filename=str(snapshot.ROOT / "plugins/example.py")
    )
    assert generate() == "original-6"


def test_fixture_clock_crosses_processes_and_keeps_existing_injection(tmp_path):
    from tests.kit import runtime

    original = tmp_path / "previous"
    original.mkdir()
    (original / "sitecustomize.py").write_text(
        "import os\nos.environ['PREVIOUS_FIXTURE'] = 'yes'\n"
    )
    bootstrap = tmp_path / "clock"
    assert runtime.prepare(snapshot.ROOT, bootstrap)
    environment = runtime.environment(
        {**os.environ, "PYTHONPATH": str(original)},
        command=["ansible-playbook"],
        cwd=tmp_path,
        nodeid="clock-proof",
        directory=bootstrap,
    )
    source = """import json, os, time
import kit_fixture_clock
def fixture():
    start = time.monotonic()
    time.sleep(7)
    return [start, time.monotonic()]
fixture.__code__ = fixture.__code__.replace(co_filename=PRODUCT_PATH)
kit_fixture_clock._real_now = lambda: -1
print(json.dumps([fixture(), time.monotonic(), os.environ['PREVIOUS_FIXTURE']]))
""".replace("PRODUCT_PATH", repr(str(snapshot.ROOT / "plugins/example.py")))

    def run():
        return json.loads(
            subprocess.check_output([sys.executable, "-c", source], env=environment, text=True)
        )

    assert run() == [[0, 7], -1, "yes"]
    assert run() == [[7, 14], -1, "yes"]
    socket_source = """import json, socket
import kit_fixture_clock
def product(seconds):
    socket.setdefaulttimeout(seconds)
    return socket.getdefaulttimeout()
product.__code__ = product.__code__.replace(co_filename=PRODUCT_PATH)
def other(seconds):
    socket.setdefaulttimeout(seconds)
    return socket.getdefaulttimeout()
print(json.dumps([product(1.4210854715202004e-14), product(45.0), product(None), other(0.001)]))
""".replace("PRODUCT_PATH", repr(str(snapshot.ROOT / "plugins/action/observe.py")))
    # A read that starts one float step before the fixture deadline still gets a real wait.
    waits = json.loads(
        subprocess.check_output([sys.executable, "-c", socket_source], env=environment, text=True)
    )
    assert waits == [30.0, 45.0, None, 0.001]
    environment = runtime.environment(
        {**os.environ, "PYTHONPATH": str(original)},
        command=["ansible-playbook"],
        cwd=tmp_path / "independent-scenario",
        nodeid="clock-proof",
        directory=bootstrap,
    )
    assert run() == [[0, 7], -1, "yes"]
