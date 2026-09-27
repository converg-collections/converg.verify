"""Run the verification chain with real Ansible and replayed device captures.

COVERED: socket creation, persistent RPC, the real observe action, normalization,
seal, decide, the role, the callback, evidence, enforce.
NOT COVERED: SSH, network_cli, cliconf selection, and a real device. Task 17 owns
those.

ansible-connection creates the Unix socket and exposes the test connection's
get(command=...) through JSON RPC. The unchanged observe action reads
self._connection.socket_path and calls Connection(socket_path).get(...).
The test connection returns committed real device captures byte for byte.
Vendor config modules are test stubs. They do not configure a device or validate
the vendor's full argument schema. No cliconf plugin is used. The production
sampling policy and its delays remain in effect.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from ansible.module_utils.connection import Connection
from ansible_collections.converg.verify.plugins.plugin_utils.age import eos_age, ios_age

REPO = Path(__file__).resolve().parents[2]
ANSIBLE_PLAYBOOK = REPO / ".venv-dev/bin/ansible-playbook"
SUPPORT = Path(__file__).with_name("support")
CAPTURES = REPO / "tests/unit/fixtures"
PLATFORMS = {
    "ios": {
        "platform": "cisco.ios.ios",
        "module": "cisco.ios.ios_bgp_global",
        "neighbors": "neighbors",
        "local_as": 65001,
        "remote_as": 65002,
        "peer": "10.100.0.2",
        "command": "show bgp ipv4 unicast summary",
        "fixture": "ios_bgp_summary_established.txt",
    },
    "eos": {
        "platform": "arista.eos.eos",
        "module": "arista.eos.eos_bgp_global",
        "neighbors": "neighbor",
        "local_as": 65002,
        "remote_as": 65001,
        "peer": "10.100.0.1",
        "command": "show ip bgp summary vrf default | json",
        "fixture": "eos_bgp_summary_established.json",
    },
}


@pytest.fixture()
def replay(tmp_path):
    assert ANSIBLE_PLAYBOOK.is_file(), "the integration gate requires .venv-dev"
    collections = tmp_path / "collections/ansible_collections"
    own = collections / "converg"
    own.mkdir(parents=True)
    (own / "verify").symlink_to(REPO, target_is_directory=True)
    for namespace, vendor in (("cisco", "ios"), ("arista", "eos")):
        modules = collections / namespace / vendor / "plugins/modules"
        modules.mkdir(parents=True)
        shutil.copyfile(SUPPORT / "bgp_global.py", modules / f"{vendor}_bgp_global.py")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nstdout_callback = default\n", encoding="utf-8")
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("ANSIBLE_", "CONVERG_"))
    }
    environment.update({
        "PATH": f"{ANSIBLE_PLAYBOOK.parent}{os.pathsep}{os.environ.get('PATH', '')}",
        "ANSIBLE_CONFIG": str(config),
        "ANSIBLE_COLLECTIONS_PATH": str(collections.parent),
        "ANSIBLE_COLLECTIONS_SCAN_SYS_PATH": "False",
        "ANSIBLE_CONNECTION_PLUGINS": str(SUPPORT),
        "ANSIBLE_CALLBACKS_ENABLED": "converg.verify.capture",
        "ANSIBLE_NOCOLOR": "True",
        "ANSIBLE_RETRY_FILES_ENABLED": "False",
        "ANSIBLE_LOCAL_TEMP": str(tmp_path / "local-tmp"),
        "CONVERG_TEST_FIXTURE_DIR": str(CAPTURES),
    })
    # Unix socket names have a short platform limit, independent of pytest's path.
    with tempfile.TemporaryDirectory(prefix="converg-rpc-") as sockets:
        environment["ANSIBLE_PERSISTENT_CONTROL_PATH_DIR"] = sockets
        try:
            yield SimpleNamespace(root=tmp_path, environment=environment)
        finally:
            for path in Path(sockets).iterdir():
                if stat.S_ISSOCK(path.stat().st_mode):
                    Connection(str(path)).close()


def run_playbook(replay, *, vendor="ios", scenario="clean", mode="enforce", check=False,
                 split=False, preservation=True, extra_peer=None, day_capture=False):
    settings = dict(PLATFORMS[vendor])
    if day_capture:
        assert vendor == "ios" and extra_peer is None
        settings["peer"] = "10.100.255.2"
    root = replay.root / f"{vendor}-{scenario}-{mode}"
    root.mkdir()
    host = f"{vendor}-01"
    inventory = {
        "all": {"hosts": {
            host: {
                "ansible_connection": "capture_replay",
                "ansible_network_os": settings["platform"],
                "ansible_python_interpreter": sys.executable,
            },
            "localhost": {
                "ansible_connection": "local",
                "ansible_python_interpreter": sys.executable,
            },
        }},
    }
    changes = [{
        "name": "Configure captured BGP neighbor",
        settings["module"]: {
            "config": {
                "as_number": settings["local_as"],
                settings["neighbors"]: [{
                    "neighbor_address": settings["peer"],
                    "remote_as": settings["remote_as"],
                }],
            },
            "state": "merged",
        },
    }]
    if scenario == "extra_leaves":
        config = changes[0][settings["module"]]["config"]
        config["router_id"] = "10.255.0.1"
        config[settings["neighbors"]][0]["description"] = "PRIVATE-DESCRIPTION-3901"
    if scenario == "unsupported":
        changes.append({
            "name": "Unsupported shell on network host",
            "ansible.builtin.shell": "true",
            "changed_when": False,
        })
    elif scenario == "ignored_failure":
        changes.append({
            "name": "Automation failure hidden by ignore_errors",
            "ansible.builtin.fail": {"msg": "deliberate automation failure"},
            "ignore_errors": True,
        })
    playbook = [
        {
            "name": "Apply the change",
            "hosts": host,
            "gather_facts": False,
            "tags": ["change"],
            "tasks": changes,
        },
        {
            "name": "Verify the captured change",
            "hosts": "localhost",
            "gather_facts": False,
            "tags": ["verification"],
            "vars": {
                "converg_mode": mode,
                "converg_preservation": preservation,
                "converg_artifact_dir": str(root / "evidence"),
            },
            "tasks": [{
                "block": [{"ansible.builtin.include_role": {"name": "converg.verify.run"}}],
                "always": [{
                    "name": "Export the result published by the role",
                    "ansible.builtin.copy": {
                        "content": "{{ converg_result | to_nice_json }}",
                        "dest": str(root / "published.json"),
                        "mode": "0600",
                    },
                    "when": "converg_result is defined",
                    "check_mode": False,
                }],
            }],
        },
    ]
    for name, document in (("inventory.yml", inventory), ("playbook.yml", playbook)):
        (root / name).write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    environment = dict(replay.environment)
    environment.update({
        "CONVERG_CAPTURE_DIR": str(root / "spool"),
        "CONVERG_TEST_RPC_LOG": str(root / "rpc.jsonl"),
    })
    fixture_dir = CAPTURES
    if day_capture:
        fixture_dir = root / "day-capture"
        fixture_dir.mkdir()
        # The transport uses its existing filename; the capture bytes are unchanged.
        shutil.copyfile(CAPTURES / "ios_bgp_summary_established_1d.txt",
                        fixture_dir / settings["fixture"])
        environment["CONVERG_TEST_FIXTURE_DIR"] = str(fixture_dir)
    if extra_peer is not None:
        # Synthetic extra rows exercise population and wiring, not certification.
        fixture_dir = root / "synthetic-captures"
        fixture_dir.mkdir()
        raw = (CAPTURES / settings["fixture"]).read_text()
        if vendor == "ios":
            row = next(line for line in raw.splitlines() if line.startswith(settings["peer"]))
            row = row.replace(settings["peer"], "10.100.0.3")
            if extra_peer == "young":
                row = row.replace("00:01:57", "00:00:00")
            raw += row + "\n"
        else:
            data = json.loads(raw)
            peers = data["vrfs"]["default"]["peers"]
            peers["10.100.0.3"] = dict(peers[settings["peer"]])
            raw = json.dumps(data)
        (fixture_dir / settings["fixture"]).write_text(raw)
        environment["CONVERG_TEST_FIXTURE_DIR"] = str(fixture_dir)
    files = [root / "playbook.yml"]
    if split:
        files = [root / "change.yml", root / "verify.yml"]
        for path, play in zip(files, playbook, strict=True):
            path.write_text(yaml.safe_dump([play], sort_keys=False), encoding="utf-8")
    command = [str(ANSIBLE_PLAYBOOK), "-i", str(root / "inventory.yml"), *map(str, files)]
    if check:
        command.append("--check")
    if scenario == "role_skipped":
        command.extend(["--tags", "change"])
    process = subprocess.run(
        command, cwd=root, env=environment, capture_output=True, text=True, timeout=120,
        check=False,
    )
    (root / "stdout.txt").write_text(process.stdout, encoding="utf-8")
    (root / "stderr.txt").write_text(process.stderr, encoding="utf-8")
    runs = list((root / "spool").iterdir())
    assert len(runs) == 1, process.stdout + process.stderr
    tasks = [json.loads(line) for line in (runs[0] / "tasks.jsonl").read_text().splitlines()]
    return SimpleNamespace(
        root=root, run=runs[0], process=process, tasks=tasks, settings=settings, host=host,
        mode=mode, preservation=preservation, fixture_dir=fixture_dir, extra_peer=extra_peer,
        day_capture=day_capture,
        output=process.stdout + process.stderr,
    )


def read_result(run):
    assert (run.root / "published.json").is_file(), run.output
    published = json.loads((run.root / "published.json").read_text())
    stored = json.loads((run.run / "verdict.json").read_text())
    assert published == stored
    assert not (run.run / "missing_verdict.json").exists()
    assert not (run.run / "capture_failure.json").exists()
    assert set(published) == {
        "schema_version", "run_id", "status", "summary", "failure_codes", "counts", "scope",
        "affected_devices", "vendors", "artifact", "preservation",
    }
    assert published["schema_version"] == "converg.v1"
    assert published["run_id"] == run.run.name
    assert published["summary"]
    assert f"converg {published['status']}: {published['summary']}" in run.output
    assert set(published["counts"]) == {"tasks", "obligations", "observations"}
    assert set(published["artifact"]) == {"filename", "body_sha256"}
    evidence_files = list((run.root / "evidence").glob("*.json"))
    assert len(evidence_files) == 1
    evidence_file = evidence_files[0]
    assert evidence_file.name == published["artifact"]["filename"]
    assert stat.S_IMODE(evidence_file.stat().st_mode) == 0o600
    raw = evidence_file.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == published["artifact"]["body_sha256"]
    evidence = json.loads(raw)
    assert set(evidence) == {
        "schema_version", "run_id", "runtime", "result", "findings", "problems",
        "intent", "obligations", "observations", "preservation", "coverage", "reads",
    }
    plan = json.loads((run.run / "plan.json").read_text())
    assert evidence["reads"] == plan["reads"]
    assert plan["devices"] == sorted({read["device"] for read in plan["reads"]})
    assert plan["devices"] == sorted({item["subject"]["device"] for item in plan["intents"]})
    assert all(item["reads"] == [plan["reads"][0]["read"]] for item in evidence["obligations"])
    assert evidence["preservation"] == published["preservation"]
    assert published["preservation"]["enabled"] is run.preservation
    assert len(published["preservation"]["open"]) == (3 if run.preservation else 0)
    assert evidence["run_id"] == published["run_id"]
    assert evidence["result"] == {
        field: published[field] for field in ("status", "summary", "failure_codes", "scope")
    }
    assert published["counts"]["obligations"] == len(evidence["obligations"])
    assert published["counts"]["observations"] == len(evidence["observations"])
    obligations_by_id = {item["obligation_id"]: item for item in evidence["obligations"]}
    findings_by_id = {item["obligation_id"]: item for item in evidence["findings"]}
    for observation in evidence["observations"]:
        assert set(observation) == {"read", "device", "pack", "pack_version", "rounds", "error"}
        assert observation["read"] == plan["reads"][0]["read"]
        expected_neighbors = {run.settings["peer"]: {
            "state": "Established", "remote_as": run.settings["remote_as"], "prefixes": 0,
            "age": (ios_age("1d00h" if run.day_capture else "00:01:57", "Established") if run.host == "ios-01"
                    else eos_age(1789589180.540305, "Established")),
        }}
        if run.extra_peer is not None:
            expected_neighbors["10.100.0.3"] = dict(expected_neighbors[run.settings["peer"]])
            if run.host == "ios-01" and run.extra_peer == "young":
                expected_neighbors["10.100.0.3"]["age"] = ios_age("00:00:00", "Established")
        assert observation["rounds"][-1]["value"] == {
            "local_as": run.settings["local_as"], "neighbors": expected_neighbors,
        }
        assert observation["error"] is None
        assert len(observation["rounds"]) == (1 if run.host == "ios-01" else 3)
        for number, acquisition in enumerate(observation["rounds"]):
            assert set(acquisition) == {"round", "value", "timing"}
            assert acquisition["round"] == number
            assert acquisition["value"] == observation["rounds"][-1]["value"]
            from ansible_collections.converg.verify.plugins.plugin_utils.timing import (
                valid_read_timing,
            )
            assert valid_read_timing(acquisition["timing"])
    assert len(evidence["observations"]) == len(plan["reads"])
    for obligation_id, obligation in obligations_by_id.items():
        temporal = obligation["required_samples"] is not None
        basis = "age_witness" if temporal and run.host == "ios-01" else "samples"
        finding = findings_by_id[obligation_id]
        assert finding["evidence_basis"] == (basis if temporal else "point")
        assert finding["evidence_scope"] == (
            ("interval" if basis == "age_witness" else "points") if temporal else "point"
        )
    # Check parsed strings too, so JSON escaping cannot hide raw capture text.
    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)

    for value in strings(evidence):
        assert "\n" not in value
        for capture in ("ios_bgp_summary_established.txt", "eos_bgp_summary_established.json"):
            assert CAPTURES.joinpath(capture).read_text().strip() not in value
        assert "BGP router identifier" not in value
        assert "peerState" not in value
    seal = json.loads((run.run / "seal.json").read_text())
    sealed_lines = (run.run / "tasks.jsonl").read_bytes().splitlines(keepends=True)
    sealed_bytes = b"".join(sealed_lines[:seal["record_count"]])
    assert hashlib.sha256(sealed_bytes).hexdigest() == seal["tasks_sha256"]
    assert seal["record_count"] > 0
    enforcement = next(task for task in run.tasks if task["action"] == "converg.verify.enforce")
    assert enforcement["failed"] is (run.mode == "enforce" and published["status"] == "FAIL")
    assert enforcement["ignored"] is False
    assert published["counts"]["tasks"] == next(
        task["sequence"] - 1 for task in run.tasks if task["action"] == "converg.verify.decide"
    )
    return published, evidence


def assert_rpc_replay(run):
    calls = [json.loads(line) for line in (run.root / "rpc.jsonl").read_text().splitlines()]
    assert len(calls) == (1 if run.host == "ios-01" else 3)
    assert len({call["pid"] for call in calls}) == 1
    assert calls[0]["pid"] != os.getpid()
    assert len({call["socket_path"] for call in calls}) == 1
    for call in calls:
        assert call["host"] == run.host
        assert call["command"] == run.settings["command"]
        assert call["fixture"] == run.settings["fixture"]
        assert call["sha256"] == hashlib.sha256(
            (run.fixture_dir / run.settings["fixture"]).read_bytes()
        ).hexdigest()
        assert stat.S_ISSOCK(Path(call["socket_path"]).stat().st_mode)
    fragments = list(run.run.glob("observations_*.json"))
    assert len(fragments) == 1
    fragment = json.loads(fragments[0].read_text())
    plan = json.loads((run.run / "plan.json").read_text())
    assert fragment["plan_digest"] == plan["digest"]
    assert fragment["device"] == run.host
    assert set(fragment) == {"device", "plan_digest", "observations"}
    assert len(fragment["observations"][0]["rounds"]) == len(calls)
    assert plan["sampling_policy"] == {
        "initial_delay": 5.0, "interval": 5.0, "deadline": 120.0,
        "required_samples": 3, "read_timeout": 30.0, "clock_skew_bound_seconds": 1.0,
    }


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_clean_change_passes_through_persistent_capture_replay(replay, vendor):
    run = run_playbook(replay, vendor=vendor)
    assert run.process.returncode == 0, run.output
    result, evidence = read_result(run)
    assert result["status"] == "PASS"
    assert result["failure_codes"] == []
    assert result["affected_devices"] == [run.host]
    assert result["vendors"] == [run.settings["platform"]]
    assert evidence["intent"]
    assert evidence["obligations"]
    assert all(finding["status"] == "met" for finding in evidence["findings"])
    assert_rpc_replay(run)


def test_unsupported_shell_is_unclaimed_and_audit_preserves_the_same_verdict(replay):
    decisions = []
    for mode, exit_code in (("enforce", 0), ("audit", 0)):
        run = run_playbook(replay, scenario="unsupported", mode=mode)
        assert run.process.returncode == exit_code, run.output
        result, evidence = read_result(run)
        assert result["status"] == "PASS"
        assert result["failure_codes"] == []
        assert "1 unclaimed task" in result["summary"]
        assert result["scope"]["unclaimed"] == [item for item in evidence["coverage"]
                                                if item["disposition"] == "unclaimed"]
        assert result["scope"]["unclaimed"][0]["action"] == "ansible.builtin.shell"
        shell = next(task for task in run.tasks if task["action"] == "ansible.builtin.shell")
        assert shell["host"] == run.host
        assert shell["failed"] is False
        assert_rpc_replay(run)
        decisions.append(evidence["result"])
    assert decisions[0] == decisions[1]


def test_ignored_automation_failure_still_fails(replay):
    run = run_playbook(replay, scenario="ignored_failure")
    assert run.process.returncode == 2, run.output
    result, evidence = read_result(run)
    assert result["status"] == "FAIL"
    assert result["failure_codes"] == ["AUTOMATION_FAILED"]
    assert "Automation failure hidden by ignore_errors" in evidence["problems"][0]["detail"]
    failed = next(task for task in run.tasks if task["action"] == "ansible.builtin.fail")
    assert failed["failed"] is True
    assert failed["ignored"] is True
    assert_rpc_replay(run)


def test_check_mode_cannot_pass(replay):
    run = run_playbook(replay, check=True)
    assert run.process.returncode == 2, run.output
    result, evidence = read_result(run)
    assert result["status"] == "FAIL"
    assert result["failure_codes"] == ["CHECK_MODE_ONLY", "NO_VERIFIABLE_INTENT"]
    assert evidence["observations"] == []
    assert not (run.root / "rpc.jsonl").exists()
    config = next(task for task in run.tasks if task["action"] == run.settings["module"])
    assert config["check_mode"] is True


def test_tag_filter_skipping_the_role_reports_missing_verdict_without_failing(replay):
    run = run_playbook(replay, scenario="role_skipped")
    assert run.process.returncode == 0, run.output
    marker_file = run.run / "missing_verdict.json"
    marker = json.loads(marker_file.read_text())
    assert stat.S_IMODE(marker_file.stat().st_mode) == 0o600
    assert marker["run_id"] == run.run.name
    assert marker["task_count"] == 1
    assert "NOT verified" in marker["reason"]
    assert "verification role probably did not run" in marker["reason"]
    assert "rerun the playbook" in marker["reason"]
    assert run.process.stderr.count("converg captured tasks but never reached a verdict") == 1
    assert "[ERROR]" in run.process.stderr
    assert not (run.run / "verdict.json").exists()
    assert not (run.root / "published.json").exists()
    assert not (run.root / "rpc.jsonl").exists()
    assert not any(task["action"].startswith("converg.verify.") for task in run.tasks)


def test_two_file_verification_has_no_premature_missing_verdict_warning(replay):
    run = run_playbook(replay, split=True)
    assert run.process.returncode == 0, run.output
    result, _evidence = read_result(run)
    assert result["status"] == "PASS"
    assert "never reached a verdict" not in run.output
    assert not (run.run / "missing_verdict.json").exists()


@pytest.mark.parametrize("vendor,age,status", [
    ("ios", "old", "PRESERVED"), ("ios", "young", "REESTABLISHED"), ("eos", "old", "UNKNOWN"),
])
def test_preservation_through_role_and_persistent_transport(replay, vendor, age, status):
    run = run_playbook(replay, vendor=vendor, extra_peer=age)
    assert run.process.returncode == 0, run.output
    result, evidence = read_result(run)
    assert result["status"] == "PASS"
    report = result["preservation"]
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["peer"] == "10.100.0.3"
    assert finding["status"] == status
    assert report["counts"][status.lower()] == 1
    if status == "REESTABLISHED":
        assert "1 re-established during the change window" in result["summary"]
        assert "does not distinguish a flap from recovery" in result["summary"]
        assert finding["in_scope"] is True
    assert result["counts"]["obligations"] == 3
    assert all(item["status"] == "met" for item in evidence["findings"])
    assert_rpc_replay(run)


def test_role_switch_disables_preservation_in_sealed_plan(replay):
    run = run_playbook(replay, preservation=False, extra_peer="young")
    assert run.process.returncode == 0, run.output
    result, _ = read_result(run)
    assert result["status"] == "PASS"
    assert result["preservation"]["findings"] == []
    assert "preservation disabled" in result["summary"]
    plan = json.loads((run.run / "plan.json").read_text())
    assert plan["preservation"]["enabled"] is False
    assert_rpc_replay(run)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_extra_bgp_leaves_pass_with_explicit_sealed_coverage(replay, vendor):
    run = run_playbook(replay, vendor=vendor, scenario="extra_leaves")
    assert run.process.returncode == 0, run.output
    result, evidence = read_result(run)
    assert result["status"] == "PASS"
    assert result["failure_codes"] == []
    assert all(finding["status"] == "met" for finding in evidence["findings"])
    unclaimed = result["scope"]["unclaimed"]
    assert {item["path"] for item in unclaimed} == {
        "config.router_id", f"config.{run.settings['neighbors']}[0].description"}
    assert all(item["reason"] == "no_admission_for_leaf" for item in unclaimed)
    assert "2 unclaimed leaves" in result["summary"]
    plan = json.loads((run.run / "plan.json").read_text())
    from ansible_collections.converg.verify.plugins.plugin_utils import planning
    planning.verify_plan(plan)
    assert evidence["coverage"] == plan["coverage"]
    assert "PRIVATE-DESCRIPTION-3901" not in json.dumps(run.tasks)
    assert "PRIVATE-DESCRIPTION-3901" not in json.dumps(result)
    assert "PRIVATE-DESCRIPTION-3901" not in json.dumps(evidence)
    assert_rpc_replay(run)


def test_certified_day_capture_through_real_actions(replay):
    run = run_playbook(replay, day_capture=True)
    assert run.process.returncode == 0, run.output
    result, evidence = read_result(run)
    assert result["status"] == "PASS"
    assert_rpc_replay(run)
    assert (run.fixture_dir / run.settings["fixture"]).read_bytes() == (
        CAPTURES / "ios_bgp_summary_established_1d.txt").read_bytes()
    witness = evidence["observations"][0]["rounds"][0]["value"]["neighbors"]["10.100.255.2"]["age"]
    assert witness["certified"] is True
    assert witness["seconds"] == 86400
    assert witness["granularity_seconds"] == 3600
    temporal = [item for item in evidence["findings"] if item["evidence_basis"] == "age_witness"]
    assert len(temporal) == 1
    assert temporal[0]["status"] == "met"
    assert temporal[0]["evidence_scope"] == "interval"
    print(f"{run.root}: PASS, one IOS RPC read, temporal age_witness interval")
