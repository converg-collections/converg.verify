"""Run the verification chain with real Ansible and replayed device captures.

COVERED: socket creation, persistent RPC, the real observe action, normalization,
seal, decide, the role, the callback, evidence, enforce.
NOT COVERED: SSH, network_cli, cliconf selection, and a real device. The live lab
proof in lab/RUNBOOK.md covers those.

ansible-connection creates the Unix socket and exposes the test connection's
get(command=...) through JSON RPC. The unchanged observe action reads
self._connection.socket_path and calls Connection(socket_path).get(...).
The test connection returns committed device captures. Synthetic variants are named below.
Vendor config modules are test stubs. They do not configure a device, but they
validate with the installed vendor's own argument spec. The direct execution
tests run them through netcommon's network action in the worker, as the vendor
action plugins do. No cliconf plugin is used. The production sampling policy and
its delays remain in effect.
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
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from ansible.module_utils.connection import Connection
from ansible.module_utils.connection import ConnectionError as RpcError
from ansible_collections.converg.verify.plugins.plugin_utils.age import eos_age
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ios_bgp import _age as ios_age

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


VENDOR_COLLECTIONS = Path.home() / ".ansible/collections/ansible_collections"
ARGSPEC = "plugins/module_utils/network/{vendor}/argspec/bgp_global/bgp_global.py"


@pytest.fixture()
def replay(tmp_path):
    yield from _replay(tmp_path, direct_execution=False)


@pytest.fixture()
def replay_direct(tmp_path):
    yield from _replay(tmp_path, direct_execution=True)


def _replay(tmp_path, *, direct_execution):
    assert ANSIBLE_PLAYBOOK.is_file(), "the integration gate requires .venv-dev"
    collections = tmp_path / "collections/ansible_collections"
    own = collections / "converg"
    own.mkdir(parents=True)
    (own / "verify").symlink_to(REPO, target_is_directory=True)
    stub = (SUPPORT / "bgp_global.py").read_text(encoding="utf-8")
    for namespace, vendor in (("cisco", "ios"), ("arista", "eos")):
        # The vendor's own argument spec, so the stub module and converg's argument
        # rebuild validate exactly as the real module does.
        source = VENDOR_COLLECTIONS / namespace / vendor / ARGSPEC.format(vendor=vendor)
        if not source.is_file():
            pytest.skip(f"the {namespace}.{vendor} collection is not installed in {VENDOR_COLLECTIONS}")
        argspec = collections / namespace / vendor / ARGSPEC.format(vendor=vendor)
        argspec.parent.mkdir(parents=True)
        shutil.copyfile(source, argspec)
        modules = collections / namespace / vendor / "plugins/modules"
        modules.mkdir(parents=True)
        (modules / f"{vendor}_bgp_global.py").write_text(
            stub.replace("cisco.ios.plugins.module_utils.network.ios",
                         f"{namespace}.{vendor}.plugins.module_utils.network.{vendor}"),
            encoding="utf-8",
        )
        if direct_execution:
            action = collections / namespace / vendor / "plugins/action"
            action.mkdir(parents=True)
            shutil.copyfile(SUPPORT / "network_action.py", action / f"{vendor}.py")
    if direct_execution:
        netcommon = VENDOR_COLLECTIONS / "ansible/netcommon"
        if not netcommon.is_dir():
            pytest.skip(f"ansible.netcommon is not installed in {VENDOR_COLLECTIONS}")
        (collections / "ansible").mkdir()
        (collections / "ansible/netcommon").symlink_to(netcommon, target_is_directory=True)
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
                # A daemon that removes its socket between the listing and this
                # check is already gone.
                if path.is_socket():
                    _close_daemon(path)


def _close_daemon(path, grace=5.0):
    """Stop a leftover connection daemon, or prove it is already stopping.

    A daemon that is already shutting down resets a request queued on its
    socket and then removes the socket file. Only a socket that outlives the
    grace period means a daemon was left running.
    """
    try:
        Connection(str(path)).close()
    except RpcError:
        deadline = time.monotonic() + grace
        while path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        if path.exists():
            raise


def run_playbook(replay, *, vendor="ios", scenario="clean", mode="enforce", check=False,
                 split=False, preservation=True, extra_peer=None, day_capture=False,
                 neighbor_extra=None, transform=None, timeout=120, devices=1, extra_vars=None,
                 environment_update=None, expect_run=True):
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
                "ansible_host": host,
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
    for number in range(2, devices + 1):
        inventory["all"]["hosts"][f"{vendor}-{number:02d}"] = dict(inventory["all"]["hosts"][host])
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
        if vendor == "ios":
            # A bgp block would add the module's nested defaults as further leaves.
            config["default_metric"] = 10
        else:
            config["router_id"] = "10.255.0.1"
        config[settings["neighbors"]][0]["description"] = "PRIVATE-DESCRIPTION-3901"
    if neighbor_extra:
        changes[0][settings["module"]]["config"][settings["neighbors"]][0].update(neighbor_extra)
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
            "hosts": ":".join(f"{vendor}-{number:02d}" for number in range(1, devices + 1)),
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
    if transform is not None:
        transform(playbook, root)
    for name, document in (("inventory.yml", inventory), ("playbook.yml", playbook)):
        (root / name).write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    environment = dict(replay.environment)
    environment.update({
        "CONVERG_CAPTURE_DIR": str(root / "spool"),
        "CONVERG_TEST_RPC_LOG": str(root / "rpc.jsonl"),
        "CONVERG_TEST_MODULE_LOG": str(root / "module.jsonl"),
        **(environment_update or {}),
    })
    fixture_dir = CAPTURES
    if day_capture:
        fixture_dir = root / "day-capture"
        fixture_dir.mkdir()
        # The transport uses its existing filename; the capture bytes are unchanged.
        shutil.copyfile(CAPTURES / "ios_bgp_summary_established_1d.txt",
                        fixture_dir / settings["fixture"])
        copy_detail(fixture_dir, settings["peer"])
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
        if vendor == "eos":
            shutil.copyfile(CAPTURES / "eos_clock_silent.json", fixture_dir / "eos_clock_silent.json")
        else:
            copy_detail(fixture_dir, settings["peer"])
        (fixture_dir / settings["fixture"]).write_text(raw)
        environment["CONVERG_TEST_FIXTURE_DIR"] = str(fixture_dir)
    files = [root / "playbook.yml"]
    if split is True:
        files = [root / "change.yml", root / "verify.yml"]
        for path, play in zip(files, playbook, strict=True):
            path.write_text(yaml.safe_dump([play], sort_keys=False), encoding="utf-8")
    elif split:
        # Named files: the first holds the first play, the second holds the rest.
        files = [root / name for name in split]
        for path, plays in zip(files, (playbook[:1], playbook[1:]), strict=True):
            path.write_text(yaml.safe_dump(plays, sort_keys=False), encoding="utf-8")
    command = [str(ANSIBLE_PLAYBOOK), "-i", str(root / "inventory.yml"), *map(str, files)]
    for key, value in (extra_vars or {}).items():
        command.extend(["-e", f"{key}={value}"])
    if check:
        command.append("--check")
    if scenario == "role_skipped":
        command.extend(["--tags", "change"])
    process = subprocess.run(
        command, cwd=root, env=environment, capture_output=True, text=True, timeout=timeout,
        check=False,
    )
    (root / "stdout.txt").write_text(process.stdout, encoding="utf-8")
    (root / "stderr.txt").write_text(process.stderr, encoding="utf-8")
    if not expect_run:
        return SimpleNamespace(root=root, process=process, output=process.stdout + process.stderr)
    runs = list((root / "spool").iterdir())
    assert len(runs) == 1, process.stdout + process.stderr
    tasks = [json.loads(line) for line in (runs[0] / "tasks.jsonl").read_text().splitlines()]
    return SimpleNamespace(
        root=root, run=runs[0], process=process, tasks=tasks, settings=settings, host=host,
        mode=mode, preservation=preservation, fixture_dir=fixture_dir, extra_peer=extra_peer,
        day_capture=day_capture,
        output=process.stdout + process.stderr,
    )


def copy_detail(directory, peer):
    target = directory / "bgp_timer/no_timer_detail.txt"
    target.parent.mkdir()
    # SYNTHETIC for the day-age case: change only the peer address to match its summary.
    raw = (CAPTURES / "bgp_timer/no_timer_detail.txt").read_text()
    target.write_text(raw.replace("10.100.0.2", peer))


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
        "required_samples",
    }
    plan = json.loads((run.run / "plan.json").read_text())
    assert evidence["reads"] == plan["reads"]
    assert evidence["required_samples"] == plan["sampling_policy"]["required_samples"]
    assert plan["devices"] == sorted({read["device"] for read in plan["reads"]})
    assert plan["devices"] == sorted({item["subject"]["device"] for item in plan["intents"]})
    for item in evidence["obligations"]:
        expected_reads = [read["read"] for read in plan["reads"]
                          if read["read_id"] != "bgp.neighbor_detail" or item["kind"] == "bgp.session.established"]
        assert item["reads"] == expected_reads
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
        sealed_read = next(r for r in plan["reads"] if r["read"] == observation["read"])
        if sealed_read["read_id"] == "platform.clock":
            from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import (
                parse_clock,
            )
            assert observation["rounds"][-1]["value"] == parse_clock((CAPTURES / "eos_clock_silent.json").read_text())
            assert len(observation["rounds"]) == 3 and observation["error"] is None
            continue
        expected_neighbors = {run.settings["peer"]: {
            "state": "Established", "remote_as": run.settings["remote_as"], "prefixes": 0,
            "raw_state": "0" if run.host == "ios-01" else "Established",
            "age": (ios_age("1d00h" if run.day_capture else "00:01:57", "Established") if run.host == "ios-01"
                    else eos_age(1789589180.540305, "Established")),
        }}
        if run.extra_peer is not None:
            expected_neighbors["10.100.0.3"] = dict(expected_neighbors[run.settings["peer"]])
            if run.host == "ios-01" and run.extra_peer == "young":
                expected_neighbors["10.100.0.3"]["age"] = ios_age("00:00:00", "Established")
        if sealed_read["read_id"] == "bgp.neighbor_detail":
            assert sealed_read["parameters"] == {"peer": run.settings["peer"]}
            expected = {"neighbors": {run.settings["peer"]: {
                "remote_as": run.settings["remote_as"], "graceful_timer": "none", "state": "Established"}}}
        else:
            assert sealed_read["read_id"] == "bgp.summary"
            expected = {"local_as": run.settings["local_as"], "neighbors": expected_neighbors}
        assert observation["rounds"][-1]["value"] == expected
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
    fixtures = {run.settings["command"]: run.settings["fixture"]}
    if run.host == "ios-01":
        fixtures[f"show ip bgp neighbors {run.settings['peer']}"] = "bgp_timer/no_timer_detail.txt"
    else:
        fixtures["show clock | json"] = "eos_clock_silent.json"
    rounds = 1 if run.host == "ios-01" else 3
    assert Counter(call["command"] for call in calls) == Counter({command: rounds for command in fixtures})
    assert len({call["pid"] for call in calls}) == 1
    assert calls[0]["pid"] != os.getpid()
    assert len({call["socket_path"] for call in calls}) == 1
    for call in calls:
        assert call["host"] == run.host
        expected_fixture = fixtures[call["command"]]
        assert call["fixture"] == expected_fixture
        assert call["sha256"] == hashlib.sha256(
            (run.fixture_dir / expected_fixture).read_bytes()
        ).hexdigest()
        assert stat.S_ISSOCK(Path(call["socket_path"]).stat().st_mode)
    fragments = list(run.run.glob("observations_*.json"))
    assert len(fragments) == 1
    fragment = json.loads(fragments[0].read_text())
    plan = json.loads((run.run / "plan.json").read_text())
    assert fragment["plan_digest"] == plan["digest"]
    assert fragment["device"] == run.host
    assert set(fragment) == {"device", "plan_digest", "observations"}
    assert sum(len(o["rounds"]) for o in fragment["observations"]) == len(calls)
    assert plan["sampling_policy"] == {
        "initial_delay": 5.0, "interval": 5.0, "deadline": 120.0,
        "required_samples": 3, "read_timeout": 30.0, "clock_skew_bound_seconds": 1.0,
        "clock_drift_bound_ppm": 100,
        "acquisition_budget": 115.0, "overall_horizon": 150.0,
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


def change_before_the_scope(playbook, root):
    """A first file changes the device before the scoped file opens the capture."""
    playbook.insert(0, {"name": "Change the device outside the capture scope", "hosts": "ios-01",
                        "gather_facts": False, "tasks": [{"name": "Unverified change",
                                                          "ansible.builtin.shell": "true",
                                                          "changed_when": True}]})


@pytest.mark.parametrize("scope", ["verify.yml", "change.yml", "converge.yml", "second-holds-change"])
def test_capture_scope_never_passes_on_a_change_it_did_not_capture(replay, scope):
    setting = {"CONVERG_CAPTURE_PLAYBOOKS": scope}
    if scope == "second-holds-change":
        # Without the rule this run would pass on the second file's change alone.
        run = run_playbook(replay, split=("first.yml", "converge.yml"), scenario="scope-second",
                           transform=change_before_the_scope,
                           environment_update={"CONVERG_CAPTURE_PLAYBOOKS": "converge.yml"})
        assert run.process.returncode != 0, run.output
        published = json.loads((run.root / "published.json").read_text())
        assert published["status"] == "FAIL"
        assert published["failure_codes"][0] == "CAPTURE_MISSING"
        assert "first.yml" in published["summary"]
        assert not any(task["task_name"] == "Unverified change" for task in run.tasks)
        assert "converg PASS" not in run.output
        return
    if scope == "converge.yml":
        # The scope names a playbook that never runs: no capture opens and the role fails closed.
        run = run_playbook(replay, split=True, scenario="scope-none", environment_update=setting,
                           expect_run=False)
        assert run.process.returncode != 0, run.output
        assert not (run.root / "spool").exists()
        assert "skipped by the capture scope" in run.process.stdout
        assert "CONVERG_CAPTURE_PLAYBOOKS=converge.yml" in run.process.stdout
        assert "converg PASS" not in run.output
        assert not (run.root / "published.json").exists()
        return
    run = run_playbook(replay, split=True, scenario=f"scope-{scope}", environment_update=setting)
    document = json.loads((run.run / "run.json").read_text())
    assert document["capture_scope"]["opened_by"] == scope
    if scope == "change.yml":
        # The run opens at the change; the verification file is captured because it is open.
        assert run.process.returncode == 0, run.output
        result, _evidence = read_result(run)
        assert result["status"] == "PASS"
        assert document["capture_scope"]["skipped_before_open"] == []
        return
    # The change ran before the capture opened: the run fails, never verifies nothing.
    assert run.process.returncode != 0, run.output
    published = json.loads((run.root / "published.json").read_text())
    assert published == json.loads((run.run / "verdict.json").read_text())
    assert published["status"] == "FAIL"
    # The verdict adds NO_VERIFIABLE_INTENT to any plan without obligations.
    assert published["failure_codes"] == ["CAPTURE_MISSING", "NO_VERIFIABLE_INTENT"]
    assert "change.yml" in published["summary"]
    assert "outside the capture scope" in published["summary"]
    assert document["capture_scope"]["skipped_before_open"] == ["change.yml"]
    assert "converg PASS" not in run.output


@pytest.mark.parametrize("vendor,age,status", [
    ("ios", "old", "PRESERVED"), ("ios", "young", "REESTABLISHED"), ("eos", "old", "HEALTHY_AT_READ"),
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
    if status == "HEALTHY_AT_READ":
        # These original captures are eleven days apart, beyond the nine-day certified range.
        assert finding["evidence_scope"] == "point"
        assert finding["healthy_at_start"] == "UNKNOWN"
        assert finding["in_scope"] is True
        assert "age is outside the certified range" in finding["detail"]
        assert finding["evidence"]["age"]["seconds"] > 777600
        assert finding["evidence"]["age"]["certified"] is False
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
    extra = "config.default_metric" if vendor == "ios" else "config.router_id"
    assert {item["path"] for item in unclaimed} == {
        extra, f"config.{run.settings['neighbors']}[0].description"}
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
    summary = next(read["read"] for read in evidence["reads"] if read["read_id"] == "bgp.summary")
    observation = next(item for item in evidence["observations"] if item["read"] == summary)
    witness = observation["rounds"][0]["value"]["neighbors"]["10.100.255.2"]["age"]
    assert witness["certified"] is True
    assert witness["seconds"] == 86400
    assert witness["granularity_seconds"] == 3600
    temporal = [item for item in evidence["findings"] if item["evidence_basis"] == "age_witness"]
    assert len(temporal) == 1
    assert temporal[0]["status"] == "met"
    assert temporal[0]["evidence_scope"] == "interval"
    print(f"{run.root}: PASS, two IOS RPC reads, temporal age_witness interval")


def run_fleet(replay, *, vendor, count, read_delay=0.0, fixtures=None, timeout=900):
    """Run one change over `count` devices and verify it from a localhost play.

    The role is unchanged, so the devices are observed one after another. The
    replay transport can slow every read and give chosen hosts another capture.
    """
    settings = dict(PLATFORMS[vendor])
    root = replay.root / f"{vendor}-fleet-{count}"
    root.mkdir()
    devices = {}
    for number in range(1, count + 1):
        name = f"{vendor}-{number:02d}"
        devices[name] = {
            "ansible_connection": "capture_replay",
            "ansible_network_os": settings["platform"],
            "ansible_python_interpreter": sys.executable,
            "converg_test_read_delay": read_delay,
        }
        if fixtures and name in fixtures:
            devices[name]["converg_test_fixture"] = fixtures[name]
    inventory = {"all": {
        "hosts": {"localhost": {"ansible_connection": "local",
                                "ansible_python_interpreter": sys.executable}},
        "children": {"devices": {"hosts": devices}},
    }}
    playbook = [
        {
            "name": "Apply the change",
            "hosts": "devices",
            "gather_facts": False,
            "tasks": [{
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
            }],
        },
        {
            "name": "Verify the captured change",
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {"converg_mode": "audit", "converg_artifact_dir": str(root / "evidence")},
            "roles": [{"role": "converg.verify.run"}],
        },
    ]
    for name, document in (("inventory.yml", inventory), ("playbook.yml", playbook)):
        (root / name).write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    environment = dict(replay.environment)
    environment.update({
        "CONVERG_CAPTURE_DIR": str(root / "spool"),
        "CONVERG_TEST_RPC_LOG": str(root / "rpc.jsonl"),
    })
    started = time.monotonic()
    process = subprocess.run(
        [str(ANSIBLE_PLAYBOOK), "-i", str(root / "inventory.yml"), str(root / "playbook.yml")],
        cwd=root, env=environment, capture_output=True, text=True, timeout=timeout, check=False,
    )
    wall = time.monotonic() - started
    (root / "stdout.txt").write_text(process.stdout, encoding="utf-8")
    (root / "stderr.txt").write_text(process.stderr, encoding="utf-8")
    runs = list((root / "spool").iterdir())
    assert len(runs) == 1, process.stdout + process.stderr
    run = runs[0]
    plan = json.loads((run / "plan.json").read_text())
    verdict = json.loads((run / "verdict.json").read_text())
    evidence = json.loads(next((root / "evidence").glob("*.json")).read_bytes())
    fragments = {
        fragment["device"]: fragment
        for fragment in (json.loads(path.read_text()) for path in run.glob("observations_*.json"))
    }
    # Timing comes from the stored evidence: S from the plan, F and the last read
    # end from each fragment's own brackets.
    start = plan["observation_started_at"]
    timing = {}
    for device, fragment in sorted(fragments.items()):
        rounds = [item for record in fragment["observations"] for item in record["rounds"]]
        firsts = [item["timing"]["read_started_monotonic"] for item in rounds if item["round"] == 0]
        timing[device] = {
            "first_read": min(firsts) - start if firsts else None,
            "last_round_start": max(
                (item["timing"]["read_started_monotonic"] for item in rounds), default=start) - start,
            "last_read_end": max(
                (item["timing"]["read_ended_monotonic"] for item in rounds), default=start) - start,
            "error": fragment["observations"][0]["error"],
        }
    (root / "timing.json").write_text(json.dumps({"wall_seconds": wall, "devices": timing}, indent=2))
    latest = max((entry["last_read_end"] for entry in timing.values()), default=0)
    print(f"{vendor} fleet of {count}: {verdict['status']} {verdict['failure_codes']}, "
          f"wall {wall:.0f} s, last read end S+{latest:.0f} s")
    return SimpleNamespace(root=root, process=process, plan=plan, verdict=verdict,
                           evidence=evidence, fragments=fragments, timing=timing,
                           output=process.stdout + process.stderr)


@pytest.mark.slow
def test_serial_fleet_is_not_timed_out_by_queue_time(replay):
    """Fifty devices read one after another all pass, although most are read after S + 120."""
    fleet = run_fleet(replay, vendor="ios", count=50, read_delay=3)
    assert fleet.process.returncode == 0, fleet.output
    policy = fleet.plan["sampling_policy"]
    assert policy["overall_horizon"] == 50 * 150
    assert len(fleet.fragments) == 50
    assert fleet.verdict["status"] == "PASS", fleet.verdict
    assert "CONVERGENCE_TIMEOUT" not in fleet.verdict["failure_codes"]
    assert all(entry["error"] is None for entry in fleet.timing.values())
    # The discriminator: under the sealed-start deadline these devices would have
    # expired before their first read. Fail loudly if the run was too fast to show it.
    late = [device for device, entry in fleet.timing.items()
            if entry["first_read"] >= policy["deadline"]]
    assert late, fleet.timing
    assert max(entry["last_read_end"] for entry in fleet.timing.values()) > policy["deadline"]


@pytest.mark.slow
def test_late_device_that_never_settles_times_out_on_its_own_budget(replay):
    fleet = run_fleet(replay, vendor="eos", count=3, fixtures={"eos-03": "eos_bgp_summary_idle.json"})
    assert fleet.process.returncode == 0, fleet.output
    policy = fleet.plan["sampling_policy"]
    assert fleet.verdict["status"] == "FAIL"
    assert "CONVERGENCE_TIMEOUT" in fleet.verdict["failure_codes"]
    assert "OBSERVATION_FAILED" not in fleet.verdict["failure_codes"]
    late = fleet.timing["eos-03"]
    assert late["error"] == "observation deadline expired"
    # Its budget ran from its own first read, so it kept reading past S + 120 and
    # stopped before F + 115.
    assert late["first_read"] > policy["initial_delay"]
    assert late["last_round_start"] > policy["deadline"]
    assert late["last_read_end"] < late["first_read"] + policy["acquisition_budget"]
    for finding in fleet.evidence["findings"]:
        if (finding["device"] == "eos-03" and any(
                item["obligation_id"] == finding["obligation_id"] and item["required_samples"] is not None
                for item in fleet.plan["obligations"])):
            assert finding["code"] == "CONVERGENCE_TIMEOUT"
        else:
            assert finding["status"] == "met" and finding["code"] is None, finding


def _module_runs(run):
    return [json.loads(line) for line in (run.root / "module.jsonl").read_text().splitlines()]


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_clean_change_passes_when_the_module_runs_in_the_worker(replay_direct, vendor):
    # netcommon runs the module in the worker. From ansible-core 2.21 that returns
    # no invocation, so converg rebuilds the arguments from the task.
    run = run_playbook(replay_direct, vendor=vendor)
    assert run.process.returncode == 0, run.output
    assert _module_runs(run) == [{"direct_execution": True}]
    result, _evidence = read_result(run)
    assert result["status"] == "PASS"
    assert result["failure_codes"] == []
    config = next(task for task in run.tasks if task["action"] == run.settings["module"])
    assert config["args_available"] is True
    assert config["arg_keys"] == ["config", "running_config", "state"]
    assert config["fields"]["as_number"] == str(run.settings["local_as"])
    assert config["fields"]["state"] == "merged"
    assert config["fields"]["neighbors"] == [{
        "neighbor_address": run.settings["peer"], "remote_as": str(run.settings["remote_as"])}]
    assert_rpc_replay(run)


SECRET = "Pa55-must-not-be-recorded"


@pytest.mark.parametrize("vendor,direct", [
    ("ios", True), ("eos", True), ("ios", False), ("eos", False),
])
def test_a_module_no_log_option_never_reaches_converg_output(tmp_path, vendor, direct):
    environment = _replay(tmp_path, direct_execution=direct)
    replay = next(environment)
    try:
        extra = ({"password_options": {"pass_key": SECRET}} if vendor == "ios"
                 else {"encryption_password": {"type": 7, "password": SECRET}})
        run = run_playbook(replay, vendor=vendor, neighbor_extra=extra)
        assert run.process.returncode == 0, run.output
        assert _module_runs(run) == [{"direct_execution": direct}]
        result, _evidence = read_result(run)
        assert result["status"] == "PASS"
        config = next(task for task in run.tasks if task["action"] == run.settings["module"])
        assert config["args_available"] is True
        for path in (*run.run.iterdir(), *(run.root / "evidence").iterdir(), run.root / "published.json"):
            assert SECRET not in path.read_text(encoding="utf-8"), path
    finally:
        environment.close()
