"""Vendor modules run in the Ansible worker, and module no_log options, through persistent replay.

The harness and fixtures are those of test_persistent_replay_integration.py. These tests
have their own file so --dist loadfile can run them beside the other replay tests.
"""

from __future__ import annotations

import json

import pytest
from test_persistent_replay_integration import (  # noqa: F401  (replay fixtures)
    _replay,
    assert_rpc_replay,
    read_result,
    replay_direct,
    run_playbook,
)


def _module_runs(run):
    return [json.loads(line) for line in (run.root / "module.jsonl").read_text().splitlines()]


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_clean_change_passes_when_the_module_runs_in_the_worker(replay_direct, vendor):  # noqa: F811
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
