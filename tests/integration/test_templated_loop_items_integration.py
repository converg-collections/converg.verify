"""Each item of a templated loop is verified, and a wrong item fails the run.

The run fails only when the sampling deadline expires, so each takes about two minutes.
The helpers are those of test_templated_arguments_integration.py.
"""

from __future__ import annotations

import json

import pytest
from test_persistent_replay_integration import (  # noqa: F401  (replay fixtures)
    PLATFORMS,
    replay,
    replay_direct,
    run_playbook,
)
from test_templated_arguments_integration import WRONG_PEER, change, verdict, with_vars


@pytest.mark.slow
@pytest.mark.parametrize("vendor,harness", [
    ("ios", "replay"), ("ios", "replay_direct"), ("eos", "replay"),
], ids=["ios-subprocess", "ios-worker", "eos-subprocess"])
def test_loop_items_are_verified_each(request, vendor, harness):
    fixture = request.getfixturevalue(harness)
    settings = PLATFORMS[vendor]
    args = {"config": {"as_number": settings["local_as"], settings["neighbors"]: [{
        "neighbor_address": "{{ item.peer }}", "remote_as": "{{ item.remote_as }}"}]},
        "state": "merged"}
    peers = [{"peer": settings["peer"], "remote_as": settings["remote_as"]},
             {"peer": WRONG_PEER, "remote_as": settings["remote_as"]}]
    # Without index_var or extended, ansible-core reports no loop index to the callback.
    transform = with_vars(change(vendor, args, loop="{{ bgp_peers }}",
                                 loop_control={"index_var": "bgp_index"}),
                          play={"bgp_peers": peers}, vendor=vendor)
    run = run_playbook(fixture, vendor=vendor, scenario="loop", transform=transform, timeout=400)
    assert run.process.returncode == 2, run.output
    result, evidence = verdict(run)
    assert result["status"] == "FAIL"
    assert "STATE_MISMATCH" in result["failure_codes"]
    assert WRONG_PEER in json.dumps(evidence["findings"])
    items = [task for task in run.tasks if task["action"] == settings["module"]]
    assert [task["loop_index"] for task in items] == [0, 1]
    assert [task["fields"]["neighbors"][0]["neighbor_address"] for task in items] == [
        settings["peer"], WRONG_PEER]
