"""A wrong templated value fails through real ansible-playbook on both execution routes.

The run fails only when the sampling deadline expires, so each takes about two minutes.
The helpers are those of test_templated_arguments_integration.py.
"""

from __future__ import annotations

import json

import pytest
from test_persistent_replay_integration import (  # noqa: F401  (replay fixtures)
    replay,
    replay_direct,
)
from test_templated_arguments_integration import (  # noqa: F401  (route fixture)
    WRONG_PEER,
    config_record,
    route,
    run_templated,
    verdict,
)


@pytest.mark.slow
def test_templated_wrong_peer_fails(route):  # noqa: F811
    run = run_templated(route, peer=WRONG_PEER, scenario="templated_wrong")
    assert run.process.returncode == 2, run.output
    result, evidence = verdict(run)
    assert result["status"] == "FAIL"
    assert "STATE_MISMATCH" in result["failure_codes"]
    assert config_record(run)["fields"]["neighbors"][0]["neighbor_address"] == WRONG_PEER
    assert WRONG_PEER in json.dumps(evidence["findings"])
