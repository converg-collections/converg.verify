"""A wrong templated value fails through real ansible-playbook on both execution routes.

The run fails only when the sampling deadline expires, so it runs on the fixture clock.
The helpers are those of test_templated_arguments_integration.py.
"""

from __future__ import annotations

import json

from test_persistent_replay_integration import (  # noqa: F401  (replay fixtures)
    replay,
    replay_direct,
)
from test_templated_arguments_integration import (  # noqa: F401  (route and clock fixtures)
    WRONG_PEER,
    config_record,
    failed_by_deadline,
    fixture_clock,
    route,
    run_templated,
)


def test_templated_wrong_peer_fails(route, fixture_clock):  # noqa: F811
    run = run_templated(route, peer=WRONG_PEER, scenario="templated_wrong")
    assert run.process.returncode == 2, run.output
    _result, evidence = failed_by_deadline(
        run, fixture_clock, [None, "STATE_MISMATCH", "STATE_MISMATCH"])
    assert config_record(run)["fields"]["neighbors"][0]["neighbor_address"] == WRONG_PEER
    assert WRONG_PEER in json.dumps(evidence["findings"])
