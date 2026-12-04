"""A fleet observed one device after another through the persistent replay harness.

The harness, fixtures and fleet runner are those of test_persistent_replay_integration.py.
This run reads fifty devices and takes several minutes, so it has its own file and an
xdist worker of its own under --dist loadfile.
"""

from __future__ import annotations

import pytest
from test_persistent_replay_integration import replay, run_fleet  # noqa: F401  (replay fixture)


@pytest.mark.slow
def test_serial_fleet_is_not_timed_out_by_queue_time(replay):  # noqa: F811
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
