"""A fleet observed one device after another through the persistent replay harness.

The harness, fixtures and fleet runner are those of test_persistent_replay_integration.py.
This run reads its devices one after another for more than the 120 second deadline, so
it has its own file and an xdist worker of its own under --dist loadfile.
"""

from __future__ import annotations

import pytest
from test_persistent_replay_integration import replay, run_fleet  # noqa: F401  (replay fixture)

# Each device takes two reads of READ_DELAY seconds, one after another. Under the kit
# recorder only those reads move the fixture clock, so the last device's first read
# is at S + 5 + 11 * 2 * 5.5 = S + 126 there. On the real clock about 1.4 s of Ansible
# work per device adds to that (near S + 141 on an idle machine), and the run fits
# in three minutes.
DEVICES = 12
READ_DELAY = 5.5
READS_PER_DEVICE = 2


@pytest.mark.slow
def test_serial_fleet_is_not_timed_out_by_queue_time(replay):  # noqa: F811
    """Devices read one after another all pass, although the last ones are read after S + 120."""
    fleet = run_fleet(replay, vendor="ios", count=DEVICES, read_delay=READ_DELAY)
    assert fleet.process.returncode == 0, fleet.output
    policy = fleet.plan["sampling_policy"]
    assert policy["overall_horizon"] == DEVICES * 150
    assert len(fleet.fragments) == DEVICES
    assert fleet.verdict["status"] == "PASS", fleet.verdict
    assert "CONVERGENCE_TIMEOUT" not in fleet.verdict["failure_codes"]
    assert all(entry["error"] is None for entry in fleet.timing.values())
    # The discriminator: under the sealed-start deadline these devices would have
    # expired before their first read. Fail loudly if the run was too fast to show it.
    late = [device for device, entry in fleet.timing.items()
            if entry["first_read"] >= policy["deadline"]]
    assert late, fleet.timing
    assert max(entry["last_read_end"] for entry in fleet.timing.values()) > policy["deadline"]
    # Queue time alone must carry the last device at least one sampling interval past
    # the deadline, on any machine: the reads before it already take that long.
    assert len(fleet.plan["reads"]) == READS_PER_DEVICE * DEVICES
    margin = policy["interval"]
    assert (policy["initial_delay"] + (DEVICES - 1) * READS_PER_DEVICE * READ_DELAY
            >= policy["deadline"] + margin)
    queue = max(entry["first_read"] for entry in fleet.timing.values())
    assert queue >= policy["deadline"] + margin, fleet.timing
