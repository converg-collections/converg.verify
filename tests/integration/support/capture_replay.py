# SPDX-License-Identifier: GPL-3.0-or-later
"""Test transport served by ansible-connection, with no device transport."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from pathlib import Path

from ansible.errors import AnsibleConnectionFailure
from ansible.plugins.connection import NetworkConnectionBase

DOCUMENTATION = r"""
name: capture_replay
short_description: Replay committed captures through persistent JSON RPC
options:
  persistent_connect_timeout:
    type: int
    default: 60
  persistent_command_timeout:
    type: int
    default: 30
  persistent_log_messages:
    type: bool
    default: false
  import_modules:
    type: bool
    default: true
    vars:
      - name: ansible_network_import_modules
  fixture_dir:
    type: path
    env:
      - name: CONVERG_TEST_FIXTURE_DIR
  rpc_log:
    type: path
    env:
      - name: CONVERG_TEST_RPC_LOG
  read_delay:
    description: Seconds each read waits before it returns. Off by default.
    type: float
    default: 0
    vars:
      - name: converg_test_read_delay
  fixture_override:
    description: Another committed capture for this host, by file name. Off by default.
    type: str
    vars:
      - name: converg_test_fixture
"""

CAPTURES = {
    "cisco.ios.ios": (
        "show bgp ipv4 unicast summary",
        "ios_bgp_summary_established.txt",
    ),
    "arista.eos.eos": (
        "show ip bgp summary vrf default | json",
        "eos_bgp_summary_established.json",
    ),
}


# The IOS session claim of the replayed neighbor also reads its neighbor detail: the complete record
# ios-01 printed with no graceful shutdown timer (see tests/unit/fixtures/bgp_timer/provenance.json).
DETAILS = {
    "cisco.ios.ios": {
        "show ip bgp neighbors 10.100.0.2": "bgp_timer/no_timer_detail.txt",
        # Deliberately mismatched response for the templated wrong-peer tests: the capture
        # still describes .2, never .3. This is not a capture of an absent neighbor's output.
        "show ip bgp neighbors 10.100.0.3": "bgp_timer/no_timer_detail.txt",
        "show ip bgp neighbors 10.100.255.2": "bgp_timer/no_timer_detail.txt",
    },
}


class Connection(NetworkConnectionBase):
    transport = "capture_replay"

    def _connect(self):
        self._connected = True
        return self

    def get(self, command=None):
        expected, filename = CAPTURES[self._network_os]
        if self._network_os == "arista.eos.eos" and command == "show clock | json":
            filename = "eos_clock_silent.json"
        elif command == expected:
            filename = self.get_option("fixture_override") or filename
        elif command in DETAILS.get(self._network_os, {}):
            filename = DETAILS[self._network_os][command]
        else:
            raise AnsibleConnectionFailure(f"unexpected replay command: {command!r}")
        delay = float(self.get_option("read_delay") or 0)
        if delay:
            time.sleep(delay)
        try:
            raw = (Path(self.get_option("fixture_dir")) / filename).read_bytes()
        except FileNotFoundError:
            # The recorded failure must be identical in every checkout.
            raise AnsibleConnectionFailure(f"replay fixture unavailable: {filename}") from None
        socket_path = Path(self.socket_path)
        if not stat.S_ISSOCK(socket_path.stat().st_mode):
            raise AnsibleConnectionFailure("ansible-connection did not create a Unix socket")
        record = {
            "host": self._play_context.remote_addr,
            "command": command,
            "fixture": filename,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "socket_path": str(socket_path),
            "pid": os.getpid(),
        }
        with Path(self.get_option("rpc_log")).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        return raw.decode("utf-8")
