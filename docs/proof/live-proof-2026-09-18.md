# converg live proof, 2026-09-18

The first live proof of converg on real devices. All five scenarios ran against a
c8000v and a cEOS. All five passed. The lab was restored to its unpeered baseline and verified.

## Environment

| Item | Value |
| --- | --- |
| Controller | this repository's `.venv-dev`, ansible-core 2.20.8, CPython 3.14.7, paramiko 5.0.0 |
| Collection | converg.verify 0.1.0, built and installed from this tree |
| Vendor collections | cisco.ios 11.4.2, arista.eos 12.2.0, ansible.netcommon 8.5.3 |
| ios-01 | Cisco c8000v IOS-XE 17.06.05, AS 65001, 10.100.0.1/30 |
| eos-01 | Arista cEOS 4.32.0F, AS 65002, 10.100.0.2/30 |
| Reachability | SSH tunnel from the controller to the lab host, ports 46011 and 46012 |

The lab host runs ansible-core 2.16.16, which is outside the collection contract
(`requires_ansible: ">=2.20.0,<2.21.0"`). The proof therefore ran from the controller on
2.20.8. `meta/runtime.yml` was not changed.

Baseline before the proof, matching the committed fixtures: both devices running BGP with
zero configured neighbors. `show bgp ipv4 unicast summary` on ios-01 returns EMPTY output.
`show ip bgp summary vrf default | json` on eos-01 returns the full envelope with
`"peers": {}`.

## Results

| # | Scenario | Status | Failure codes | Ansible exit | Evidence |
| --- | --- | --- | --- | --- | --- |
| 1 | Automation adds the neighbor on both vendors | PASS | none | 0 | `converg-e4e4a8db...json` sha256 `6b505840f334359b` |
| 2 | Out of band filter blocks the session | FAIL | `CONVERGENCE_TIMEOUT` | 2 | `converg-1f3cd579...json` sha256 `00d9142c49b66c64` |
| 3 | Filter removed, PASS returns | PASS | none | 0 | `converg-81863e9e...json` sha256 `5f589b4506813ac2` |
| 4 | Unsupported task on a network host | FAIL | `TASK_UNSUPPORTED` | 2 | `converg-52106e3d...json` sha256 `ac49540a752fa4b0` |
| 5 | Vendor failure hidden by `ignore_errors` | FAIL | `AUTOMATION_FAILED` | 2 | `converg-9cb4d228...json` sha256 `fe4a5c7d04e7c803` |

Every evidence file was written mode `0600` and contains no raw device text.

### Scenario 1

`converg PASS: 8 obligations met on 2 devices`

Four obligations per device: BGP process present with the expected local AS, neighbor
configured with the expected remote AS, IPv4 unicast active, session Established.

Confirmed independently after the run, by reading the devices outside converg:

    ios-01   10.100.0.2  4  65002  ...  00:01:09  0
    eos-01   "peerState": "Established", peer 10.100.0.1, asn 65001

### Scenario 2, the one the product exists for

An extended ACL denying TCP 179 between the two data addresses was applied inbound on
`ios-01 GigabitEthernet2`, outside the captured playbook. The change playbook was then run
again unchanged.

`converg FAIL: CONVERGENCE_TIMEOUT: the session to 10.100.0.1 did not reach Established;
it is Idle`

Ansible's own recap for that run reported the automation as clean:

    eos-01  ok=1  changed=0  failed=0
    ios-01  ok=1  changed=0  failed=0

The configuration tasks succeeded and were idempotent. Nothing in the automation's own
reporting indicated a problem. The network was broken throughout. converg failed the play
and named the evidence file.

The observation recorded `samples=0` with `error=None`, which is a successful read of an
unhealthy state rather than a read failure. The failure code list was exactly
`["CONVERGENCE_TIMEOUT"]`, with no integrity, capture, or observation failure.

### Scenario 3

The filter was removed. The session re-established. The same playbook returned PASS.

The published `converg_result` carried every field design section 10 promises:

    schema_version    converg.v1
    status            PASS
    summary           8 obligations met on 2 devices
    failure_codes     []
    counts            obligations 8, observations 8, tasks 9
    affected_devices  eos-01, ios-01
    vendors           arista.eos.eos, cisco.ios.ios
    artifact          filename and body_sha256

The published `body_sha256` matches the sha256 of the evidence file on disk.

### Scenario 4

An `ansible.builtin.shell` task against network host `eos-01`, which succeeded.

`converg FAIL: TASK_UNSUPPORTED: converg does not understand task 6 'Read EOS through
unsupported shell SSH' (ansible.builtin.shell) on network host eos-01. It cannot tell
whether that task changed the device.`

The network was healthy at the time and all eight obligations would have been met. converg
refused the run anyway, because it cannot verify a run containing a task whose effect on the
device it cannot determine.

### Scenario 5

A second `arista.eos.eos_bgp_global` task requesting AS 65003 on a device already running
AS 65002. The vendor module failed for a real reason. `ignore_errors: true` hid it.

`converg FAIL: AUTOMATION_FAILED: task 6 'Attempt a second EOS BGP AS and ignore the vendor
failure' (arista.eos.eos_bgp_global) failed on eos-01. ignore_errors hid the failure from
Ansible's summary.`

Ansible's recap for that run reported `eos-01  failed=0  ignored=1`. Zero failures.

## Deviations from the runbook, and why

1. **The runbook's scenario 2 filter method does not work on this lab.** It specifies an EOS
   ingress ACL on the peer interface. cEOS rejects it:
   `% Unavailable command (not supported on this hardware platform)`. Containerized EOS has
   no data plane ACL support. The equivalent filter was applied on the ios-01 side instead,
   which is a full IOS-XE VM. The runbook now applies the filter on ios-01.
2. **`sshpass` was installed on the controller** so scenario 4 could run as written. The
   runbook already flagged it as a prerequisite.
3. **`arista.eos.eos_config` is broken** against ansible.netcommon 8.5.3:
   `cannot import name 'emit_warnings'`. `eos_bgp_global` is unaffected and converg does not
   use `eos_config`. Configuration for the filter was applied over a direct SSH session.
4. **`ansible.netcommon.cli_config` reported `changed: false` while not applying an
   interface stanza**, twice. Direct SSH was the only reliable path for the out of band
   change.
5. **The SSH tunnel dropped once under load** and cost one run. Keepalives
   (`ServerAliveInterval=15`) were added.

None of these are converg defects. All are environment or artifact issues that the next
person should not have to rediscover.

## Lab state after the proof

Restored to the unpeered baseline and verified by reading both devices:

    eos-01   router bgp 65002 / router-id 10.100.255.2      no neighbors, no ACLs
    ios-01   router bgp 65001 / bgp router-id / log-neighbor-changes   no neighbors, no ACLs
    ios-01 summary  0 bytes (empty)
    eos-01 summary  176 bytes, "peers": {}

Nothing was written to startup configuration on either device. The temporary ACL was
removed from both devices.
