# converg lab

The first live proof ran on 2026-09-18 and all five scenarios passed. See
[../docs/proof/live-proof-2026-09-18.md](../docs/proof/live-proof-2026-09-18.md).

The controller is this repository's `.venv-dev`, with ansible-core 2.20.8.
The lab host has ansible-core 2.16.16, which is outside the collection contract.
Keep `meta/runtime.yml` unchanged. Use the SSH tunnel in [RUNBOOK.md](RUNBOOK.md).
In the commands below and in the runbook, `LAB_HOST` is the SSH name of the lab host.

`topology.clab.yml` and `configs/*.cfg` are real exports, copied from
`~/converg-lab/` on the lab host on 2026-09-18. `topology.clab.yml` and
`configs/eos-02.cfg` were copied again on 2026-09-27, after the third node was
added (the lab host keeps it as `ceos/eos-02.cfg`). The lab host remains
authoritative; these files are a point-in-time copy.

The device configs carry load-bearing comments recovered with them. Two are worth
reading before any lab work: the IOS-XE box restricts its SSH host key algorithms
to SHA-2 because Fedora's default crypto policy makes paramiko refuse SHA-1 RSA
signatures, and the cEOS box needs `no switchport`, `ip routing`, and a local
`username` line because none of those are its defaults.

| Device | Reported platform | Local AS | Data address | Lab host SSH endpoint |
| --- | --- | --- | --- | --- |
| ios-01 | Cisco c8000v IOS-XE 17.06.05 | 65001 | 10.100.0.1/30 | 127.0.0.1:46011 |
| eos-01 | Arista cEOS 4.32.0F | 65002 | 10.100.0.2/30 | 127.0.0.1:46012 |
| eos-02 | Arista cEOS 4.32.0F | no BGP | none at rest | 127.0.0.1:46013 |

eos-02 was added on 2026-09-27. It is a third OSPF speaker on a shared broadcast
segment, the host bridge `convergbr0`, with ios-01 Gi5 and eos-01 Ethernet4. It
is not in `inventory.yml` because no scenario uses it; add it there, and its port
to the tunnel, when an OSPF live proof needs it.

The bridge is host state. Create it before the first deploy on a host and after
every host reboot, or the deploy has no segment:
`sudo ip link add convergbr0 type bridge && sudo ip link set convergbr0 up`.

ios-01 is a VM inside its container, and its NIC count is fixed when the VM
starts. A new ios-01 link therefore needs a full destroy and deploy of the lab.
A partial deploy would drop ios-01's links to eos-01, including the fixture link.

## Bystander hold

The lab can be in a declared hold: extra BGP sessions between loopbacks, held
for days to measure device age renderings. The lab host then carries
`~/converg-lab/NOT-AT-REST.txt`, which gives the dates, the bystander sessions
and the commands that would end the hold. Read it before any lab work. Live
proofs may still run during a hold, but only by the rules in
[RUNBOOK.md](RUNBOOK.md) step 0.

Both devices use `admin/admin`. EOS requires enable without a password.
IOS is already privilege 15. The inventory records these supplied facts.
Its controller group and variable layout are new fixture choices.

## What the live proof settled

The container kinds, images, ports, interface names, link endpoints and routing
settings are recorded in the exported files. IPv4 unicast activation is the
default on both platforms, and the sessions established without it being set.
cEOS rejects interface ACLs with "% Unavailable command (not supported on this
hardware platform)", so the scenario 2 filter goes on the IOS-XE side. The cEOS
nodes need the `iptables -P INPUT ACCEPT` post-deploy commands in
`topology.clab.yml`, because the lab host kernel lacks the `ip_tables` module.
Scenario 4 needs `sshpass` on the controller, and `.venv-dev` needs a
network_cli SSH backend (`paramiko` or `pylibsshext`).

Compare these files with the authoritative files on the lab host before running.
Preserve actual exports with the proof after checking them for credentials. Do
not replace an unknown with a guessed image, interface name, or command result.

## Runnable fixtures

`change-bgp.yml` has two plays. The first imports the two real vendor tasks from
`tasks/add-neighbors.yml`. The second runs `converg.verify.run` on localhost.
Cisco uses `neighbors`. Arista uses `neighbor`. Both use `state: merged`.

`scenario-1-pass.yml` imports that playbook. Scenarios 2 and 3 run it again after
an operator changes an ingress ACL on ios-01 GigabitEthernet2 outside the captured
playbook.

`scenario-4-unsupported.yml` runs a shell task associated with inventory host
`eos-01`. Only that task uses a local connection. Its shell runs SSH to the real
EOS endpoint. There is no delegation. A successful shell read is necessary for
the expected result: a scoped `converg PASS` whose summary names the shell task as
unclaimed, for example
`unclaimed: task 6 ansible.builtin.shell on eos-01 (no_adapter_for_action)`.
A shell task using `network_cli` would fail before execution and exercise
`AUTOMATION_FAILED` instead. The local SSH wrapper is an
explicit fixture choice, not a claim that EOS supports the Ansible shell module.

`scenario-5-ignored-failure.yml` asks the real EOS module to merge AS 65003 over
the existing AS 65002. Installed arista.eos 12.2.0 source rejects that conflict
with `Only one bgp instance is allowed per device` before sending changes.
The operator must confirm that actual rejection. This choice avoids inventing a
failure with `failed_when` and avoids sending an invalid AS to the router.
