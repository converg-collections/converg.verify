# converg lab

This folder holds a small containerlab topology for live tests of converg against
real network operating systems, and five scenario playbooks that exercise PASS and
FAIL on a BGP change. containerlab runs network operating systems in containers on
one Linux host. No part of the unit or integration test suite needs this lab.

## What you need

- A Linux host with [containerlab](https://containerlab.dev/) and Docker or Podman.
- A Cisco c8000v IOS-XE 17.06.05 image built with
  [vrnetlab](https://github.com/hellt/vrnetlab), and an Arista cEOS 4.32.0F image
  imported from Arista. converg does not ship either image. Set the image names in
  `topology.clab.yml` to the names on your host.
- The development environment from [CONTRIBUTING.md](../CONTRIBUTING.md), with a
  network_cli SSH backend in `.venv-dev` (`paramiko` or `pylibsshext`), and `sshpass`
  on the controller for scenario 4.

| Device | Platform | Local AS | Data address | Management address |
| --- | --- | --- | --- | --- |
| ios-01 | Cisco c8000v IOS-XE 17.06.05 | 65001 | 10.100.0.1/30 | 172.30.32.11 |
| eos-01 | Arista cEOS 4.32.0F | 65002 | 10.100.0.2/30 | 172.30.32.12 |
| eos-02 | Arista cEOS 4.32.0F | no BGP | none at rest | 172.30.32.13 |

eos-02 is a third OSPF speaker on a shared broadcast segment, the host bridge
`convergbr0`, with ios-01 Gi5 and eos-01 Ethernet4. It is not in `inventory.yml`
because no scenario uses it yet. `veos.clab.yml` adds an optional Arista vEOS-lab
router on the same bridge for ACL captures.

## Deploy

The bridge is host state. Create it before the first deploy and after every host
reboot, then deploy:

```sh
sudo ip link add convergbr0 type bridge && sudo ip link set convergbr0 up
cd lab
sudo containerlab deploy -t topology.clab.yml
```

Add `--runtime podman` on a host that runs Podman. ios-01 is a VM inside its
container and takes about 3 minutes before SSH answers. Its NIC count is fixed when
the VM starts, so a new ios-01 link needs a full destroy and deploy.

The startup configs in `configs/` carry comments on the lines each platform needs.
The IOS-XE router restricts its SSH host key algorithms to SHA-2, because some
client crypto policies make paramiko refuse SHA-1 RSA signatures. The cEOS switches
need `no switchport`, `ip routing` and a local `username` line, because none of those
are cEOS defaults.

## Credentials

Every device uses `admin`/`admin`. These are lab defaults, set in `configs/` so
Ansible can log in to a fresh lab. Never reuse them outside this lab. EOS enters
enable without a password. IOS-XE is already at privilege 15. Host key checking is
off in `inventory.yml` because the lab is rebuilt often.

## Run the scenarios

`inventory.yml` assumes Ansible runs on the containerlab host and reaches the
management addresses directly. From another machine, forward SSH to each device and
change `ansible_host` and `ansible_port` to match.

[RUNBOOK.md](RUNBOOK.md) gives the exact steps, the expected verdict of each scenario,
and what makes a run count as proof:

- `change-bgp.yml` has two plays. The first imports the vendor tasks in
  `tasks/add-neighbors.yml`, which add the BGP neighbor on both ends. The second runs
  `converg.verify.run` on localhost. Cisco uses `neighbors`, Arista uses `neighbor`,
  and both use `state: merged`.
- `scenario-1-pass.yml` imports that playbook and expects PASS. Scenarios 2 and 3 run
  it again after an ingress ACL on ios-01 GigabitEthernet2 blocks BGP outside the
  captured playbook (FAIL with `CONVERGENCE_TIMEOUT`), and after the ACL is removed
  (PASS).
- `scenario-4-unsupported.yml` runs a shell task for inventory host `eos-01` that
  reads EOS over SSH. Only that task uses a local connection, and it is not
  delegated. converg has no adapter for the shell module, so the expected result is
  a scoped `converg PASS` whose summary names the shell task as unclaimed, for
  example `unclaimed: task 6 ansible.builtin.shell on eos-01 (no_adapter_for_action)`.
- `scenario-5-ignored-failure.yml` asks the EOS module to merge AS 65003 over the
  running AS 65002. arista.eos rejects that conflict with `Only one bgp instance is
  allowed per device` before sending changes, and Ansible ignores the error. converg
  must report FAIL with `AUTOMATION_FAILED`.

## Platform notes

IPv4 unicast activation is the default on both platforms, and the sessions
establish without it being set. cEOS rejects interface ACLs with "% Unavailable
command (not supported on this hardware platform)", so the scenario 2 filter goes on
the IOS-XE side. On a host kernel without the `ip_tables` module, cEOS drops inbound
BGP until the `iptables -P INPUT ACCEPT` commands in `topology.clab.yml` run after
deploy.

A record of a past live run is in
[docs/design/proof/live-proof-2026-09-18.md](../docs/design/proof/live-proof-2026-09-18.md).
