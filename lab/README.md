# Task 17 lab record

The live proof was run on 2026-09-18 and all five scenarios passed. See
[../docs/proof/live-proof-2026-09-18.md](../docs/proof/live-proof-2026-09-18.md).

The controller is this repository's `.venv-dev`, with ansible-core 2.20.8.
The lab host has ansible-core 2.16.16, which is outside the collection contract.
Keep `meta/runtime.yml` unchanged. Use the SSH tunnel in [RUNBOOK.md](RUNBOOK.md).

`topology.clab.yml` and `configs/*.cfg` are REAL EXPORTS, copied from
`lab-host:~/converg-lab/` on 2026-09-18. An earlier revision of this
file described them as reconstructions, which was true when the builder had no
lab access and is no longer true. The lab host remains authoritative; these are a
point-in-time copy.

The device configs carry load-bearing comments recovered with them. Two are worth
reading before any lab work: the IOS-XE box restricts its SSH host key algorithms
to SHA-2 because Fedora's default crypto policy makes paramiko refuse SHA-1 RSA
signatures, and the cEOS box needs `no switchport`, `ip routing`, and a local
`username` line because none of those are its defaults.

| Device | Reported platform | Local AS | Data address | Lab host SSH endpoint |
| --- | --- | --- | --- | --- |
| ios-01 | Cisco c8000v IOS-XE 17.06.05 | 65001 | 10.100.0.1/30 | 127.0.0.1:46011 |
| eos-01 | Arista cEOS 4.32.0F | 65002 | 10.100.0.2/30 | 127.0.0.1:46012 |

Both devices use `admin/admin`. EOS requires enable without a password.
IOS is already privilege 15. The inventory records these supplied facts.
Its controller group and variable layout are new fixture choices.

## Unknowns, and what the live proof settled

Resolved by the 2026-09-18 proof: the topology and device configs are now real
exports, so the container kinds, images, ports, interface names, link endpoints
and routing settings are recorded rather than unknown. IPv4 unicast activation is
the default on both platforms and the sessions established without it being set.
The EOS ingress ACL question is answered: cEOS rejects interface ACLs entirely
with "% Unavailable command (not supported on this hardware platform)", so the
scenario 2 filter was applied on the IOS-XE side instead. `sshpass` was installed
on the controller and scenario 4 ran as written.

Still open:

- Topology name, container kinds, image references, management network, internal
  SSH ports, container names, resource settings, and startup config paths.
- Interface names, link endpoints, interface mode, routing settings, existing
  ACLs, full startup and running configs, and initial neighbor presence.
- IPv4 unicast activation and any existing policy that could block the session.
  The change playbook adds global neighbors only. It does not invent baseline
  configuration or add unsupported address-family tasks to the captured run.
- The full post-deploy command for the reported `iptables -P INPUT ACCEPT`
  workaround. The brief reports a missing `ip_tables` kernel facility.
- Whether an EOS ingress ACL will block traffic to the local BGP process in
  this cEOS deployment. The runbook requires a live check before accepting it.
- Whether EOS accepts the scenario 4 SSH exec request `show version` on this
  image. Check it before the proof. The controller also needs `sshpass`, which
  was not found on the builder's PATH. Obtain it through the operator's normal
  package source. No package is downloaded by these artifacts.
- A working Python SSH backend in `.venv-dev`. Neither `paramiko` nor
  `pylibsshext` was importable in the builder's environment. Provision a
  supported network_cli backend before any live device command.

Compare the record with the authoritative files before running. Preserve actual
exports with the proof after checking them for credentials. Do not replace an
unknown with a guessed image, interface name, or command result.

## Runnable fixtures

`change-bgp.yml` has two plays. The first imports the two real vendor tasks from
`tasks/add-neighbors.yml`. The second runs `converg.verify.run` on localhost.
Cisco uses `neighbors`. Arista uses `neighbor`. Both use `state: merged`.

`scenario-1-pass.yml` imports that playbook. Scenarios 2 and 3 run it again after
an operator changes an EOS ingress ACL outside the captured playbook.

`scenario-4-unsupported.yml` runs a shell task associated with inventory host
`eos-01`. Only that task uses a local connection. Its shell runs SSH to the real
EOS endpoint. There is no delegation. A successful shell read is necessary to
exercise `TASK_UNSUPPORTED`. A shell task using `network_cli` would fail before
execution and exercise `AUTOMATION_FAILED` instead. The local SSH wrapper is an
explicit fixture choice, not a claim that EOS supports the Ansible shell module.

`scenario-5-ignored-failure.yml` asks the real EOS module to merge AS 65003 over
the existing AS 65002. Installed arista.eos 12.2.0 source rejects that conflict
with `Only one bgp instance is allowed per device` before sending changes.
The operator must confirm that actual rejection. This choice avoids inventing a
failure with `failed_when` and avoids sending an invalid AS to the router.

The new playbooks, ACL procedure, and SSH wrapper have not been checked against
hardware. An offline syntax check is not the phase 4 gate. The gate remains open
until all five live scenarios have evidence and a committed transcript.
