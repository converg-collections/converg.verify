# converg with Molecule

**Use only dedicated, disposable lab devices.** The 0.1.0 examples can delete
existing configuration. An upgrade leaves old working copies unchanged.
Preserve them with their evidence. Use a fresh directory for these examples.
Only one person and one scenario may change the lab at a time. Another
writer can change a device between a read and a write.

These scenarios run converg inside Molecule, against devices you already have.
Each scenario makes one change with the vendor modules, then runs the converg
verification role in the same playbook. converg reads the devices after the
change and prints a PASS or a FAIL with an evidence file.

- `vrf-ios-xe`: one IOS-XE device. A clean VRF change ends in a PASS, with
  idempotence checked on the second run.
- `vrf-eos`: one EOS device. A clean VRF change runs converge twice, with a PASS
  for each run.
- `bgp-neighbor`: two devices. A clean BGP change ends in a PASS.
- `bgp-hidden-failure`: two devices. A vendor task fails, `ignore_errors` hides
  the failure from Ansible, and converg ends the run in a FAIL.

## Where to find the example

Install version 0.1.1 from the [release tag](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/getting-started.md).
The examples are in
`<collections path>/ansible_collections/converg/verify/extensions/molecule/`.
Use the same collection version for the installed code and the copied playbooks.

Install into a path Ansible searches. If you use a custom collection path,
export it before running Molecule. Include the path holding the vendor collections:

```sh
export ANSIBLE_COLLECTIONS_PATH="/path/to/collections:$HOME/.ansible/collections"
```

Copy the `extensions` directory to a working directory and run Molecule there,
so the files Molecule and converg write stay out of the installed collection:

```sh
work=$(mktemp -d) && cp -r /path/to/collections/ansible_collections/converg/verify/extensions "$work/converg-example" && cd "$work/converg-example"
```

Run every `molecule` command from `converg-example`, the directory that holds
`molecule/`, and name the scenario with `-s`. From inside a scenario directory,
Molecule stops with `'molecule/default/molecule.yml' glob failed` and exits nonzero.

## What you need

- ansible-core 2.19, 2.20 or 2.21 on the controller.
- Molecule.
- The `ansible-pylibssh` Python package in the environment that runs Ansible.
  These examples require libssh. The Paramiko connection in
  `ansible.netcommon` 8.6.0 accepted an unknown key during testing even
  with automatic enrollment disabled.
- The `converg.verify` collection, with `ansible.netcommon`, `cisco.ios` and
  `arista.eos`.
- For `vrf-ios-xe`: one IOS-XE device.
- For `vrf-eos`: one EOS device.
- For the two BGP scenarios: one IOS-XE device and one EOS device, with a routed
  link between them.
- On EOS, enable must not ask for a password.

Run Molecule from the environment that has ansible-core 2.19 to 2.21.
Molecule uses the first `ansible` on PATH. Activate that environment and check
the version before running a scenario:

```sh
. /path/to/venv/bin/activate
ansible --version
molecule --version
```

The live run picked system ansible-core 2.18 when the environment was not first
on PATH. That version cannot run this collection.

Molecule 26.10 can print this message at the start of each run:

```text
CRITICAL 'molecule/default/molecule.yml' glob failed.  Exiting.
```

This example has named scenarios and no default scenario. In the live run,
Molecule continued with the selected scenario after this harmless message.
Use the command's final exit code to check whether the scenario passed.

## Edit inventory.yml

`vrf-ios-xe/inventory.yml` holds the IOS-XE device and its VRF values.
`vrf-eos/inventory.yml` holds the EOS device and its VRF values. Each VRF
inventory targets only its platform. The top-level `inventory.yml` holds the
two BGP devices. Replace every value marked `replace`: the address, port, user
and password of each device. Keep real passwords out of the file. Use your vault.

For every scenario, verify each device's SSH host key with the lab owner.
Install it in the controller account's `~/.ssh/known_hosts` before connecting.
Use `[address]:port` for a port other than 22. Changing the `HOME` environment
variable alone may leave libssh using the account's original file.
Keep the inventory's `network_cli` connection and explicit `libssh` setting.
Do not override the target with an SSH alias or proxy.
For BGP, the devices must have different serial numbers and different
management endpoints (host and port).
The scenarios require host key checks and disable automatic trust of new
keys. Keep these settings enabled in every run. Use an account that can read
the full running configuration. The example compares configuration hashes
before and after each change. Keep fact caching in memory. Leave Ansible
debug mode and persistent command logging off. Console and log verbosity
must both be below 5. Higher settings can expose the running configuration.
The examples refuse these settings before asking for configuration.

### Ownership and recovery

Set a fresh execution ID for each test. The commands below generate it with
Python. Keep its value until cleanup succeeds. It identifies the entire
scenario. Each change step has a separate Converg run ID. Before each test,
save the working directory path, the execution ID and the scenario name in
a private record. Ask the lab owner to keep a copy of the starting configuration.
If the shell closes, return to that directory and export the same value
of `CONVERG_EXAMPLE_RUN` before recovery.

If a target is occupied, missing or unreadable, inspect it with the lab
owner. Do not remove a conflicting object to make a test pass. If the
scenario was interrupted, preserve the private
`molecule/.converg-ownership/` directory and all evidence. Use the
original working directory, execution ID, inventory and scenario name for
manual recovery. For the shipped examples only, run `molecule destroy -s bgp-neighbor`
with the original scenario name. This runs guarded cleanup and resets
the preparation state in Molecule. The shipped destroy playbook leaves the devices
in place. Other projects may destroy their devices.

If ownership cannot be confirmed, cleanup stops. Review the original
job log and compare the current device state with the starting state.
Have the lab owner restore the disposable lab before using a fresh working
directory. Never use an old ID to start a new test. A verification PASS
alone does not show that cleanup succeeded.

### The one-device VRF change

Each VRF inventory names its host `router-01`, in the group `vrf_device`.
The IOS-XE inventory uses `ansible_network_os: cisco.ios.ios`. The EOS inventory
uses `ansible_network_os: arista.eos.eos` and enables privileged mode.

| Variable | Example value | What it is |
| --- | --- | --- |
| `vrf_name` | `CV_A` | the VRF the change creates |
| `vrf_rd` | `65002:101` | its route distinguisher |
| `vrf_loopback` | `Loopback101` | the loopback interface the change puts in the VRF |
| `vrf_loopback_address` | `10.202.1.1/24` | the loopback's address in the VRF |
| `vrf_rt_export` | `65002:101` | the route target the VRF exports (IOS-XE only) |
| `vrf_rt_import` | `65002:102` | the route target the VRF imports (IOS-XE only) |

### The two-device BGP change

The hosts are `ios-01` (IOS-XE) and `eos-01` (EOS), in the group `bgp_pair`. The
values peer the two routers over the link between them.

| Variable | `ios-01` | `eos-01` | What it is |
| --- | --- | --- | --- |
| `bgp_local_as` | `65001` | `65002` | the AS the router runs |
| `bgp_peer_address` | `10.100.0.2` | `10.100.0.1` | the other router's address on the link |
| `bgp_peer_as` | `65002` | `65001` | the other router's AS |

Use the AS each router already runs. The change adds a neighbor with
`state: merged`, so every other BGP setting stays as it is.

## One IOS-XE device: vrf-ios-xe

```sh
export CONVERG_EXAMPLE_RUN="$(python -c 'import secrets; print(secrets.token_hex(16))')"
molecule test -s vrf-ios-xe
```

The change creates the VRF with its route distinguisher, puts the loopback
interface in it, and then gives the loopback its address. It uses
`cisco.ios.ios_vrf_global`, `cisco.ios.ios_vrf_address_family`,
`cisco.ios.ios_vrf_interfaces` and `cisco.ios.ios_l3_interfaces`.

IOS-XE refuses an address on a member of a VRF that has no IPv4 family. So the
IOS-XE tasks give the VRF an IPv4 family with the route targets in
`vrf_rt_export` and `vrf_rt_import`. The module sends nothing for a family with
no settings, so the family needs the route targets.

Preparation requires an unused VRF name and loopback. It creates the
loopback outside any VRF. Cleanup checks ownership before removing either.
IOS-XE removes an interface's addresses when it joins a VRF, so the address
task runs after the join.

converg reads the device after the change. It proves six things: the
VRF exists with the route distinguisher you asked for, its IPv4 family is active,
the family has the route targets you asked for, the loopback is in the VRF, the
loopback holds the address you asked for, and a connected route in the VRF names
the loopback. The replay prints
`converg PASS: 6 obligations met on 1 device; scope: ...` on IOS-XE, followed by
the evidence line. The scope says
`0 unclaimed tasks, 0 unclaimed leaves on 0 devices`: every task and every leaf
of this change is claimed. The explicit `stitching: false` settings select ordinary route targets
and are covered by the existing route-target claim. Live runs on 2026-11-17
confirmed these lines on IOS-XE 17.6.5 with cisco.ios 11.4.2 and 11.7.0. Live
runs on 2026-12-09 confirmed them again, including idempotence, with cisco.ios
11.4.2, 11.7.0 and 11.7.1.

The IOS-XE task sets `stitching: false` so the requested route targets match the
vendor module's parsed state. The live idempotence runs on 2026-11-17 with cisco.ios 11.4.2
and 11.7.0 reported `changed=0`. With cisco.ios 11.4.2 and 11.6.0, the module sends
no commands on the captured second-run state. A missing route target still
causes a change. The test sequence keeps idempotence after converge. That step
runs converge again, and converg verifies a new run with its own run id.
Verify checks the second run and prints `MATCH: converg PASS`. The live
Molecule runs passed converge, idempotence and verification with cisco.ios
11.4.2 and 11.7.0. Their unchanged plans and observations are replayed from
`tests/unit/fixtures/molecule-2026-11-17/`. Those recordings predate the
verified-leaf proof contract and do not establish that later contract.

## One EOS device: vrf-eos

```sh
export CONVERG_EXAMPLE_RUN="$(python -c 'import secrets; print(secrets.token_hex(16))')"
molecule test -s vrf-eos
```

The change creates the VRF with its route distinguisher, puts the loopback
interface in it, and then gives the loopback its address. It uses
`arista.eos.eos_vrf_global`, `arista.eos.eos_vrf` and
`arista.eos.eos_l3_interfaces`. Preparation refuses existing objects. It
creates the loopback outside any VRF. Cleanup checks ownership first.
EOS removes an interface's addresses when it joins a VRF, so the address task
runs after the join.

converg proves four things: the VRF with its route distinguisher, the loopback
in the VRF, the loopback's expressed address, and a connected route in the VRF
that names the loopback. The replay prints
`converg PASS: 4 obligations met on 1 device; scope: ...`, followed by the
evidence line. The scope says
`0 unclaimed tasks, 0 unclaimed leaves on 0 devices`: every task and every leaf
of this change is claimed. These printed lines still need live confirmation.

arista.eos 12.2.0 and 12.3.0 have a vendor bug: they resend
`interface loopback101` and `vrf CV_A` on every run because the module's parser
misses the VRF membership in this device's `show vrf` output. Local runs against
the captured cEOS 4.32.0F output reproduce this. The live run also recorded the
repeated commands with 12.2.0.

This is why the EOS test sequence runs converge twice and has no idempotence
step. Molecule accepts the vendor module's reported change on the second run.
converg verifies that run under a new run id. Verify checks the second run and
prints `MATCH: converg PASS` in the replay. The scenario still fails if either
converge run fails or verify rejects the evidence. It needs a live Molecule rerun.

Both VRF scenarios use the existing playbooks and task files in
`vrf-one-device/`. That directory holds shared files and is no longer a scenario.

## VRF failure cases

If the loopback stays out of the VRF on the device, converge fails after the
first read and prints
`converg FAIL: EVIDENCE_UNAVAILABLE: Loopback101 / connected_or_unaddressed: condition_unmet (vrf: default)`.
converg does not judge the connected route of an interface outside the VRF. The
evidence file also has a `STATE_MISMATCH` for the membership, with the VRF the
interface is in. Live runs on 2026-11-17 confirmed this line with cisco.ios 11.4.2 and 11.7.0,
and live runs on 2026-12-09 confirmed it with cisco.ios 11.4.2, 11.7.0 and 11.7.1.

### Address set before the VRF join

If the address task runs before the join, the join removes the address.
Current runs still claim that address, so its absence is a `STATE_MISMATCH`.
On IOS-XE, the routed claim holds when both address reads confirm there is
nothing to route. EOS cannot confirm this until converg reads its IPv6
addresses, so its routed claim also reports `EVIDENCE_UNAVAILABLE`.

The IOS-XE line below comes from the live runs on 2026-11-17. Both collection
versions produced the same result. Live runs on 2026-12-09 printed the same line
with cisco.ios 11.4.2, 11.7.0 and 11.7.1. The EOS line uses captured device
output with the synthetic inputs described in `tests/unit/fixtures/CAPTURE-NOTES.md`.
A live EOS run on 2026-12-09 with arista.eos 12.2.0 printed the same line, except
that it counted 7 more scope clauses where this line counts 6.

IOS-XE:

```text
converg FAIL: STATE_MISMATCH: Loopback101 ipv4 differs from the expressed value; observed ipv4: null; vrf_interface on router-01: Loopback101 connected_prefix_present unreadable (field_unreadable; Loopback101 holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it); set the address after the interface joins the VRF); scope: 1/1 obligations proven for VRFs on the device; 2/2 obligations proven for VRF address families in ipv4 unicast; effective route targets, including VRF-level targets the family inherits; the family's own route targets and configuration are read from the VRF definition; 2/3 obligations proven for VRF interface membership; on 1 device (evidence: read, sampled reads); and 6 more scope clauses (see scope.preservation); 3 healthy at the final read (no certified window witness; health across the change window not claimed); 3 not proven (no certified age witness); 0 unclaimed tasks, 0 unclaimed leaves on 0 devices ... (the full text is in the evidence file)
```

EOS:

```text
converg FAIL: EVIDENCE_UNAVAILABLE: Loopback101 / connected_or_unaddressed: unreadable (field_unreadable); evidence needed from vrf.connected / connected route, or no address to route to evaluate conditional on router-01; converg does not read IPv6 addresses on this platform yet, so it cannot tell an unaddressed member from one with only an IPv6 address; no later read can change this; vrf_interface on router-01: Loopback101 connected_prefix_present unreadable (field_unreadable; Loopback101 holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it); set the address after the interface joins the VRF); vrf_interface on router-01: Loopback101 connected_or_unaddressed ... (the full text is in the evidence file); scope: 1/1 obligations proven for VRFs on the device; and 1 more domain (see scope.intent.domains); on 1 device (evidence: read); and 6 more scope clauses (see scope.preservation); 0 unclaimed tasks, 0 unclaimed leaves on 0 devices ... (the full text is in the evidence file)
```

#### Plans stored before the address claim

The plans stored by the first live VRF runs did not claim the address. Their routed row
cannot tell a removed address from one that was never set. Both platforms
name the cause and the fix: set the address after the interface joins the VRF.
Current code rejects these original plans because their membership rows lack
the parent VRF deletion check. The tests retain them unchanged and check that
rejection. The lines below use explicitly updated copies of the plans, with
the same obligations and captured read rounds. The copies add the parent table
dependency and current membership rows. For EOS, the retained `state: up`
evidence supplies `being_deleted: false`. They are test projections, not new
live runs. Their scopes differ because IOS-XE also verifies the address family.
The evidence file keeps the full scope. These lines still need live confirmation.

EOS:

```text
converg FAIL: EVIDENCE_UNAVAILABLE: Loopback101 / connected_prefix_present: unreadable (field_unreadable); evidence needed from vrf.connected / connected route to evaluate conditional on router-01; Loopback101 holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it); set the address after the interface joins the VRF; no later read can change this; vrf_interface on router-01: Loopback101 connected_prefix_present unreadable (field_unreadable; Loopback101 holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it); set the address after the ... (the full text is in the evidence file); scope: 1/1 obligations proven for VRFs on the device; 1/2 obligations proven for VRF interface membership; on 1 device (evidence: read); and 7 more scope clauses (see scope.preservation); 1 unclaimed task, 0 unclaimed leaves on 1 device; the unclaimed entries are named in the evidence scope ... (the full text is in the evidence file)
```

IOS-XE:

```text
converg FAIL: EVIDENCE_UNAVAILABLE: Loopback101 / connected_prefix_present: unreadable (field_unreadable); evidence needed from vrf.connected / connected route to evaluate conditional on router-01; Loopback101 holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it); set the address after the interface joins the VRF; no later read can change this; vrf_interface on router-01: Loopback101 connected_prefix_present unreadable (field_unreadable; Loopback101 holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it); set the address after the interface joins the VRF); scope: 1/1 obligations proven for VRFs on the device; and 2 more domains (see scope.intent.domains); on 1 device (evidence: read); and 8 more scope clauses (see scope.preservation); 1 unclaimed task, 0 unclaimed leaves on 1 device; the unclaimed entries are named in the evidence scope ... (the full text is in the evidence file)
```

## Two devices: bgp-neighbor

```sh
export CONVERG_EXAMPLE_RUN="$(python -c 'import secrets; print(secrets.token_hex(16))')"
molecule test -s bgp-neighbor
```

What you see, step by step:

1. create and destroy do nothing. The devices already exist.
2. prepare checks that both neighbors are absent before any write. Create,
   prepare, cleanup and destroy run outside the capture scope. Each prints a
   line with its playbook name. For prepare:
   `converg: prepare.yml ran outside the capture scope (CONVERG_CAPTURE_PLAYBOOKS=converge.yml); its tasks were not verified.`
3. converge adds one neighbor on each router and runs the verification role. It
   prints `converg PASS: 6 obligations met on 2 devices; scope: ...` and then the
   evidence line, `converg evidence: run <run id> ...`.
4. idempotence runs converge again. The vendor modules change nothing. converg
   verifies the network again, under a new run id, and prints PASS again.
5. verify checks the evidence of the last run and requires PASS. The task
   prints `MATCH: converg PASS` at default verbosity.
6. cleanup removes only the neighbors this scenario created and checks restoration.

`molecule test` exits 0.

The first converge prints this verdict and scope (measured live on 2026-10-23, Cisco c8000v and Arista cEOS):

```text
converg PASS: 6 obligations met on 2 devices; scope: 6/6 obligations proven for transcript intent in ipv4 unicast (default vrf) on 2 devices (evidence: certified interval, read); preservation evaluated for sessions present at read outside transcript intent in ipv4 unicast (default vrf); deletions not covered on eos-01, ios-01: no baseline; add the converg.verify.baseline play before the first change; not covered: other cells, other devices; 0 unclaimed tasks, 0 unclaimed leaves on 0 devices
```

The role also prints the evidence head after the scope.

## Two devices: bgp-hidden-failure

```sh
export CONVERG_EXAMPLE_RUN="$(python -c 'import secrets; print(secrets.token_hex(16))')"
molecule test -s bgp-hidden-failure
```

Converge adds the same neighbors, then asks EOS for a second BGP AS. EOS runs
one BGP instance, so the vendor module refuses before it sends any
configuration. `ignore_errors: true` hides that failure from Ansible's summary.
converg reads the captured result and fails the run:

```text
converg FAIL: AUTOMATION_FAILED: task <n> 'Ask EOS for a second BGP AS and ignore the failure' (arista.eos.eos_bgp_global) failed on eos-01. ignore_errors hid the failure from Ansible's summary.; scope: ...
```

The converge step fails with exit 2. Molecule skips verify, runs cleanup and
destroy to clean up, and `molecule test` exits 2. Cleanup checks ownership before removing
the example neighbors. With `molecule test --destroy=never` nothing is cleaned up: run
`molecule destroy -s bgp-hidden-failure` with the original execution ID.

## What converg checks, and when

A converg FAIL fails the converge step, so `molecule test` stops at converge and
verify does not run. Verify never sees a FAIL run followed by a later PASS run in
the same test: the FAIL is caught at converge.

Verify requires the final run ID recorded for this scenario execution. That is the run named by the last
evidence line in `ansible-job.log`. For `vrf-ios-xe` and `bgp-neighbor`, this is
the run made by idempotence. For `vrf-eos`, it is the second converge step.
The check fails unless that run's files are the bytes converg recorded and its
verdict is PASS. It refuses when a newer run never reached a verdict, or reached
one without a line in the log.

## Where the evidence is

Molecule runs every playbook from the scenario directory, so converg writes
there:

- `<scenario>/.converg/<run id>/`: the run spool, one directory per run.
- `<scenario>/converg-artifacts/converg-<run id>.json`: the evidence file.
- `<scenario>/ansible-job.log`: the job log, with one evidence line per run.

## The limit of the check in verify

Verify reads the evidence line from `ansible-job.log`, a file the same user can
change. It catches an edit to the evidence file or the spool alone, not an edit
that also rewrites the log line. For the strong check, run the same
`converg.verify.check_evidence` task against the evidence line in your CI job
output, a record the controller user cannot change.

## Files to keep out of git

Keep the following entries in `.gitignore`.

```text
.converg/
.converg-ownership/
converg-artifacts/
ansible-job.log
```

Keep the evidence, run directories and job log together. Preserve the
ownership record until the lab owner has confirmed restoration.

## When converge fails for another reason

Read the `converg FAIL` line. Its first word is the code that names the cause:

- `STATE_MISMATCH`: a device does not hold what the change asked for.
- `CONVERGENCE_TIMEOUT`: the state did not settle in time, for example a BGP
  session that never came up.
- `AUTOMATION_FAILED`: a task failed, even if `ignore_errors` hid it.
- `NO_VERIFIABLE_INTENT`: the captured playbook made no change converg can
  verify. Keep the change and the verification role in the converge playbook,
  or in a playbook it imports.
- `CAPTURE_MISSING`: a playbook ran before the capture opened. Keep
  `CONVERG_CAPTURE_PLAYBOOKS` set to `converge.yml`.

If converge fails with `no converg capture is open`, the capture callback did not
run for the converge playbook. Check the three converg lines in `molecule.yml`.
The guide "Verify a network change", section "Test with Molecule", explains
each line.
