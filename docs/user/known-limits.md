# Known limits of converg 0.1.1

This page lists the cases where converg 0.1.1 cannot prove a change, or where a
result needs a closer look. Each entry says what you see and what to do.

The entries use three kinds of result:

- **Fails closed.** converg cannot prove a claim, so the run ends in FAIL with a
  code such as `EVIDENCE_UNAVAILABLE` or `INTEGRITY_FAILED`. The run does not
  pass.
- **No claim.** converg makes no claim about a task or field. It stays in the
  result as unclaimed coverage, with a reason. A PASS does not cover it.
- **Wrong FAIL.** converg reports FAIL for a change that is correct on the
  device.

The [glossary](../glossary.md) defines the other terms. The
[supported modules page](supported-modules.md) lists every module, state and
field converg can claim.

## OpenShift PASS covers the cluster only

**No claim.** Versions 0.1.0 and 0.1.1 do not check the external router.
A PASS can occur when the router rejects the route or installs a different
one. Adding the router to inventory leaves the cluster check unchanged.
Check receipt from the intended speaker, the installed route and withdrawal
on that router separately.

A `FRRConfiguration` check proves settings only. Deleting a
`RouteAdvertisements` object checks its absence and any selections unique
to it. If another object still selects the prefix, the cluster can keep
advertising it. A PASS in this case does not mean the prefix disappeared.

The 0.1.1 summary names this limit. Older evidence has no warning.
Checking an old evidence file does not add a router observation.
See [coverage and validation](coverage.md) for the replay results.

## Copied 0.1.0 Molecule examples can delete existing configuration

The old prepare and cleanup steps can remove an existing neighbor, VRF
or loopback. An upgrade leaves old playbooks unchanged. Preserve the old
directory and its evidence. If a run stopped, inspect the devices with the
lab owner before removing anything. Do not use the old cleanup commands.

Copy the new `extensions` directory into a fresh directory. Use disposable
devices, trusted SSH keys and a fresh execution ID for each test.
Follow the [recovery instructions](../../extensions/molecule/README.md#ownership-and-recovery)
if cleanup stops. A verification PASS alone does not confirm restoration.

## Verification ends at the sealed task count

The verdict covers configuration tasks recorded before the verification role
sealed the plan. A later configuration task, including a delegated task in
`post_tasks`, can change the device after a PASS. Checking retained evidence
still verifies the earlier verdict. Run verification after the last configuration
task in the job. Reporting and evidence retention can follow it.

## IOS dotted autonomous system numbers in older evidence

Earlier release candidates could read IOS local AS `1.10` as `1`. The correct
decimal value is `65546`. A retained summary may store only the parsed number.
If IOS used dotted notation, run verification again with the corrected collection
to establish the local AS. Checking the old evidence confirms the value stored
by that earlier run.

## Deletion coverage compares two observations

A population is the set of subjects a read lists for one device, service and
scope, such as BGP neighbors in one address family and VRF. Deletion coverage
requires complete, comparable reads of that population before and after the
change. A readable device clock only establishes timing. A missing population
read leaves deletion coverage unchecked, even if the requested change passes.
A subject can also disappear and return between the two reads.

## EOS: converg does not read IPv6 addresses

converg 0.1.1 reads IPv6 addresses on IOS-XE only.

- **No claim.** IPv6 items in an `arista.eos.eos_l3_interfaces` task stay
  unclaimed with the reason `no_reader_for_leaf`.
- **Fails closed.** A VRF member interface on EOS may have no IPv4 address that
  converg can see and no connected route in the VRF that names it. converg then
  cannot tell an interface with no address from one with only an IPv6 address.
  The run fails with `EVIDENCE_UNAVAILABLE` and this message:
  `converg does not read IPv6 addresses on this platform yet, so it cannot tell
  an unaddressed member from one with only an IPv6 address`.

A member with a connected route in the VRF is not affected, because the route
proves the member first. On IOS-XE, converg reads both address families, so it
can confirm that a member has no address at all. On EOS it cannot. If you meant
an EOS member to have no address, this FAIL does not mean the change is wrong.

What to do: on EOS, give each VRF member an IPv4 address, and set it after the
interface joins the VRF. Check IPv6 addresses on EOS by hand.

How we know: unit and replay tests, and a live EOS run on 2026-12-09 that
printed this message.

## IOS-XE: how the link-local address is read

On IOS-XE, converg reads the configured IPv6 link-local address of each
interface with `show running-config | include ^interface|ipv6 address`. This
command prints each `interface` line and every line that contains
`ipv6 address`. It does not print the first line of any other configuration
section.

**Wrong FAIL or fails closed.** IOS-XE prints the interface sections together.
A matching line from another section that IOS-XE prints after the last
interface therefore looks like part of the last interface:

- A link-local line, such as `ipv6 address FE80::1 link-local`, becomes the
  link-local address of the last interface. A task that expects another value,
  or none, on that interface gets a wrong FAIL with `STATE_MISMATCH`. If that
  interface already has a link-local line, its link-local address becomes
  unreadable instead, and a claim on it fails with `EVIDENCE_UNAVAILABLE`.
- A global address line is ignored. converg reads global addresses from
  `show ipv6 interface`.
- Any other line makes the link-local address of that interface unreadable. A
  claim on it fails with `EVIDENCE_UNAVAILABLE`.
- A line that starts at the left margin and is not an interface line makes
  converg refuse the whole read. Every claim on that device that needs this
  read then fails closed.

A matching line printed before the first interface belongs to no interface and
is not read.

What to do: if a FAIL names the link-local address of the last interface in the
configuration, run the same command on the device. Check whether the line under
that interface comes from another section.

How we know: this case was found by reading the code. No test or device run has
shown such a line on IOS-XE.

## IOS-XE: IPv6 address forms converg does not model

**Fails closed.** On IOS-XE, an interface may have an `ipv6 address` line that
converg does not model: `autoconfig`, `dhcp`, a general prefix name, `anycast`
or `cga`. converg then cannot read the configured link-local address of that
interface. A claim on it fails with `EVIDENCE_UNAVAILABLE` and the reason
`unmodelled_kind`. A `replaced` task checks that the link-local address is
empty when the task does not set one, so it is affected too.

What to do: check the link-local address of these interfaces by hand.

How we know: unit tests with the device output of 2026-12-09 and one added line.

## Runs sealed by a development build

**Fails closed.** Before converg reads a device, it checks the sealed plan
against the planning rules of the installed version. A plan written by a
development build from before 0.1.0 can differ from those rules. For example,
builds before the IOS-XE link-local configuration read did not plan that read
for VRF interface claims. converg stops with a message that starts with
`sealed plan integrity failed`. A plan or evidence file from before the current
proof format is refused with a message that names the `converg.proof.v2` proof
contract.

What to do: verify each run with the converg version that sealed it. To verify a
change with 0.1.1, run the playbook again with 0.1.1 installed.

How we know: unit tests cover the refusal of the older proof format. A direct
check confirmed the refusal of a plan without the link-local read.

## Tasks that run before the baseline play

The optional `converg.verify.baseline` role reads each device before the first
change. converg uses that baseline only when the read ended before the first
task that could have changed the device.

converg counts as a possible change every task on a network host that it cannot
show to be read-only. That includes `ansible.builtin.set_fact`,
`ansible.builtin.command` and `ansible.builtin.shell`. It also includes the
argument check task (`ansible.builtin.validate_argument_spec`) that Ansible runs
at the start of a role with an argument spec. These tasks do not count:
`debug`, `assert`, `pause`, `wait_for`, `gather_facts`, `setup`, role and task
includes, and tasks on hosts that are not network hosts, such as `localhost`.

**No claim.** When such a task runs on a device before its baseline read ends,
converg does not use that device's baseline. The plan in the run directory
records `baseline_after_first_mutation` for the device. The result says
`deletions not covered on <device>: no baseline; add the converg.verify.baseline
play before the first change`. converg also does not compare the configuration
of that device at the baseline and at the final read.

What to do: make the baseline play the first play for your network hosts. Move
`set_fact` and similar tasks after it, or run them on `localhost`. Do not run a
role with an argument spec on those hosts before it.

How we know: unit tests for the baseline order and for task classes.

## One blocking problem stops every claim in the run

**Fails closed.** When converg cannot accept the intent of a task, it makes no
claim for the whole run, on every device. The run fails with the code of the
problem. Known cases:

- An `arista.eos.eos_bgp_global` neighbor with no local AS number gives
  `NO_VERIFIABLE_INTENT`. The vendor modules reject this input on a device that
  already has a BGP process.
- Two tasks that set different local AS numbers for the same neighbor give
  `INTENT_CONFLICT`.
- On EOS, an IPv6 address family activation from
  `arista.eos.eos_bgp_address_family`, followed by a `replaced`
  `arista.eos.eos_bgp_global` task on the same device, gives `INTEGRITY_FAILED`
  with the text `has no covering absence obligation`. converg cannot yet prove
  what the replaced task removed from the IPv6 family. If the change is correct,
  this is a wrong FAIL.

What to do: correct the task, or verify the other changes in a separate run.
For the EOS case, verify the address family task and the replaced task in
separate runs.

How we know: planning checks with synthetic task records. These cases have not
run on a device.

## BGP peer groups

**No claim.** converg 0.1.1 does not verify BGP peer groups. A peer group
declaration, and a neighbor that takes its remote AS from a group, stay
unclaimed with the reason `peer_group_entry`. A task with only peer group
entries claims nothing. When nothing else in the run is claimed, the run fails
with `NO_VERIFIABLE_INTENT`, because an empty scope cannot pass. A neighbor in a
`replaced` task without a remote AS stays unclaimed with the reason
`remote_as_not_named`.

What to do: write the remote AS on each neighbor you want converg to verify.

How we know: unit tests with synthetic task records.

## Interface settings converg does not model

**No claim.** For `cisco.ios.ios_l3_interfaces` and
`arista.eos.eos_l3_interfaces`, converg checks VRF membership and the address
slots. On IOS-XE these are the primary and secondary IPv4 addresses, the IPv6
addresses, the link-local address and EUI-64 prefixes. On EOS they are the
primary and secondary IPv4 addresses. A `replaced` task can also reset other
interface settings, such as MTU or helper addresses. converg does not check them
and does not list them in the result. A verified `state` covers the address
slots only.

An item converg does not read, such as a DHCP setting, stays unclaimed with its
own reason. In a `replaced` entry, converg still checks the empty address slots
the entry sets.

What to do: check other interface settings with your own tasks.

How we know: unit tests for each address form and its reason. The
[scoped PASS reference](../design/reference/scoped-pass-coverage.md) gives the
full rules.

## Other VRFs that IOS-XE is deleting

**No claim.** With preservation on, converg checks the sessions and subjects
outside the change that appear in the same read. For VRFs it makes no claim. A
VRF that the change did not name can be in the middle of deletion on the device,
shown as `being deleted` in `show vrf detail`, and the run still passes when the
named VRF is correct. The scope says
`vrf makes no endpoint claim because its health rule is presence only`.

A VRF that the change names is different: if IOS-XE is deleting it, the run fails
with `STATE_MISMATCH` and the text `being deleted`.

What to do: if other VRFs on the device matter to the change, check
`show vrf detail` on the device for `being deleted` after the run.

How we know: a unit test replays recorded IOS-XE output with one VRF being
deleted. The test expects a REFUTED preservation finding, and it is marked as an
expected failure because converg 0.1.1 does not report one.

## Services without live device proof

ACLs, OSPF, and EtherChannel with LACP have unit and replay tests, but have not
completed their live proof on both vendors. The OpenShift cluster
checks have replay coverage. Live cluster proof remains outstanding. The
[coverage page](coverage.md) lists what has run on real devices, with dates.

## Scope

converg verifies only the modules, states and fields on the
[supported modules page](supported-modules.md). Other tasks and fields stay
unclaimed. On network devices, removal states such as `deleted`, `overridden`
and `purged` are refused, and the page gives the reason for each. The
[roadmap](roadmap.md) lists planned platforms and checks.
