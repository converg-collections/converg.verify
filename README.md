SPDX-License-Identifier: GPL-3.0-or-later

# converg

converg is an Ansible collection that verifies network automation after it runs.
It derives intended state from the Ansible tasks that actually executed, reads
the affected devices independently, and checks intent and scoped observed
preservation. PASS always states what was proven and over which domain.
Refuted claims fail the gate.

Unsupported actions and leaves remain visible as unclaimed coverage. They do not
block PASS when every sealed obligation is proven. Empty verification scopes
cannot pass. Read the [sealed coverage contract](docs/reference/scoped-pass-coverage.md).

converg does not apply configuration. Users do not write a separate
verification specification.

## Current status

converg 0.1.0 is in development. It has not been released.

This build verifies these services for the tasks and fields it admits:

- BGP: local and remote AS values, neighbor activation, established sessions,
  and administrative shutdown on IOS-XE and EOS.
- VRF: presence and route distinguishers, IOS-XE address families and effective
  route targets, supported import and export maps, interface membership, and
  connected routes that name the member interface.
- ACLs: IPv4 and IPv6 access lists, their ordered entries, and interface
  attachments in each direction on IOS-XE and EOS.
- OSPF: supported process and interface settings, and adjacency state in the
  declared protocol, VRF and process on IOS-XE and EOS.
- EtherChannel and LACP: bundle membership and mode, bundled state, LACP partner
  state, priorities and rate, plus supported IOS-XE bundle controls. Static
  bundles prove only the local member state.
- OpenShift 4.22 route advertisement: RouteAdvertisements and FRRConfiguration
  intent, current object status, generated configuration, per-node BGP state,
  and the selected prefixes at the provider router. Deleting a
  RouteAdvertisements object also checks withdrawal of its unique selections.

A field without an admitted claim stays visible as unclaimed coverage.
Each result names the scope its reads can prove.

BGP has live proof on both vendors: five scenarios run by hand on 2026-09-18,
and runs on AAP 2.7 on 2026-10-20 and 2026-10-21. The original record is
[`docs/proof/live-proof-2026-09-18.md`](docs/proof/live-proof-2026-09-18.md).
It describes the code as it was on that date.

The Molecule scenarios ran on both vendors on 2026-10-21. The clean BGP
scenario passed, and the hidden vendor failure stopped converge as expected.
The VRF scenarios produced the expected PASS and FAIL verdicts on both vendors.
The original VRF example failed Molecule idempotence before verify. The current
`vrf-ios-xe` scenario keeps idempotence, with a task form that passes local vendor
replay. The `vrf-eos` scenario runs converge twice because arista.eos repeats the
VRF join commands. Both verify the second run and await a live Molecule rerun.
The [Molecule example](extensions/molecule/README.md) states the commands,
results and limits.

The current IOS-XE replay prints
`converg PASS: 6 obligations met on 1 device; scope: ...`.
Its scope says `0 unclaimed tasks, 0 unclaimed leaves on 0 devices`.
The address claim checks the loopback's expressed address. These lines still need live confirmation.

ACLs, OSPF, and EtherChannel with LACP still await their full live proof on both
vendors. OpenShift route advertisement awaits its live cluster and provider
proof. These services are implemented and have local tests; their live proof
is not complete.

The design is [`docs/design.md`](docs/design.md).
The intent contract is [`docs/reference/intent-contract.md`](docs/reference/intent-contract.md).

## Collection interface

The Galaxy collection is `converg.verify`.

The capture callback is `converg.verify.capture`. The final verification role
is `converg.verify.run`. The evidence check is `converg.verify.check_evidence`.

The guide [Verify a network change](docs/docsite/rst/guide_verify.rst) walks
through a complete run, from enabling the callback to checking the evidence.
It ships with the collection.

converg can run inside Molecule. The converge step makes the change and runs the
`converg.verify.run` role, so a converg FAIL fails converge. The verify step runs
`converg.verify.check_evidence` on the last witnessed run. The capture callback's
`playbooks` setting, `CONVERG_CAPTURE_PLAYBOOKS: converge.yml` in `molecule.yml`,
keeps the other steps out of the capture. The guide section "Test with Molecule"
explains the setup. The collection ships an example in
[`extensions/molecule/`](extensions/molecule/README.md) with `vrf-ios-xe` and
`vrf-eos` for one device each, plus two BGP scenarios for a pair of devices.

## Evidence check after the run

While a run is in progress, the controller keeps a digest of everything converg
stores and refuses evidence that changed. When the run ends those digests are
gone, so the enforce step prints one line into the job output, on PASS and on
FAIL:

```text
converg evidence: run <run id> head <64 hex> evidence <file name> sha256 <64 hex> hardening=<state>
```

The line format is fixed. `head` covers every stored document, the evidence
file, and the task stream up to the seal. `hardening=nondumpable` means other
processes of the same user could not read the controller's memory; otherwise it
says `unavailable` and why. Later, check the files against the line in one
command:

```sh
ansible localhost -m converg.verify.check_evidence -a "run_dir=.converg/<run id> evidence=converg-artifacts/converg-<run id>.json line='<the evidence line>'"
```

It reports MATCH, or MISMATCH and fails. By default it also fails unless the
run's verdict is PASS, with `converg FAIL: <summary>` for a FAIL verdict. For an
audit that checks the files whatever the verdict, add `require=MATCH`:

```sh
ansible localhost -m converg.verify.check_evidence -a "run_dir=.converg/<run id> evidence=converg-artifacts/converg-<run id>.json line='<the evidence line>' require=MATCH"
```

The line may come from a log that holds several runs: the check uses the line
whose run id is the name of `run_dir`. In directory mode the check takes
`capture_dir`, `artifact_dir` and `line` instead, and checks the run named by the
last evidence line. It refuses when a newer run never reached a verdict or
reached one without a line. The check is only as strong as the place the line
came from. Take it from a record the controller user cannot change, such as the
AAP job events or a shipped log. The recipe and its limits are in section 10 and
section 14 of the design.

## Preservation

Preservation is on by default. Set `converg_preservation: false` to disable it.
The result keeps intent counts separate from preservation counts. UNKNOWN is
visible and nonblocking; REFUTED blocks enforcement. REESTABLISHED has its own
count and a visible warning in the same summary line. Coverage is limited to
sessions present in the read cell. Deletions, other cells and untouched devices
remain open. Read the [result contract and limits](docs/reference/preservation.md).

## Compatibility

converg is tested on these ansible-core and controller Python pairs:

| ansible-core | Python |
| --- | --- |
| 2.19 | 3.11, 3.12, 3.13 |
| 2.20 | 3.12, 3.13, 3.14 |
| 2.21 | 3.12, 3.13, 3.14 |

It is tested with these vendor collection versions, lowest and newest:

| Collection | Lowest tested | Newest tested |
| --- | --- | --- |
| `ansible.netcommon` | 8.6.0 | 8.7.1 |
| `ansible.utils` | 6.0.3 | 6.1.1 |
| `cisco.ios` | 11.4.2 | 11.6.0 |
| `arista.eos` | 12.2.0 | 12.3.0 |

The collection declares `ansible.netcommon` 8.6.0 or later. `arista.eos` 12.2.0
declares 8.5.2 or later but needs 8.6.0, so an older netcommon breaks
`arista.eos.eos_command`.

ansible-core 2.18 and earlier are not supported. The capture callback reads the
task result through an interface that ansible-core added in 2.19. From 2.21,
ansible-core no longer adds the `invocation` key to task results by default. When a
result has no `invocation`, the capture callback rebuilds the arguments of a claimed
task from the task itself, through the module's own argument spec and `no_log`
masking. On every supported ansible-core the callback records the values a task's
arguments rendered to, from any variable source. Inline vault values are never
stored: a claimed value taken directly from an inline vault variable is unclaimed
with reason `vaulted_value`.

The lab in `lab/` uses Cisco c8000v IOS-XE 17.06.05 and Arista cEOS 4.32.0F.

## Tests

- `tests/unit` holds pytest unit tests. They need no device and no network.
- `tests/integration` holds pytest integration tests. They run real
  `ansible-playbook` with the capture callback and the `run` role. A local test
  connection replays recorded device output, so they need no device and no
  network.
- `tests/sanity` holds the `ansible-test sanity` ignore files, one per supported
  ansible-core version.

The collection has no `ansible-test integration` targets. The unit and
integration tests stay in the repository and do not ship in the tarball. Only
`tests/sanity` ships, so a downstream `ansible-test sanity` run uses the same
reviewed ignores. Live device checks use the lab in `lab/` and are not part of CI.

## Development checks

See [CONTRIBUTING.md](CONTRIBUTING.md) to set up `.venv-dev` and install the
vendor collections. Then run:

```sh
.venv-dev/bin/ruff check .
.venv-dev/bin/python -m pytest tests/unit tests/integration
.venv-dev/bin/python scripts/check_vendor_imports.py
./scripts/sanity.sh
```

CI in `.github/workflows/ci.yml` runs the full matrix on pushes to `main`, on pull
requests from forks, once a week and on demand. The full matrix runs these checks
on every supported ansible-core and Python pair with the lowest tested vendor
collections, and runs the tests with the newest vendor collections on the newest
Python of each ansible-core version. A push to any other branch runs ruff and two
cells: ansible-core 2.19 on Python 3.11 with the lowest tested collections, and
ansible-core 2.21 on Python 3.14 with the newest. `scripts/ci_plan.py` chooses the
cells for each run.

The sanity script builds the tarball and installs it into a fresh real collection
path. It runs every default sanity check on the development environment's Python
version and removes the temporary installation on exit. The first run may download
ansible-test dependencies.

`unidiomatic-typecheck` is deliberately ignored. Exact integer checks reject
booleans, so replacing them with `isinstance` can admit false verification evidence.
Every ignore must explain the validation behavior it preserves. Fix all other
sanity violations.

Run the mutation proof sweep, `tests/guard_proofs/run.py`, separately. It owns
the working tree until it exits. Do not run tests, edit files or copy files into the
working tree during a sweep.
