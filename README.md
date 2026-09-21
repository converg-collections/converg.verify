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

The `0.1.0` design and product decisions are approved. Sprint 1 P1 is PASS and
closed. Sprint 2 P2 is active. Production implementation remains blocked until
P1 through P5 have all passed. P2 through P5 have not passed.

The authoritative design is
[`docs/plans/converg-0.1.0-design.md`](docs/plans/converg-0.1.0-design.md).
The canonical build plan is
[`docs/plans/converg-0.1.0-implementation-plan.md`](docs/plans/converg-0.1.0-implementation-plan.md).
The active sprint plan is
[`docs/plans/converg-0.1.0-sprint-plan.md`](docs/plans/converg-0.1.0-sprint-plan.md).

## Planned collection interface

The planned Galaxy collection is `converg.verify`.

The capture callback is `converg.verify.capture`. The final verification role
is `converg.verify.run`.

## Preservation

Preservation is on by default. Set `converg_preservation: false` to disable it.
The result keeps intent counts separate from preservation counts. UNKNOWN is
visible and nonblocking; REFUTED blocks enforcement. REESTABLISHED has its own
count and a visible warning in the same summary line. Coverage is limited to
sessions present in the read cell. Deletions, other cells and untouched devices
remain open. Read the [result contract and limits](docs/reference/preservation.md).

## Development checks

Use `.venv-dev` with ansible-core 2.20, pytest and Ruff installed. Run:

```sh
./scripts/sanity.sh
.venv-dev/bin/python -m ruff check .
.venv-dev/bin/python -m pytest tests/unit tests/integration
```

The sanity script builds the tarball and installs it into a fresh real collection
path. It runs every default sanity check on the development environment's Python
version and removes the temporary installation on exit. The first run may download
ansible-test dependencies. The tarball includes the reviewed sanity ignore file;
unit tests, integration tests and local work files stay in the repository.

`unidiomatic-typecheck` is deliberately ignored. Exact integer checks reject
booleans, so replacing them with `isinstance` can admit false verification evidence.
Every ignore must explain the validation behavior it preserves. Fix all other
sanity violations.

Run the [mutation proof sweep](docs/proof/w0c-sanity.md) separately. It owns the
working tree until it exits. Do not run tests, edit files or copy files into the
working tree during a sweep.
