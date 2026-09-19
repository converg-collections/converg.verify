SPDX-License-Identifier: GPL-3.0-or-later

# converg

converg is an Ansible collection that verifies network automation after it runs.
It derives intended state from the Ansible tasks that actually executed, reads
the affected devices independently, and checks intent and scoped observed
preservation. PASS always states what was proven and over which domain.
Refuted claims fail the gate.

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
