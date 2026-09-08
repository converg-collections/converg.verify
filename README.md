SPDX-License-Identifier: GPL-3.0-or-later

# converg

converg is an Ansible collection that verifies network automation after it runs.
It derives intended state from the Ansible tasks that actually executed, reads
the affected devices independently, and returns PASS only when every supported
change is understood, observed, and operationally converged.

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
