# Scoped PASS and preservation mutation tests

A mutation test removes or weakens one guard in the product code and checks that a
named test then fails. A guard is a check that stops converg from reporting more
than its evidence supports. If the test still passes with the guard broken, the
test does not protect that guard. The runner, `tests/guard_proofs/run.py`, applies
one source replacement at a time, runs the named test, and restores the source.
CONTRIBUTING.md explains when a change needs a new mutation test.

## What these tests cover

The definitions are in three files under `tests/guard_proofs/`:

- `preservation.json` covers preservation: the change window, task timing, the
  certified age witness, the clock and grain margins, the retained reads, the
  population of sessions the change did not name, the sealed policy switch, and the
  fields the evidence file may carry.
- `scoped_pass.json` covers scoped PASS: closed exclusion reasons, a refuted finding
  that can never leave the scope, the scope line that every summary must show, a
  re-established session that stays visible, and enforcement that checks the policy
  again on its own.
- `endpoint_preservation.json` covers endpoint health and survivor counters: a
  record-age cell that can only claim health at the read, a point cell that is never
  labelled preserved, a survivor counter increase that refutes, a decrease that stays
  unknown, and the declared shape of counter evidence.

Each entry names the guard, the file and exact source text it replaces, the
replacement, and the test node that must fail. The JSON files are the source of
truth; this page does not repeat them.

## Run them

From the repository root:

```sh
.venv-dev/bin/python tests/guard_proofs/run.py tests/guard_proofs/preservation.json \
    tests/guard_proofs/scoped_pass.json tests/guard_proofs/endpoint_preservation.json
```

Every listed mutation must be caught: its named test must fail. The runner writes
logs and results to a new directory under `/tmp`. These are replay and synthetic
checks. They do not certify new device timer formats or reset behavior.

## Example summary lines

These one-device examples come from the deterministic reconciliation fixtures.
The refuted example supplies a hypothetical certified non-Established witness.
It does not claim live reader certification.

Clean:

```text
converg PASS: 1 obligation met on 1 device; scope: 1/1 obligations proven for transcript intent in ipv4 unicast (default vrf) on 1 device (evidence: sampled reads); preservation proven for 1 session present at read outside transcript intent in ipv4 unicast (default vrf) over the change window; deletions not covered on ios-01: no baseline; add the converg.verify.baseline play before the first change; not covered: other cells, other devices
```

Reestablished:

```text
converg PASS: 1 obligation met on 1 device; scope: 1/1 obligations proven for transcript intent in ipv4 unicast (default vrf) on 1 device (evidence: sampled reads); preservation proven for 0 sessions present at read outside transcript intent in ipv4 unicast (default vrf) over the change window; 1 re-established during the change window (not Established at some point inside it; prior health unknown; does not distinguish a flap from recovery); deletions not covered on ios-01: no baseline; add the converg.verify.baseline play before the first change; not covered: other cells, other devices
```

Refuted:

```text
converg FAIL: PRESERVATION_REFUTED: 1 obligation met on 1 device; ios-01 neighbor 10.100.0.3: The session is not Established at the read. The witness places a transition to unhealthy or a peer recreation or reboot inside the window. Whether it was healthy at the start is unknown.; scope: 1/1 obligations proven for transcript intent in ipv4 unicast (default vrf) on 1 device (evidence: sampled reads); preservation proven for 0 sessions present at read outside transcript intent in ipv4 unicast (default vrf) over the change window; 1 refuted; deletions not covered on ios-01: no baseline; add the converg.verify.baseline play before the first change; not covered: other cells, other devices
```
