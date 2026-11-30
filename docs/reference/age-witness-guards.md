# Age witness mutation tests

A mutation test removes or weakens one guard in the product code and checks that a
named test then fails. The runner, `tests/guard_proofs/run.py`, applies one source
replacement at a time, runs the named test, and restores the source. See
[the scoped PASS and preservation mutation tests](preservation-guards.md) for the
same method applied to preservation.

## What these tests cover

The definitions are in four files under `tests/guard_proofs/`:

- `task_timing.json` covers the capture callback: each task's start is recorded
  before it runs, matched to its result by task id, shared by loop items, and never
  missing silently.
- `read_timing.json` covers read timing: each device read is bracketed by the
  controller's monotonic clock, timing values must be finite, ordered and in UTC,
  and retained samples keep their brackets.
- `age_witness.json` covers the age witness: an age licenses an interval only for
  an Established session with a certified rendering, a known clock basis and
  granularity, and an age inside the certified range; the margin subtracts the grain
  and twice the clock skew; and the witness is bound to the sealed plan.
- `evidence_schema.json` covers the evidence file: the age and observation fields it
  may carry and the evidence basis each finding names.

Each entry names the guard, the file and exact source text it replaces, the
replacement, and the test node that must fail. The JSON files are the source of
truth; this page does not repeat them. A mutation counts as caught only when its
test fails. A collection error or a missing test is never counted as caught.

## Run them

From the repository root:

```sh
.venv-dev/bin/python tests/guard_proofs/run.py tests/guard_proofs/task_timing.json \
    tests/guard_proofs/read_timing.json tests/guard_proofs/age_witness.json \
    tests/guard_proofs/evidence_schema.json
```

## IOS day and hour certification

Established `NdHHh` is certified from 1 to 6 days, measured on IOS-XE 17.06.05.
`NwNd` and longer forms remain uncertified, as do non-Established `NdHHh` ages.
The day rollover, truncation at 24h30m, and next hour step support a 3600-second
grain. The margin remains `granularity_seconds + 2 * skew` on either side.

Guards cover the day minimum and maximum, Established-only day and hour
certification, its hour range, positive certification, and the committed capture
through the IOS binding. Further guards cover hour-grain admission, both age bounds,
hour alignment, and positive admission of both valid pairings. The pairing test
calls `witness_bounds` directly with hand-built certified ages, so parser rejection
cannot mask witness validation. Parser certification tests call `ios_age` directly,
so witness rejection cannot mask parser certification.
