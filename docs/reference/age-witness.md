# Age witness evidence

## Task timing

Capture records `started_at` and `ended_at` as UTC strings. It also records
`started_monotonic` and `ended_monotonic` on the controller's monotonic clock.
The old `timestamp` is an alias for receipt time. It is never a mutation start.

The task start hook runs before execution. All hosts and loop items with that
task UUID inherit its earliest start. This can widen the window. It cannot hide
a mutation by moving the start forward. Repeated dispatches of the same UUID
also keep the earliest start. No per-item start is claimed.

`start_status` is `paired`, `missing`, or `invalid_order`. The last two leave
both start fields null. Missing hooks, including execution strategies that do
not emit the task start hook, cannot supply a preservation premise. A later
start is never paired to an earlier result. UTC is for display. Arithmetic
uses monotonic time from the same controller boot.

Six deliberate mutations of the start, missing-start, loop, ordering, UUID,
and hook-failure guards each made their targeted test fail. Their definitions
are in `tests/guard_proofs/task_timing.json`.

## Read timing

Observations carry `read_timing` for the last attempted read bundle and
`sample_timings` for every retained successful sample. Each bracket has UTC
start and end, monotonic start and end, and nullable device time. A bundle
brackets all its commands. An unknown device instant is not replaced by the
controller clock. Failed reads retain their attempt bracket but add no sample.

The artifact accepts these added fields and rejects invalid brackets. Older
records without timing can still represent point samples. They cannot support
an age interval. UTC can move backwards; it is never used for duration arithmetic.

All nine timing mutations were killed. The finite-number mutation initially
survived because the NaN test also failed an ordering check. Adding an infinity
case isolated the finite-number guard and killed the mutation.

## Age and verdict contract

Every normalized neighbor now has an `age` object. `seconds` is nullable.
`semantics` distinguishes Established duration, time since last Established,
and never Established. It is derived from the reported state. `basis`,
`granularity_seconds`, and `certified` identify what arithmetic is licensed.
An EOS transition epoch is retained separately from duration.

The IOS 17.06.05 fixture renders `00:01:57` while Established. That format has
one-second granularity. `never` has undefined age. An Active or Idle duration
is time since last Established and cannot prove an Established interval.

The coarse `d/h`, `w/d`, and `y/w` forms use integer unit sums and remain
uncertified. A year uses a 365-day floor. These are provisional lower-bound
interpretations, not measured vendor guarantees. No coarse device fixtures
were added. Synthetic parser tests are explicitly labeled as such.
Certification needs real captures on both sides of each rendering boundary,
with a device time basis that establishes truncation and the unit meanings.
It also needs captures around peer reset, recreation, and reboot. The current
fixture pair does not prove all those properties.

`CLOCK_SKEW_BOUND_SECONDS` defaults to 1.0 seconds. This is the explicit
S-clock assumption, not a clock measurement. Accepted age must satisfy:

```
age >= required_samples * interval + granularity + 2 * clock_skew_bound
```

The default target is 15 seconds. The IOS threshold is 18 seconds. The verdict
rechecks the witness, timing, full obligation predicate, and retained final
read. Reconciliation binds its interval and target to the sealed plan.
A higher obligation requirement also applies. An age cannot prove continuous
administrative shutdown or unchanged configuration. Those facts are outside
the timer's Established versus not-Established partition.

Observations record `evidence_basis`, `interval_seconds`,
`stability_target_seconds`, and `clock_skew_bound_seconds`. Findings record both
basis and scope. Age evidence has scope `interval`; sample evidence has scope
`points`. A point obligation has scope `point`. Failed findings claim no scope.
A sample count remains an actual healthy-read streak. It is never inflated to
make a single age read look like three reads.

The licensed interval ends at the device's reading instant, which lies within
the controller read bracket under S-snapshot. IOS does not report that instant
as an epoch. Its `device_time` stays null. Do not treat callback receipt or read
completion as an exact device instant.

## EOS clock investigation

The installed collection is `arista.eos` 12.2.0 under
`~/.ansible/collections/ansible_collections/arista/eos`.
`plugins/modules/eos_command.py` supports multiple commands and JSON output.
`plugins/cliconf/eos.py` sends commands sequentially on the connection.

Neither the installed collection source and tests nor the repository contains
a `show clock` response contract or fixture. The committed BGP JSON envelope
contains `vrfs`, with peer `upDownTime`, but no device current-time field.
A command transport that accepts arbitrary commands does not establish the
clock response schema, precision, or its relationship to the summary instant.
No usable device clock basis could be certified offline. This does not claim
that EOS lacks a clock command.

EOS age remains unknown. It uses the existing summary sampling path. Enabling
an epoch witness needs a real clock capture from the same device session,
clock precision and skew bounds, and timing that conservatively accounts for
the gap between clock and summary commands. Subtracting controller UTC from
`upDownTime` is not permitted.

## Limits in the brief

Keeping sampled PASS preserves the existing policy, but it cannot prove
continuous stability. A flap can occur between every pair of healthy samples.
The explicit `points` scope keeps that limitation visible. A consumer requiring
continuous stability must reject that scope.

Three instantaneous samples five seconds apart span ten seconds, plus read
durations, not fifteen seconds. This implementation uses the requested stronger
fifteen-second age target.

The task-start callback marks dispatch before execution, not the exact first
mutation inside a task. Loop item inheritance widens that window further.
This is conservative for later preservation work. Preservation is not built.

All interval claims remain conditional on Sigma. Fixture parsing does not prove
timer reset behavior, clock bounds, or compatibility with every device version.

## Verification

The read-count comparison uses the same committed device captures with the age
field removed for the baseline. Both baseline and final paths pass their
respective evidence policies.

| Device | Baseline reads | Final reads | Sampling waits saved |
|---|---:|---:|---:|
| IOS | 3 | 1 | 10 seconds |
| EOS | 3 | 3 | 0 seconds |

These are replay measurements, not live device measurements. The default
five-second initial delay is unchanged. Persistent RPC integration also checks
the actual per-device command count, retained timing, artifact digest, and
verdict. Real Ansible callback tests cover shared loop starts.

All 68 deliberate guard mutations were killed. The complete per-guard red
output and the three initial survivors are recorded in
[the guard proof](age-witness-guards.md). Source was restored after every mutation.
