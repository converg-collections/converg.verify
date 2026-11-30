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

All nine timing mutations are killed. The infinity case isolates the
finite-number guard, because a NaN also fails the ordering check.

## Age and verdict contract

Every normalized neighbor has an `age` object. `seconds` is nullable.
`semantics` distinguishes Established duration, time since last Established,
and never Established. It is derived from the reported state. `basis`,
`granularity_seconds`, and `certified` identify what arithmetic is licensed.
An EOS transition epoch is retained separately from duration.

The IOS 17.06.05 fixture renders `00:01:57` while Established. That format has
one-second granularity. `never` has undefined age. An Active or Idle duration
is time since last Established and cannot prove an Established interval.

Established `NdHHh` is also certified for 1 to 6 days with an hour field from
0 to 23, measured on IOS-XE 17.06.05 on 2026-09-25. The BGP summary captures
show the day rollover, truncation at about 24h30m, and the next hour step.
The committed `ios_bgp_summary_established_1d.txt` capture contains `1d00h`.
Its `seconds` value is the lower bound `N*86400 + H*3600`, with granularity
3600 seconds: true age lies in `[seconds, seconds + 3600)`.

Non-Established `NdHHh`, `NwNd`, and longer forms including `NyNNw` remain
uncertified. Their integer unit sums are provisional; a year uses a 365-day
floor. Synthetic parser tests exercise boundaries but do not certify them.
The captures do not establish every peer reset, recreation, or reboot property;
interval claims still depend on the stated timer assumptions.

`CLOCK_SKEW_BOUND_SECONDS` stays at 1.0 seconds. It is an allowance on the
bracketing of device durations. It does not bound device-to-controller wall-clock
offset, and no such offset enters a verdict. Accepted age must satisfy:

```
age >= required_samples * interval + granularity + 2 * clock_skew_bound
```

The default target is 15 seconds. The IOS `hh:mm:ss` threshold is 18 seconds;
the `NdHHh` threshold is 3617 seconds. The verdict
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

## Device clock anchoring

EOS declares `platform.clock`, `show clock | json`, with a schema for
`utc_time`, `clock_source_local`, and `timezone`. The BGP summary carries one
EPOCH source anchored to this shared read. Sealing includes that read once per
device whenever a required read carries the source. Each observation round reads
both commands and retains each device value with its controller monotonic bracket.
No derived age is stored in an observation fragment.

Let the clock bracket be `[c0, c1]`, its device value `utc`, the summary bracket
`[w0, w1]`, and the peer's stored device epoch `E`. Decoding derives:

```
seconds = (utc - E) + (w0 - c1)
uncertainty = (w1 - w0) + (c1 - c0)
low = seconds - grain - 2 * skew
high = seconds + uncertainty + grain + 2 * skew
```

Only elapsed monotonic controller time connects the two reads. The uncertainty
widens the high bound only; it cannot help PRESERVED. Findings retain the age and
its uncertainty, with `evidence.anchor = {read_id, utc_time, read_timing}` as a
separate reference. Replay rechecks the arithmetic and bounds. Reconciliation and
enforcement recompute from the retained observations, whose bytes are anchored in
controller memory. Editing either a finding or its clock observation is refused.

The source has two certified entries, both with grain 1 second and range
`0 <= seconds < 777600`: Established uses `established_duration`; Idle and
Idle (Admin) use `since_last_established`. The grain describes rounding of the
stored epoch, so a fractional anchored age is valid. An age above the certified
range, a missing epoch, or a missing clock cannot prove an interval. EOS OSPF
`stateTime` remains uncertified and has no anchor.

The sparse eight-day series measured a constant `upDownTime` across 371 reads.
The clock parser accepts 481 retained EOS captures; all 480 with recorded brackets
fall inside their bracket. This is capture replay, not a new live session test.
The summary and clock captures used for the certified acceptance cases come from
different sessions. A fresh paired session, a day-nine capture, and a non-local
clock capture remain unmeasured. The parser records a non-local source, but that
source has no capture certification.

S-clock assumes the device clock did not step between writing the peer epoch and
reading the clock. One clock read cannot detect such a step. The cEOS captures
all report `clockSource.local: true`. No device clock value is compared with
controller wall time in a verdict. A diagnostic `controller_offset_seconds`, if
recorded separately, must never be an engine input.

IOS declares `platform.clock`, `show clock`, with the grammar
`[*.]?HH:MM:SS.mmm ZONE Dow Mon D YYYY`. The parser records `device_time`,
`authoritative`, and `timezone`; either prefix makes `authoritative` false.
The numeric value encodes the device's calendar fields without a conversion from
its named zone to controller time. All 446 retained IOS captures parse. IOS
DURATION witnesses do not need this read, so it is not sealed for them.

## Drift assumption

`CLOCK_DRIFT_BOUND_PPM = 100` is an assumed upper bound on relative device clock
drift, not a certification. The retained lab series measured about 13 ppm on IOS.
The plan records the assumption beside the skew allowance. With
`rho = clock_drift_bound_ppm * 1e-6`, preservation subtracts `rho * longest`
from the age's low bound before testing whether it covers the controller window.
`longest` is `read_end - change_start`. The high bound and the raw age bounds in
the finding remain unchanged. A bound below 100 ppm is refused. Replay applies
the same rule. This can turn an exact-margin PRESERVED into UNKNOWN.

## Limits

Keeping sampled PASS preserves the existing policy, but it cannot prove
continuous stability. A flap can occur between every pair of healthy samples.
The explicit `points` scope keeps that limitation visible. A consumer requiring
continuous stability must reject that scope.

Three instantaneous samples five seconds apart span ten seconds, plus read
durations, not fifteen seconds. converg uses the stronger fifteen-second age
target.

The task-start callback marks dispatch before execution, not the exact first
mutation inside a task. Loop item inheritance widens that window further.
This is conservative for preservation.

All interval claims remain conditional on Sigma. Fixture parsing does not prove
timer reset behavior, clock bounds, or compatibility with every device version.

## Verification

The read-count comparison uses the same committed device captures with the age
field removed for the baseline. Both baseline and final paths pass their
respective evidence policies.

| Device | Baseline reads | Final reads | Sampling waits saved |
|---|---:|---:|---:|
| IOS | 3 | 1 | 10 seconds |
| EOS, original summary outside certified range | 3 summaries | 3 summaries and 3 clock reads | 0 seconds |
| EOS, certified capture pairing | 3 summaries | 1 summary and 1 clock read | 10 seconds |

These are replay measurements, not live device measurements. The default
five-second initial delay is unchanged. Persistent RPC integration also checks
the actual per-device command count, retained timing, artifact digest, and
verdict. Real Ansible callback tests cover shared loop starts.

The duration guards and their tests are listed in
[the age witness mutation tests](age-witness-guards.md).
Clock anchor, drift, schema, and replay mutations are declared in
`tests/guard_proofs/device_clock.json`.
