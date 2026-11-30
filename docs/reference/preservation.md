# Scoped observed preservation

Preservation is on by default. Set `converg_preservation: false` on the final
`converg.verify.run` play to disable it. This is the only preservation switch.
The role supplies it to seal. Its value, the transcript exclusions and the
first mutation start are protected by the plan digest. Later variables cannot
change them.

Preservation uses the same role order and acquisition policy as intent. It uses
the complete final summary already collected for intent. The optional opening
`converg.verify.baseline` play adds reads before the change.

## Population and window

For each planned device and obligation group, the population includes unnamed
subjects at the final read and, when available, at the baseline. Category population
rules apply at each end. Captured task subjects and set-row members are excluded. Exclusions include tasks reporting `changed: false`, and are
collected before intent composition. There is no declared blast radius.
Unsupported mutations still fail the intent gate.

The window starts at the earliest paired monotonic start of any captured
potentially mutating task across the run. A missing or invalid start makes the
window unknown. Callback receipt and the start of observation are not substitutes.
The callback dispatch start can precede the actual mutation, which widens the
window conservatively.

A read is a bracket, not an exact instant. To prove preservation, the corrected
age must cover the interval through the end of the bracket. To locate an event
inside the window, even the largest possible age must be shorter than the
interval to the start of the bracket. Evidence retains both bounds, the start,
the read bracket, current state, age and skew assumption.

## Results and gate

Intent remains in `findings`, `obligations`, and `observations` in the evidence.
`converg_result.counts.obligations` continues to count intent obligations only.
Preservation has its own `preservation` object in both the result and evidence:

- `claim_class`: `preservation`.
- `findings`: one result per observed neighbour outside the excluded set. Each carries
  `evidence_scope`: `none`, `point`, `points`, `endpoints`, or `interval`.
- `counts`: separate `preserved`, `reestablished`, `healthy_at_read`, `unknown`, and `refuted` counts.
  Baseline results also carry `healthy_at_both_ends`, `kept` and `named_compared`.
- `cells`: each observed cell and its `present_at_read` population.
- `open`: all three domain holes and their closing evidence.
- `context`: the sealed switch, exclusions and mutation start.
- `policy`: `preservation_unknown_nonblocking`.

A failed or missing read has an UNKNOWN finding. Its peer is null when the
population cannot be enumerated. Such a finding counts an unresolved read cell,
not an observed session. With the `converg.verify.baseline` play, an empty final read
can refute preservation for subjects the baseline showed but the transcript did not name.

REFUTED preservation adds `PRESERVATION_REFUTED` and blocks enforcement.
UNKNOWN preservation is nonblocking under the named policy. Each UNKNOWN
finding has `in_scope: false` and an `exclusion_reason` from the closed
`AVAILABILITY_REASONS` enumeration. Outcome-based reasons are rejected.
REFUTED findings cannot leave scope, even with a valid availability reason.
Retained witnesses are checked independently against the reported status.

PASS means every claim in the stated scope was proven. All intent obligations
remain mandatory. `scope.intent` retains all their IDs, the proven IDs, device
names, domain and evidence scopes. `scope.preservation` states the proven
population and its limits. Both fields are in `converg_result.scope` and the
evidence artifact's `result.scope`. The complete scope appears in the role's
summary, including when preservation is disabled or evaluation fails early.
Enforcement validates the scope, summary and policy evidence independently.

REESTABLISHED is a positive observation, not an availability exclusion. Its
claim is `established_during_window`. It stays in scope with a separate count.
It does not assert uninterrupted preservation or prior health. Every nonzero
count appears in the summary, with the flap-or-recovery ambiguity. It does not
block by itself. There is no tolerance by count or percentage.

HEALTHY_AT_READ proves that an unnamed subject meets its category's health rule
at the final read. Its claim is `healthy_at_read`, its evidence scope is `point`,
and `healthy_at_start` is `UNKNOWN`. It stays in scope and has no exclusion.
The summary counts it separately and says that health across the change window
is not claimed. This applies when the cell has no certified resetting witness,
including record ages without a pre-change baseline. EOS BGP has a resetting
anchored witness; missing clock evidence makes its interval unknown.
An unhealthy endpoint remains UNKNOWN with its evidence availability reason.

The claim kind is derived from the sealed read's platform, cell and category
binding. A certified resetting witness can license an interval preservation claim.
A record-age witness needs the `converg.verify.baseline` play and a complete chain of
still links from that baseline. Health must hold at every link; a rebirth or counter
increase refutes the claim. A young record with undecidable links remains UNKNOWN
with `baseline_link_undecidable`. Without a baseline the existing point limit remains.
A record age can still prove an in-window rebirth as REESTABLISHED or REFUTED.
The evidence retains the health rule's fields so conditional health rules replay.

A declared refuting counter that increases between consecutive retained reads
proves an in-window transition, even if both reads show a healthy state. It is
REFUTED, has evidence scope `points`, and blocks with `PRESERVATION_REFUTED`.
The evidence names the field, both values, both read indices and the direction.
A decrease is UNKNOWN with `counter_reset_in_window`. It does not override an
increase elsewhere in the retained history. The counter history starts at the accepted
baseline. Equal baseline and final values prove continuity only when the incarnation
is linked across every read. Without that link the result is `baseline_link_undecidable`.

A vacuous PRESERVED result is counted separately in the summary wording.
It does not mean that the session was healthy. A subject absent at baseline has a
vacuous preservation implication and never fails as a creation. Deletion coverage is
reported per device; other cells and other devices remain declared limits. Transcript-named peers define the intent domain;
they are not outcome-selected exclusions from preservation.

## Exact operator wording

PRESERVED, Established:

> The session remained Established from the first captured mutating task through the read. No flap occurred in that window.

PRESERVED, not Established:

> The session was not Established at any point in the window. Preservation holds vacuously.

REESTABLISHED, certified upper age bound shorter than the window:

> The session entered Established during the change window, so it was not Established at some point inside it. Whether it was healthy before the change is not established by this evidence.

UNKNOWN, Established witness overlapping the window boundary:

> The session is Established at the read, but its certified age does not cover the full window. An in-window flap cannot be excluded.

UNKNOWN, uncertified witness:

> No certified age witness covers this session; preservation is unknown.

UNKNOWN, unhealthy endpoint on a synthetic point-only clock source:

> The EOS clock basis is uncertified; preservation is unknown.

HEALTHY_AT_READ, healthy endpoint on a synthetic point-only clock source:

> The subject meets the health rule (state 'Established') at the final read. Health across the change window is not claimed: the EOS clock basis is uncertified.

HEALTHY_AT_READ, healthy record-age endpoint:

> The subject meets the health rule (state 'FULL') at the final read. Health across the change window is not claimed: the record age needs a pre-change read of the same record; add the converg.verify.baseline play before the first change.

REFUTED, observed counter increase:

> The state_changes counter rose from 6 at read 0 to 7 at read 1, inside the change window. A transition happened on this subject during the change.

UNKNOWN, `counter_reset_in_window`:

> The state_changes counter fell from 10 at read 0 to 9 at read 1. The counter was reset inside the window, so it cannot confirm the witness; preservation is unknown.

UNKNOWN, `record_age_needs_baseline`:

> The record age predates the change but does not show continuous health; a pre-change read of the same record is needed.

UNKNOWN, uncertain event boundary:

> The session is not Established at the read. Timing uncertainty does not locate the last transition or reset inside the window. Preservation is unknown.

REFUTED:

> The session is not Established at the read. The witness places a transition to unhealthy or a peer recreation or reboot inside the window. Whether it was healthy at the start is unknown.

UNKNOWN, failed read:

> The final read failed; preservation has no usable observation.

UNKNOWN, unbound read:

> The final read has no valid retained timing and value.

UNKNOWN, missing or invalid mutation start:

> The first captured mutating task has no valid start before the read.

UNKNOWN, unavailable population:

> No complete read cell is available; preservation is unknown.

The device, peer and cell accompany each finding. A REFUTED summary also names
the first refuted device and peer and includes its wording. No finding attributes
an observed event to the automation.

For REFUTED, the claim is explicitly
`no_in_window_transition_to_unhealthy_and_no_in_window_rebirth`.
`healthy_at_start` remains `UNKNOWN`. This is not a refutation of the original
healthy-before implication. The evidence cannot establish that stronger result.

## Open domain

All enabled results report these holes:

1. Without the `converg.verify.baseline` play before the first change, subjects deleted
   during the run are invisible. An accepted baseline closes this gap for its decoded
   obligation groups. An unnamed deletion is REFUTED with `present_before_implies_present_after`.
2. Every cell outside default VRF, IPv4 unicast remains open. That includes IPv6,
   VPNv4, EVPN and other VRFs.
3. Effects on untouched devices in the routing domain remain open. Distance is
   not a sound bound.

Every enabled result reports these limits. The optional `converg.verify.baseline`
play closes deletions for accepted baseline groups. Wider cell and device coverage
requires reads for those cells and devices. EOS BGP now uses a shared device clock read to anchor its session ages.
Within the certified range it can report PRESERVED, REESTABLISHED, or REFUTED.
Missing or uncertified evidence remains a named UNKNOWN.

## Limits and corrections to the theory paper

Theorem 5 row 4 cannot use a lower age bound to locate an event inside a window.
For example, with a 20 second window, rendered age 20, granularity 1 and skew
bound 1, `A* = 17 < 20`. A real age of 20.5 is consistent with truncation.
That history has no transition or reset strictly inside the window. A younger
history is consistent too. The answer must be UNKNOWN under the paper's axiom.

The implementation requires `A + g + 2*beta < read_start - t_0` for REFUTED.
This is conservative under S-grain and S-clock. For PRESERVED it requires
`A - g - 2*beta - rho*(read_end - t_0) >= read_end - t_0`, where
`rho` is the declared drift bound in parts per million divided by one million.
Anchored ages add the two read widths to the upper bound only. The unresolved gap is UNKNOWN. Row 2 also
cannot assert that entry into Established occurred in the window merely from
an insufficient lower bound; it remains UNKNOWN. Only an upper bound strictly inside the window licenses
REESTABLISHED.

Even away from the boundary, row 4 refutes a different claim from the initial
healthy-before implication. A peer recreation or reboot can satisfy that
implication vacuously. The result keeps this distinction explicit.

The IOS reader certifies Established `hh:mm:ss` ages and `NdHHh` from 1 to 6
days, measured on IOS-XE 17.06.05. `NdHHh` truncates to whole hours and uses a
3600-second grain. Its bounded witness can prove preservation when the lower
bound covers the change window. Non-Established durations, `NwNd`, and longer
forms including `NyNNw` remain uncertified. EOS BGP certifies Established and
Idle ages below nine days by anchoring the stored epoch to the device clock.
Capture replay exercises REFUTED on a real Idle transition within the window.
A fresh paired live-session test remains unrun. The no-clock-step and drift
assumptions are stated in [age witness evidence](age-witness.md).

All interval claims are conditional on the paper's Sigma, particularly S-reader,
S-timer, S-reset, S-grain, S-clock, S-one-session, S-cell, S-snapshot and
S-transcript. The configured skew bound is an assumption, not a measurement.
Existing fixture recognition does not establish the reset and reboot properties
for every platform version.

See the [scoped PASS and preservation mutation tests](preservation-guards.md).


## Optional pre-change baseline

Place this play before every mutating play, with the capture callback enabled:

```yaml
- name: Read the network before the change
  hosts: network
  gather_facts: false
  roles:
    - converg.verify.baseline
```

The play reads every parameterless declaration and shared platform read once per cell.
A failed read stays in its document while the other reads continue. The seal rejects a
baseline taken after any device's first mutation, including a mutation on another host.
Without paired task timing the order is unproven. The baseline is optional. Its absence
does not fail a run. Add the `converg.verify.baseline` play to cover deletions, establish
pre-change record health, or compare retained configuration fields. A never-established
record also needs a certified transition counter or device history; the play alone does
not prove that no transition happened.


## Baseline endpoint claims

`HEALTHY_AT_BOTH_ENDS` means healthy at the baseline and at the final read. Its
claim is `healthy_at_both_ends` and scope is `endpoints`. It claims no continuity.

A category may declare `PreservationSpec.kept` with CONFIG field names. Survivors
with equal values at both ends receive `KEPT`, claim `equal_at_baseline_and_read`,
and scope `endpoints`. A type-strict difference refutes `configuration_kept`. An
unreadable field remains UNKNOWN with its field-local reason. A refuted health
result (a rebuilt record or a counted transition) takes precedence over `KEPT`.
Without a baseline the health result stands, and its detail says that kept fields
were not compared and names the play. When the device has a baseline but it holds
no read of the family's claims, the detail says that instead. No IOS or EOS play
reaches that case today: the only claim kind with reads the baseline never takes is
`vrf_interface.routed`, and every routed claim comes with a member claim whose reads
the baseline holds. The text is the answer for a future claim kind. Kept fields today:
`acl` `entries`, `acl_attachment` slots, and `vrf_interface` `ipv4`.

A named subject is compared too when the play leaves its kept fields unset. The
subject must be named by the transcript and by an obligation of its own category,
and no obligation that names it may set a kept field. A set row or another family's
evidence row that sets a kept field decides every subject of the family, so none of
them is compared. The finding has the same statuses and claims as for a survivor,
`in_scope` true, and a detail that ends with `The play names <subject> and does not
set <fields>.` A subject absent at either end is left to its obligation. The count
`named_compared` counts these comparisons; replay recomputes it from the findings.
The summary adds `<N> named subjects compared on configuration the play does not set`.

A family takes its baseline from its group obligation when the baseline holds that
obligation's reads. Otherwise it uses the first obligation of the same device,
category and cell whose reads it holds. A parameterised read is never in a baseline,
so a family whose group obligation holds one (a VRF member's routed claim) is still
compared. The final read stays the group obligation's. A health field missing from
either decode is UNKNOWN with `health_field_unreadable`, and kept fields do not
override it. A family with no covered obligation has no baseline, as before.

A point claim (`HEALTHY_AT_READ`) reports `healthy_at_start` as UNKNOWN even when a
baseline exists, because the baseline instant is not the window start. The
baseline state stays in `evidence.baseline`.

The deletion hole and the summary use the same text: `deletions covered on
<devices> (baseline)` and `deletions not covered on <devices>: no baseline; add the
converg.verify.baseline play before the first change`. Each group names at most
three devices and counts the rest (`and 47 more`), so the text stays within the
evidence line limit on a large fleet. `body.baseline` lists every device that has one.

Each finding that uses a baseline retains its bracket, state, and fields under
`evidence.baseline`. The artifact retains complete baseline documents, including
the exact read requests. Sealing compares those requests to registered declarations,
then checks their order against the global first mutation. Replay checks the document
head against the sealed digest and recomputes findings from the retained documents.
`history()` remains observation rounds only; the baseline has a separate fact index.

The device log reader awaits captures. BGP has no certified transition counter yet,
so its never-established gap still needs the `converg.verify.baseline` play plus
certified transition history. Platform defaults for created merged subjects are
unchanged and outside this baseline implementation.
