# Age witness guard proof

`full-streak-predicate` is retired. Its mutation forced an early stop and did not
test the full streak predicate. `retained-predicate` checks the shared
row predicate used by observe and decide. The table below records the original run;
the current executable definitions are in `tests/guard_proofs/`.

All 68 deliberate mutations were killed. Each source file was restored after its test.
A killed mutation means the selected test exited with status 1 and reported a failed test.
Collection errors and missing tests do not count as kills.

## Initial survivors

| Guard | Why the first test stayed green | Final change |
|---|---|---|
| timing-finite | NaN was also rejected by ordering | Added infinity to isolate finite-number validation |
| age-read-timing | A missing bracket also differed from the retained bracket | Made both brackets equally invalid |
| evidence-basis | The outer exception boundary still returned FAIL | Required the explicit invalid-basis finding |

No guard remained unproved after those tests were strengthened.

## Per-guard red output

| Guard | Targeted test | Actual red output | Restored |
|---|---|---|---|
| task-start | `tests/unit/test_capture.py::test_start_is_before_execution_not_receipt` | `1 failed in 1.17s` | Yes |
| missing-start | `tests/unit/test_capture.py::test_missing_start_is_explicit` | `1 failed in 0.74s` | Yes |
| loop-earliest | `tests/unit/test_capture.py::test_loop_items_share_the_earliest_task_start` | `1 failed in 0.80s` | Yes |
| start-order | `tests/unit/test_capture.py::test_later_start_cannot_be_paired_to_an_earlier_result` | `1 failed in 0.68s` | Yes |
| start-identity | `tests/unit/test_capture.py::test_start_is_matched_by_uuid` | `1 failed in 0.66s` | Yes |
| start-failure | `tests/unit/test_capture.py::test_start_hook_failure_is_sticky` | `1 failed in 0.69s` | Yes |
| read-start | `tests/unit/test_timing.py::test_read_brackets_use_monotonic_time_and_preserve_utc` | `1 failed in 0.72s` | Yes |
| device-time | `tests/unit/test_timing.py::test_read_brackets_use_monotonic_time_and_preserve_utc` | `1 failed in 0.73s` | Yes |
| timing-order | `tests/unit/test_timing.py::test_invalid_timing_is_rejected` | `1 failed, 6 passed in 0.77s` | Yes |
| timing-finite | `tests/unit/test_timing.py::test_invalid_timing_is_rejected` | `1 failed, 6 passed in 0.85s` | Yes |
| timing-bool | `tests/unit/test_timing.py::test_invalid_timing_is_rejected` | `1 failed, 6 passed in 0.72s` | Yes |
| timing-negative | `tests/unit/test_timing.py::test_invalid_timing_is_rejected` | `1 failed, 6 passed in 0.76s` | Yes |
| timing-utc | `tests/unit/test_timing.py::test_invalid_timing_is_rejected` | `1 failed, 6 passed in 0.71s` | Yes |
| artifact-timing | `tests/unit/test_timing.py::test_invalid_timing_is_rejected` | `7 failed in 0.79s` | Yes |
| sample-timings | `tests/unit/test_timing.py::test_timing_cannot_be_missing_from_retained_samples` | `1 failed in 0.73s` | Yes |
| age-state | `tests/unit/test_age_witness.py::test_licensed_duration_itself_requires_established_state` | `1 failed in 0.92s` | Yes |
| age-certified | `tests/unit/test_age_witness.py::test_verdict_rechecks_age_guards` | `2 failed, 10 passed in 0.87s` | Yes |
| age-semantics | `tests/unit/test_age_witness.py::test_verdict_rechecks_age_guards` | `1 failed, 11 passed in 0.80s` | Yes |
| age-clock-basis | `tests/unit/test_age_witness.py::test_verdict_rechecks_age_guards` | `1 failed, 11 passed in 0.79s` | Yes |
| age-granularity-type | `tests/unit/test_age_witness.py::test_verdict_rechecks_age_guards` | `1 failed, 11 passed in 0.80s` | Yes |
| age-granularity | `tests/unit/test_age_witness.py::test_verdict_rechecks_age_guards` | `1 failed, 11 passed in 0.80s` | Yes |
| age-finite | `tests/unit/test_age_witness.py::test_boolean_age_is_not_a_licensed_interval` | `1 failed in 0.78s` | Yes |
| age-range | `tests/unit/test_age_witness.py::test_verdict_rechecks_age_guards` | `1 failed, 11 passed in 0.86s` | Yes |
| skew-minimum | `tests/unit/test_age_witness.py::test_verdict_rechecks_witness_context` | `1 failed, 8 passed in 0.78s` | Yes |
| skew-finite | `tests/unit/test_age_witness.py::test_verdict_rechecks_witness_context` | `1 failed, 8 passed in 0.79s` | Yes |
| grain-correction | `tests/unit/test_age_witness.py::test_granularity_and_twice_skew_are_subtracted` | `1 failed, 3 passed in 0.77s` | Yes |
| double-skew | `tests/unit/test_age_witness.py::test_granularity_and_twice_skew_are_subtracted` | `1 failed, 3 passed in 0.81s` | Yes |
| hms-range | `tests/unit/test_age_witness.py::test_invalid_or_unknown_renderings_have_no_age` | `3 failed, 7 passed in 0.98s` | Yes |
| coarse-certification | `tests/unit/test_age_witness.py::test_week_and_year_unit_arithmetic_is_never_certification` | Historical result before the 2026-09-26 repoint | Yes |
| coarse-range | `tests/unit/test_age_witness.py::test_invalid_or_unknown_renderings_have_no_age` | `3 failed, 7 passed in 0.87s` | Yes |
| timer-conditioning | `tests/unit/test_age_witness.py::test_active_duration_does_not_witness_established` | `1 failed in 0.77s` | Yes |
| never-undefined | `tests/unit/test_age_witness.py::test_committed_ios_fixture_supplies_a_state_conditioned_witness` | `1 failed in 0.77s` | Yes |
| eos-no-age | `tests/unit/test_age_witness.py::test_eos_epoch_has_no_controller_clock_age` | `1 failed in 0.75s` | Yes |
| age-kind | `tests/unit/test_age_witness.py::test_age_does_not_license_configuration_continuity` | `1 failed in 0.77s` | Yes |
| age-predicate | `tests/unit/test_age_witness.py::test_age_acceptance_requires_full_obligation_predicate` | `1 failed in 0.79s` | Yes |
| age-target | `tests/unit/test_age_witness.py::test_granularity_and_twice_skew_are_subtracted` | `3 failed, 1 passed in 0.86s` | Yes |
| policy-target | `tests/unit/test_age_witness.py::test_policy_target_uses_all_required_intervals` | `1 failed in 0.74s` | Yes |
| age-context | `tests/unit/test_age_witness.py::test_verdict_rechecks_age_guards` | `12 failed in 1.09s` | Yes |
| age-read-timing | `tests/unit/test_age_witness.py::test_invalid_matching_brackets_cannot_license_age` | `1 failed in 0.77s` | Yes |
| age-timing-count | `tests/unit/test_age_witness.py::test_age_witness_must_match_retained_read` | `1 failed, 3 passed in 0.82s` | Yes |
| age-final-timing | `tests/unit/test_age_witness.py::test_age_witness_must_match_retained_read` | `1 failed, 3 passed in 0.81s` | Yes |
| age-final-value | `tests/unit/test_age_witness.py::test_age_witness_must_match_retained_read` | `1 failed, 3 passed in 0.83s` | Yes |
| evidence-basis | `tests/unit/test_age_witness.py::test_unknown_basis_cannot_use_three_samples` | `1 failed in 0.80s` | Yes |
| finding-scope | `tests/unit/test_age_witness.py::test_unavailable_short_or_uncertified_age_uses_three_samples` | `6 failed in 0.95s` | Yes |
| one-read | `tests/unit/test_age_witness.py::test_one_read_replaces_three_and_records_interval_evidence` | `1 failed in 0.77s` | Yes |
| all-peers | `tests/unit/test_age_witness.py::test_one_peer_witness_does_not_cover_another_peer` | `1 failed in 0.76s` | Yes |
| full-streak-predicate | `tests/unit/test_observing.py::test_wrong_as_samples_do_not_count_toward_healthy_streak` | `1 failed in 0.75s` | Yes |
| late-age-read | `tests/unit/test_age_witness.py::test_age_read_completed_after_deadline_does_not_count` | `1 failed in 0.84s` | Yes |
| late-sample-read | `tests/unit/test_observing.py::test_late_third_healthy_sample_fails_closed` | `1 failed in 0.71s` | Yes |
| retained-predicate | `tests/unit/test_verdict.py::test_forged_streak_is_recomputed_from_full_sample_predicates` | `1 failed in 0.13s` | Yes |
| sealed-interval | `tests/unit/test_age_witness.py::test_witness_target_is_bound_to_the_sealed_plan` | `1 failed, 1 passed in 2.10s` | Yes |
| sealed-target | `tests/unit/test_age_witness.py::test_witness_target_is_bound_to_the_sealed_plan` | `1 failed, 1 passed in 2.11s` | Yes |
| artifact-age-numeric | `tests/unit/test_age_witness.py::test_artifact_rejects_invalid_age_or_evidence_fields` | `1 failed, 7 passed in 0.76s` | Yes |
| artifact-age-certification | `tests/unit/test_age_witness.py::test_artifact_rejects_invalid_age_or_evidence_fields` | `1 failed, 7 passed in 0.77s` | Yes |
| artifact-evidence-basis | `tests/unit/test_age_witness.py::test_artifact_rejects_invalid_age_or_evidence_fields` | `1 failed, 7 passed in 0.73s` | Yes |
| artifact-evidence-numeric | `tests/unit/test_age_witness.py::test_artifact_rejects_invalid_age_or_evidence_fields` | `1 failed, 7 passed in 0.76s` | Yes |
| artifact-sample-timing | `tests/unit/test_timing.py::test_retained_sample_brackets_are_validated` | `1 failed in 0.71s` | Yes |
| age-requirement | `tests/unit/test_age_witness.py::test_age_requires_a_valid_sample_requirement` | `5 failed in 0.84s` | Yes |
| age-interval | `tests/unit/test_age_witness.py::test_verdict_rechecks_witness_context` | `1 failed, 8 passed in 0.73s` | Yes |
| eos-epoch-type | `tests/unit/test_age_witness.py::test_eos_invalid_epochs_stay_unknown` | `5 failed, 1 passed in 0.84s` | Yes |
| unknown-age | `tests/unit/test_age_witness.py::test_invalid_or_unknown_renderings_have_no_age` | `10 failed in 1.10s` | Yes |
| sealed-policy | `tests/unit/test_age_witness.py::test_age_requires_a_complete_sealed_policy` | `4 failed in 2.32s` | Yes |
| timing-fields | `tests/unit/test_timing.py::test_read_brackets_reject_extra_fields` | `1 failed in 2.18s` | Yes |
| timing-timezone | `tests/unit/test_timing.py::test_invalid_timing_is_rejected` | `1 failed, 7 passed in 2.62s` | Yes |
| artifact-age-fields | `tests/unit/test_age_witness.py::test_artifact_rejects_invalid_age_or_evidence_fields` | `1 failed, 7 passed in 2.45s` | Yes |
| artifact-age-semantics | `tests/unit/test_age_witness.py::test_artifact_rejects_invalid_age_or_evidence_fields` | `2 failed, 6 passed in 2.14s` | Yes |
| artifact-finding-scope | `tests/unit/test_age_witness.py::test_artifact_rejects_samples_labeled_as_an_interval` | `1 failed in 2.10s` | Yes |
| artifact-observation-fields | `tests/unit/test_age_witness.py::test_artifact_rejects_invalid_age_or_evidence_fields` | `1 failed, 7 passed in 2.12s` | Yes |

## Reproduce

Run from the repository root. Each definition names the exact source replacement and test.
The runner restores source in a `finally` block and writes logs to a new directory under `/tmp`.
It isolates Python import caches for each mutation.

```sh
.venv-dev/bin/python tests/guard_proofs/run.py tests/guard_proofs/task_timing.json tests/guard_proofs/read_timing.json tests/guard_proofs/age_witness.json tests/guard_proofs/evidence_schema.json
```

## Gate output

Before the task-start implementation, all six new callback regressions failed.
After restoration, the callback and record tests passed. The first full suite
on the task-start change passed all 457 tests. Ruff and the collection build passed.

The first full age run reported:

```
4 failed, 563 passed in 117.45s (0:01:57)
```

All four failures were the same incorrect replay assertion: it expected every
IOS observation to have an age witness, including point obligations. The test
now checks the basis and scope for each obligation. Production behavior did not
change for this correction.

The final full suite reported:

```
567 passed in 126.98s (0:02:06)
All checks passed!
Created collection for converg.verify at /tmp/converg-age-final-build/converg-verify-0.1.0.tar.gz
```

The final suite includes real Ansible task and loop callbacks, persistent socket
replay for both platforms, artifact validation, and the fallback regressions.
The collection archive SHA-256 is:

```
709f5fd5fadbbfc5f801aaf9b5ebd39e9778cc2150721077a26b0edac65e3141
```

## IOS day/hour certification, 2026-09-26

Established `NdHHh` is certified from 1 to 6 days, measured on IOS-XE 17.06.05.
`NwNd` and longer forms remain uncertified, as do non-Established `NdHHh` ages.
The day rollover, truncation at 24h30m, and next hour step support a 3600-second
grain. The margin remains `granularity_seconds + 2 * skew` on either side.

The historical table above predates this change. `coarse-certification` now
breaks refusal of week and year forms. `coarse-range` still breaks coarse unit
range validation. `timer-conditioning` still targets the `hh:mm:ss` branch.
`grain-format` and `age-range` now target the second-grain admission pairing.
No guard was removed. Current definitions are in `age_witness.json` and
`preservation.json` under `tests/guard_proofs/`.

Added guards cover the day minimum and maximum, Established-only day/hour
certification, its hour range, positive certification, and the committed
fixture through the IOS binding. Further guards cover hour-grain admission,
both age bounds, hour alignment, and positive admission of both valid pairings.
The pairing test calls `witness_bounds` directly with hand-built certified ages
so parser rejection cannot mask witness validation. Parser certification tests
call `ios_age` directly so witness rejection cannot mask parser certification.
