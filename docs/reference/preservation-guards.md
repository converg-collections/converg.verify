# Scoped PASS guard proof

`start-before-read` is replaced by `preservation-start-after-read-integrity`.
The new guard calls preservation directly, so schedule validation cannot mask it.
`finite-window-start` now checks unavailable starts separately. The table below
records the original run; current definitions are in `tests/guard_proofs/`.

The mutation definitions are in `tests/guard_proofs/preservation.json` and
`tests/guard_proofs/scoped_pass.json`. The runner changes one guard at a time
and restores the source in a `finally` block. Collection errors do not count
as a killed mutation. Each listed case reported a failed test.

All 89 deliberate mutations are killed. No guard remains unproved.

Disabling the exclusion-reason guard makes all six invalid-reason cases fail,
because validation stops raising. Disabling the refuted-exclusion guard makes its
test fail, because a REFUTED finding outside scope is accepted. Independent
enforcement, witness classification, summary visibility and the strict
re-establishment boundary are each broken and tested the same way.

Run the proof from the repository root:

```sh
.venv-dev/bin/python tests/guard_proofs/run.py tests/guard_proofs/preservation.json tests/guard_proofs/scoped_pass.json
```

## Strengthened test

The `healthy-short-witness` mutation first passed its test with `8 passed`. The
test checked UNKNOWN but not that the text still described an Established
session. It now checks both the observed state and the uncertain flap wording,
and the mutation fails it.

## Red output

| Guard | Targeted test | Red output | Restored |
|---|---|---|---|
| `earliest-start` | `tests/unit/test_preservation.py::test_transcript_uses_earliest_start_and_names_unchanged_tasks` | `1 failed in 2.29s` | Yes |
| `missing-start-poisons-window` | `tests/unit/test_preservation.py::test_transcript_uses_earliest_start_and_names_unchanged_tasks` | `1 failed in 2.49s` | Yes |
| `paired-start` | `tests/unit/test_preservation.py::test_transcript_invalid_timing_is_unknown` | `1 failed, 4 passed in 2.20s` | Yes |
| `finite-start` | `tests/unit/test_preservation.py::test_transcript_invalid_timing_is_unknown` | `1 failed, 4 passed in 2.25s` | Yes |
| `finite-end` | `tests/unit/test_preservation.py::test_transcript_invalid_timing_is_unknown` | `1 failed, 4 passed in 2.14s` | Yes |
| `start-end-order` | `tests/unit/test_preservation.py::test_transcript_invalid_timing_is_unknown` | `1 failed, 4 passed in 2.08s` | Yes |
| `failed-task-window` | `tests/unit/test_preservation.py::test_failed_and_unsupported_tasks_widen_start_and_keep_names` | `1 failed in 2.29s` | Yes |
| `unsupported-task-window` | `tests/unit/test_preservation.py::test_failed_and_unsupported_tasks_widen_start_and_keep_names` | `1 failed in 2.62s` | Yes |
| `unchanged-task-exclusion` | `tests/unit/test_preservation.py::test_transcript_uses_earliest_start_and_names_unchanged_tasks` | `1 failed in 2.35s` | Yes |
| `state-partition` | `tests/unit/test_preservation.py::test_unknown_normalized_state_is_not_unhealthy_evidence` | `1 failed in 2.20s` | Yes |
| `certified-witness` | `tests/unit/test_preservation.py::test_uncertified_or_invalid_witness_is_unknown` | `2 failed, 8 passed in 2.12s` | Yes |
| `state-conditioned-semantics` | `tests/unit/test_preservation.py::test_uncertified_or_invalid_witness_is_unknown` | `1 failed, 9 passed in 2.10s` | Yes |
| `clock-basis` | `tests/unit/test_preservation.py::test_uncertified_or_invalid_witness_is_unknown` | `1 failed, 9 passed in 2.16s` | Yes |
| `grain-type` | `tests/unit/test_preservation.py::test_uncertified_or_invalid_witness_is_unknown` | `1 failed, 9 passed in 2.11s` | Yes |
| `grain-format` | `tests/unit/test_preservation.py::test_uncertified_or_invalid_witness_is_unknown` | `1 failed, 9 passed in 2.08s` | Yes |
| `finite-age` | `tests/unit/test_preservation.py::test_uncertified_or_invalid_witness_is_unknown` | `1 failed, 9 passed in 2.11s` | Yes |
| `age-range` | `tests/unit/test_preservation.py::test_uncertified_or_invalid_witness_is_unknown` | `1 failed, 9 passed in 2.08s` | Yes |
| `finite-skew` | `tests/unit/test_preservation.py::test_missing_or_unbound_evidence_is_unknown` | `1 failed, 5 passed in 2.09s` | Yes |
| `skew-minimum` | `tests/unit/test_preservation.py::test_missing_or_unbound_evidence_is_unknown` | `1 failed, 5 passed in 2.16s` | Yes |
| `grain-margin` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `2 failed, 6 passed in 2.11s` | Yes |
| `twice-skew` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `2 failed, 6 passed in 2.15s` | Yes |
| `final-read-error` | `tests/unit/test_preservation.py::test_missing_or_unbound_evidence_is_unknown` | `1 failed, 5 passed in 2.16s` | Yes |
| `valid-read-bracket` | `tests/unit/test_preservation.py::test_equal_but_invalid_brackets_cannot_prove` | `1 failed in 2.09s` | Yes |
| `retained-count` | `tests/unit/test_preservation.py::test_retained_sample_count_is_checked_independently` | `1 failed in 2.17s` | Yes |
| `retained-timing` | `tests/unit/test_preservation.py::test_retained_value_and_timing_must_match` | `1 failed in 2.07s` | Yes |
| `retained-value` | `tests/unit/test_preservation.py::test_retained_value_and_timing_must_match` | `1 failed in 2.09s` | Yes |
| `start-before-read` | `tests/unit/test_preservation.py::test_missing_or_late_start_cannot_prove` | `1 failed, 4 passed in 2.08s` | Yes |
| `whole-read-bracket` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `1 failed, 7 passed in 2.24s` | Yes |
| `preserved-threshold` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `8 failed in 2.32s` | Yes |
| `refuted-upper-bound` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `2 failed, 6 passed in 2.17s` | Yes |
| `refuted-start-unknown` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `1 failed, 7 passed in 2.16s` | Yes |
| `derived-population` | `tests/unit/test_preservation.py::test_population_is_all_read_peers_except_all_named_peers` | `1 failed in 2.13s` | Yes |
| `intent-exclusion` | `tests/unit/test_preservation.py::test_population_is_all_read_peers_except_all_named_peers` | `1 failed in 2.29s` | Yes |
| `missing-read` | `tests/unit/test_preservation.py::test_no_read_or_empty_read_cannot_hide_domain` | `1 failed in 2.16s` | Yes |
| `inconsistent-reads` | `tests/unit/test_preservation.py::test_inconsistent_device_views_fail_integrity` | `1 failed in 2.09s` | Yes |
| `sealed-context` | `tests/unit/test_preservation.py::test_invalid_context_fails_integrity` | `3 failed in 2.29s` | Yes |
| `enabled-policy` | `tests/unit/test_preservation.py::test_explicit_switch_disables_preservation` | `1 failed in 2.08s` | Yes |
| `refutation-blocks` | `tests/unit/test_preservation.py::test_reconciliation_gate_and_artifact` | `1 failed, 2 passed in 2.13s` | Yes |
| `scoped-pass-status` | `tests/unit/test_preservation.py::test_reconciliation_gate_and_artifact` | `2 failed, 1 passed in 2.21s` | Yes |
| `policy-identity` | `tests/unit/test_preservation.py::test_public_policy_cannot_disguise_missing_evidence` | `1 failed, 5 passed in 2.14s` | Yes |
| `finding-class` | `tests/unit/test_preservation.py::test_public_policy_cannot_disguise_missing_evidence` | `1 failed, 5 passed in 2.18s` | Yes |
| `finding-detail` | `tests/unit/test_preservation.py::test_public_policy_cannot_disguise_missing_evidence` | `1 failed, 5 passed in 2.13s` | Yes |
| `separate-counts` | `tests/unit/test_preservation.py::test_public_policy_cannot_disguise_missing_evidence` | `1 failed, 5 passed in 2.26s` | Yes |
| `disabled-no-claims` | `tests/unit/test_preservation.py::test_disabled_preservation_cannot_carry_findings` | `1 failed in 2.16s` | Yes |
| `visible-holes` | `tests/unit/test_preservation.py::test_public_policy_cannot_disguise_missing_evidence` | `1 failed, 5 passed in 2.32s` | Yes |
| `scope-always-visible` | `tests/unit/test_scoped_pass.py::test_scope_is_in_public_artifact_and_summary` | `2 failed in 2.40s` | Yes |
| `refuted-code-required` | `tests/unit/test_preservation.py::test_refuted_result_cannot_open_gate_or_lose_failure_code` | `1 failed in 2.19s` | Yes |
| `pass-no-refutation` | `tests/unit/test_preservation.py::test_refuted_result_cannot_open_gate_or_lose_failure_code` | `1 failed in 2.16s` | Yes |
| `enforce-policy-evidence` | `tests/unit/test_scoped_pass.py::test_enforce_requires_explicit_policy_even_with_matching_scope` | `1 failed in 4.08s` | Yes |
| `seal-switch` | `tests/unit/test_preservation.py::test_single_switch_is_default_on_and_sealed` | `1 failed in 3.07s` | Yes |
| `default-on` | `tests/unit/test_preservation.py::test_single_switch_is_default_on_and_sealed` | `1 failed in 2.28s` | Yes |
| `plan-switch-type` | `tests/unit/test_preservation.py::test_switch_rejects_nonbooleans` | `3 failed in 2.44s` | Yes |
| `seal-switch-type` | `tests/unit/test_preservation.py::test_switch_rejects_nonbooleans` | `3 failed in 2.25s` | Yes |
| `plan-binds-context` | `tests/unit/test_preservation.py::test_policy_and_transcript_are_digest_bound` | `1 failed in 2.21s` | Yes |
| `canonical-exclusion` | `tests/unit/test_preservation.py::test_malformed_transcript_peer_is_not_published` | `1 failed in 2.53s` | Yes |
| `failed-read-cell` | `tests/unit/test_preservation.py::test_failed_read_is_not_listed_as_covered_cell` | `1 failed in 2.62s` | Yes |
| `finite-window-start` | `tests/unit/test_preservation.py::test_missing_or_late_start_cannot_prove` | `3 failed, 2 passed in 2.43s` | Yes |
| `event-earliest-read` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `2 failed, 6 passed in 2.31s` | Yes |
| `healthy-short-witness` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `1 failed, 7 passed in 2.22s` | Yes |
| `vacuous-prior-state` | `tests/unit/test_preservation.py::test_decision_rows_and_uncertainty` | `1 failed, 7 passed in 2.24s` | Yes |
| `every-touched-device` | `tests/unit/test_preservation.py::test_every_touched_device_has_its_own_population` | `1 failed in 2.31s` | Yes |
| `excluded-key-schema` | `tests/unit/test_preservation.py::test_artifact_validates_excluded_keys` | `1 failed in 2.52s` | Yes |
| `artifact-cell-fields` | `tests/unit/test_preservation.py::test_preservation_artifact_rejects_extra_data_and_scope` | `1 failed, 5 passed in 2.21s` | Yes |
| `artifact-hole-fields` | `tests/unit/test_preservation.py::test_preservation_artifact_rejects_extra_data_and_scope` | `1 failed, 5 passed in 2.30s` | Yes |
| `artifact-finding-fields` | `tests/unit/test_preservation.py::test_preservation_artifact_rejects_extra_data_and_scope` | `1 failed, 5 passed in 2.47s` | Yes |
| `artifact-evidence-fields` | `tests/unit/test_preservation.py::test_preservation_artifact_rejects_extra_data_and_scope` | `1 failed, 5 passed in 2.69s` | Yes |
| `artifact-age-fields` | `tests/unit/test_preservation.py::test_preservation_artifact_rejects_extra_data_and_scope` | `1 failed, 5 passed in 2.26s` | Yes |
| `artifact-cell-scope` | `tests/unit/test_preservation.py::test_preservation_artifact_rejects_extra_data_and_scope` | `1 failed, 5 passed in 2.35s` | Yes |
| `closed-exclusion-reasons` | `tests/unit/test_scoped_pass.py::test_exclusion_reason_is_closed` | `6 failed in 2.28s` | Yes |
| `refuted-cannot-leave-scope` | `tests/unit/test_scoped_pass.py::test_refuted_finding_cannot_be_excluded` | `1 failed in 2.14s` | Yes |
| `witness-cannot-be-relabeled` | `tests/unit/test_scoped_pass.py::test_refuted_witness_cannot_be_relabeled_unknown` | `6 failed in 2.32s` | Yes |
| `reestablished-upper-bound` | `tests/unit/test_scoped_pass.py::test_reestablishment_requires_strict_upper_bound` | `2 failed, 3 passed in 2.30s` | Yes |
| `reestablished-status` | `tests/unit/test_scoped_pass.py::test_reestablished_fleet_is_visible_and_not_excluded` | `1 failed in 2.23s` | Yes |
| `reestablished-warning` | `tests/unit/test_scoped_pass.py::test_reestablished_fleet_is_visible_and_not_excluded` | `1 failed in 4.25s` | Yes |
| `enforce-revalidates-policy` | `tests/unit/test_scoped_pass.py::test_enforce_independently_rejects_tampered_policy` | `2 failed, 3 passed in 5.25s` | Yes |
| `artifact-requires-scope` | `tests/unit/test_scoped_pass.py::test_artifact_rejects_scope_removal` | `1 failed in 2.42s` | Yes |
| `summary-must-show-scope` | `tests/unit/test_scoped_pass.py::test_enforce_rejects_scope_or_warning_removal` | `2 failed, 2 passed in 2.33s` | Yes |
| `all-intent-remains-mandatory` | `tests/unit/test_scoped_pass.py::test_failed_intent_is_never_removed_from_scope` | `1 failed in 2.25s` | Yes |
| `explicit-membership` | `tests/unit/test_scoped_pass.py::test_scope_and_witness_guards` | `1 failed, 5 passed in 2.23s` | Yes |
| `in-scope-no-exclusion` | `tests/unit/test_scoped_pass.py::test_scope_and_witness_guards` | `1 failed, 5 passed in 2.38s` | Yes |
| `unknown-cannot-claim-proof` | `tests/unit/test_scoped_pass.py::test_scope_and_witness_guards` | `1 failed, 5 passed in 2.40s` | Yes |
| `observed-cannot-be-excluded` | `tests/unit/test_scoped_pass.py::test_scope_and_witness_guards` | `1 failed, 5 passed in 2.45s` | Yes |
| `proof-needs-witness` | `tests/unit/test_scoped_pass.py::test_scope_and_witness_guards` | `1 failed, 5 passed in 2.44s` | Yes |
| `witness-bounds-unchanged` | `tests/unit/test_scoped_pass.py::test_scope_and_witness_guards` | `1 failed, 5 passed in 2.53s` | Yes |
| `scope-domain-bound` | `tests/unit/test_scoped_pass.py::test_scope_cannot_change_domain` | `1 failed, 1 passed in 2.30s` | Yes |
| `reestablished-strict-boundary` | `tests/unit/test_scoped_pass.py::test_reestablishment_requires_strict_upper_bound` | `1 failed, 4 passed in 2.23s` | Yes |
| `summary-preserves-scope-budget` | `tests/unit/test_scoped_pass.py::test_long_failure_keeps_full_scope_and_reestablished_warning` | `1 failed in 2.49s` | Yes |
| `vacuous-scope-visible` | `tests/unit/test_scoped_pass.py::test_vacuous_preservation_does_not_claim_health` | `1 failed in 2.16s` | Yes |
| `unknown-scope-visible` | `tests/unit/test_preservation.py::test_all_unknown_fleet_is_scoped_with_reasons` | `1 failed in 2.29s` | Yes |

The runner writes exit codes, output summaries and raw logs to a new directory
under `/tmp` for each run. These are synthetic and replay checks. They do not certify new device timer formats or reset behavior.

## Exact synthetic summaries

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

## Endpoint health and survivor counters

These guards use declared category health rules, real BGP and OSPF captures, and
explicitly labelled synthetic counter edits. They do not certify new device behavior.

| Guard | Named test |
| --- | --- |
| `claim-kind-from-declared-witness` | `tests/unit/test_endpoint_preservation.py::test_record_age_cell_can_only_claim_endpoint_health` |
| `point-cell-never-preserved` | `tests/unit/test_endpoint_preservation.py::test_point_cell_cannot_be_labelled_preserved` |
| `healthy-at-read-needs-health` | `tests/unit/test_endpoint_preservation.py::test_unhealthy_endpoint_stays_unknown` |
| `healthy-at-read-replay` | `tests/unit/test_endpoint_preservation.py::test_unhealthy_endpoint_cannot_be_relabelled_healthy` |
| `survivor-counter-increase-refutes` | `tests/unit/test_endpoint_preservation.py::test_survivor_counter_increase_refutes_and_enforce_refuses` |
| `survivor-counter-decrease-unknown` | `tests/unit/test_endpoint_preservation.py::test_survivor_counter_decrease_is_unknown` |
| `counter-replay` | `tests/unit/test_endpoint_preservation.py::test_counter_refutation_cannot_be_relabelled_unknown` |
| `evidence-scope-fits-status` | `tests/unit/test_endpoint_preservation.py::test_endpoint_scope_must_be_point_through_enforce` |
| `healthy-at-read-counted` | `tests/unit/test_endpoint_preservation.py::test_eos_endpoint_health_is_published_and_replayed` |
| `health-fields-retained` | `tests/unit/test_endpoint_preservation.py::test_conditional_health_fields_survive_publication` |
| `replay-fact-has-unreadable` | `tests/unit/test_endpoint_preservation.py::test_conditional_health_fields_survive_publication` |
| `artifact-finding-evidence-scope` | `tests/unit/test_endpoint_preservation.py::test_eos_endpoint_health_is_published_and_replayed` |
| `later-refutation-overrides-reset` | `tests/unit/test_endpoint_preservation.py::test_reset_cannot_hide_a_later_counter_refutation` |
| `counter-shape` | `tests/unit/test_endpoint_preservation.py::test_counter_evidence_has_a_declared_shape[fields]` |
| `counter-declared-refuter` | `tests/unit/test_endpoint_preservation.py::test_counter_evidence_has_a_declared_shape[field]` |
| `counter-values` | `tests/unit/test_endpoint_preservation.py::test_counter_evidence_has_a_declared_shape[values]` |
| `counter-read-order` | `tests/unit/test_endpoint_preservation.py::test_counter_evidence_has_a_declared_shape[reads]` |
| `counter-direction` | `tests/unit/test_endpoint_preservation.py::test_counter_evidence_has_a_declared_shape[direction]` |
| `retained-health-fields` | `tests/unit/test_endpoint_preservation.py::test_health_evidence_rejects_undeclared_fields` |
| `endpoint-claim-is-distinct` | `tests/unit/test_endpoint_preservation.py::test_endpoint_claim_cannot_describe_window_health[claim]` |
| `endpoint-start-is-unknown` | `tests/unit/test_endpoint_preservation.py::test_endpoint_claim_cannot_describe_window_health[start]` |
| `endpoint-cannot-be-excluded` | `tests/unit/test_endpoint_preservation.py::test_endpoint_claim_cannot_describe_window_health[excluded]` |
| `survivor-counter-needs-readable-field` | `tests/unit/test_endpoint_preservation.py::test_unreadable_counter_cannot_refute_a_survivor` |
| `ospf-preservation-counts-visible` | `tests/unit/test_endpoint_preservation.py::test_record_age_cell_can_only_claim_endpoint_health` |
