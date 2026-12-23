# Adversarial test matrix and coverage (TASK-008)

- **Scope:** traces every threat of `threat-model.md` (v0.4) to a test or a documented rationale, and reports coverage. It includes the suspension tests of TASK-007, implemented under founder decision FD-Q0. Written SDF confirmation of Q0 is still pending (TASK-011); this matrix does not claim it.
- **Base:** the TASK-023 harness (`acceptance-harness.md`). Test files are under `tzid-instawards-policy/src/`.
- **Supersedes nothing:** `threat-model.md` §7 stays the accepted AT list. This matrix adds the token-level and REAL evidence.

## Evidence classes

| Class | Meaning |
|---|---|
| REAL | Through the unmodified reference token. All five contracts are WASM, and the policy is the approved built artifact (`<scenario>::wasm`). |
| FOUR-WASM | Auxiliary check through the unmodified reference token with four WASM contracts (token, compliance, the approved built policy and the TZID reference), without Attest: only `ver::pinned_reference_token_uses_the_built_policy_wasm_as_its_verifier`. Not REAL; the full REAL coverage is in the harness scenarios. |
| NATIVE | The policy compiled into the test, against real WASM: through the token in `<scenario>::native`, directly in `test_verifier.rs::real` and `test_attest_v2.rs`. |
| STAND-IN | Simulated: the policy runs against mock credential sources (`test.rs`, most of `test_verifier.rs`). |
| OPERATIONAL | Verified by a runbook or review procedure, not by a test. |
| LIVE | Confirmed by a Testnet transaction. **No row has LIVE evidence yet** (TASK-009). |

No test is pending: the nine former `pending_q0` placeholders are executable in `test_suspension.rs` under the same names.

Abbreviations: `acc::` is `test_acceptance.rs`, `sus::` is `test_suspension.rs`, `ver::` is `test_verifier.rs`, `att::` is `test_attest_v2.rs`, `unit::` is `test.rs`. Every `acc::` and `sus::` scenario has both variants, so "(REAL)" below means NATIVE and REAL.

## Threat-to-test matrix

| Threat | AT | Tests (class) | Testnet still needed |
|---|---|---|---|
| T-01a rogue configuration | AT-01 | `unit::attest_source_configuration_is_admin_only_and_validated`, `ver::tzid_source_configuration_is_admin_only_validated_and_evented` (STAND-IN); `acc::adv_privileged_policy_entrypoints_refuse_no_signer_and_wrong_signers` (REAL). Monitoring: OPERATIONAL (019, 025). | configuration read-back in the TASK-019 wiring check |
| T-01b rogue operator | AT-02 | `unit::operator_management_is_admin_only`, `unit::operator_removal_is_admin_only_and_removed_operators_lose_every_privilege` (STAND-IN); `acc::adv_privileged_…` (REAL); `sus::suspension_entrypoints_are_operator_only`: a removed operator loses `suspend` and `reactivate` (REAL) | — |
| T-01c admin acting as operator | AT-03 | `unit::non_operators_cannot_enroll_including_the_admin_without_the_role` (STAND-IN); `acc::adv_privileged_…`: the admin without the role, the token manager and token B's operator get 701 on enrollment, linking and UID replacement (REAL); `sus::suspension_entrypoints_are_operator_only`, `sus::a4_…`, `sus::a3_…`: the same parties get 701 on `suspend` and `reactivate` (REAL) | — |
| T-02a wrong wallet linked | AT-04 | `unit::enrollment_requires_operator_and_wallet_authorization_in_the_same_transaction`, `unit::bindings_are_permanent_no_relink_to_any_participant` (STAND-IN); `acc::adv_privileged_…` (REAL). Association: OPERATIONAL. | — |
| T-02b second reference per person | — | OPERATIONAL (runbook 025) | — |
| T-02c UID replacement | AT-05 | `unit::replacement_*` (4 tests, STAND-IN); `acc::adv_privileged_…` covers its authorization (REAL) | — |
| T-02d mass suspension | AT-06 | `sus::a2_…` (per-participant scope, event), `sus::a3_…` (per-token scope), `sus::suspension_entrypoints_are_operator_only` (REAL). Griefing by a trusted role remains; detection by event monitoring: OPERATIONAL (019). | A2 (TASK-009) |
| T-02e reactivation | AT-07 | `sus::a4_reactivation_requires_the_operator_and_a_valid_credential_and_emits_an_event` (REAL) | A4 (TASK-009) |
| T-03a issuer issues to anyone | AT-08 | `ver::unapproved_issuers_and_attesters_are_not_accepted`, `ver::missing_enrollment_is_rejected_even_with_valid_credentials` (STAND-IN); `acc::neg_unapproved_issuer_…`, `acc::neg_unlinked_wallet_…` (REAL) | SOW negatives (TASK-009) |
| T-03b reissue lifts suspension | AT-09 | `sus::reissued_credential_does_not_lift_a_suspension`, `sus::uid_replacement_never_lifts_a_suspension`, and the re-issuance step of `sus::a4_…` (REAL) | — |
| T-03c TZID contract upgraded | — | OPERATIONAL (019: re-read the WASM hash) | yes, per evidence window |
| T-04a attester key leaked | AT-10 | `unit::every_attest_acceptance_rule_is_enforced` (STAND-IN); `att::unapproved_attester_and_wrong_value_are_rejected_against_the_real_source` (NATIVE); `acc::neg_unapproved_attester_…`: the admin removes the attester (REAL). Removal procedure: OPERATIONAL (024, 025). | — |
| T-04b non-positive value | AT-11 | `unit::every_attest_acceptance_rule_is_enforced` (STAND-IN); `att::unapproved_attester_and_wrong_value_…` (NATIVE) | — |
| T-05a verifier or compliance replaced | AT-12 | `ver::pinned_reference_token_uses_the_native_policy_as_its_verifier` (NATIVE) and `ver::pinned_reference_token_uses_the_built_policy_wasm_as_its_verifier` (FOUR-WASM); the wiring asserts in every harness token, and the identity-verifier and compliance items of the `sus::` wiring check (REAL) | TASK-019 wiring check |
| T-05b forced transfer into a suspended participant | AT-13 | `sus::forced_transfer_into_a_suspended_participant`: refused with 724; forced transfers out remain possible (REAL). OQ-F1 confirmed by the founder on 2026-12-22: refused. Eligibility part: `acc::obs_forced_transfer_verifies_the_recipient_only` (REAL, observational). | — |
| T-06, T-12g hook removed or substituted | AT-14 | `sus::missing_compliance_hook_registration_is_detected`: removing either registration is named by the offline wiring check, and the negative control then fails on that path (REAL). Deployment script: OPERATIONAL, planned (019). | **yes**: the TASK-019 wiring check and negative suspension controls on each deployed token (009) |
| T-07a wallet spoofing | AT-15 | `unit::enrollment_requires_…`, `unit::first_enrollment_requires_both_authorizations`, `unit::additional_wallet_link_requires_operator_and_wallet_authorization` (STAND-IN); `acc::adv_privileged_…`: wallet alone and operator alone (REAL) | — |
| T-07b link-proof replay across instances | AT-16 | `unit::authorization_bound_to_instance_a_is_rejected_by_instance_b` (STAND-IN; host matching with mocked signatures) | **yes**: signed-entry nonce and expiration replay. No TASK-013 record covers it. |
| T-07c relink | AT-17 | `unit::bindings_are_permanent_no_relink_to_any_participant` (STAND-IN) | — |
| T-07d holder self-enrolls | AT-18 | `unit::non_operators_cannot_enroll_…` (STAND-IN); `acc::adv_privileged_…` (REAL) | — |
| T-08a forged hook calls | AT-19 | `sus::direct_hook_calls_with_forged_arguments_change_nothing`: every hook and transfer kind, a foreign `token` argument (725), no dispatcher binding; whole-ledger snapshot unchanged on aged entries, no events (REAL) | — |
| T-08b flooding | AT-20 | `unit::several_wallets_per_participant_up_to_the_bound` (STAND-IN) | — |
| T-11a issuer, scope or schema | AT-21 | `unit::every_attest_acceptance_rule_is_enforced`, `ver::wrong_scope_schema_or_value_is_not_accepted`, `ver::credentials_of_another_subject_are_not_accepted` (STAND-IN); `acc::neg_unapproved_issuer_…`, `acc::neg_wrong_scope_…`, `acc::neg_unapproved_attester_…` (REAL) | SOW negatives (TASK-009) |
| T-11b expiry boundary | AT-22 | `att::expiration_boundary_is_stricter_than_the_source` (NATIVE); `acc::neg_tzid_expired_…`, `acc::neg_attest_expired_…` at and after expiry (REAL) | SOW negatives (TASK-009) |
| T-11c revoked attestation | AT-23 | `att::revoked_attestation_returned_as_ok_by_the_source_is_rejected` (NATIVE); `acc::neg_attest_revoked_…`, `acc::neg_tzid_revoked_…` (REAL) | SOW negatives (TASK-009) |
| T-11d UID rollback | AT-24 | `unit::replacement_refuses_rollback_same_uid_and_equal_timestamp` (STAND-IN). Source change: OPERATIONAL. | — |
| T-11e borrowed credential | AT-25 | `unit::replacement_cannot_point_a_wallet_at_another_subjects_credential`, `ver::credentials_of_another_subject_are_not_accepted` (STAND-IN) | — |
| T-11f recoverable source failure | AT-26 | `ver::valid_*_with_recoverable_*_failure_is_eligible` (STAND-IN); `ver::real::real_sources_or_semantics_with_expiry_and_revocation` (NATIVE); `acc::adv_source_unavailable_is_inconclusive_and_never_blocks_the_other_source`: 721 through the token (REAL) | — |
| T-11g, T-11l transaction-level failure | AT-27 | `ver::unrecoverable_host_failure_fails_closed_and_is_never_eligibility` (STAND-IN, budget exhaustion) | **yes**: archived entries, footprint, and the extra hook call per receipt in batches (025, 009) |
| T-11h Attest reset | — | OPERATIONAL (025) | yes, per evidence window |
| T-11i WASM differs from source | AT-28 | the 4 `att::` tests (NATIVE); every harness Attest case runs the pinned live WASM (REAL) | — |
| T-11j source replaced | AT-24, AT-28 | OPERATIONAL (assumption §4.6; runbook 025) | — |
| T-11k one of two credentials revoked | AT-26 | `ver::tzid_revoked_or_expired_gives_no_positive_result`, `ver::credential_changes_are_reflected_on_the_next_check` (STAND-IN) | — |
| T-12a cross-token suspension | AT-29 | `sus::a3_suspension_in_token_a_does_not_affect_token_b`: two wired tokens, shared sources, operators' authority does not cross instances (REAL, offline). Also: `unit::instances_are_isolated_per_token`, `ver::token_instances_are_isolated_with_shared_sources` (STAND-IN); `acc::a3_second_token_…`, `acc::iso_source_configuration_…`, and token B's roles in `acc::adv_privileged_…` (REAL) | A3 (TASK-009) on two tokens wired by TASK-019 |
| T-12b, T-12d receipt while suspended | AT-30 | `sus::a2_…`: mint, batch_mint, transfer, batch_transfer and transfer_from refused with 724 on every wallet (REAL). D-3 (direct `verify_identity` does not see suspension; `is_suspended` does): `sus::credential_error_precedes_suspension_error` (REAL) | A2 (TASK-009) |
| T-12c suspended sender; T-12d (direct-verifier reliance, with AT-30) | AT-31 | `sus::suspended_participant_can_still_send` (REAL) | recommended with A2 (TASK-009) |
| T-12e error precedence | AT-32 | `sus::credential_error_precedes_suspension_error`: 304 precedes 724 (D-2) (REAL) | A2 evidence must use wallets with valid credentials (TASK-009) |
| T-12f late link | AT-33 | `sus::a2_…`: a wallet linked after the suspension inherits it (REAL). Eligibility half: `acc::late_linked_wallet_receives_only_with_its_own_credential` (REAL) | A2 (TASK-009) |
| T-13a missing state | AT-34 | `unit::first_enrollment_is_explicit_and_distinct_from_linking`, `unit::unexpectedly_missing_record_is_never_recreated_as_active`, `unit::record_without_enrollment_marker_is_inconsistent`, `unit::resolution_fails_closed`, `unit::documented_residual_if_both_record_and_marker_are_lost` (STAND-IN); `sus::suspension_state_errors_fail_closed` (REAL) | — |
| T-13b archived entry | AT-35 | `unit::archived_state_never_reads_as_absent_or_default` (STAND-IN); `sus::suspension_survives_archival` (REAL, offline ledger advance) | **yes** (025, 009) |
| T-13c TTL drift | AT-36 | `unit::writes_extend_ttl_…`, `unit::ttl_is_renewed_below_the_threshold_…` (STAND-IN); `sus::suspend_and_reactivate_extend_exactly_the_entries_they_touch` (REAL) | **yes**: thresholds (025) |
| T-13d corrupt state | AT-37 | `unit::undecodable_participant_state_fails_closed`, `ver::inconsistent_or_undecodable_participant_state_fails_closed` (STAND-IN) | — |
| T-13e schema registration | — | OPERATIONAL (024) | — |
| T-14a, T-14c privacy and correlation | — | `unit::event_topics_and_payloads_match_the_interface`, `unit::lifecycle_events_only_and_no_events_on_reads`, `ver::verification_is_read_only` (STAND-IN); the exact suspension and reactivation events in `sus::a2_…` and `sus::a4_…`, and no events from the hooks in `sus::direct_hook_…` (REAL) | — |
| T-14b, T-14d references and mapping | — | OPERATIONAL (025, 013) | — |
| T-15a to T-15l tooling and evidence | — | Out of the contract suite. Covered by the TASK-001 tooling tests, the TASK-013 live qualification and the TASK-025 signer tests. | per those tasks |

## TASK-008 named abuse categories

| Category | Status |
|---|---|
| Wallet spoofing | Tested: AT-15 (STAND-IN and REAL). |
| Admin acting as operator | Tested: AT-03 (STAND-IN and REAL), including `suspend` and `reactivate`. |
| Cross-token suspension | Tested offline: AT-29 (REAL). Live wiring of two tokens: TASK-019, then TASK-009. |
| Link-proof replay | Tested offline: AT-16 (STAND-IN). Signed-entry replay: pending live qualification. |
| Source unavailability | Tested: AT-26 (STAND-IN, NATIVE, REAL); AT-27 partially. |

## task-002 production-test requirements

| Requirement | Status |
|---|---|
| Exact authorization trees (no `mock_all_auths`) | Harness: exact trees, except for the fixture subject (recording mock with a signer assertion), the observational `recover_balance`, and the compliance administration in `sus::` (hook registration as setup, and hook removal and the dispatcher binding as third-party actions under test). Unit tests: exact trees in the authorization tests; `mock_all_auths` only for setup and input-validation checks. |
| No signer and wrong signer for every privileged entrypoint | All 9 write entrypoints, REAL and NATIVE: the 7 Q0-independent ones in `acc::adv_privileged_…`; `suspend` in `sus::suspension_entrypoints_are_operator_only`; `reactivate` in `sus::a4_…`. |
| The actual policy WASM | Every harness scenario has a REAL variant, and the approved digest is enforced (`43969cc4…ad4b`). |
| Exported entrypoints only | Yes. Exercised: `mint`, `batch_mint`, `transfer`, `batch_transfer`, `approve`, `transfer_from`, `forced_transfer`, `recover_balance`, and the hooks reached through the unmodified compliance. `burn`, `batch_burn` and the freeze functions do not call the policy (OpenZeppelin 7aa47cd). `batch_forced_transfer` takes the same recipient check as `forced_transfer` and is not exercised separately. |
| Rollback (balances, supply, allowance, batch) | `acc::adv_batch_…`, `acc::adv_refused_delegated_transfer_…`, `sus::a2_…` (every receipt path, allowance unchanged), and `refused()` in every negative. Frozen amounts are not asserted: the host discards every write of a failed call. |
| Cross-token isolation | Tested offline, including suspension (see T-12a). |
| Suspension, wiring and hook purity | Tested offline: AT-06, AT-07, AT-09, AT-13, AT-14, AT-19, AT-29 to AT-33 (REAL). |
| Archival | Offline only (AT-35, STAND-IN and REAL); live pending. |
| Forced and recovery | `sus::forced_transfer_into_a_suspended_participant` (OQ-F1: refused); observational: `acc::obs_forced_transfer_verifies_the_recipient_only`, `acc::obs_recover_balance_moves_nothing`. |

## Coverage

- **Line coverage is not reported.**
  - The toolchain has no `llvm-tools-preview`, and neither `cargo-llvm-cov` nor `cargo-tarpaulin` is installed.
  - The system `llvm-profdata` (Apple LLVM 17) rejects rustc 1.100.1 profiles (raw format version 11).
  - Adding a tool needs an installation authorization.
- **Structural coverage** (static, from the test sources):
  - every policy error code from 701 to 728 is asserted by at least one test;
  - so are the token's 304 and 313;
  - every write entrypoint has a success test, a no-signer refusal and a wrong-signer refusal;
  - every token entrypoint that calls the policy is exercised, except `batch_forced_transfer` (see above);
  - every hook (`on_transfer` with each transfer kind, `on_created`, `on_destroyed`) is called directly in `sus::direct_hook_…`, and `on_transfer` and `on_created` also through the token.
- **Mutation checks**, each run against the NATIVE variants:
  - TASK-008 additions: 10 of 10 mutants killed. Three are killed only by the authorization matrix: `remove_operator` without admin authorization; the operator-membership check skipped; the harness helper ignoring which signer the host names.
  - TASK-007 production code: 18 of 18 mutants killed (`review-request-TASK-007-suspension.md` §4).
- **Results:** `acceptance-harness.md` gives the command.
  - 125 passed, 0 filtered out: 58 unit and verifier tests, 19 harness scenarios × 2 variants, 14 suspension scenarios × 2 variants, and the artifact test.
  - 0 are LIVE.
