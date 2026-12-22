# Acceptance harness (TASK-023)

- **Scope:** SOW acceptance A1-A4 (pp.3-4) and the required negative cases, through the unmodified OpenZeppelin reference token, plus the TASK-008 adversarial cases.
- **Suspension, reactivation and the compliance hooks** (TASK-007, TASK-015.D2) are implemented under founder decision FD-Q0 and tested through this harness. Written SDF confirmation of Q0 is still pending (TASK-011). There are no Testnet transactions; live evidence is produced by TASK-009, TASK-013 and TASK-025.
- **Threat-to-test matrix and coverage:** `adversarial-matrix.md` (TASK-008).
- **Code:**
  - `tzid-instawards-policy/src/testkit.rs` holds the fixtures;
  - `tzid-instawards-policy/src/test_acceptance.rs` holds the Q0-independent scenarios;
  - `tzid-instawards-policy/src/test_suspension.rs` holds the suspension scenarios. Their tokens are registered on both compliance hooks (`wired`) and pass the offline wiring check.

## Command

Offline, from a checkout. Prerequisites: `stellar` CLI 28.1.0, Rust 1.100.1 with the `wasm32v1-none` target (pinned by `rust-toolchain.toml`), and the locked dependencies in the local cargo cache (once, with network: `cargo fetch --locked`).

```sh
cd tzid-instawards-policy && CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.100.1 stellar contract build --locked && cargo test --locked --offline -- --include-ignored
```

- This runs every accepted test and both variants of every scenario: 125 tests, none filtered out.
- `--include-ignored` is needed for the `::wasm` variants; `cargo test --locked --offline -- --list --ignored` lists them (35). No test is pending.
- Prefixes in `test_acceptance.rs`: `a1_`/`a3_` acceptance, `neg_` required negatives, `late_`/`iso_` eligibility properties, `adv_` TASK-008, `obs_` observational. The suspension scenarios carry descriptive names (A2-A4 start with `a2_`, `a3_`, `a4_`).

## Contracts and variants

Every contract is real and hash-pinned. Paths are relative to the repository root.

| Contract | Pin |
|---|---|
| OpenZeppelin token | `evidence/oz-rwa-token.wasm` `37ee14ec…` (7aa47cd, unmodified) |
| OpenZeppelin compliance | `evidence/oz-rwa-compliance.wasm` `09b39402…` (7aa47cd, unmodified) |
| TZID reference | `evidence/tzid.wasm` `4d1099de…` |
| Attest Protocol v2 | `tzid-instawards-policy/testdata/attest-protocol-v2.wasm` `2b699bf3…`, with the TASK-016 delegated-attestation fixture |

Each scenario runs twice:

| Variant | Label | Policy |
|---|---|---|
| `<scenario>::native` | NATIVE | the policy compiled into the test; the other four contracts are WASM |
| `<scenario>::wasm` | REAL | the built release WASM; all five contracts are WASM |

- The REAL variant first checks that the built WASM is the approved artifact, SHA-256 `43969cc4…ad4b` (TASK-007, accepted 2026-12-22; previously `a945c22e…b7a6`) (`APPROVED_POLICY_WASM_SHA256`; test `built_policy_wasm_is_the_approved_artifact`).
- The approved digest changes only with the acceptance of a production change.

**Identities.** All identities are fictitious: generated addresses, plus the fixture's public G-accounts, which have no private key.

**Authorization.** Calls under test use exact authorization trees and assert the recorded signers:
- policy administration, enrollment, `suspend` and `reactivate`;
- the token's `mint`, `batch_mint`, `transfer`, `batch_transfer`, `approve`, `transfer_from` and `forced_transfer`.

Exceptions:
- the fixture subject: exact trees cannot represent it, so its calls use the recording mock and assert the recorded signers;
- the compliance administration in `test_suspension.rs`: the hook registration (setup), and the hook removal and dispatcher binding (third-party actions under test), use `mock_all_auths`.

## Expected outcomes

- Every refusal asserts the exact error, which is the discriminating check.
- Every refusal also asserts that balances and total supply are unchanged and that no event is published. The host guarantees both for any failed call; they are asserted because the test rules require it.
- Each negative case also shows the same wallet accepted when the defect is absent (a control step).

| Scenario | Operation | Expected |
|---|---|---|
| A1: an active participant with a TZID wallet and an Attest wallet | mint, transfer (both wallets, both directions) | accepted |
| TZID claim expired (`now >= expiry`) | mint, transfer | 304 `IdentityVerificationFailed` |
| TZID claim revoked | mint, transfer | 304 |
| Attest attestation expired: at the expiration time, and after it (the source's `AttestationExpired`) | mint, transfer | 304 |
| Attest attestation revoked | mint, transfer | 304 |
| Unlinked wallet with valid credentials | mint, transfer | 702 `WalletNotLinked` |
| Unapproved TZID issuer | mint, transfer | 304 |
| Wrong TZID scope | mint, transfer | 304 |
| Attester no longer approved by the token's admin | mint, transfer | 304 |
| Sender without a valid credential (TZID or Attest) | transfer | 304 |
| A3, eligibility half: a second token with the same sources | mint, transfer | accepted after enrollment in that token; 702 before |
| `iso_`: source configuration is token-local; a revocation at a shared source applies to every token (configuration isolation only, not evidence for A3's suspension half) | mint | 304 in the reconfigured token, accepted in the other |
| Late-linked wallet: with its own credential; without one | mint, transfer | accepted; 304 |
| TASK-008: source unavailable (the other real source, or an address with no contract) | mint, transfer | 721 `SourceUnavailable` for a wallet that depends on it; the other source still accepts |
| TASK-008: batch with one unlinked recipient | `batch_mint`, `batch_transfer` | 702; earlier items rolled back |
| TASK-008: delegated transfer to an ineligible wallet | `transfer_from` | 702 or 304; no allowance consumed. The token does not verify the spender (observational). |
| Observational: `recover_balance` (out of scope, SOW p.3) | `recover_balance` | 313 `IdentityMismatch`; nothing moves |
| TASK-008: every privileged policy entrypoint with no signer, a wrong signer, or a caller without the role (the admin, the token manager, another token's operator) | the 4 admin and 3 operator entrypoints | authorization failure naming the missing signer, or 701 `NotOperator`; nothing changes; the correct signers then succeed |
| Observational: `forced_transfer` (the token verifies the recipient only) | `forced_transfer` | 702 or 304 into an unlinked or credential-less wallet; accepted out of a revoked wallet |

## Suspension (TASK-007)

The nine former `test_acceptance::pending_q0` placeholders are now executable in `test_suspension.rs`, under the same names and with both variants. Expected outcomes (724 `ParticipantSuspended`):

| Test | Covers | Expected |
|---|---|---|
| `a2_…` | A2; AT-06, AT-30, AT-33 | one `suspend` call: one `participant_suspended` event; mint, batch_mint, transfer, batch_transfer and transfer_from refused with 724 on every wallet, including one linked afterwards; balances and allowance intact; other participants unaffected |
| `a3_…` | A3; AT-29 | suspended in token A (724); token B, with the same sources, still accepts; operators of one instance get 701 in the other |
| `a4_…` | A4; AT-07 | `reactivate` needs the operator (no signer, the wallet alone, the admin, the manager, the issuer, the attester refused) and a wallet of that participant (702, 728) with a valid credential now (304); then one `participant_reactivated` event and receipts resume |
| `suspended_participant_can_still_send` | AT-31 | sending is accepted while suspended, if the sending wallet holds a valid credential |
| `credential_error_precedes_suspension_error` | D-2, D-3; AT-30, AT-32 | 304 before 724; a direct `verify_identity` succeeds while `is_suspended` is true |
| `reissued_credential_does_not_lift_a_suspension` | AT-09 | still 724 after TZID re-issuance |
| `missing_compliance_hook_registration_is_detected` | D-4; AT-14 | the wiring check names the removed registration; the negative control then fails on that path |
| `direct_hook_calls_with_forged_arguments_change_nothing` | AT-19 | forged hook calls change nothing (whole-ledger snapshot, no events); foreign token 725; no dispatcher binding |
| `forced_transfer_into_a_suspended_participant` | OQ-F1 (confirmed: refused); AT-13 | forced transfer into the suspended participant 724; out of it accepted |

The other five: `suspension_entrypoints_are_operator_only` (701, removed operators), `suspension_state_errors_fail_closed` (720, 726, 727, and 703 `StateMissing` on a lost marker), `suspend_and_reactivate_extend_exactly_the_entries_they_touch` (TTL), `suspension_survives_archival`, `uid_replacement_never_lifts_a_suspension`.
