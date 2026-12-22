# Acceptance harness (TASK-023, Q0-independent portion)

- **Scope:** SOW acceptance A1-A4 (pp.3-4) and the required negative cases, through the unmodified OpenZeppelin reference token, plus the Q0-independent TASK-008 adversarial cases.
- **Not covered here:** suspension, reactivation and the compliance hooks. They wait for written SDF confirmation of Q0 (TASK-007, TASK-015.D2), and the harness does not simulate them. There are no Testnet transactions; live evidence is produced by TASK-009, TASK-013 and TASK-025.
- **Threat-to-test matrix and coverage:** `adversarial-matrix.md` (TASK-008).
- **Code:**
  - `tzid-instawards-policy/src/testkit.rs` holds the fixtures;
  - `tzid-instawards-policy/src/test_acceptance.rs` holds the scenarios.

## Command

Offline, from a checkout. Prerequisites: `stellar` CLI 28.1.0, Rust 1.100.1 with the `wasm32v1-none` target (pinned by `rust-toolchain.toml`), and the locked dependencies in the local cargo cache (once, with network: `cargo fetch --locked`).

```sh
cd tzid-instawards-policy && CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.100.1 stellar contract build --locked && cargo test --locked --offline -- --include-ignored --skip pending_q0
```

- This runs every accepted test and both variants of every scenario.
- The pending cases are filtered out of this run. They are listed with `cargo test --locked --offline -- --list --ignored` and are never counted as passing.
- Prefixes: `a1_`/`a3_` acceptance, `neg_` required negatives, `late_`/`iso_` eligibility properties, `adv_` TASK-008, `obs_` observational.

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

- The REAL variant first checks that the built WASM is the approved artifact, SHA-256 `a945c22e…b7a6` (`APPROVED_POLICY_WASM_SHA256`; test `built_policy_wasm_is_the_approved_artifact`).
- The approved digest changes only with the acceptance of a production change.

**Identities.** All identities are fictitious: generated addresses, plus the fixture's public G-accounts, which have no private key.

**Authorization.** Calls under test use exact authorization trees and assert the recorded signers:
- policy administration and enrollment;
- the token's `mint`, `batch_mint`, `transfer`, `batch_transfer`, `approve` and `transfer_from`.

The fixture subject is the one exception. Exact trees cannot represent it, so its calls use the recording mock and assert the recorded signers.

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

## Pending (Q0)

The tests in `test_acceptance::pending_q0`:

| Test | Covers |
|---|---|
| `a2_…` | one suspension blocks new receipts on every linked wallet, including a late-linked one (A2; AT-30, AT-33) |
| `a3_…` | suspension in token A does not affect token B (A3; AT-29) |
| `a4_…` | reactivation needs the role and a valid credential (A4; AT-07) |
| `suspended_participant_can_still_send` | AT-31 |
| `credential_error_precedes_suspension_error` | D-2; AT-32 |
| `reissued_credential_does_not_lift_a_suspension` | AT-09 |
| `missing_compliance_hook_registration_is_detected` | D-4; AT-14 |
| `direct_hook_calls_with_forged_arguments_change_nothing` | AT-19 |
| `forced_transfer_into_a_suspended_participant` | OQ-F1; AT-13 |
