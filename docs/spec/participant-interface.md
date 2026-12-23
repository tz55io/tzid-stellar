# TASK-015.D1 — Q0-independent participant interface

- **Status:** r3.1 (2026-12-15). **TASK-015.D1 accepted** (r2.1 content) by the founder on 2026-12-15, after the independent Codex B closure review. TASK-015.D2 (suspension, r4) accepted internally on 2026-12-22 with TASK-007. Written SDF confirmation of Q0 is still pending.
  - **r4.1 (documentation only, 2026-12-22):** status labels; the §14 integration status (`3ecd9a9`); the approved WASM; deployment under FD-DEPLOY. No interface or behaviour change.
  - r1 received PASS WITH CONDITIONS in the independent review of 2026-12-15 (Codex B: M-01, M-02, M-03, L-01, L-02, L-04).
  - r2 reconciled this document with the implementation and the corrected tests.
  - r2.1 applies only the non-blocking documentation correction C-02 from the closure review: TTL renewal occurs when the remaining TTL is at or below the threshold (§9). No interface or behaviour change.
  - **r3 (TASK-005):** adds the dual-source `IdentityVerifier` and the TZID source administration (§13), with the matching rows in §7, §8, §9 and §12. **Accepted** on 2026-12-15 for the Q0-independent implementation, after the independent Codex B review. The accepted r2.1 content is otherwise unchanged.
  - r3.1: status labels only (acceptance recorded in §13).
  - **r4 (TASK-007 / TASK-015.D2): accepted internally on 2026-12-22 after the independent review.** Adds suspension, reactivation and the `ComplianceModule` hooks (§14), with the matching rows in §3, §7, §8 and §9. Implemented under founder decision FD-Q0 of 2026-12-22 (internal approval of Q0 option B). **Written SDF confirmation of Q0 is still pending**; nothing here states or implies it. The accepted r3.1 content is otherwise unchanged.
- **Scope:** the part of the policy contract that is independent of the suspension architecture (Q0):
  - participant references;
  - permanent wallet binding;
  - authenticated enrollment;
  - Attest credential references;
  - roles needed for these;
  - errors, events, storage, TTL and the state model.
- **Not in scope (r3.1):**
  - suspension (TASK-015.D2; r4 adds it in §14);
  - `IdentityVerifier` credential checks (TASK-005);
  - forced-transfer behaviour (open decision);
  - recovery (outside the grant).
- **Implementation:** `tzid-instawards-policy/` on branch `feat/instawards-task-006-participant-registry` (TASK-006). One contract, which is the future dual-interface verifier. One instance per token.
- **Grant-specific decisions applied:** G-1 to G-7 of `policy-specification.md` §0.

## 1. Deployment and roles

| Item | Definition |
|---|---|
| Constructor | `__constructor(admin: Address, token: Address)`: one instance per token; the token is fixed |
| `admin()`, `token()` | reads; a missing instance entry is `StateMissing` |
| `add_operator(operator)` | `admin.require_auth()`; event `operator_added`. Adding an existing operator rewrites the entry and emits the event again. |
| `remove_operator(operator)` | `admin.require_auth()`; event `operator_removed`. Removing a non-operator → `NotOperator`. (TASK-017 adds two-step admin transfer and the rest of administration.) |
| `is_operator(account) -> bool` | read; absence means **not** an operator (the only defaulted read, and its default denies) |
| `set_attest_source(contract, attesters, schema_uid, positive_value)` | `admin.require_auth()`; 1 to 8 attesters; non-empty positive value; else `InvalidConfig`; event `attest_source_set`. Replaces the whole configuration. |

The admin is **not** an operator. It acts as one only if it appoints itself, which is visible through `operator_added`.

## 2. Authorization requirements

**Operator entrypoints** (`enroll_participant`, `link_wallet`, `set_attest_uid`) run these checks in this order:
1. **Membership:** `operator` must be in this instance's operator set, else `NotOperator` (701). This check comes before any authorization, so an admin without the role, or a removed operator, is refused even with complete signatures.
2. **Operator authorization:** `operator.require_auth()`.
3. **Wallet authorization** (enrollment and linking only): `wallet.require_auth()`, in the **same transaction**.

Then the preconditions of §4 apply.

Each `require_auth` is satisfied only by an authorization of **this exact invocation**:
- the contract address of this instance;
- the function name;
- the complete argument tuple, including `wallet`, `participant` and `attest_uid`.

**Consequences:**
- An authorization tree bound to another instance does not satisfy the check. That covers an instance for another token, even with the same operator and wallet (AT-16).
- An authorization for another function does not satisfy it.
- An authorization for other arguments does not satisfy it either; for example, the operator authorizing the link of a different wallet.
- Replay protection by nonce and signature expiration comes from the Soroban host. It applies to signed authorization entries on Testnet. The offline tests use mocked signatures with the real host matching logic, so nonce and expiration handling is a live qualification item (§11).

**`set_attest_uid`:** operator only. The wallet does not sign, because the attestation's subject must be the wallet (G-5).

**Admin entrypoints:** `admin.require_auth()` only. Operators and third parties cannot add or remove operators, or configure the source.

**A missing or mismatched authorization is rejected by the host. It is never reported as a policy code.**
- In the test host, the call fails with `Error(Context, InvalidAction)`.
- The host's diagnostic event `error / Error(Auth, InvalidAction)` reads "Unauthorized function call for address" and names the address that failed to authorize. The tests assert that address.
- The exact error shape on Testnet is a live qualification item (§11).

## 3. Participant state model and initialization invariants

**Storage of one participant `p`:**
- enrollment marker `Enrolled(p)`;
- record `Participant(p) = { status, wallets }`;
- links `Link(wallet) = p`.

The marker and the record are **independent** persistent entries.

| Marker `Enrolled(p)` | Record `Participant(p)` | `enroll_participant` | `link_wallet` | `resolve_participant` / `set_attest_uid` on a linked wallet |
|---|---|---|---|---|
| absent | absent | creates `{Active, 1}`, the marker and the first link | `ParticipantNotEnrolled` | `StateMissing` (orphan link) |
| `true` | present | `AlreadyEnrolled` | permitted with authorization | resolves |
| `true` | absent | `StateMissing` | `StateMissing` | `StateMissing` |
| absent | present | `StateMissing` | `StateMissing` | `StateMissing` |
| decodes but is not `true` | either | `StateMissing` | `StateMissing` | `StateMissing` |
| does not decode | either | fails closed, no guaranteed code (§7) | fails closed | fails closed |

**Initialization invariants** (implemented; each one is tested, §10):
- **I-1.** `enroll_participant` is the only call that writes a marker or creates a record. It writes the marker, the record `{Active, 1}` and the first link in one atomic transaction.
- **I-2.** No entrypoint removes or rewrites a marker. No entrypoint removes a record or a link (G-4). There is no recovery entrypoint.
- **I-3.** The status field is written only at creation, as `Active`. `link_wallet` increments `wallets` and keeps the status. `set_attest_uid` never writes the record. **r4:** `suspend` and `reactivate` (§14) are the only writers of `Suspended` and of the change back to `Active`; `link_wallet` keeps the status, so a late link inherits a suspension.
- **I-4.** If exactly one of the two entries is present, every path fails with `StateMissing`, and nothing is re-created.
- **I-5.** A wallet is linked to at most one participant per instance, permanently. `wallets` counts the links created for the participant and never exceeds 16. The simultaneous-loss residual below is the only exception.

**Simultaneous-loss residual (accepted for this Testnet grant):**
- If **both** the marker and the record were lost, the contract cannot tell `p` from a participant that was never enrolled.
- The contract never deletes either entry, and archival restores original values. So this needs storage loss outside the contract's control.
- Until an explicit first enrollment, the orphaned links fail closed (`StateMissing`) and `link_wallet` fails (`ParticipantNotEnrolled`).
- An explicit, operator- and wallet-authorized `enroll_participant` **re-creates `p` as `Active` with `wallets = 1`**. The surviving historical links then resolve again, and the count no longer reflects them. Only its `participant_enrolled` event makes this visible.
- There is **no** unconditional guarantee for the loss of both entries. The guarantee is: losing the record **or** the marker alone never silently restores an active participant.
- This behaviour is reproduced by `documented_residual_if_both_record_and_marker_are_lost`.

## 4. Enrollment and binding (permanent; G-4)

| Entrypoint | Preconditions, in order (after §2) | Effects | Events, in order |
|---|---|---|---|
| `enroll_participant(operator, p, wallet, attest_uid?)` | `p` ≠ zero (`InvalidParticipantRef`); `wallet` not linked (`AlreadyLinked`); participant **not enrolled** (`AlreadyEnrolled` or `StateMissing`); if `attest_uid`, the credential is valid (§5) | marker; record `{Active, 1}`; link `wallet → p`; UID slot if given | `participant_enrolled`, `wallet_linked`, and `credential_ref_updated` if a UID was given |
| `link_wallet(operator, p, wallet, attest_uid?)` | `p` ≠ zero; `wallet` not linked; participant **enrolled** (`ParticipantNotEnrolled` or `StateMissing`); `wallets < 16` (`TooManyWallets`); the credential is valid if given | record `wallets + 1`; link; UID slot if given | `wallet_linked`, and `credential_ref_updated` if a UID was given |

- There is no unlink, relink or wallet-retirement entrypoint (G-4).
- A wallet maps to exactly one participant per instance, forever.
- Every rejection is atomic: nothing is written, and no event is emitted.
- **Participant references** are opaque 32-byte values supplied by the operator. The contract never derives them and refuses only all-zero.
- **Off-chain operator responsibilities** (not verifiable on-chain):
  - the entropy of references (32 bytes from a cryptographically secure generator, separately for each instance);
  - their uniqueness (one reference per person per instance);
  - the correct association of a wallet with a person.
  - The wallet's co-signature proves control of the wallet, not the identity of the person.

## 5. Attest credential reference (G-5, G-6)

| Entrypoint | Rules, in order (after §2) | Writes | Event |
|---|---|---|---|
| `set_attest_uid(operator, wallet, new_uid)` | wallet linked (`WalletNotLinked`); participant enrolled (`StateMissing`); credential valid (below); **strictly newer** than the issuance time recorded for the current UID, and not the same UID (`CredentialNotNewer`) | **only** the wallet's UID slot `{uid, issued_at}`. Never the link, the record, the marker or any status | `credential_ref_updated` with `old_uid` (omitted if the slot was empty) |

**Validity** (also applied at enrollment and linking). Read with `try_get_attestation(uid)` from the configured source:
- `uid` equality;
- `subject == wallet`;
- the attester is approved;
- the exact schema;
- `value ==` the configured positive value;
- not revoked;
- `expiration_time` present (G-6) and `> ledger time`.

If no source is configured: `AttestNotConfigured`. Source failures: §7.

- **Equal timestamps** are refused, and so are superseded (older) credentials. Two legitimate credentials issued in the same second cannot replace one another; that is a deliberate grant restriction.
- There is one Attest UID per wallet.

**Credential continuity assumptions** (review L-03):
- **Source continuity:** a UID slot stores only `{uid, issued_at}`. It does not store the source contract, a source generation or historical UIDs.
- **Immutable issuance timestamps:** the strict `issued_at` comparison is a sufficient rollback guard only while the configured source keeps the same contract and semantics, and an attestation's `timestamp` never changes.
- **Trusted configuration:** `set_attest_source` replaces the whole configuration (contract, attesters, schema, value). Existing UID slots are neither re-validated nor cleared. A replacement source may interpret a historical UID differently. Every later read still applies every validity check of this section.
- **No historical UID registry:** this grant deliberately does not keep one.

**Source migration or Testnet reset** (operational procedure; runbook TASK-025):
1. Record the current `attest_source()` and the `attest_ref` of every linked wallet.
2. The admin calls `set_attest_source` with the new source. Monitoring treats this as a configuration change (§8).
3. For every slot, the operator issues an attestation on the new source and calls `set_attest_uid`. Its `timestamp` must be strictly later than the recorded `issued_at`. After a reset, the ledger time has advanced, so newly issued attestations satisfy this.
4. A slot that cannot be replaced stays pointed at a UID read from the new source. It gives no positive result unless that source returns a record that passes every check for that wallet.
5. If the source semantics change (not only its contract address), deploy a new policy instance instead (policy spec §11, PD-Q5).

The SOW's Testnet-reset fallback (self-deploying the official Attest contracts) follows the same procedure.

## 6. Reads (no events, no writes, no TTL extension)

| Read | Result |
|---|---|
| `resolve_participant(wallet) -> p` | `WalletNotLinked`, or `StateMissing` if the participant is not fully enrolled. TASK-005 uses it as the verifier's first step. |
| `wallet_participant(wallet) -> Option<p>` | raw link |
| `participant(p) -> Option<Participant>` | raw record |
| `attest_ref(wallet) -> Option<AttestRef>` | UID slot |
| `attest_source() -> Option<AttestSource>` | full configuration |
| `admin()`, `token()`, `is_operator(account)` | roles |

## 7. Errors and failure semantics (review L-01)

| Code | Name | Code | Name |
|---|---|---|---|
| 701 | NotOperator | 711 | CredentialSubjectMismatch |
| 702 | WalletNotLinked | 712 | CredentialAttesterNotApproved |
| 703 | StateMissing | 713 | CredentialSchemaMismatch |
| 704 | AlreadyLinked | 714 | CredentialValueNotPositive |
| 705 | TooManyWallets | 715 | CredentialRevoked |
| 706 | InvalidParticipantRef | 716 | CredentialNoExpiration |
| 707 | InvalidConfig | 717 | CredentialExpired |
| 708 | AttestNotConfigured | 718 | CredentialNotNewer |
| 709 | CredentialUnavailable | 719 | AlreadyEnrolled |
| 710 | CredentialUidMismatch | 720 | ParticipantNotEnrolled |

**Added by TASK-005 (r3), used only by `verify_identity` and the claim-topics methods (§13):**

| Code | Name | Meaning |
|---|---|---|
| 721 | SourceUnavailable | No source gave a positive result and at least one configured source failed recoverably: inconclusive |
| 722 | NoSourceConfigured | Neither source is configured |
| 723 | NotSupported | `set_claim_topics_and_issuers`: this verifier has no claim-topics registry |
| 304 | `RWAError::IdentityVerificationFailed` (OpenZeppelin) | Every configured source answered definitively and none is valid |
| 310 | `RWAError::ClaimTopicsAndIssuersNotSet` (OpenZeppelin) | `claim_topics_and_issuers()`: no registry is set |

**Added by TASK-007 (r4, §14):**

| Code | Name | Meaning |
|---|---|---|
| 724 | ParticipantSuspended | A receipt by a wallet whose participant is suspended; raised by the hooks only |
| 725 | WrongToken | A hook called with a `token` other than the instance's token |
| 726 | AlreadySuspended | `suspend` of a suspended participant |
| 727 | NotSuspended | `reactivate` of an active participant |
| 728 | WalletNotOfParticipant | `reactivate` named a wallet linked to another participant |

723 `NotSupported` is also returned by `get_compliance_address` and `set_compliance_address` (no dispatcher binding).

**A policy code is returned only where the contract itself detects the condition.**

**`StateMissing` (703)** is reserved for **logical inconsistencies the contract detects**:
- marker without record;
- record without marker;
- a marker that decodes but is not `true`;
- a link to a participant that is not enrolled;
- a missing `Admin` or `Token` instance entry.

**Undecodable entries and unrecoverable host failures** fail the transaction closed. **No specific policy code is guaranteed.**
- An entry that does not decode as its type is rejected by the SDK's typed conversion before the contract's own checks.
- An archived entry that is not restored, and footprint or resource limits, abort the transaction.
- In each case nothing is written, and the state never reads as absent or as a default.

**Attest source failures:**
- **Recoverable:** the source returns a contract error (for example, an unknown or source-expired UID), the invocation error is recoverable, or the returned value does not decode as an `Attestation`. Result: `CredentialUnavailable` (709).
- **Unrecoverable:** an archived attestation entry that is not restored in the transaction, footprint or resource limits, or a host abort. The whole transaction fails, with no guaranteed code.
- **Acceptance rule failures:** each has its own code (710 to 717).

**Missing authorization:** a host error, never a policy code (§2).

## 8. Events

The payloads come from `#[contractevent]` with the SDK defaults:
- **Topics:** the event name as a `Symbol`, followed by the fields marked `#[topic]`.
- **Data:** a **map** keyed by field name. It is **sparse**: an `Option` field that is `None` is **omitted**, not written as void.

The test `event_topics_and_payloads_match_the_interface` pins every row against hand-built values.

| Event | Topics | Data (map) | Emitted by |
|---|---|---|---|
| `participant_enrolled` | `["participant_enrolled", p: BytesN<32>]` | `{}` | `enroll_participant` |
| `wallet_linked` | `["wallet_linked", p]` | `{wallet: Address}` | `enroll_participant`, `link_wallet` |
| `credential_ref_updated` | `["credential_ref_updated", p]` | `{new_uid: BytesN<32>, old_uid: BytesN<32>, wallet: Address}`; `old_uid` is omitted when there was no previous UID | enrollment or link with a UID (no `old_uid`); `set_attest_uid` |
| `operator_added` | `["operator_added", operator: Address]` | `{}` | `add_operator` |
| `operator_removed` | `["operator_removed", operator]` | `{}` | `remove_operator` |
| `attest_source_set` | `["attest_source_set"]` | `{contract: Address, schema_uid: BytesN<32>}` | `set_attest_source` |
| `tzid_source_set` (r3) | `["tzid_source_set"]` | `{contract: Address, scope: Symbol}` | `set_tzid_source` |
| `participant_suspended` (r4) | `["participant_suspended", p]` | `{operator: Address}` | `suspend` |
| `participant_reactivated` (r4) | `["participant_reactivated", p]` | `{operator: Address, wallet: Address}` | `reactivate` |

- No events on reads or on rejected calls (PD-P2).

**Configuration monitoring** (review L-04; runbook TASK-019 and TASK-025):
- `attest_source_set` carries neither the approved attesters nor the positive value. A change to either produces an **identical payload**.
- After **every** `attest_source_set` event, and at the start of every evidence window, the monitor:
  - reads `attest_source()` in full;
  - compares all four fields (`contract`, `attesters`, `schema_uid`, `positive_value`) with the expected configuration in the deployment record.
- **r3:** `tzid_source_set` does not carry the approved issuers. After every `tzid_source_set` event, and at the start of every evidence window, the monitor reads `tzid_source()` in full and compares `contract`, `issuers` and `scope` with the deployment record.
- The monitor also compares the operator set, from `operator_added` and `operator_removed` checked with `is_operator`, with the expected set.
- Any mismatch invalidates the deployment check (policy spec §8).
- The event architecture is unchanged.

## 9. Storage and TTL (review L-02)

- **Persistent:** `Operator(a)`, `Link(wallet)`, `Participant(p)`, `Enrolled(p)`, `AttestUid(wallet)`.
- **Instance:** `Admin`, `Token`, `AttestSource`, and (r3) `TzidSource` under a module-local key (`tzid.rs`) whose encoding, `["TzidSource"]`, no variant of `storage::Key` produces.
- No temporary storage.

**TTL rule:** `extend_ttl(TTL_THRESHOLD = 7 days, TTL_EXTEND_TO = 30 days)`, in ledgers (17,280 per day).
- It acts **only when the remaining TTL is at or below 7 days**, and then extends it to 30 days. The host compares `current_ttl <= threshold` (`soroban-env-host` 28.0.2).
- 30 days is a target, not a reset on every write.
- Both values are proposed design values. They are retained pending live qualification (TASK-025).
- **Reads never extend TTL.**

**Entries maintained by each operation.** Every write also extends the instance.

| Operation | Writes | TTL-maintained |
|---|---|---|
| `add_operator(a)` | `Operator(a)` | `Operator(a)` |
| `remove_operator(a)` | removes `Operator(a)` | — |
| `set_attest_source` | `AttestSource` (instance) | — |
| `set_tzid_source` (r3) | `TzidSource` (instance) | — |
| `verify_identity` (r3) | nothing | nothing (read-only; tested) |
| `enroll_participant` | `Enrolled(p)`, `Participant(p)`, `Link(wallet)`, `AttestUid(wallet)` if a UID was given | `Operator(operator)` and every entry written |
| `link_wallet` | `Participant(p)`, `Link(wallet)`, `AttestUid(wallet)` if a UID was given | `Operator(operator)`, `Enrolled(p)`, `Participant(p)`, `Link(wallet)`, `AttestUid(wallet)` if a UID was given |
| `set_attest_uid` | `AttestUid(wallet)` | `Operator(operator)`, `Enrolled(p)`, `Participant(p)`, `Link(wallet)`, `AttestUid(wallet)` |
| `suspend` (r4) | `Participant(p)` | `Operator(operator)`, `Enrolled(p)`, `Participant(p)` |
| `reactivate` (r4) | `Participant(p)` | `Operator(operator)`, `Enrolled(p)`, `Participant(p)`, `Link(wallet)`. The wallet's `AttestUid` slot is read only when TZID gave no positive result, and is not extended. |
| hooks, `is_suspended` (r4) | nothing | nothing (pure; tested on the whole ledger) |

**Not maintained by any write:**
- the links and UID slots of the participant's **other** wallets;
- the membership of operators who do not act;
- Attest's own entries (the Attest contract never extends TTL).

The runbook (TASK-025) extends all of an instance's entries, and the attestations used, before each evidence window and before idle periods longer than the minimum TTL. Extending TTL is permissionless.

**Archival:**
- A persistent entry whose TTL has lapsed is restored with its original values, or the call fails. It never reads as absent or as a default.
- The test host restores automatically, matching protocol 23+. Offline, the full participant state is preserved: record, marker, other links, UID slot and operator membership. The restored state is still enforced.
- Testnet restoration (simulation, footprint, resource limits) is a live qualification item (§11).

## 10. Acceptance evidence

Implementation tests in `tzid-instawards-policy`: **34/34 offline** (2026-12-15, `cargo test --locked --offline`, toolchain 1.100.1). 30 use a stand-in Attest contract; 4 use the hash-pinned real Attest v2 WASM.

| Requirement | Test(s) |
|---|---|
| Enrollment: operator **and** wallet authorization in the same transaction (genuine host authorization failures, naming the missing signer) | `enrollment_requires_operator_and_wallet_authorization_in_the_same_transaction`, `first_enrollment_requires_both_authorizations` |
| Additional wallet: operator only, wallet only, neither, non-operator with wallet, admin without role, operator authorization bound to another wallet; state unchanged; both valid → linked (M-01) | `additional_wallet_link_requires_operator_and_wallet_authorization` |
| Operator administration: admin only; unauthorized removal; a removed operator loses enrollment, linking and UID replacement (M-01) | `operator_management_is_admin_only`, `operator_removal_is_admin_only_and_removed_operators_lose_every_privilege` |
| No admin bypass | `non_operators_cannot_enroll_including_the_admin_without_the_role` |
| Instance isolation: roles and storage | `instances_are_isolated_per_token` |
| Instance isolation: authorization trees bound to A rejected by B for enrollment, linking and UID replacement; B unchanged; correctly bound B succeeds (M-03, AT-16) | `authorization_bound_to_instance_a_is_rejected_by_instance_b` |
| Initial enrollment versus existing participant | `first_enrollment_is_explicit_and_distinct_from_linking` |
| State machine (§3), I-1 to I-4 | `unexpectedly_missing_record_is_never_recreated_as_active`, `record_without_enrollment_marker_is_inconsistent`, `resolution_fails_closed`, `undecodable_participant_state_fails_closed` |
| Simultaneous-loss residual, including explicit re-enrollment | `documented_residual_if_both_record_and_marker_are_lost` |
| Permanent binding, wallet bound (I-5) | `bindings_are_permanent_no_relink_to_any_participant`, `several_wallets_per_participant_up_to_the_bound`, `all_zero_participant_reference_is_refused` |
| UID replacement: only the slot; no rollback; equal timestamps; other subject; operator authorization | `replacement_changes_only_the_uid_slot_and_emits_an_event`, `replacement_refuses_rollback_same_uid_and_equal_timestamp`, `replacement_cannot_point_a_wallet_at_another_subjects_credential`, `replacement_requires_operator_authorization_and_a_linked_wallet` |
| Credential rules and recoverable source failure | `every_attest_acceptance_rule_is_enforced`, `attest_uid_at_enrollment_is_validated_and_stored`, `attest_uid_without_configured_source_is_refused`, `attest_source_configuration_is_admin_only_and_validated` |
| Error semantics (§7): detected inconsistency → exact `StateMissing`; undecodable → fails closed, no code asserted (L-01) | `undecodable_participant_state_fails_closed`, `resolution_fails_closed` |
| TTL (§9): initial extension of every entry including marker, operator and instance; renewal just below the threshold and no reset above it; exactly the entries each write touches (L-02) | `writes_extend_ttl_of_link_participant_and_uid_entries`, `ttl_is_renewed_below_the_threshold_on_exactly_the_entries_each_write_touches` |
| Archival: never absent or default; full state preserved and enforced after restoration (L-02) | `archived_state_never_reads_as_absent_or_default` |
| Events (§8): lifecycle only; exact topics and sparse map payloads | `lifecycle_events_only_and_no_events_on_reads`, `event_topics_and_payloads_match_the_interface` |
| Real Attest v2 bytes (hash-pinned) | `real_delegated_attestation_is_accepted_and_bound_with_its_issuance_time`, `expiration_boundary_is_stricter_than_the_source`, `revoked_attestation_returned_as_ok_by_the_source_is_rejected`, `unapproved_attester_and_wrong_value_are_rejected_against_the_real_source` |

**Test integrity (review M-02):** the test helpers no longer convert host failures into policy codes. Each outcome is classified as one of:
- a policy code;
- a genuine authorization failure, identified from the host's diagnostic event and naming the address;
- another host error;
- an invocation error;
- a conversion failure.

**Mutation checks** (run on a scratch copy; the source was not changed):
- Removing `wallet.require_auth()` from `link_wallet` is caught by the new matrix. The previous 29-test suite still passed with that removal.
- Removing operator TTL maintenance is caught by the TTL renewal test.
- Removing the marker and record renewal in `link_wallet` is caught by the same test.

## 11. Remaining live qualification and later tasks

**Live qualification (TASK-013, TASK-025):**
- Archival restoration on Testnet: simulation, footprint and resource limits.
- The shape of authorization-failure errors and diagnostics on Testnet.
- Signature, nonce and expiration replay protection for signed authorization entries.
- The 7-day threshold and 30-day target, and the runbook extension of entries that no write maintains (§9).

**Later tasks:**
- The release WASM: built with `stellar contract build`, with its hash recorded. Not produced under D1.
- `IdentityVerifier` integration with the unmodified token (TASK-005/018).
- Suspension (D2), including the late-wallet inheritance criterion (AT-33): **r4, §14**.
- Token and compliance wiring (TASK-019).
- **End-to-end cross-token suspension isolation (AT-29).** The instance isolation above is necessary, but it does not prove that a token is wired to the intended instance only.

## 12. Constraint for TASK-005 (future integration)

- `attest::validated` panics on every rejection, including recoverable source failures (`CredentialUnavailable`). That is correct here, because enrollment, linking and replacement each name one specific UID.
- **It must not be reused as the eligibility decision of the dual-source verifier.** Under the approved OR policy (policy spec PD-C4), a recoverable Attest failure must give "no positive result from Attest", so that an independently valid TZID credential can still satisfy the check.
- Only transaction-level failures may fail the whole check.
- TASK-005 implements this. D1 does not.
- **r3:** implemented in §13. The verifier reads the source with `try_get_attestation` and applies the reviewed `attest::check`; `attest::validated` is not on the eligibility path (a mutation that puts it there is caught by 9 tests).

## 13. Dual-source `IdentityVerifier` (TASK-005; r3, accepted 2026-12-15)

**Acceptance (2026-12-15).** TASK-005 accepted for the Q0-independent implementation; the TASK-004 Attest adapter slice and the TASK-017 administrative configuration slice accepted (both tasks remain partially complete). Independent verification:
- complete suite 58/58, including the 34 accepted participant tests;
- 12/12 safeguard mutations detected;
- independent offline rebuild byte-identical;
- five-WASM integration PASS;
- `SourceUnavailable` (721) semantics approved;
- residual T-11l accepted within the grant scope.

**Accepted release WASM:** SHA-256 `a945c22ead38c21874cefbf35fd3253534f0b853a5ee57431e2c81a4f6f5b7a6` (19,554 bytes; `stellar contract build --locked`, stellar-cli 28.1.0, Rust 1.100.1, soroban-sdk 28.0.0). It was rebuilt identically by the author and, independently, by the reviewer. Deployment is not authorized by this acceptance. Superseded for deployment by the approved WASM of §14.

**Interface.** The SEP-57 `IdentityVerifier` trait of OpenZeppelin `stellar-tokens` at `7aa47cd15e022e5924c6be2c3d2615a671f6aa67` (v0.8.0), implemented by the same policy contract (G-1). The trait, its signatures and the reference token are unchanged.

| Entrypoint | Authorization | Behaviour |
|---|---|---|
| `verify_identity(account)` | none | Returns `()` if `account` is eligible; otherwise panics with the code below. The reference token calls it through a plain client, so that code is the error of the mint or transfer. |
| `recovery_target(old)` | none | `None`: the token rejects `recover_balance` (out of scope, SOW p.3) |
| `set_claim_topics_and_issuers(..)` | none | always `NotSupported` (723) |
| `claim_topics_and_issuers()` | none | always `RWAError::ClaimTopicsAndIssuersNotSet` (310), the condition the trait documents |
| `set_tzid_source(contract, issuers, scope)` | admin | Validated: 1 to `MAX_ISSUERS` = 8 issuers, no duplicates, non-empty scope; otherwise `InvalidConfig` (707, decision D-3). Emits `tzid_source_set`. |
| `tzid_source()` | none | The full TZID configuration, or `None` |

**Decision procedure of `verify_identity(account)`:**
1. `storage::resolve(account)` (reviewed): unlinked → `WalletNotLinked` (702); link without a fully enrolled participant → `StateMissing` (703); undecodable → fails closed, no guaranteed code. A credential alone never makes a wallet eligible (C4).
2. An exhaustive `match` on the participant status (`Active` only). **No suspension logic** (Q0, TASK-015.D2, TASK-007).
3. TZID, then Attest only if TZID gave no positive result (decision D-2). Each source gives one outcome:

| Outcome | TZID (`try_is_eligible(issuer, account, scope)` per approved issuer) | Attest (current UID slot of `account`, `try_get_attestation`) |
|---|---|---|
| **Valid** | `true` from any approved issuer | the reviewed `attest::check` passes: UID, subject == account, approved attester, schema, canonical positive value, not revoked, finite expiration strictly in the future |
| **Invalid** (definitive) | every approved issuer answered `false` (absent, expired, revoked, other scope, unapproved issuer) | `attest::check` fails; no UID recorded for the wallet; or the source's own definitive errors `AttestationNotFound` (5) or `AttestationExpired` (22), verified against the real v2 WASM |
| **Unavailable** (recoverable) | any issuer call failed (contract error, abort, not a TZID contract, undecodable answer) and none answered `true` | any other contract error, an abort, a call to an address that is not an Attest contract, or an undecodable answer |
| **NotConfigured** | no TZID source | no Attest source |

4. Result: any **Valid** → eligible. Otherwise:
   - neither source configured → `NoSourceConfigured` (722);
   - any configured source **Unavailable** → `SourceUnavailable` (721): inconclusive, a retry may succeed;
   - otherwise → `RWAError::IdentityVerificationFailed` (304).

**Unrecoverable host failures** are not returned by `try_` calls: budget or storage-limit exhaustion, footprint violations and host internal errors abort the whole invocation (`soroban-env-host` 28.0.2 `is_recoverable`). They never produce acceptance and allow no fallback (PD-C4). Because TZID is evaluated first, an unrecoverable Attest condition cannot block a valid TZID credential; the converse is a residual (T-11l).

**Invariants (tested):** no storage writes, no TTL extension, no events, no authorization; only the wallet's current UID is consulted (superseded UIDs never are, and there is no rollback); nothing is cached, so issuance, revocation, expiry and replacement take effect on the next check.

**Compatibility.** The policy (soroban-sdk 28.0.0) is exercised against the real TZID reference WASM (built with SDK 23.0.3), the real Attest v2 WASM (SDK 27.0.6) and the OpenZeppelin reference token and compliance WASM (SDK 28.0.0, from 7aa47cd), all hash-pinned. The built policy WASM is exercised against the same token and compliance (§13 evidence).

**Evidence (`src/test_verifier.rs`).** Real = hash-pinned contract WASM; mock = native test contract used only for failure injection or attestation contents.

| Requirement | Test(s) | Sources |
|---|---|---|
| TZID valid, Attest absent; Attest valid, TZID absent; both; neither | `tzid_valid_with_attest_absent_is_eligible`, `attest_valid_with_tzid_absent_is_eligible`, `both_valid_is_eligible`, `neither_valid_is_rejected_with_the_interface_error` | real TZID, mock Attest |
| TZID revoked or expired; Attest revoked or expired (boundary at equality) | `tzid_revoked_or_expired_gives_no_positive_result`, `attest_revoked_or_expired_gives_no_positive_result`, `real::real_sources_or_semantics_with_expiry_and_revocation` | real TZID; mock and real Attest |
| Valid TZID with recoverable Attest failure; valid Attest with recoverable TZID failure; classification of each failure | `valid_tzid_with_recoverable_attest_failure_is_eligible`, `valid_attest_with_recoverable_tzid_failure_is_eligible` | real TZID, mock failures |
| Attest definitive error codes against the real bytes | `real::real_attest_v2_definitive_error_codes_match_the_classification` | real Attest |
| Unapproved issuers or attesters; wrong scope, schema or value; incorrect subject | `unapproved_issuers_and_attesters_are_not_accepted`, `wrong_scope_schema_or_value_is_not_accepted`, `credentials_of_another_subject_are_not_accepted` | real TZID, mock Attest |
| Missing enrollment; inconsistent or undecodable state | `missing_enrollment_is_rejected_even_with_valid_credentials`, `inconsistent_or_undecodable_participant_state_fails_closed` | real TZID |
| Missing source configuration | `missing_source_configuration_fails_closed` | — |
| Unauthorized configuration changes (genuine authorization failure of the admin), validation, event | `tzid_source_configuration_is_admin_only_validated_and_evented` | — |
| Unrecoverable host failure (budget exhaustion) never yields eligibility; order D-2 | `unrecoverable_host_failure_fails_closed_and_is_never_eligibility` | mock (burns budget) |
| Live reads, no caching; superseded UID not consulted | `credential_changes_are_reflected_on_the_next_check` | real TZID, mock Attest |
| Token-instance isolation with shared sources | `token_instances_are_isolated_with_shared_sources` | real TZID |
| Read-only invariants | `verification_is_read_only` | real TZID, mock Attest |
| Remaining trait methods | `remaining_interface_methods_follow_the_pinned_trait` | — |
| Unmodified reference token: mint and transfer accepted and refused, balances unchanged, sender and recipient verified | `pinned_reference_token_uses_the_native_policy_as_its_verifier`; `pinned_reference_token_uses_the_built_policy_wasm_as_its_verifier` (ignored by default; needs `stellar contract build`) | real token, compliance and TZID |

**Mutation checks** (scratch copy, 12 mutations, all caught): `attest::validated` on the eligibility path; order swapped; a plain non-`try_` TZID call; every Attest error as unavailability; `SourceUnavailable` only when every source is unavailable; TTL extension on the read path; enrollment not required; TZID checked for another account; Attest acceptance rules skipped; TZID source admin check removed; an event on verification; duplicate issuers accepted.

**Live qualification and later tasks:** archived source entries, footprint drift between simulation and submission, and the budget of two cross-contract reads plus up to 8 issuer calls on Testnet (TASK-013, TASK-025); the full wiring check (TASK-019); suspension: §14, deployed on Testnet only under FD-DEPLOY (TASK-019, TASK-009).

## 14. Suspension, reactivation and compliance hooks (TASK-007 / TASK-015.D2; r4, accepted internally)

**Basis.** Q0 option B (policy spec §12): founder decision FD-Q0 of 2026-12-22 approved the architecture internally. **Written SDF confirmation is still pending.** D-1 to D-4 apply unchanged. **Approved release WASM:** SHA-256 `43969cc42633e3985996a31fb80401fc377611617d79907f65c26eec9c37ad4b` (28,365 bytes; `stellar contract build --locked`), built from `392b0ca` and unchanged in the integration `3ecd9a9`, on which SEC-1 (TASK-028) passed. Deployment: Testnet only, under FD-DEPLOY (threat model assumption 5). Implementation: `tzid-instawards-policy/src/lib.rs` (entrypoints, `ComplianceModule` impl) and `src/compliance.rs` (hook rules). The reference token and compliance are unmodified.

**Entrypoints.**

| Entrypoint | Authorization (§2 order) | Preconditions, in order | Writes | Event |
|---|---|---|---|---|
| `suspend(operator, p)` | membership, then `operator.require_auth()` | `p` enrolled (`ParticipantNotEnrolled` 720; inconsistent → `StateMissing` 703); `Active` (else `AlreadySuspended` 726) | `Participant(p).status = Suspended` | `participant_suspended` |
| `reactivate(operator, p, wallet)` | membership, then `operator.require_auth()` | `p` enrolled (720 / 703); `Suspended` (else `NotSuspended` 727); `wallet` linked (702 / 703) **to `p`** (else `WalletNotOfParticipant` 728); `wallet` has a valid credential now, decided exactly as `verify_identity` steps 3-4 (TZID then Attest; else 304, 721 or 722) | `Participant(p).status = Active` | `participant_reactivated` |
| `is_suspended(p) -> bool` | none (read) | `p` enrolled (720 / 703); no default | nothing | none |

- Suspension is a value of the participant record, never the absence of an entry (G-7). The wallet count is unchanged by both writes.
- **Credential sources cannot lift a suspension:** only `reactivate` writes `Active`. Re-issuing a credential, replacing a UID (`set_attest_uid` writes only the UID slot, G-5) or reconfiguring the sources never changes the status.
- After reactivation, every receipt still needs the receiving wallet's own valid credential.
- The admin, the token manager, the compliance manager and credential issuers or attesters have no suspension power unless appointed operator (`NotOperator` 701, checked before authorization).

**`ComplianceModule` (OpenZeppelin `stellar-tokens` 7aa47cd).** The same instance is registered on its token's compliance for `Created` and `Transferred` (D-4).

| Hook | Rule |
|---|---|
| `on_created(to, amount, token)` | `token` must be the instance's token (else `WrongToken` 725); `to` resolved fail-closed (702 / 703); `Suspended` → `ParticipantSuspended` (724) |
| `on_transfer(from, to, amount, kind, token)` | same rule on `to`, for **every** kind: `Standard`, `Delegated`, `Forced` (OQ-F1: refused, as in the Q0 feasibility proof), `Recovery`. `from` is never checked (receipts only, SOW p.4) |
| `on_destroyed(from, amount, token)` | only the `token` check; a burn is not a receipt |
| `name()` | `"tzid-instawards-policy"` (module identity, policy spec §8 item 3) |
| `get_compliance_address`, `set_compliance_address` | `NotSupported` (723): no dispatcher binding is kept |

- **Purity invariant:** the hooks write nothing, extend no TTL, emit nothing and require no authorization. Forged direct calls can only fail the caller's own invocation (OpenZeppelin Security Note; threat model T-08a).
- **Order (D-2):** the token calls `verify_identity(to)` before the hooks, so a suspended participant's wallet that also lacks a valid credential is refused with the credential rejection (304, 721 or 722), not 724.
- **Direct calls (D-3):** `verify_identity` does not detect suspension. Integrators also consult `is_suspended(wallet_participant(w))`, or rely on the token path.
- **Wiring (D-4):** if either registration is missing, suspension stops on that path while `verify_identity` still works. The deployment check (policy spec §8) and the negative controls detect it.

**Acceptance evidence (offline, 2026-12-22).** `src/test_suspension.rs`: 14 scenarios, each run against the native policy and the built release WASM, through the unmodified token and compliance with the real TZID reference and Attest v2 (the accepted TASK-023 harness, unchanged).

| Requirement | Test(s) |
|---|---|
| A2: one call blocks mint, batch_mint, transfer, batch_transfer and transfer_from on every wallet, including one linked afterwards; event; balances intact | `a2_one_suspension_blocks_new_receipts_on_every_linked_wallet_including_one_linked_afterwards` |
| A3: token B unaffected; operators' authority does not cross instances | `a3_suspension_in_token_a_does_not_affect_token_b` |
| A4: operator role and a valid credential on a linked wallet; event; receipts resume, each with its own credential | `a4_reactivation_requires_the_operator_and_a_valid_credential_and_emits_an_event` |
| Receipts only: the suspended participant can still send (sender credential still required) | `suspended_participant_can_still_send` |
| D-2 precedence; D-3 direct verifier | `credential_error_precedes_suspension_error` |
| Credential sources cannot lift a suspension | `reissued_credential_does_not_lift_a_suspension`, `uid_replacement_never_lifts_a_suspension` |
| D-4 wiring detection and failed negative control | `missing_compliance_hook_registration_is_detected` |
| Hook purity, foreign token, no dispatcher binding | `direct_hook_calls_with_forged_arguments_change_nothing` |
| OQ-F1 forced transfer into / out of a suspended participant | `forced_transfer_into_a_suspended_participant` |
| TASK-017 denials | `suspension_entrypoints_are_operator_only`, A4 |
| State model, TTL, archival | `suspension_state_errors_fail_closed`, `suspend_and_reactivate_extend_exactly_the_entries_they_touch`, `suspension_survives_archival` |

**Integrated (`3ecd9a9`):** the nine former `test_acceptance::pending_q0` placeholders run as these scenarios, under the same names; the TASK-008 matrix traces them (`adversarial-matrix.md`). `Harness::token` keeps its default without hook registration; the suspension scenarios register the hooks explicitly.

**Not yet done:** the deployment wiring script (TASK-019) and the Testnet evidence (TASK-009).
