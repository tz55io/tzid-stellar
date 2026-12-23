# TZID verifier — Policy specification

- **Version:** v0.5.1 (TASK-002).
  - **v0.5.1 (documentation only, 2026-12-22):** v0.5 **accepted internally** with TASK-007 (`392b0ca`); OQ-F1 decided (refuse); Q0 status and deployment conditions restated for FD-DEPLOY. Written SDF confirmation of Q0 is still pending and is not implied. No policy decision changes.
  - **v0.5 (TASK-007): accepted internally on 2026-12-22 after the independent review.** Founder decision FD-Q0 (2026-12-22) approved Q0 option B internally for implementation. §3 (receipt hook), §6 and OQ-F1 are implemented as written here (interface r4, §14). **Written SDF confirmation is still pending** and is not implied; D-1 to D-4 (§12) remain the disclosed differences from the SOW text.
  - v0.4.5 applies the non-blocking L-01 correction of the TASK-005 closure review: the stale `NoValidCredential` term is replaced by the rejection classification `IdentityVerificationFailed` (304), `SourceUnavailable` (721) and `NoSourceConfigured` (722) (§3, §12 D-2). No policy decision changes.
  - v0.4.4 states the verifier's source order (D-2), outcome classification and rejection codes (D-4) in §3, PD-C4 and §10. It was accepted with TASK-005 (Q0-independent implementation) on 2026-12-15 after the independent Codex B review, which **approved** the revised semantics: `SourceUnavailable` applies when **any** configured source failed recoverably and none is valid (v0.4.3: "every source").
  - v0.4.3 corrects one statement of §7 (closure review C-02): `extend_ttl` acts when the remaining TTL is at or below the threshold. No policy decision changes.
  - v0.4 is accepted (2026-12-15) as the preferred **conditional** architecture. This is not final acceptance of the sponsor-dependent suspension design.
  - v0.4.1 adds the explicit enrollment-state distinction (TASK-015.D1).
  - v0.4.2 corrects §7 and §10 after the independent review of TASK-003, TASK-006 and TASK-015.D1 (Codex B, 2026-12-15): the error semantics of undecodable state (L-01) and the exact TTL maintenance (L-02). No policy decision changes.
  - v0.3 was revised after the independent review of 2026-12-14: per-token instances, explicit storage states, wiring checks, credential-reference lifecycle and the expiry boundary.
  - v0.4 records the operator's architecture decisions of 2026-12-15 (§0).
- **Contractual source of truth:** the Instawards SOW (pp. 1-6). This document does not change it.
- **Labels:**
  - **C** = contractual requirement, with SOW page.
  - **PD** = architecture decision; marked APPROVED, APPROVED WITH CONDITIONS or PROPOSED.
  - **OQ** = open question.
  - **[Q0]** = depends on the suspension-architecture question (§12).
- **Q0 status:**
  - The design below (option B) is **accepted internally** under founder decision FD-Q0 (2026-12-22), after independent technical review. Written confirmation from the grant sponsor is **still pending**; the design differs from the SOW text in the points listed in §12 (D-1 to D-4).
  - Deployment: FD-DEPLOY (founder, 2026-12-22) allows its deployment **on Stellar Testnet only** (never Mainnet), and only for the commit named by SEC-1 (TASK-028), after the wiring checks (policy spec §8) pass, and under an individual operational authorization for each deployment and transaction. FD-DEPLOY does not authorize any deployment by itself.
  - Forced transfers into a suspended participant are refused (OQ-F1, §14); recovery stays out of scope.
- **TASK-002.D1:** the authority matrix (§2) and the decision order (§3).

## 0. Grant-specific policy decisions (APPROVED 2026-12-15)

These decisions define the policy **for this grant's deliverable**. They are deliberate scope choices for the Instawards SOW, **not universal limitations of the future TZID protocol**, which may relax them with their own design and review.

| ID | Decision | Where |
|---|---|---|
| G-1 | One dual-interface policy implementation and WASM, deployed as a **separate instance per token** | §1 PD-O1 |
| G-2 | Shared **external** TZID and Attest credential sources | §1, §5 |
| G-3 | Token-local enrollment, participant references, administration and suspension | §1, §2 |
| G-4 | **Permanent** wallet binding: no unlinking, relinking or wallet retirement | §4 PD-B4 |
| G-5 | Authenticated Attest UID replacement as a **separate operation**. It never changes participant ownership or clears suspension, and there is **no rollback** to superseded UIDs. | §4 PD-B6 |
| G-6 | Accepted Attest credentials must carry an **explicit finite expiration** | §5 PD-C3 |
| G-7 | Unexpected missing participant state **fails closed** | §7 |

The **suspension** architecture (§12) is accepted internally (FD-Q0); written SDF clarification is still pending, and its Testnet deployment follows FD-DEPLOY (Q0 status above).

## 1. Terms and deployment model

- **Policy contract:** one implementation, compiled to one WASM, that implements both the SEP-57 `IdentityVerifier` and the OpenZeppelin `ComplianceModule` interfaces. [Q0]
- **Operation (PD-O1, APPROVED as G-1; review M-06):**
  - **One deployed policy instance per token.** The instance is bound to exactly one token at construction.
  - Enrollment, administration, participant references and suspension are local to that instance.
  - Credential sources (TZID, Attest) are external and shared.
  - There is no global participant registry.
- **Participant:** a holder known off-chain to the operator. On-chain only an opaque reference `p: BytesN<32>` exists (C8, p.4).
- **Wallet link:** the permanent record `wallet → p` in one instance. The operator creates it after confirming the holder off-chain, and the wallet co-signs it (C4, p.4).
- **Credential source:** the TZID reference contract or Attest Protocol v2. Issuers issue, expire and revoke credentials at the source (C3, p.4).
- **Credential reference:** for Attest only, the attestation UID that the operator records for a linked wallet (§5).
- **Suspension:** the state of participant `p` in the instance's token, set by that token's operator (C9, p.3).

## 2. Authority matrix (D1)

| Action | Admin (token issuer) | Operator (of this instance's token) | Credential source / issuer | Holder |
|---|---|---|---|---|
| Configure sources, approved issuers or attesters, scope and schema | ✅ (C3) | ❌ | ❌ | ❌ |
| Appoint or remove operators | ✅ (C3) | ❌ | ❌ | ❌ |
| Link a wallet | ❌ unless it also holds the operator role (C3) | ✅, with the wallet's signature in the same transaction (C4, PD-B1) | ❌ an attestation alone cannot enroll a wallet (C4) | co-signs the link |
| Replace a wallet's Attest credential reference | ❌ | ✅ (PD-B6) | ❌ | ❌ |
| Suspend or reactivate a participant | ❌ unless operator | ✅ (C3, C9) | ❌ cannot lift a suspension (C3) | ❌ |
| Issue, expire or revoke a credential | ❌ | ❌ | ✅ own credentials only (C3) | ❌ |
| Move, burn or seize balances | ❌ the policy has no such power (C11) | ❌ (C3) | ❌ | token's own rules |
| Upgrade the policy | ❌ no upgrade entrypoint (PD-Q5) | ❌ | ❌ | ❌ |

- An operator of one token has **no role** in another token's instance.
- An admin may appoint itself operator. That is visible through events and covered by the threat model.
- Admin transfer is two-step and emits events.
- **Role separation (PD-R1):** the participant operator must not be the token `manager` or the compliance `manager`. The SOW operator gains no balance powers from the policy. The deployment check (§8) verifies this separation.
- **Outside the policy's control:**
  - The token `manager` can replace the verifier or the compliance contract.
  - The compliance `manager` can register and remove modules.
  - These are issuer powers (SOW p.4), monitored through events (§8).

## 3. Decision order (D1)

**`verify_identity(account)`** (C1, p.2):
1. Resolve `account → p`. No link → reject `WalletNotLinked`. A link without its participant record → reject `StateMissing` (§7).
2. **[Q0]** Suspension:
   - Preferred direction: enforced in the receipt hook below.
   - SOW text: reject here.
3. Require at least one valid credential **for `account`** (PD-Q2) from an approved source, read live (§5): TZID first, then Attest only if TZID gave no positive result (D-2). Otherwise reject (D-4, interface §13):
   - neither source configured → `NoSourceConfigured` (722);
   - any configured source failed recoverably → `SourceUnavailable` (721);
   - every configured source answered definitively → the OpenZeppelin `RWAError::IdentityVerificationFailed` (304), the error the pinned `IdentityVerifier` interface documents. No separate policy code exists for this outcome.

**Receipt hook, preferred direction only [Q0]** (`on_created`, and `on_transfer` for every transfer kind):
- If the `token` argument is not this instance's token, reject `WrongToken` (fail closed).
- If `to` is linked to `p` and `p` is `Suspended`, reject `ParticipantSuspended`.
- Senders are never checked for suspension (C5).
- **Invariant:** the hooks read state and reject. They write no storage and emit no events. Any future change to that needs a new authorization analysis.

Every rejection is atomic: no balance changes (C5).

**Consequences of the preferred direction** (§12):
- D-2: credential errors take precedence over suspension errors.
- D-3: a direct `verify_identity` call alone does not establish complete receipt eligibility.
- `is_suspended(p)` is exposed as a read-only query.

**Transfer kinds (v0.5.1).** Only entrypoints exported by the reference token WASM are in scope.

| Path | Verifier calls | Hook [Q0] | Current behaviour |
|---|---|---|---|
| `mint`, `batch_mint` | recipient | `Created` | as above |
| `transfer`, `transfer_from`, `batch_transfer` | sender and recipient | `Transferred` (Standard, Delegated) | as above; under the SOW text a suspended participant also cannot send |
| `forced_transfer`, `batch_forced_transfer` (token manager) | recipient only | `Transferred` (Forced) | **Refused** into a suspended participant (OQ-F1, decided 2026-12-22); the OZ default for policy modules would exempt `Forced`. Forced transfers out stay a token-manager power. |
| `recover_balance` | new account, and `recovery_target` | `Transferred` (Recovery) | `recovery_target` returns `None`, so the token rejects recovery. Balance recovery stays **out of scope** (SOW p.3). |
| `burn`, `batch_burn` | none | `Destroyed` | no check |

## 4. Wallet binding

- **PD-B1, APPROVED:**
  - `enroll_participant(operator, p, wallet, attest_uid?)` (first wallet) and `link_wallet(operator, p, wallet, attest_uid?)` (each additional wallet) require `operator.require_auth()` and `wallet.require_auth()` in the same transaction, after the operator-membership check (`participant-interface.md` §2).
  - Both emit `wallet_linked(p, wallet)`.
- **PD-B2:** a wallet maps to at most one participant per instance; otherwise `AlreadyLinked`. A participant may have several wallets, up to `MAX_WALLETS_PER_PARTICIPANT` (OQ-T1).
- **PD-B4, APPROVED (G-4). Permanent binding:**
  - A link is permanent within the instance: **no unlink and no relink**.
  - So no reassignment can move a wallet away from a suspended participant, or to a different one.
  - With per-token instances there is no cross-token coupling.
  - A late link to a suspended participant inherits the suspension (C4, C9).
  - A lost wallet stays linked. Each receipt still needs that wallet's own credential, and the issuer can revoke it.
  - There is **no wallet retirement** in this grant (OQ-B1 closed). A lost wallet stays linked, and its eligibility ends when its credentials are revoked or expire.
- **PD-B5, credential reference at link time:**
  - The operator may record the attestation UID for the wallet.
  - The UID comes from the `ATTEST/CREATE` event of the issuance, or is recomputed from the issuance inputs and the **issuance** nonce.
  - It cannot be recovered from the wallet and the attester's current nonce alone.
- **PD-B6, APPROVED (G-5). Credential-reference replacement (review M-09); a separate operation, independent of enrollment and ownership:**
  - `set_attest_uid(operator, wallet, new_uid)` is operator-only, and the wallet must already be linked.
  - It overwrites **only** the wallet's UID slot. It never writes links, participant records or suspension state.
  - The replacement is accepted only if, at that time, `get_attestation(new_uid)` returns an attestation that passes every PD-C3 check, **and** its `timestamp` is **strictly later** than the issuance time recorded for the current UID.
    - That issuance time is stored with the UID slot, so the old attestation does not need to be read again.
    - This means **no rollback to a superseded UID**, with no exceptions. Reusing the current UID is also refused.
  - It emits `credential_ref_updated(p, wallet, old_uid, new_uid)`.
  - **Superseded UIDs** are no longer consulted, even if still valid at the source. The operator asks the attester to revoke superseded attestations; that is good practice, not a security requirement.
  - **Concurrent credentials:** one Attest UID per wallet, plus any TZID credential (OR policy, §5). Multiple concurrent Attest UIDs per wallet are not supported.
  - TZID credentials need no reference: reissuance happens at the source and is read live (PD-C5).

## 5. Credential validity

- **PD-C1, approved sources** (admin-configured):
  - TZID: `{contract, approved_issuers[], scope}`.
  - Attest: `{contract, approved_attesters[], schema_uid, positive_value}`, pinned to the live Testnet v2 contract.
- **PD-C2, TZID:** valid if `is_eligible(issuer, account, scope)` is true for some approved issuer, read live. The source applies expiry and revocation.
- **PD-C3, Attest:** on **every** eligibility check, `try_get_attestation(stored_uid)` must return `Ok` and all of these must hold:
  - `uid == stored_uid` (the returned UID equals the stored one);
  - `subject == account`;
  - `attester ∈ approved_attesters`;
  - `schema_uid ==` the exact configured schema;
  - **positive eligibility semantics:** the configured schema is dedicated to Instawards eligibility, and `value` must equal the configured canonical positive value (for example `{"eligible":true}`). Any other value is not eligible.
  - `!revoked`, because Attest returns revoked attestations as `Ok`;
  - **finite expiration (G-6) and boundary (L-04):** `expiration_time` must be set (`None` is refused) and `expiration_time > ledger.timestamp()`.
- **The expiration rule is deliberately stricter than the source:**
  - Attest's read rejects only when `now > expiration`, so at equality the source still returns the attestation.
  - The policy rejects at equality.
  - Tests cover one second before, at and after expiration.
  - Requiring `expiration_time` to be set gives every credential a bounded validity (G-6; OQ-C1 closed).
- **PD-C4, APPROVED. OR policy and errors (corrected; review M-07):**
  - Sources are evaluated in a fixed order through `try_` calls: **TZID, then Attest** only when TZID gave no positive result (D-2, approved 2026-12-15).
  - **Outcome classes (D-4, approved with adjustment):** valid; invalid (the source answered: invalid, expired, revoked, unapproved, wrong scope or schema, other subject, or absent, including Attest's own `AttestationNotFound` and `AttestationExpired`); recoverably unavailable (any other contract error, abort, wrong contract, undecodable answer); unrecoverable host failure (aborts the transaction). An invalid credential is never reported as unavailability.
  - A **recoverable contract error** (the call returns `Err`, the attestation is missing, expired, or fails a check) gives **no positive result** from that source, and another independently valid approved source can still satisfy the check.
  - **Transaction-level failures** (an archived entry that was not restored, footprint or resource limits, host errors that abort the transaction) fail the **whole** transaction. No fallback to the other source is possible in that case, and none is promised.
  - An error never counts as valid.
- **PD-C5, revocation and expiry:**
  - Sources apply them, and they are evaluated on every check.
  - Revocation is **separate from suspension**: a credential source cannot lift a suspension (C3), and **reissuance never clears a suspension**.
  - Revocation at Attest requires a **revocable schema**; the configured schema must be revocable.

## 6. Suspension and reactivation [Q0]

- **PD-S1:** suspension belongs to participant `p` in the instance's token. With per-token instances, it never affects another token.
- **PD-S2:**
  - `suspend(operator, p)` and `reactivate(operator, p, wallet)` emit `participant_suspended` and `participant_reactivated` (C7); `wallet` is the credential wallet of PD-S3.
  - A repeated suspend, or a reactivate of an active participant, returns an error.
- **PD-S3, APPROVED:**
  - Reactivation requires the operator role **and** a valid credential, at that moment, on at least one wallet linked to `p`. The operator names that wallet; it must be linked to `p`, and it is checked as in §5.
  - After reactivation, each receiving wallet must still satisfy its own eligibility check.
- **PD-S4, receipts only:**
  - Option B (FD-Q0): suspension blocks every new receipt, including forced transfers into the participant (OQ-F1, decided). The participant can still send.
  - SOW text: sending is blocked too.

## 7. State model, TTL and archival (PD-F1, APPROVED as G-7; review M-07)

**Explicit participant states.** The participant record is `Participant(p) = { status: Active | Suspended, wallets: u32 }`.

| State | Definition | Verifier result |
|---|---|---|
| `NeverInitialized` | Neither the enrollment marker `Enrolled(p)` nor the record `Participant(p)` exists; the participant was never enrolled. | Only the explicit first enrollment (`enroll_participant`) can create it, as `Active`. `link_wallet` refuses it. |
| `Active` | Record present, `status = Active`. | Normal checks. |
| `Suspended` | Record present, `status = Suspended`. | Receipts rejected (hook). |
| Archived, restorable | A persistent entry (link, participant record, configuration or UID) whose TTL expired. | It cannot be read as absent: the transaction must include a restoration (RPC simulation prepares it), or it fails. Never `Active` by default. |
| Unavailable | The entry cannot be restored in this transaction. | The whole transaction fails (availability impact; fail closed). |
| Inconsistent (detected) | A marker without its record or a record without its marker, a marker that is not `true`, a link to a participant that is not enrolled, or a missing admin or token. | Reject `StateMissing`. Never treated as `Active`. |
| Undecodable | An entry that does not decode as its type (for example a status value outside the enum). | The SDK's typed conversion aborts before the contract's own checks: the transaction fails closed, but **no specific policy code is guaranteed** (review L-01). Never treated as `Active`. |

- **First enrollment versus existing versus missing (TASK-015.D1, `participant-interface.md` §2):**
  - First enrollment is a separate, authorized entrypoint, and it is the only one that creates a participant.
  - Linking further wallets requires an enrolled participant.
  - A permanent enrollment marker is kept separately from the record, so a record that is unexpectedly missing is detected (`StateMissing`) and **never re-created as active**.
- **Initialization versus missing:**
  - The first enrollment writes `Participant(p)` with an explicit `status = Active`, together with the marker and the first link.
  - Suspension is a value of that field, never the absence of an entry.
  - There is **no** `unwrap_or(false)` (or similar) default for suspension anywhere.
- **Durability:** links, participant records, UID slots and configuration use **persistent** storage only, never temporary storage.
- **Independent TTLs:**
  - The link, participant and UID entries are separate ledger entries with their own TTLs.
  - Every write that touches a participant (enrollment, link, UID update, and later suspend and reactivate) extends the instance and **exactly the persistent entries it reads or writes for that participant**: the acting operator's membership, the enrollment marker, the participant record, that wallet's link and, when written, its UID slot (table in `participant-interface.md` §9).
  - The links and UID slots of the participant's **other** wallets, and the membership of operators who do not act, are **not** extended by that write. The runbook extension below covers them.
  - `extend_ttl` uses a 7-day threshold and a 30-day target: it acts only when the remaining TTL is at or below the threshold. Both are proposed values, pending live qualification (TASK-025).
  - Read paths do not extend TTL.
  - The runbook defines a periodic `extend` of all of an instance's entries before the evidence window, and before any planned idle period longer than the minimum TTL.
- **Restoration procedure (runbook):**
  - Simulate the call through the RPC, which reports and prepares archived entries.
  - Submit with the restoration included, or restore explicitly first.
  - Confirm with a read.
  - Restoration never changes the stored values.
- **Attest entries:**
  - The Attest contract never extends TTL.
  - The operator extends or restores the attestation entries used by the acceptance run beforehand. Extending TTL is permissionless.
- **Distinguish (TASK-016):** credential expiration, credential revocation, storage archival, temporary RPC unavailability and Testnet reset are separate conditions.
  - An archived credential is **not** a revoked one.
  - None of them may produce a positive result.
  - On a Testnet reset, the SOW permits a self-deployed copy of the official Attest contracts.
- **Verified offline (TASK-006 / TASK-015.D1):** a test advances the ledger past every TTL. The test host restores the entries with their original values (full participant state preserved and still enforced), or the call fails; it never reads defaults. **Testnet qualification is still required** (TASK-013, TASK-025).

## 8. Compliance wiring and configuration integrity (review M-08)

Under option B, suspension depends on the module being registered. These checks are the wiring checks required by FD-DEPLOY. Before a deployment is declared usable, the deployment script checks:

1. **Token binding:**
   - the token's `compliance()` is the expected compliance;
   - the token's `identity_verifier()` is this instance;
   - the compliance's `linked_tokens` includes the token;
   - the instance's configured token is the token.
2. **Hooks:** `get_modules_for_hook(Created)` and `get_modules_for_hook(Transferred)` both contain this instance, and `is_module_registered` is true.
3. **Module identity:** the instance's `name()` and WASM hash match the release.
4. **Role separation:** the participant operator is not the token manager or the compliance manager, and the admin roles are as planned (PD-R1).
5. **Negative suspension controls:** suspend a test participant, then a mint and a transfer to its wallet are rejected with `ParticipantSuspended`. Reactivate it, then they are accepted. Only then is the deployment usable.
6. **Monitoring:** configuration events from the token (`set_identity_verifier`, `set_compliance`) and the compliance contract (module add and remove) are listed in the runbook as events that invalidate the deployment check.

## 9. Privacy (C8)

- **PD-P1, APPROVED:**
  - `p` is 32 bytes from a cryptographically secure random generator, generated off-chain separately for each instance.
  - It is **not** derived from any personal identifier.
  - The mapping from person to `p` stays off-chain with the operator.
  - With per-token instances, a person has a different reference in each token.
- **PD-P2, APPROVED:**
  - No per-check success events.
  - Only lifecycle events (link, credential-reference update, suspend, reactivate) and administrative events.
- **Residual correlation (documented):**
  - Wallets linked to the same `p` are publicly correlatable within an instance (SOW p.4).
  - TZID claims and Attest attestations are public at their sources.
  - Lifecycle events reveal the participant reference.

## 10. Fail-closed table

| Condition | Result |
|---|---|
| Unlinked wallet | reject `WalletNotLinked` |
| Detected inconsistent state (marker without record or record without marker, marker not `true`, link to a participant that is not enrolled, missing admin or token) | reject `StateMissing` |
| Undecodable state (for example an invalid status value) | transaction fails closed; no specific policy code guaranteed |
| Archived entry | restore in the transaction, or the transaction fails; never a default |
| Source: recoverable error, unknown issuer or attester, wrong scope or schema, non-positive value, UID mismatch, expired (including at equality), revoked, subject mismatch | no positive result from that source |
| Transaction-level failure while reading a source | whole transaction fails; no fallback |
| No approved source configured | reject `NoSourceConfigured` (722) |
| No source valid; any configured source recoverably unavailable | reject `SourceUnavailable` (721) |
| No source valid; every configured source answered definitively | reject `RWAError::IdentityVerificationFailed` (304) |
| Hook called with a foreign token | reject `WrongToken` |
| Suspended participant | reject `ParticipantSuspended` (receipt hook [Q0]) |
| Recovery request | `recovery_target` = `None`, so the token rejects (out of scope) |

## 11. Trust assumptions (off-chain)

- The operator issues **one participant reference per person per instance**. On-chain uniqueness of persons is impossible without personal data. A malicious operator could create a second reference for the same person; that is visible through events.
- The operator confirms the holder off-chain before co-signing a link.
- A compromised operator key could link wrong wallets (permanently, under PD-B4), suspend or reactivate, or point a wallet to another valid attestation of the same subject. Every action emits an event (threat model, TASK-003).
- Issuer-side managers can rewire the token or the compliance contract. §8 detects this.
- **Replacement (PD-Q5, no upgrades):** deploy a new instance, re-run §8, and have the token and compliance managers switch to it.

## 12. Suspension architecture (Q0), pending confirmation

- **Finding:**
  - The unmodified token calls `verify_identity` for the **sender and the recipient** of transfers, and the interface does not say which party is being checked.
  - So "suspension checked inside `verify_identity`" (SOW p.2), "suspension blocks new receipts only" (SOW p.4) and "reference token and compliance reused unchanged" (SOW p.2-3) cannot all hold at once.
- **Internally accepted architecture (option B, FD-Q0):**
  - One dual-interface policy contract per token, registered on the unchanged compliance contract through its own `add_module_to(Created | Transferred)`.
- **Recorded differences from the SOW text** (written SDF confirmation remains pending; internal implementation follows FD-Q0 and Testnet deployment is governed by FD-DEPLOY, subject to threat model assumption 5):
  - **D-1, location:** the suspension check runs in the compliance hooks of the same contract instead of inside `verify_identity`.
  - **D-2, precedence:** when a suspended participant's receiving wallet *also* has no valid credential, the reported error is the credential rejection of §3 (`IdentityVerificationFailed` (304), `SourceUnavailable` (721) or `NoSourceConfigured` (722)), not `ParticipantSuspended`. The receipt is rejected either way.
  - **D-3, direct calls:** a direct `verify_identity` call alone does not establish complete receipt eligibility.
- **Security-critical dependency (D-4):** compliance registration on both hooks (§8).
- No sender or recipient inference is used.

## 13. Traceability

| SOW item | Section |
|---|---|
| A1 | §3, §5 |
| A2 | §3, §4 PD-B4, §6 |
| A3 | §1 PD-O1, §6 PD-S1 |
| A4 | §6 PD-S3 |
| Expiry and revocation at each source | §5 PD-C2, PD-C3, PD-C5 |
| Unlinked wallet | §3, §10 |
| Unapproved issuer, wrong scope | §5 |
| Roles | §2 |
| Events | §4, §6, §9 |
| Privacy | §9 |
| No power over balances | §2, §10 |
| Missing or archived state | §7, §10 |

## 14. Open questions

- OQ-B1 and OQ-C1 are closed (G-4, G-6).
- **OQ-F1:** forced transfers into a suspended participant. **v0.5: refused**, as in the Q0 feasibility proof and the founder's instruction of 2026-12-22 that suspension blocks every new receipt (the OZ default would exempt `Forced`). Forced transfers out of a suspended participant remain the token manager's power. **Decided** by the founder on 2026-12-22 (closed).
- **OQ-T1:** `MAX_WALLETS_PER_PARTICIPANT`. TASK-006 implements 16; confirm in TASK-015.D1.
