//! TZID Instawards policy contract: participant model (TASK-006) and dual-source SEP-57
//! `IdentityVerifier` (TASK-005).
//!
//! Deployment model (approved grant-specific decision): ONE implementation and WASM,
//! deployed as a SEPARATE INSTANCE PER TOKEN. Each instance holds its own enrollment,
//! participant references, administration and (later) suspension. Credential sources
//! (TZID reference, Attest Protocol v2) are external and shared.
//!
//! This crate is the single policy contract:
//! - TASK-006: the participant model below;
//! - TASK-005: the SEP-57 `IdentityVerifier` (OpenZeppelin `stellar-tokens` 7aa47cd): live
//!   TZID OR Attest credential checks (`verifier.rs`, `tzid.rs`);
//! - TASK-007: token-scoped suspension and reactivation (`suspend`, `reactivate`) and the
//!   OpenZeppelin `ComplianceModule` hooks that enforce it on receipts (`compliance.rs`),
//!   in this same contract (Q0 option B; policy spec §12). Implemented on the founder's
//!   internal architectural approval of 2026-12-22; written SDF confirmation of Q0 is still
//!   pending and is not implied.
//! No other standalone contract is introduced.
//!
//! Implemented here (Q0-independent):
//! - opaque participant references (`BytesN<32>`, never derived on-chain);
//! - permanent wallet bindings: no unlink, relink or retirement (grant-specific policy);
//! - authenticated enrollment: operator AND wallet authorization in the same transaction;
//!   first enrollment (`enroll_participant`) is explicit and distinct from binding an
//!   additional wallet to an existing participant (`link_wallet`);
//! - Attest UID storage and authenticated replacement as a separate operation that
//!   never changes participant ownership or suspension state, with no rollback to
//!   superseded UIDs and a mandatory finite expiration;
//! - fail-closed state handling: unexpected missing participant state is an error
//!   (`StateMissing` for detected inconsistencies; undecodable entries abort the
//!   transaction without a guaranteed policy code).
#![no_std]

mod attest;
mod compliance;
mod errors;
mod events;
mod storage;
mod tzid;
mod verifier;

pub use attest::{AttestSource, Attestation};
pub use errors::PolicyError;
pub use storage::{AttestRef, Participant, ParticipantStatus, MAX_WALLETS_PER_PARTICIPANT};
pub use tzid::{TzidSource, MAX_ISSUERS};

use soroban_sdk::{contract, contractimpl, panic_with_error, Address, BytesN, Env, String, Symbol, Vec};
use stellar_tokens::rwa::compliance::modules::ComplianceModule;
use stellar_tokens::rwa::compliance::{AccountSnapshot, TransferKind};
use stellar_tokens::rwa::identity_verifier::IdentityVerifier;

#[contract]
pub struct TzidInstawardsPolicy;

#[contractimpl]
impl TzidInstawardsPolicy {
    /// One instance per token: the token is fixed at construction.
    pub fn __constructor(e: Env, admin: Address, token: Address) {
        storage::init(&e, &admin, &token);
    }

    pub fn admin(e: Env) -> Address {
        storage::admin(&e)
    }

    pub fn token(e: Env) -> Address {
        storage::token(&e)
    }

    // ------------------------------------------------------------ administration (minimal; TASK-017 extends)
    pub fn add_operator(e: Env, operator: Address) {
        storage::admin(&e).require_auth();
        storage::set_operator(&e, &operator, true);
        events::OperatorAdded { operator }.publish(&e);
    }

    pub fn remove_operator(e: Env, operator: Address) {
        storage::admin(&e).require_auth();
        if !storage::is_operator(&e, &operator) {
            panic_with_error!(&e, PolicyError::NotOperator);
        }
        storage::set_operator(&e, &operator, false);
        events::OperatorRemoved { operator }.publish(&e);
    }

    pub fn is_operator(e: Env, account: Address) -> bool {
        storage::is_operator(&e, &account)
    }

    /// Admin-configured Attest source: contract, approved attesters, exact schema and the
    /// canonical positive value an accepted attestation must carry.
    pub fn set_attest_source(e: Env, contract: Address, attesters: Vec<Address>, schema_uid: BytesN<32>, positive_value: String) {
        storage::admin(&e).require_auth();
        if attesters.is_empty() || attesters.len() > attest::MAX_ATTESTERS || positive_value.is_empty() {
            panic_with_error!(&e, PolicyError::InvalidConfig);
        }
        let src = AttestSource { contract: contract.clone(), attesters, schema_uid: schema_uid.clone(), positive_value };
        storage::set_attest_source(&e, &src);
        events::AttestSourceSet { contract, schema_uid }.publish(&e);
    }

    pub fn attest_source(e: Env) -> Option<AttestSource> {
        storage::attest_source(&e)
    }

    // ------------------------------------------------------------ enrollment
    /// FIRST enrollment of a participant (TASK-015.D1): creates the participant as `Active`
    /// with its first permanently bound wallet. Requires the operator's AND the wallet's
    /// authorization in the same transaction. Refused if the participant already exists
    /// (`AlreadyEnrolled`) or its state is inconsistent (`StateMissing`).
    pub fn enroll_participant(e: Env, operator: Address, participant: BytesN<32>, wallet: Address, attest_uid: Option<BytesN<32>>) {
        require_operator(&e, &operator);
        wallet.require_auth();
        check_new_wallet(&e, &participant, &wallet);
        match storage::enrollment_state(&e, &participant) {
            storage::EnrollmentState::NotEnrolled => {}
            storage::EnrollmentState::Enrolled(_) => panic_with_error!(&e, PolicyError::AlreadyEnrolled),
        }
        let record = Participant { status: ParticipantStatus::Active, wallets: 1 };
        let new_ref = attest_uid.map(|uid| validated_ref(&e, &uid, &wallet));
        storage::set_enrolled(&e, &participant);
        storage::set_participant(&e, &participant, &record);
        storage::set_link(&e, &wallet, &participant);
        events::ParticipantEnrolled { participant: participant.clone() }.publish(&e);
        bind(&e, participant, wallet, new_ref);
    }

    /// Binds an ADDITIONAL wallet, permanently, to an EXISTING participant. Requires the
    /// operator's AND the wallet's authorization in the same transaction. Never creates a
    /// participant: a participant that was never enrolled is `ParticipantNotEnrolled`, and a
    /// participant whose record or marker is unexpectedly missing is `StateMissing`, so a
    /// lost record is never silently re-created as active.
    pub fn link_wallet(e: Env, operator: Address, participant: BytesN<32>, wallet: Address, attest_uid: Option<BytesN<32>>) {
        require_operator(&e, &operator);
        wallet.require_auth();
        check_new_wallet(&e, &participant, &wallet);
        let mut record = match storage::enrollment_state(&e, &participant) {
            storage::EnrollmentState::Enrolled(r) => r,
            storage::EnrollmentState::NotEnrolled => panic_with_error!(&e, PolicyError::ParticipantNotEnrolled),
        };
        if record.wallets >= MAX_WALLETS_PER_PARTICIPANT {
            panic_with_error!(&e, PolicyError::TooManyWallets);
        }
        record.wallets += 1;
        let new_ref = attest_uid.map(|uid| validated_ref(&e, &uid, &wallet));
        storage::set_participant(&e, &participant, &record);
        storage::set_link(&e, &wallet, &participant);
        storage::touch_participant(&e, &participant, &wallet); // also extends the enrollment marker
        bind(&e, participant, wallet, new_ref);
    }

    /// Authenticated replacement of a linked wallet's Attest UID (renewal or reissuance).
    /// Writes ONLY the wallet's UID slot: never the link, the participant record or any
    /// suspension state. The new attestation must pass every validity check and be
    /// strictly newer than the current one (no rollback to superseded UIDs).
    pub fn set_attest_uid(e: Env, operator: Address, wallet: Address, new_uid: BytesN<32>) {
        require_operator(&e, &operator);
        let (participant, _record) = storage::resolve(&e, &wallet);
        let current = storage::attest_ref(&e, &wallet);
        let a = attest::validated(&e, &new_uid, &wallet);
        if let Some(cur) = &current {
            if cur.uid == new_uid || a.timestamp <= cur.issued_at {
                panic_with_error!(&e, PolicyError::CredentialNotNewer);
            }
        }
        storage::set_attest_ref(&e, &wallet, &AttestRef { uid: new_uid.clone(), issued_at: a.timestamp });
        storage::touch_participant(&e, &participant, &wallet);
        events::CredentialRefUpdated { participant, wallet, old_uid: current.map(|c| c.uid), new_uid }.publish(&e);
    }

    // ------------------------------------------------------------ reads (no events, no writes)
    /// Fail-closed resolution used by the verifier (TASK-005): unlinked wallet ->
    /// `WalletNotLinked`; link without its participant record -> `StateMissing`.
    pub fn resolve_participant(e: Env, wallet: Address) -> BytesN<32> {
        storage::resolve(&e, &wallet).0
    }

    pub fn wallet_participant(e: Env, wallet: Address) -> Option<BytesN<32>> {
        storage::link(&e, &wallet)
    }

    pub fn participant(e: Env, participant: BytesN<32>) -> Option<Participant> {
        storage::participant(&e, &participant)
    }

    pub fn attest_ref(e: Env, wallet: Address) -> Option<AttestRef> {
        storage::attest_ref(&e, &wallet)
    }
}

// ---------------------------------------------------------------- TASK-005 (additive)
/// TZID source administration (TASK-017 slice needed by TASK-005).
#[contractimpl]
impl TzidInstawardsPolicy {
    /// Admin-configured TZID source: the shared TZID contract, the approved issuers and the
    /// required scope. Admin only; invalid configuration is `InvalidConfig`.
    pub fn set_tzid_source(e: Env, contract: Address, issuers: Vec<Address>, scope: Symbol) {
        storage::admin(&e).require_auth();
        tzid::set_source(&e, &TzidSource { contract: contract.clone(), issuers, scope: scope.clone() });
        events::TzidSourceSet { contract, scope }.publish(&e);
    }

    pub fn tzid_source(e: Env) -> Option<TzidSource> {
        tzid::source(&e)
    }
}

/// SEP-57 `IdentityVerifier` at the approved OpenZeppelin pin (7aa47cd, v0.8.0).
#[contractimpl(contracttrait)]
impl IdentityVerifier for TzidInstawardsPolicy {
    /// Returns normally when `account` is eligible; panics otherwise (see `verifier.rs`).
    /// Read-only: no writes, no TTL extension, no events, no authorization.
    fn verify_identity(e: &Env, account: &Address) {
        verifier::verify(e, account);
    }

    /// Balance recovery is out of scope (SOW p.3): no recovery target, so the reference
    /// token rejects `recover_balance`.
    fn recovery_target(_e: &Env, _old_account: &Address) -> Option<Address> {
        None
    }

    fn set_claim_topics_and_issuers(e: &Env, _claim_topics_and_issuers: Address, _operator: Address) {
        panic_with_error!(e, PolicyError::NotSupported);
    }

    /// Overrides the trait default: there is no claim-topics registry, which is the
    /// condition the interface documents as `RWAError::ClaimTopicsAndIssuersNotSet`.
    fn claim_topics_and_issuers(e: &Env) -> Address {
        panic_with_error!(e, stellar_tokens::rwa::RWAError::ClaimTopicsAndIssuersNotSet);
    }
}

// ---------------------------------------------------------------- TASK-007 (additive)
/// Token-scoped suspension and reactivation (policy spec §6; interface §14).
#[contractimpl]
impl TzidInstawardsPolicy {
    /// Suspends an enrolled participant in THIS instance's token (one instance per token,
    /// PD-S1). From then on the compliance hooks refuse every new receipt by every wallet
    /// linked to the participant, including wallets linked later (I-3). Balances are not
    /// touched, and the participant can still send. Operator only. A repeated suspension is
    /// `AlreadySuspended`. Writes only the participant record's status.
    pub fn suspend(e: Env, operator: Address, participant: BytesN<32>) {
        require_operator(&e, &operator);
        let mut record = storage::enrolled_record(&e, &participant);
        match record.status {
            ParticipantStatus::Active => {}
            ParticipantStatus::Suspended => panic_with_error!(&e, PolicyError::AlreadySuspended),
        }
        record.status = ParticipantStatus::Suspended;
        storage::set_participant(&e, &participant, &record);
        storage::touch_marker(&e, &participant);
        events::ParticipantSuspended { participant, operator }.publish(&e);
    }

    /// Lifts a suspension (PD-S3). Requires the operator role AND, at this moment, a valid
    /// credential on `wallet`, which must be linked to `participant` and is checked live
    /// exactly as by `verify_identity` (TZID, then Attest; rejection 304, 721 or 722). A
    /// credential source cannot lift a suspension: only this operator call does, and
    /// re-issuing a credential never does. A participant that is not suspended is
    /// `NotSuspended`. After reactivation each receipt still needs the receiving wallet's
    /// own credential.
    pub fn reactivate(e: Env, operator: Address, participant: BytesN<32>, wallet: Address) {
        require_operator(&e, &operator);
        let mut record = storage::enrolled_record(&e, &participant);
        match record.status {
            ParticipantStatus::Suspended => {}
            ParticipantStatus::Active => panic_with_error!(&e, PolicyError::NotSuspended),
        }
        let (owner, _) = storage::resolve(&e, &wallet);
        if owner != participant {
            panic_with_error!(&e, PolicyError::WalletNotOfParticipant);
        }
        verifier::require_credential(&e, &wallet);
        record.status = ParticipantStatus::Active;
        storage::set_participant(&e, &participant, &record);
        storage::touch_participant(&e, &participant, &wallet);
        events::ParticipantReactivated { participant, operator, wallet }.publish(&e);
    }

    /// Read-only suspension query (D-3: integrators that call `verify_identity` directly
    /// must also consult this). Never enrolled -> `ParticipantNotEnrolled`; inconsistent ->
    /// `StateMissing`. No default.
    pub fn is_suspended(e: Env, participant: BytesN<32>) -> bool {
        match storage::enrolled_record(&e, &participant).status {
            ParticipantStatus::Active => false,
            ParticipantStatus::Suspended => true,
        }
    }
}

/// OpenZeppelin `ComplianceModule` (stellar-tokens 7aa47cd, v0.8.0): pure receipt checks
/// (`compliance.rs`). Register on `Created` and `Transferred` of this token's compliance.
#[contractimpl(contracttrait)]
impl ComplianceModule for TzidInstawardsPolicy {
    /// Every kind is a receipt by `to`. Forced transfers INTO a suspended participant are
    /// refused, as in the Q0 feasibility proof (OQ-F1); the sender is never checked.
    fn on_transfer(e: &Env, _from: AccountSnapshot, to: AccountSnapshot, _amount: i128, kind: TransferKind, token: Address) {
        match kind {
            TransferKind::Standard | TransferKind::Delegated(_) | TransferKind::Forced | TransferKind::Recovery => {}
        }
        compliance::require_receipt_allowed(e, &to.address, &token);
    }

    fn on_created(e: &Env, to: AccountSnapshot, _amount: i128, token: Address) {
        compliance::require_receipt_allowed(e, &to.address, &token);
    }

    /// Burns are not receipts: only the token argument is checked.
    fn on_destroyed(e: &Env, _from: AccountSnapshot, _amount: i128, token: Address) {
        compliance::require_own_token(e, &token);
    }

    fn name(e: &Env) -> String {
        String::from_str(e, compliance::MODULE_NAME)
    }

    /// The hooks are pure checks, so no dispatcher binding is kept (OZ Security Note).
    fn get_compliance_address(e: &Env, _token: Address) -> Address {
        panic_with_error!(e, PolicyError::NotSupported);
    }

    fn set_compliance_address(e: &Env, _token: Address, _compliance: Address, _operator: Address) {
        panic_with_error!(e, PolicyError::NotSupported);
    }
}

fn check_new_wallet(e: &Env, participant: &BytesN<32>, wallet: &Address) {
    if *participant == BytesN::from_array(e, &[0u8; 32]) {
        panic_with_error!(e, PolicyError::InvalidParticipantRef);
    }
    if storage::link(e, wallet).is_some() {
        panic_with_error!(e, PolicyError::AlreadyLinked);
    }
}

fn validated_ref(e: &Env, uid: &BytesN<32>, wallet: &Address) -> AttestRef {
    let a = attest::validated(e, uid, wallet);
    AttestRef { uid: uid.clone(), issued_at: a.timestamp }
}

fn bind(e: &Env, participant: BytesN<32>, wallet: Address, new_ref: Option<AttestRef>) {
    events::WalletLinked { participant: participant.clone(), wallet: wallet.clone() }.publish(e);
    if let Some(r) = new_ref {
        storage::set_attest_ref(e, &wallet, &r);
        events::CredentialRefUpdated { participant, wallet, old_uid: None, new_uid: r.uid }.publish(e);
    }
}

/// Membership is checked BEFORE authorization (an admin without the role is refused with
/// `NotOperator`), then the operator must authorize this exact invocation. Every caller is a
/// write entrypoint, so the membership entry's TTL is maintained here.
fn require_operator(e: &Env, operator: &Address) {
    if !storage::is_operator(e, operator) {
        panic_with_error!(e, PolicyError::NotOperator);
    }
    operator.require_auth();
    storage::touch_operator(e, operator);
}

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_attest_v2;
#[cfg(test)]
mod test_verifier;
#[cfg(test)]
mod testkit;
#[cfg(test)]
mod test_acceptance;
#[cfg(test)]
mod test_suspension;
