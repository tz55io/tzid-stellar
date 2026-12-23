//! Storage layout and fail-closed state handling (policy spec §7, participant interface §7).
//!
//! - Persistent storage (never temporary) for operator membership, wallet links,
//!   participant records, enrollment markers and UID slots; instance storage for the
//!   admin, the token and the Attest source.
//! - TTL maintenance: every write entrypoint extends the instance and every persistent
//!   entry it reads or writes for the participant concerned: the caller's operator
//!   membership, the enrollment marker, the participant record, the wallet's link and,
//!   when written, the wallet's UID slot. Links and UID slots of OTHER wallets of the same
//!   participant are not touched. `extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO)` only acts
//!   when the remaining TTL is at or below the threshold. Reads never extend TTL.
//! - No `unwrap_or` defaults for participant state: a link without its participant
//!   record is `StateMissing`; an archived entry cannot be read as absent (the host
//!   requires restoration), so it can never turn into a default. Operator membership is
//!   the only defaulted read, and its default is "not an operator" (deny).
//! - `StateMissing` is raised only for logical inconsistencies that the contract detects
//!   (marker without record, record without marker, a marker that is not `true`, a link
//!   to a participant that is not enrolled). An entry that does not decode as its type is
//!   rejected by the SDK's typed conversion before the contract's own checks: the
//!   transaction fails closed, but no specific policy error code is guaranteed.
use crate::attest::AttestSource;
use crate::errors::PolicyError;
use soroban_sdk::{contracttype, panic_with_error, Address, BytesN, Env};

/// Grant-specific bound on wallets per participant (spec OQ-T1). It bounds the TTL
/// maintenance work per participant.
pub const MAX_WALLETS_PER_PARTICIPANT: u32 = 16;

const DAY_IN_LEDGERS: u32 = 17_280;
pub const TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const TTL_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParticipantStatus {
    /// Written at first enrollment and by `reactivate`.
    Active,
    /// TASK-007: written only by `suspend`. New receipts by every wallet linked to the
    /// participant, including wallets linked later, are refused by the compliance hooks of
    /// this instance (this token only). Sending stays possible. Suspension is a value of this
    /// field, never the absence of an entry; any stored value that does not decode fails
    /// closed.
    Suspended,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Participant {
    pub status: ParticipantStatus,
    pub wallets: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestRef {
    pub uid: BytesN<32>,
    /// `timestamp` of the referenced attestation at the source (used to refuse rollback).
    pub issued_at: u64,
}

#[contracttype]
#[derive(Clone)]
pub enum Key {
    Admin,
    Token,
    AttestSource,
    Operator(Address),
    Link(Address),
    Participant(BytesN<32>),
    /// Permanent first-enrollment marker, separate from the record. Never removed.
    Enrolled(BytesN<32>),
    AttestUid(Address),
}

fn extend_instance(e: &Env) {
    e.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}

fn put<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(e: &Env, key: &Key, v: &V) {
    e.storage().persistent().set(key, v);
    e.storage().persistent().extend_ttl(key, TTL_THRESHOLD, TTL_EXTEND_TO);
    extend_instance(e);
}

pub fn init(e: &Env, admin: &Address, token: &Address) {
    e.storage().instance().set(&Key::Admin, admin);
    e.storage().instance().set(&Key::Token, token);
    extend_instance(e);
}

pub fn admin(e: &Env) -> Address {
    e.storage().instance().get(&Key::Admin).unwrap_or_else(|| panic_with_error!(e, PolicyError::StateMissing))
}

pub fn token(e: &Env) -> Address {
    e.storage().instance().get(&Key::Token).unwrap_or_else(|| panic_with_error!(e, PolicyError::StateMissing))
}

pub fn is_operator(e: &Env, a: &Address) -> bool {
    e.storage().persistent().get(&Key::Operator(a.clone())).unwrap_or(false)
}

/// Extends the TTL of an operator's membership entry. Called on every privileged write,
/// after the membership check, so an active operator's role does not lapse silently.
pub fn touch_operator(e: &Env, a: &Address) {
    e.storage().persistent().extend_ttl(&Key::Operator(a.clone()), TTL_THRESHOLD, TTL_EXTEND_TO);
}

pub fn set_operator(e: &Env, a: &Address, on: bool) {
    let key = Key::Operator(a.clone());
    if on {
        put(e, &key, &true);
    } else {
        e.storage().persistent().remove(&key);
        extend_instance(e);
    }
}

pub fn set_attest_source(e: &Env, s: &AttestSource) {
    e.storage().instance().set(&Key::AttestSource, s);
    extend_instance(e);
}

pub fn attest_source(e: &Env) -> Option<AttestSource> {
    e.storage().instance().get(&Key::AttestSource)
}

pub fn link(e: &Env, wallet: &Address) -> Option<BytesN<32>> {
    e.storage().persistent().get(&Key::Link(wallet.clone()))
}

pub fn set_link(e: &Env, wallet: &Address, p: &BytesN<32>) {
    put(e, &Key::Link(wallet.clone()), p);
}

pub fn participant(e: &Env, p: &BytesN<32>) -> Option<Participant> {
    e.storage().persistent().get(&Key::Participant(p.clone()))
}

pub fn set_participant(e: &Env, p: &BytesN<32>, r: &Participant) {
    put(e, &Key::Participant(p.clone()), r);
}

/// Participant state as seen by enrollment (policy spec §7, TASK-015.D1):
/// - `NotEnrolled`: neither marker nor record -> only `enroll_participant` may create it;
/// - `Enrolled(record)`: marker and record present;
/// - marker WITHOUT record (or record without marker) -> `StateMissing`: never re-created.
pub enum EnrollmentState {
    NotEnrolled,
    Enrolled(Participant),
}

pub fn enrollment_state(e: &Env, p: &BytesN<32>) -> EnrollmentState {
    let marker: Option<bool> = e.storage().persistent().get(&Key::Enrolled(p.clone()));
    match (marker, participant(e, p)) {
        (None, None) => EnrollmentState::NotEnrolled,
        (Some(true), Some(r)) => EnrollmentState::Enrolled(r),
        _ => panic_with_error!(e, PolicyError::StateMissing),
    }
}

pub fn set_enrolled(e: &Env, p: &BytesN<32>) {
    put(e, &Key::Enrolled(p.clone()), &true);
}

pub fn attest_ref(e: &Env, wallet: &Address) -> Option<AttestRef> {
    e.storage().persistent().get(&Key::AttestUid(wallet.clone()))
}

pub fn set_attest_ref(e: &Env, wallet: &Address, r: &AttestRef) {
    put(e, &Key::AttestUid(wallet.clone()), r);
}

/// Extends the TTL of a participant's record, its enrollment marker and the given wallet's
/// link (independent entries) on a write that does not rewrite them.
pub fn touch_participant(e: &Env, p: &BytesN<32>, wallet: &Address) {
    e.storage().persistent().extend_ttl(&Key::Participant(p.clone()), TTL_THRESHOLD, TTL_EXTEND_TO);
    e.storage().persistent().extend_ttl(&Key::Enrolled(p.clone()), TTL_THRESHOLD, TTL_EXTEND_TO);
    e.storage().persistent().extend_ttl(&Key::Link(wallet.clone()), TTL_THRESHOLD, TTL_EXTEND_TO);
}

/// Extends the TTL of a participant's enrollment marker on a write that does not rewrite it
/// (`suspend`, which names no wallet).
pub fn touch_marker(e: &Env, p: &BytesN<32>) {
    e.storage().persistent().extend_ttl(&Key::Enrolled(p.clone()), TTL_THRESHOLD, TTL_EXTEND_TO);
}

/// The record of an enrolled participant, for the suspension entrypoints: never enrolled ->
/// `ParticipantNotEnrolled`; inconsistent -> `StateMissing` (via `enrollment_state`).
pub fn enrolled_record(e: &Env, p: &BytesN<32>) -> Participant {
    match enrollment_state(e, p) {
        EnrollmentState::Enrolled(r) => r,
        EnrollmentState::NotEnrolled => panic_with_error!(e, PolicyError::ParticipantNotEnrolled),
    }
}

/// Fail-closed resolution: unlinked -> WalletNotLinked; a link whose participant is not
/// fully enrolled (missing record or marker) -> StateMissing.
pub fn resolve(e: &Env, wallet: &Address) -> (BytesN<32>, Participant) {
    let p = link(e, wallet).unwrap_or_else(|| panic_with_error!(e, PolicyError::WalletNotLinked));
    match enrollment_state(e, &p) {
        EnrollmentState::Enrolled(r) => (p, r),
        EnrollmentState::NotEnrolled => panic_with_error!(e, PolicyError::StateMissing),
    }
}
