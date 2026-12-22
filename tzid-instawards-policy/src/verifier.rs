//! Dual-source SEP-57 identity verification (TASK-005; policy spec §3, §5 PD-C4).
//!
//! `verify(account)` returns normally when the account is eligible and panics otherwise,
//! as the OpenZeppelin `IdentityVerifier::verify_identity` contract requires (pinned
//! `stellar-tokens` 7aa47cd). The reference token calls it through a plain client, so the
//! error raised here is the error of the token operation.
//!
//! Decision procedure:
//! 1. Resolve the wallet (reviewed `storage::resolve`): unlinked -> `WalletNotLinked`;
//!    a link without a fully enrolled participant -> `StateMissing`. A credential alone
//!    never makes a wallet eligible (C4).
//! 2. Participant status: exhaustive, no default. `Suspended` is accepted HERE on purpose
//!    (TASK-007, decisions D-1 and D-3 of policy spec §12): the reference token also verifies
//!    the SENDER, and suspension blocks receipts only, so it is enforced in this contract's
//!    compliance hooks (`compliance.rs`) on the recipient. A direct `verify_identity` call
//!    alone therefore does not establish complete receipt eligibility (D-3).
//! 3. Sources, fixed order with short-circuit (decision D-2): TZID, then Attest only when
//!    TZID gave no positive result. Each source yields an `Outcome`.
//! 4. No `Valid` outcome: reject with `rejection(tzid, attest)`.
//!
//! Failure classes (decision D-4):
//! - `Invalid`: the source answered and the credential is invalid, expired, revoked,
//!   unapproved, of the wrong scope or schema, for another subject, or absent.
//! - `Unavailable`: a RECOVERABLE failure of the source call (an unexpected contract error,
//!   an abort, a call to an address that is not the expected contract, or an answer that
//!   does not decode). It gives no positive result from that source and never prevents
//!   another source from satisfying the check.
//! - Unrecoverable host failures (budget or storage-limit exhaustion, footprint violations,
//!   host internal errors) are not returned by `try_` calls at all: the host aborts the
//!   whole transaction. They can never produce acceptance.
//!
//! The check is read-only: no storage writes, no TTL extension, no events, no
//! authorization.
use crate::attest::{self, AttestClient};
use crate::errors::PolicyError;
use crate::storage::{self, ParticipantStatus};
use crate::tzid::{self, TzidClient};
use soroban_sdk::{panic_with_error, xdr::ScErrorType, Address, Env, Error};
use stellar_tokens::rwa::RWAError;

/// Attest Protocol v2 contract errors that are DEFINITIVE answers about the requested
/// UID (interface of the hash-pinned v2 WASM): the attestation does not exist, or the
/// source itself already considers it expired. Every other contract error is treated as
/// unavailability.
pub const ATTEST_NOT_FOUND: u32 = 5;
pub const ATTEST_EXPIRED: u32 = 22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Valid,
    Invalid,
    Unavailable,
    NotConfigured,
}

pub fn verify(e: &Env, account: &Address) {
    let (_participant, record) = storage::resolve(e, account);
    match record.status {
        // Exhaustive on purpose: a new status must not compile until this path decides.
        ParticipantStatus::Active => {}
        // D-1, D-3: enforced on receipts by the compliance hooks, never here (step 2).
        ParticipantStatus::Suspended => {}
    }
    require_credential(e, account);
}

/// Steps 3 and 4 for an already resolved, linked `account`: returns when some source gives a
/// positive result, panics with `rejection(tzid, attest)` otherwise. Also the credential
/// check of `reactivate` (PD-S3). Read-only.
pub fn require_credential(e: &Env, account: &Address) {
    let t = tzid_outcome(e, account);
    if t == Outcome::Valid {
        return;
    }
    let a = attest_outcome(e, account);
    if a == Outcome::Valid {
        return;
    }
    panic_with_error!(e, rejection(t, a));
}

/// The rejection for two non-`Valid` outcomes:
/// - nothing configured -> `NoSourceConfigured` (fail closed);
/// - any configured source unavailable -> `SourceUnavailable`: the result is inconclusive
///   and a retry may succeed;
/// - otherwise every configured source answered definitively ->
///   `RWAError::IdentityVerificationFailed`, the error the OpenZeppelin interface
///   documents for an identity that cannot be verified.
pub fn rejection(tzid: Outcome, attest: Outcome) -> Error {
    match (tzid, attest) {
        (Outcome::NotConfigured, Outcome::NotConfigured) => PolicyError::NoSourceConfigured.into(),
        (Outcome::Unavailable, _) | (_, Outcome::Unavailable) => PolicyError::SourceUnavailable.into(),
        _ => RWAError::IdentityVerificationFailed.into(),
    }
}

/// TZID: `is_eligible(issuer, account, scope)` for each approved issuer, read live.
/// `true` from any issuer is `Valid`. Otherwise any failed issuer call makes the outcome
/// `Unavailable` (that issuer might have answered `true`); all `false` is `Invalid`.
pub fn tzid_outcome(e: &Env, account: &Address) -> Outcome {
    let Some(src) = tzid::source(e) else {
        return Outcome::NotConfigured;
    };
    let client = TzidClient::new(e, &src.contract);
    let mut unavailable = false;
    for issuer in src.issuers.iter() {
        match client.try_is_eligible(&issuer, account, &src.scope) {
            Ok(Ok(true)) => return Outcome::Valid,
            Ok(Ok(false)) => {}
            Ok(Err(_)) | Err(_) => unavailable = true,
        }
    }
    if unavailable {
        Outcome::Unavailable
    } else {
        Outcome::Invalid
    }
}

/// Attest: the wallet's CURRENT UID slot only (superseded UIDs are never consulted), read
/// live through `try_get_attestation`, then the reviewed acceptance rules `attest::check`
/// (UID equality, subject == account, approved attester, exact schema, canonical positive
/// value, not revoked, finite expiration strictly in the future). The panicking
/// enrollment helper `attest::validated` is deliberately NOT used here.
pub fn attest_outcome(e: &Env, account: &Address) -> Outcome {
    let Some(src) = storage::attest_source(e) else {
        return Outcome::NotConfigured;
    };
    let Some(r) = storage::attest_ref(e, account) else {
        return Outcome::Invalid; // no Attest credential recorded for this wallet
    };
    match AttestClient::new(e, &src.contract).try_get_attestation(&r.uid) {
        Ok(Ok(a)) => match attest::check(e, &src, &r.uid, account, &a) {
            None => Outcome::Valid,
            Some(_) => Outcome::Invalid,
        },
        Ok(Err(_)) => Outcome::Unavailable,
        Err(Ok(err)) if is_definitive_attest_error(&err) => Outcome::Invalid,
        Err(_) => Outcome::Unavailable,
    }
}

fn is_definitive_attest_error(err: &Error) -> bool {
    err.is_type(ScErrorType::Contract) && matches!(err.get_code(), ATTEST_NOT_FOUND | ATTEST_EXPIRED)
}
