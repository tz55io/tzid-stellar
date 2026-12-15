//! Attest Protocol v2 read and credential validation (policy spec §5 PD-C3).
//!
//! `Attestation` mirrors `state::Attestation` of daccred/attestprotocol at
//! c0c4529b58550528ef8972d17b1b3f1ab244e595 field for field (contracttype structs are
//! encoded as maps keyed by field name). Compatibility with the deployed bytes is
//! asserted in `test_attest_v2.rs` against the hash-pinned live WASM.
use crate::errors::PolicyError;
use crate::storage;
use soroban_sdk::{contractclient, contracttype, panic_with_error, Address, BytesN, Env, String, Vec};

pub const MAX_ATTESTERS: u32 = 8;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
    pub uid: BytesN<32>,
    pub schema_uid: BytesN<32>,
    pub subject: Address,
    pub attester: Address,
    pub value: String,
    pub nonce: u64,
    pub timestamp: u64,
    pub expiration_time: Option<u64>,
    pub revoked: bool,
    pub revocation_time: Option<u64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestSource {
    pub contract: Address,
    pub attesters: Vec<Address>,
    pub schema_uid: BytesN<32>,
    /// Canonical positive value: an accepted attestation's `value` must equal it
    /// (the schema is dedicated to Instawards eligibility; any other value is not eligible).
    pub positive_value: String,
}

#[allow(dead_code)]
#[contractclient(name = "AttestClient")]
pub trait AttestProtocol {
    fn get_attestation(env: Env, attestation_uid: BytesN<32>) -> Attestation;
}

/// Reads `uid` at the configured Attest source and applies every acceptance rule:
/// returned UID equality, subject == wallet, approved attester, exact schema, canonical
/// positive value, not revoked, explicit finite expiration strictly in the future
/// (stricter than the source, which still returns the attestation at equality).
/// Failure semantics:
/// - recoverable source failures (the source returns a contract error, the invocation
///   error is recoverable, or the returned value does not decode as an `Attestation`)
///   give `CredentialUnavailable`;
/// - unrecoverable host failures (an archived entry that is not restored, footprint or
///   resource limits) abort the whole transaction with no guaranteed policy code;
/// - every acceptance rule failure gives its own `Credential*` code.
///
/// This helper PANICS on any rejection. That is correct for enrollment and UID
/// replacement, which name one specific UID. It must NOT be reused as the eligibility
/// decision of the future dual-source verifier (TASK-005): there, a recoverable Attest
/// failure must give "no positive result from Attest" so that an independently valid TZID
/// credential can still satisfy the approved OR policy (policy spec PD-C4).
pub fn validated(e: &Env, uid: &BytesN<32>, wallet: &Address) -> Attestation {
    let src = storage::attest_source(e).unwrap_or_else(|| panic_with_error!(e, PolicyError::AttestNotConfigured));
    let a = match AttestClient::new(e, &src.contract).try_get_attestation(uid) {
        Ok(Ok(a)) => a,
        _ => panic_with_error!(e, PolicyError::CredentialUnavailable),
    };
    let err = check(e, &src, uid, wallet, &a);
    if let Some(code) = err {
        panic_with_error!(e, code);
    }
    a
}

pub fn check(e: &Env, src: &AttestSource, uid: &BytesN<32>, wallet: &Address, a: &Attestation) -> Option<PolicyError> {
    if a.uid != *uid {
        return Some(PolicyError::CredentialUidMismatch);
    }
    if a.subject != *wallet {
        return Some(PolicyError::CredentialSubjectMismatch);
    }
    if !src.attesters.contains(&a.attester) {
        return Some(PolicyError::CredentialAttesterNotApproved);
    }
    if a.schema_uid != src.schema_uid {
        return Some(PolicyError::CredentialSchemaMismatch);
    }
    if a.value != src.positive_value {
        return Some(PolicyError::CredentialValueNotPositive);
    }
    if a.revoked {
        return Some(PolicyError::CredentialRevoked);
    }
    match a.expiration_time {
        None => Some(PolicyError::CredentialNoExpiration),
        Some(exp) if exp <= e.ledger().timestamp() => Some(PolicyError::CredentialExpired),
        Some(_) => None,
    }
}
