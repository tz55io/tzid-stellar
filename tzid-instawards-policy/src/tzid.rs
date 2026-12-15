//! TZID credential source (policy spec §5 PD-C1, PD-C2; TASK-017 slice of TASK-005).
//!
//! - The source CONTRACT is external and shared by every policy instance (G-2). Each
//!   instance stores only its own configuration: the contract, the approved issuers and the
//!   required scope. Eligibility is read live on every check; nothing is cached.
//! - `TzidEligibility` mirrors the read interface of the TZID reference contract
//!   (`tzid-reference`, deployed bytes `evidence/tzid.wasm`, SHA-256 `4d1099de…779348c`).
//!   Compatibility with those bytes is asserted in `test_verifier.rs`, which registers the
//!   hash-pinned WASM.
use crate::errors::PolicyError;
use crate::storage::{TTL_EXTEND_TO, TTL_THRESHOLD};
use soroban_sdk::{contractclient, contracttype, panic_with_error, Address, Env, Symbol, Vec};

/// Bound on approved TZID issuers per instance: bounds the cross-contract reads of one check.
pub const MAX_ISSUERS: u32 = 8;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TzidSource {
    pub contract: Address,
    /// Approved issuers. Any one of them with a valid claim for the account is enough.
    pub issuers: Vec<Address>,
    /// The scope every accepted claim must carry.
    pub scope: Symbol,
}

/// Instance-storage key of this module. A `contracttype` enum variant is stored as the
/// symbol vector `["TzidSource"]`, which no variant of `storage::Key` produces.
#[contracttype]
#[derive(Clone)]
enum TzidKey {
    TzidSource,
}

#[allow(dead_code)]
#[contractclient(name = "TzidClient")]
pub trait TzidEligibility {
    fn is_eligible(env: Env, issuer: Address, wallet: Address, scope: Symbol) -> bool;
}

/// Validates and stores the source (admin authorization is checked by the caller).
/// Invalid configuration is `InvalidConfig` (707), as for the Attest source (decision D-3):
/// no issuers, more than `MAX_ISSUERS`, a duplicate issuer, or an empty scope.
pub fn set_source(e: &Env, s: &TzidSource) {
    let n = s.issuers.len();
    if n == 0 || n > MAX_ISSUERS || s.scope == Symbol::new(e, "") {
        panic_with_error!(e, PolicyError::InvalidConfig);
    }
    for i in 0..n {
        for j in (i + 1)..n {
            if s.issuers.get_unchecked(i) == s.issuers.get_unchecked(j) {
                panic_with_error!(e, PolicyError::InvalidConfig);
            }
        }
    }
    e.storage().instance().set(&TzidKey::TzidSource, s);
    e.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}

pub fn source(e: &Env) -> Option<TzidSource> {
    e.storage().instance().get(&TzidKey::TzidSource)
}
