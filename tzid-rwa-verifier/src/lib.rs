//! TZID adapter for the OpenZeppelin SEP-57 (RWA) token.
//!
//! Implements OpenZeppelin's `IdentityVerifier` trait so an unmodified
//! OpenZeppelin RWA token can use TZID as its credential source. Eligibility is
//! read live from the TZID contract on every check: the token stores nothing
//! about the credential, so expiry and issuer revocation take effect without
//! any action on the token.
//!
//! The trusted issuers and the required scope belong to this adapter (set by
//! its admin), never to the account being checked. Any one trusted issuer with
//! a valid claim is enough, mirroring OpenZeppelin's own "any trusted issuer"
//! rule for claim topics.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error, Address,
    Env, Symbol, Vec,
};
use stellar_tokens::rwa::{identity_verifier::IdentityVerifier, RWAError};

mod tzid {
    soroban_sdk::contractimport!(
        file = "../evidence/tzid.wasm",
        sha256 = "4d1099dece2cc25af019f58700527af722e2f456d7dcb76dffafc2ea6779348c"
    );
}

#[contracttype]
#[derive(Clone)]
pub struct Config {
    pub admin: Address,
    pub tzid: Address,
    pub trusted_issuers: Vec<Address>,
    pub scope: Symbol,
}

#[contracttype]
enum Key {
    Config,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AdapterError {
    /// This adapter does not use OpenZeppelin's claim-topics registry.
    NotSupported = 1,
}

/// Published when a check passes, naming the issuer whose TZID claim was used.
#[contractevent(topics = ["tzid_verified"])]
pub struct TzidVerified {
    #[topic]
    pub account: Address,
    pub issuer: Address,
    pub scope: Symbol,
}

#[contract]
pub struct TzidRwaVerifier;

#[contractimpl]
impl TzidRwaVerifier {
    pub fn __constructor(e: &Env, config: Config) {
        e.storage().instance().set(&Key::Config, &config);
    }

    pub fn config(e: &Env) -> Config {
        e.storage().instance().get(&Key::Config).unwrap()
    }

    pub fn set_trusted_issuers(e: &Env, trusted_issuers: Vec<Address>) {
        let mut cfg = Self::config(e);
        cfg.admin.require_auth();
        cfg.trusted_issuers = trusted_issuers;
        e.storage().instance().set(&Key::Config, &cfg);
    }
}

#[contractimpl(contracttrait)]
impl IdentityVerifier for TzidRwaVerifier {
    fn verify_identity(e: &Env, account: &Address) {
        let cfg = Self::config(e);
        let tzid = tzid::Client::new(e, &cfg.tzid);
        for issuer in cfg.trusted_issuers.iter() {
            if tzid.is_eligible(&issuer, account, &cfg.scope) {
                TzidVerified { account: account.clone(), issuer, scope: cfg.scope.clone() }.publish(e);
                return;
            }
        }
        panic_with_error!(e, RWAError::IdentityVerificationFailed);
    }

    fn recovery_target(_e: &Env, _old_account: &Address) -> Option<Address> {
        None
    }

    fn set_claim_topics_and_issuers(e: &Env, _claim_topics_and_issuers: Address, _operator: Address) {
        panic_with_error!(e, AdapterError::NotSupported);
    }

    fn claim_topics_and_issuers(e: &Env) -> Address {
        panic_with_error!(e, AdapterError::NotSupported);
    }
}
