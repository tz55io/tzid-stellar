//! Token-scoped suspension on receipts: the OpenZeppelin `ComplianceModule` hooks of the
//! policy contract (TASK-007; policy spec §3 "Receipt hook", §6, §12 decision D-1).
//!
//! The instance is registered on the UNMODIFIED compliance contract of its token, through
//! the compliance's own `add_module_to`, for `Created` and `Transferred` (D-4: both
//! registrations are required; the deployment wiring check verifies them, policy spec §8).
//!
//! Rules:
//! - the `token` argument must be this instance's token, else `WrongToken` (fail closed);
//! - the RECIPIENT `to` is resolved fail-closed (`WalletNotLinked`, `StateMissing`), and a
//!   `Suspended` participant is refused with `ParticipantSuspended`;
//! - every transfer kind is a receipt by `to` (Standard, Delegated, Forced, Recovery);
//! - the sender is never checked for suspension (receipts only, SOW p.4).
//!
//! Invariant (OpenZeppelin Security Note): the hooks are PURE checks. They read state and
//! panic; they write no storage, extend no TTL, emit no events and require no
//! authorization. Their arguments are forgeable by any direct caller, so a forged call can
//! at worst fail the caller's own invocation. Any change to this needs a new authorization
//! analysis (threat model T-08a).
use crate::errors::PolicyError;
use crate::storage::{self, ParticipantStatus};
use soroban_sdk::{panic_with_error, Address, Env};

/// `name()` of the module: part of the module identity checked after deployment (§8).
pub const MODULE_NAME: &str = "tzid-instawards-policy";

pub fn require_own_token(e: &Env, token: &Address) {
    if *token != storage::token(e) {
        panic_with_error!(e, PolicyError::WrongToken);
    }
}

/// A new receipt by `to` of this instance's token.
pub fn require_receipt_allowed(e: &Env, to: &Address, token: &Address) {
    require_own_token(e, token);
    let (_participant, record) = storage::resolve(e, to);
    match record.status {
        ParticipantStatus::Active => {}
        ParticipantStatus::Suspended => panic_with_error!(e, PolicyError::ParticipantSuspended),
    }
}
