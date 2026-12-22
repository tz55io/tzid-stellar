//! TASK-007 tests: token-scoped suspension and reactivation, and the `ComplianceModule`
//! hooks, through the UNMODIFIED OpenZeppelin reference token and compliance.
//!
//! Reuses the accepted TASK-023 harness (`testkit.rs`) unchanged: real TZID reference, real
//! Attest Protocol v2 with the genuine fixture attestation, real token and compliance, and
//! the policy as `native` or as the BUILT release WASM (`wasm`, ignored until built). The
//! only addition is the hook registration below, made by the compliance manager through the
//! compliance's own `add_module_to` (third-party setup, like the wiring in `Harness::token`).
//!
//! Integration plan (TASK-023 / TASK-008, after acceptance): the scenarios named like the
//! `test_acceptance::pending_q0` placeholders replace those placeholders one for one,
//! `Harness::token` registers the hooks, and the local helpers below merge into
//! `test_acceptance.rs` / `testkit.rs`.
//!
//! Every refusal asserts the exact error, no events, and unchanged balances and total
//! supply; every suspension-state change asserts unchanged balances.
extern crate std;

use crate::compliance::MODULE_NAME;
use crate::storage::{Key, TTL_EXTEND_TO, TTL_THRESHOLD};
use crate::test::{unauthorized_address, MockAttest, MockAttestClient};
use crate::test_verifier::compliance_wasm;
use crate::testkit::*;
use crate::{Attestation, Participant, ParticipantStatus, PolicyError};
use soroban_sdk::{
    testutils::{storage::Instance as _, storage::Persistent as _, Address as _, Events as _, Ledger as _},
    vec,
    xdr::ScErrorType,
    Address, BytesN, Error, IntoVal, Map, Symbol, Val, Vec,
};
use stellar_tokens::rwa::compliance::modules::ComplianceModuleClient;
use stellar_tokens::rwa::compliance::{AccountSnapshot, TransferKind};
use stellar_tokens::rwa::identity_verifier::IdentityVerifierClient;
use stellar_tokens::rwa::RWAError;

const SUSPENDED: PolicyError = PolicyError::ParticipantSuspended;

fn perr(x: PolicyError) -> Error {
    x.into()
}

fn not_verified() -> Error {
    RWAError::IdentityVerificationFailed.into()
}

// ------------------------------------------------------------------ wiring (D-4, policy spec §8)
/// The compliance manager registers the instance on `Created` and `Transferred`.
fn register_hooks(t: &Token) {
    let cc = compliance_wasm::Client::new(&t.h.e, &t.compliance);
    t.h.e.mock_all_auths(); // third-party setup: compliance administration
    cc.add_module_to(&compliance_wasm::ComplianceHook::Transferred, &t.policy, &t.manager);
    cc.add_module_to(&compliance_wasm::ComplianceHook::Created, &t.policy, &t.manager);
    t.h.e.set_auths(&[]);
}

fn unregister_hook(t: &Token, hook: compliance_wasm::ComplianceHook) {
    t.h.e.mock_all_auths(); // third-party action under test: the compliance manager's power
    compliance_wasm::Client::new(&t.h.e, &t.compliance).remove_module_from(&hook, &t.policy, &t.manager);
    t.h.e.set_auths(&[]);
}

/// The offline part of the deployment wiring check (policy spec §8 items 1 to 4), the input
/// for the TASK-019 deployment script. Returns every failed item; empty means wired.
fn wiring_problems(t: &Token) -> std::vec::Vec<&'static str> {
    let e = &t.h.e;
    let cc = compliance_wasm::Client::new(e, &t.compliance);
    let mut problems = std::vec::Vec::new();
    let mut check = |ok: bool, item: &'static str| {
        if !ok {
            problems.push(item);
        }
    };
    check(t.tc().compliance() == t.compliance, "token compliance");
    check(t.tc().identity_verifier() == t.policy, "token identity verifier");
    check(t.pc().token() == t.token, "instance token");
    for (hook, item) in [(compliance_wasm::ComplianceHook::Created, "Created hook"), (compliance_wasm::ComplianceHook::Transferred, "Transferred hook")] {
        check(cc.is_module_registered(&hook, &t.policy) && cc.get_modules_for_hook(&hook).contains(&t.policy), item);
    }
    check(ComplianceModuleClient::new(e, &t.policy).name() == soroban_sdk::String::from_str(e, MODULE_NAME), "module name");
    check(t.op != t.manager && t.op != t.admin && !t.pc().is_operator(&t.manager), "role separation");
    problems
}

/// A token whose instance is registered on both hooks and passes the wiring check.
fn wired<'a>(h: &'a Harness, name: &str) -> Token<'a> {
    let t = h.token(name);
    register_hooks(&t);
    assert_eq!(wiring_problems(&t), std::vec::Vec::<&str>::new());
    t
}

// ------------------------------------------------------------------ operator calls (exact authorization)
fn suspend_by(t: &Token, operator: &Address, signers: &[&Address], p: &BytesN<32>) -> Result<(), Error> {
    let args = (operator.clone(), p.clone()).into_val(&t.h.e);
    t.h.signed(signers, &t.policy, "suspend", args, || outcome(t.pc().try_suspend(operator, p)))
}

fn suspend(t: &Token, p: &BytesN<32>) -> Result<(), Error> {
    suspend_by(t, &t.op, &[&t.op], p)
}

fn reactivate_by(t: &Token, operator: &Address, signers: &[&Address], p: &BytesN<32>, wallet: &Address) -> Result<(), Error> {
    let args = (operator.clone(), p.clone(), wallet.clone()).into_val(&t.h.e);
    t.h.signed(signers, &t.policy, "reactivate", args, || outcome(t.pc().try_reactivate(operator, p, wallet)))
}

fn reactivate(t: &Token, p: &BytesN<32>, wallet: &Address) -> Result<(), Error> {
    reactivate_by(t, &t.op, &[&t.op], p, wallet)
}

/// `forced_transfer` by the token manager (exact authorization). Same as the TASK-008
/// `Token::forced_transfer` helper; merges into it on integration.
fn forced_transfer(t: &Token, from: &Address, to: &Address, amount: i128) -> Result<(), Error> {
    let args = (from.clone(), to.clone(), amount, t.manager.clone()).into_val(&t.h.e);
    t.h.signed(&[&t.manager], &t.token, "forced_transfer", args, || outcome(t.tc().try_forced_transfer(from, to, &amount, &t.manager)))
}

/// A genuine host authorization failure naming `who` (never a policy code).
fn unauthorized(h: &Harness, r: Result<(), Error>, who: &Address, what: &str) {
    let err = r.expect_err(what);
    assert!(!err.is_type(ScErrorType::Contract), "{what}: an authorization failure, not a contract error ({err:?})");
    assert_eq!(unauthorized_address(&h.e), Some(who.clone()), "{what}: the host names the missing signer");
}

// ------------------------------------------------------------------ token helpers (as in test_acceptance.rs)
fn refused(t: &Token, watched: &[&Address], expected: Error, what: &str, call: impl FnOnce() -> Result<(), Error>) {
    let before = t.state(watched);
    assert_eq!(call(), Err(expected), "{what}");
    assert!(t.h.e.events().all().events().is_empty(), "{what}: a refused call publishes no event");
    assert_eq!(t.state(watched), before, "{what}: balances and total supply unchanged");
}

fn accepted_receipt(t: &Token, sender: &Address, x: &Address) {
    let (before, supply) = t.state(&[sender, x]);
    t.mint(x, 1).unwrap();
    t.transfer(sender, x, 1).unwrap();
    assert_eq!(t.state(&[sender, x]), (std::vec![before[0] - 1, before[1] + 2], supply + 1));
}

fn funded_sender(t: &Token, n: u8, amount: i128) -> Address {
    let s = Address::generate(&t.h.e);
    t.h.issue_tzid(&s, TZID_EXPIRY);
    t.enroll(&pid(&t.h.e, n), &s, None).unwrap();
    t.mint(&s, amount).unwrap();
    s
}

/// W1 with a TZID credential and W2 = the Attest fixture subject, bound to one participant.
fn participant_with_both_wallets(t: &Token, n: u8) -> (BytesN<32>, Address, Address) {
    let (h, p, w1) = (t.h, pid(&t.h.e, n), Address::generate(&t.h.e));
    h.issue_tzid(&w1, TZID_EXPIRY);
    t.enroll(&p, &w1, None).unwrap();
    t.link(&p, &h.subject, Some(h.uid.clone())).unwrap();
    (p, w1, h.subject.clone())
}

fn record(t: &Token, p: &BytesN<32>) -> Participant {
    t.pc().participant(p).unwrap()
}

/// Every receipt path of the reference token is refused for `x` with `expected`: mint,
/// batch_mint (an earlier eligible item rolled back), transfer, batch_transfer (an earlier
/// eligible item rolled back) and transfer_from (no allowance consumed).
fn every_receipt_refused(t: &Token, sender: &Address, other: &Address, spender: &Address, x: &Address, expected: Error) {
    let w = [sender, other, x];
    refused(t, &w, expected, "mint", || t.mint(x, 10));
    refused(t, &w, expected, "batch_mint", || t.batch_mint(&[other, x], &[5, 5]));
    refused(t, &w, expected, "transfer", || t.transfer(sender, x, 10));
    refused(t, &w, expected, "batch_transfer", || t.batch_transfer(sender, &[other, x], &[1, 1]));
    let allowance = t.tc().allowance(sender, spender);
    refused(t, &w, expected, "transfer_from", || t.transfer_from(spender, sender, x, 1));
    assert_eq!(t.tc().allowance(sender, spender), allowance, "no allowance consumed");
}

/// Event `(policy, [name, participant], {fields})` as the interface pins it (sparse map).
fn event(t: &Token, name: &str, p: &BytesN<32>, fields: &[(&str, Val)]) -> (Address, Vec<Val>, Val) {
    let e = &t.h.e;
    let mut m: Map<Symbol, Val> = Map::new(e);
    for (k, v) in fields {
        m.set(Symbol::new(e, k), *v);
    }
    (t.policy.clone(), vec![e, Symbol::new(e, name).into_val(e), p.clone().into_val(e)], m.into_val(e))
}

macro_rules! variants {
    ($($name:ident),* $(,)?) => {$(
        mod $name {
            #[test]
            fn native() {
                super::$name(crate::testkit::Policy::Native)
            }
            #[test]
            #[ignore = "REAL: requires the built policy WASM (stellar contract build --locked)"]
            fn wasm() {
                super::$name(crate::testkit::Policy::Built)
            }
        }
    )*};
}

variants!(
    a2_one_suspension_blocks_new_receipts_on_every_linked_wallet_including_one_linked_afterwards,
    a3_suspension_in_token_a_does_not_affect_token_b,
    a4_reactivation_requires_the_operator_and_a_valid_credential_and_emits_an_event,
    suspended_participant_can_still_send,
    credential_error_precedes_suspension_error,
    reissued_credential_does_not_lift_a_suspension,
    missing_compliance_hook_registration_is_detected,
    direct_hook_calls_with_forged_arguments_change_nothing,
    forced_transfer_into_a_suspended_participant,
    suspension_entrypoints_are_operator_only,
    suspension_state_errors_fail_closed,
    suspend_and_reactivate_extend_exactly_the_entries_they_touch,
    suspension_survives_archival,
    uid_replacement_never_lifts_a_suspension,
);

// ------------------------------------------------------------------ A2 (AT-30, AT-33)
/// One operator call blocks new receipts on every linked wallet, including one linked
/// afterwards, on every receipt path; one event; balances intact.
fn a2_one_suspension_blocks_new_receipts_on_every_linked_wallet_including_one_linked_afterwards(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, w2) = participant_with_both_wallets(&t, 1);
    let (s, other, spender) = (funded_sender(&t, 2, 100), funded_sender(&t, 3, 0), Address::generate(&h.e));
    t.approve(&s, &spender, 50).unwrap();
    t.mint(&w1, 10).unwrap();
    t.mint(&w2, 10).unwrap();
    accepted_receipt(&t, &s, &w1); // control: active participant receives on both wallets
    accepted_receipt(&t, &s, &w2);
    let watched = [&s, &other, &w1, &w2];
    let before = t.state(&watched);

    suspend(&t, &p).unwrap();
    assert_eq!(h.e.events().all(), vec![&h.e, event(&t, "participant_suspended", &p, &[("operator", t.op.to_val())])]);
    assert_eq!(t.state(&watched), before, "the suspension itself moves nothing");
    assert_eq!(record(&t, &p), Participant { status: ParticipantStatus::Suspended, wallets: 2 });
    assert!(t.pc().is_suspended(&p));

    for x in [&w1, &w2] {
        every_receipt_refused(&t, &s, &other, &spender, x, perr(SUSPENDED));
    }
    // A wallet linked afterwards inherits the suspension (I-3), with its own valid credential.
    let w3 = Address::generate(&h.e);
    h.issue_tzid(&w3, TZID_EXPIRY);
    t.link(&p, &w3, None).unwrap();
    assert_eq!(record(&t, &p), Participant { status: ParticipantStatus::Suspended, wallets: 3 });
    every_receipt_refused(&t, &s, &other, &spender, &w3, perr(SUSPENDED));
    assert_eq!(t.state(&watched), before, "existing balances intact");
    // Another participant is unaffected.
    accepted_receipt(&t, &s, &other);
}

// ------------------------------------------------------------------ A3 (AT-29, offline)
/// Suspended in token A; token B (same shared sources, its own instance) still accepts the
/// participant, and the operators' authority does not cross instances.
fn a3_suspension_in_token_a_does_not_affect_token_b(k: Policy) {
    let h = Harness::new(k);
    let (a, b) = (wired(&h, "Instawards A"), wired(&h, "Instawards B"));
    let (p, w1, w2) = participant_with_both_wallets(&a, 1);
    b.enroll(&p, &w1, None).unwrap();
    b.link(&p, &w2, Some(h.uid.clone())).unwrap();
    let (sa, sb) = (funded_sender(&a, 2, 100), funded_sender(&b, 2, 100));

    // B's operator, fully signed, has no role in A's instance (and vice versa).
    assert_eq!(suspend_by(&a, &b.op, &[&b.op], &p), Err(perr(PolicyError::NotOperator)));
    assert!(!a.pc().is_suspended(&p));
    suspend(&a, &p).unwrap();
    assert_eq!(reactivate_by(&b, &a.op, &[&a.op], &p, &w1), Err(perr(PolicyError::NotOperator)));
    assert!(a.pc().is_suspended(&p) && !b.pc().is_suspended(&p));
    for x in [&w1, &w2] {
        refused(&a, &[&sa, x], perr(SUSPENDED), "A mint", || a.mint(x, 1));
        refused(&a, &[&sa, x], perr(SUSPENDED), "A transfer", || a.transfer(&sa, x, 1));
        accepted_receipt(&b, &sb, x);
    }
    assert_eq!(b.state(&[&w1, &w2]), (std::vec![2, 2], 102));
    assert_eq!(b.pc().tzid_source().unwrap().contract, a.pc().tzid_source().unwrap().contract, "same TZID source");
    assert_eq!(b.pc().attest_source().unwrap().contract, a.pc().attest_source().unwrap().contract, "same Attest source");
}

// ------------------------------------------------------------------ A4 (AT-07)
/// Reactivation requires the operator role and a valid credential on a wallet linked to the
/// participant; it emits an event; receipts resume, each still needing its own credential.
fn a4_reactivation_requires_the_operator_and_a_valid_credential_and_emits_an_event(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, w2) = participant_with_both_wallets(&t, 1);
    let s = funded_sender(&t, 2, 100);
    let foreign = funded_sender(&t, 3, 0); // linked to another participant, valid credential
    let unlinked = Address::generate(&h.e);
    h.issue_tzid(&unlinked, TZID_EXPIRY);
    suspend(&t, &p).unwrap();
    let before = t.state(&[&s, &w1, &w2]);
    // While W1's credential is revoked, its receipts fail with 304 first (D-2).
    let still_suspended = |what: &str, expected: Error| {
        assert!(t.pc().is_suspended(&p), "{what}");
        refused(&t, &[&s, &w1], expected, what, || t.mint(&w1, 1));
    };

    // Authorization: no signer, the wallet alone, and parties without the operator role.
    unauthorized(&h, reactivate_by(&t, &t.op, &[], &p, &w1), &t.op, "no signer");
    unauthorized(&h, reactivate_by(&t, &t.op, &[&w1], &p, &w1), &t.op, "wallet alone");
    for x in [&t.admin, &t.manager, &h.issuer] {
        assert_eq!(reactivate_by(&t, x, &[x], &p, &w1), Err(perr(PolicyError::NotOperator)), "no operator role, fully signed");
    }
    // The Attest attester is a G-account that exact trees cannot represent; membership is
    // checked before any authorization, so no signature is needed to show the refusal.
    assert_eq!(reactivate_by(&t, &h.attester, &[], &p, &w1), Err(perr(PolicyError::NotOperator)), "attester");
    still_suspended("after unauthorized reactivations", perr(SUSPENDED));

    // The named wallet must be linked to this participant and hold a valid credential now.
    assert_eq!(reactivate(&t, &p, &unlinked), Err(perr(PolicyError::WalletNotLinked)));
    assert_eq!(reactivate(&t, &p, &foreign), Err(perr(PolicyError::WalletNotOfParticipant)));
    h.revoke_tzid(&w1);
    h.revoke_attestation();
    assert_eq!(reactivate(&t, &p, &w1), Err(not_verified()), "TZID revoked");
    assert_eq!(reactivate(&t, &p, &w2), Err(not_verified()), "Attest revoked");
    still_suspended("after refused reactivations", not_verified());

    // A re-issued TZID credential makes W1 eligible again, but only the operator call lifts
    // the suspension.
    h.issue_tzid(&w1, TZID_EXPIRY);
    still_suspended("re-issuance alone", perr(SUSPENDED));
    reactivate(&t, &p, &w1).unwrap();
    assert_eq!(
        h.e.events().all(),
        vec![&h.e, event(&t, "participant_reactivated", &p, &[("operator", t.op.to_val()), ("wallet", w1.to_val())])]
    );
    assert_eq!(t.state(&[&s, &w1, &w2]), before, "reactivation moves nothing");
    assert_eq!(record(&t, &p), Participant { status: ParticipantStatus::Active, wallets: 2 });
    accepted_receipt(&t, &s, &w1);
    // W2's own credential is still revoked: no receipt for W2 (`IdentityVerificationFailed`).
    refused(&t, &[&s, &w2], not_verified(), "W2 without its own credential", || t.mint(&w2, 1));
    assert_eq!(reactivate(&t, &p, &w1), Err(perr(PolicyError::NotSuspended)), "already active");
}

// ------------------------------------------------------------------ AT-31
/// Suspension blocks receipts only (SOW p.4): the suspended participant can still send,
/// provided the sending wallet meets the other eligibility rules.
fn suspended_participant_can_still_send(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, w2) = participant_with_both_wallets(&t, 1);
    let (s, spender) = (funded_sender(&t, 2, 0), Address::generate(&h.e));
    t.mint(&w1, 50).unwrap();
    t.mint(&w2, 50).unwrap();
    t.approve(&w1, &spender, 10).unwrap();
    suspend(&t, &p).unwrap();

    t.transfer(&w1, &s, 5).unwrap();
    t.transfer(&w2, &s, 5).unwrap(); // the Attest fixture wallet sends
    t.batch_transfer(&w1, &[&s, &s], &[1, 1]).unwrap();
    t.transfer_from(&spender, &w1, &s, 3).unwrap();
    assert_eq!(t.state(&[&w1, &w2, &s]), (std::vec![40, 45, 15], 100));
    // A transfer between two wallets of the suspended participant is a receipt: refused.
    refused(&t, &[&w1, &w2], perr(SUSPENDED), "transfer to an own wallet", || t.transfer(&w1, &w2, 1));
    // The sender still needs its own valid credential (the token verifies the sender).
    h.revoke_tzid(&w1);
    refused(&t, &[&w1, &s], not_verified(), "sender without credential", || t.transfer(&w1, &s, 1));
}

// ------------------------------------------------------------------ AT-32, D-2 and D-3
/// D-2: when the suspended participant's receiving wallet also lacks a valid credential, the
/// credential rejection (raised first by `verify_identity`) is reported. D-3: a direct
/// `verify_identity` call does not detect the suspension; `is_suspended` does.
fn credential_error_precedes_suspension_error(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, _) = participant_with_both_wallets(&t, 1);
    let s = funded_sender(&t, 2, 100);
    let bare = Address::generate(&h.e); // linked, no credential
    t.link(&p, &bare, None).unwrap();
    suspend(&t, &p).unwrap();
    refused(&t, &[&s, &bare], not_verified(), "no credential AND suspended: 304", || t.mint(&bare, 1));
    refused(&t, &[&s, &bare], not_verified(), "transfer: 304", || t.transfer(&s, &bare, 1));
    refused(&t, &[&s, &w1], perr(SUSPENDED), "valid credential AND suspended: 724", || t.mint(&w1, 1));
    let v = IdentityVerifierClient::new(&h.e, &t.policy);
    assert_eq!(outcome(v.try_verify_identity(&w1)), Ok(()), "D-3: verify_identity alone passes");
    assert!(t.pc().is_suspended(&p), "D-3: the suspension query detects it");
}

// ------------------------------------------------------------------ AT-09
/// A credential source cannot lift a suspension: re-issuance at TZID, and an admin
/// reconfiguration of the sources, leave the participant suspended.
fn reissued_credential_does_not_lift_a_suspension(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, w2) = participant_with_both_wallets(&t, 1);
    let s = funded_sender(&t, 2, 100);
    suspend(&t, &p).unwrap();
    h.revoke_tzid(&w1);
    h.issue_tzid(&w1, TZID_EXPIRY);
    assert!(h.tzid_eligible(&w1), "re-issued at the source");
    refused(&t, &[&s, &w1], perr(SUSPENDED), "after TZID re-issuance", || t.mint(&w1, 1));
    t.set_tzid_issuers(&[&h.issuer]);
    t.set_attesters(&[&h.attester]);
    for x in [&w1, &w2] {
        refused(&t, &[&s, x], perr(SUSPENDED), "after source reconfiguration", || t.mint(x, 1));
    }
    assert!(t.pc().is_suspended(&p));
}

// ------------------------------------------------------------------ AT-14 (D-4)
/// Suspension depends on BOTH hook registrations. Removing either one is detected by the
/// wiring check, and the negative suspension control on that path then fails.
fn missing_compliance_hook_registration_is_detected(k: Policy) {
    let h = Harness::new(k);
    for (hook, item) in [(compliance_wasm::ComplianceHook::Created, "Created hook"), (compliance_wasm::ComplianceHook::Transferred, "Transferred hook")] {
        let t = wired(&h, "Instawards A");
        let (p, w1, _) = participant_with_both_wallets(&t, 1);
        let s = funded_sender(&t, 2, 100);
        suspend(&t, &p).unwrap();
        refused(&t, &[&s, &w1], perr(SUSPENDED), "control: mint", || t.mint(&w1, 1));
        refused(&t, &[&s, &w1], perr(SUSPENDED), "control: transfer", || t.transfer(&s, &w1, 1));
        unregister_hook(&t, hook);
        assert_eq!(wiring_problems(&t), std::vec![item], "the wiring check names the missing registration");
        // The negative control now fails on the unprotected path: not usable.
        let unprotected = if item == "Created hook" { t.mint(&w1, 1) } else { t.transfer(&s, &w1, 1) };
        assert_eq!(unprotected, Ok(()), "{item} missing: the suspension silently stops on that path");
    }
    // A token never registered at all fails the check on both hooks.
    let t = h.token("Instawards C");
    assert_eq!(wiring_problems(&t), std::vec!["Created hook", "Transferred hook"]);
}

// ------------------------------------------------------------------ AT-19 (T-08a)
/// Runs a direct hook call and asserts it wrote nothing (whole ledger, including TTLs) and
/// emitted nothing.
fn pure<T>(h: &Harness, what: &str, call: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    let before = h.e.to_ledger_snapshot();
    let r = call();
    assert!(h.e.events().all().events().is_empty(), "{what}: no event");
    assert_eq!(h.e.to_ledger_snapshot(), before, "{what}: no storage write, no TTL change");
    r
}

/// Any third party can call the hooks directly, with no authorization and forged arguments:
/// the result is a pure check (it can only fail the caller's own call).
fn direct_hook_calls_with_forged_arguments_change_nothing(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, _) = participant_with_both_wallets(&t, 1);
    let active = funded_sender(&t, 2, 0);
    let stranger = Address::generate(&h.e);
    let foreign = h.token("Instawards B").token;
    suspend(&t, &p).unwrap();
    // Every entry below the renewal threshold, so any `extend_ttl` in a hook would show.
    age(&h);
    let m = ComplianceModuleClient::new(&h.e, &t.policy);
    let snap = |a: &Address| AccountSnapshot { address: a.clone(), balance: 1_000, frozen: 0 };
    let kinds = [TransferKind::Standard, TransferKind::Delegated(stranger.clone()), TransferKind::Forced, TransferKind::Recovery];
    let cases: [(&Address, &Address, Result<(), Error>); 4] = [
        (&w1, &t.token, Err(perr(SUSPENDED))),
        (&active, &t.token, Ok(())),
        (&stranger, &t.token, Err(perr(PolicyError::WalletNotLinked))),
        (&active, &foreign, Err(perr(PolicyError::WrongToken))),
    ];
    for (to, token, expected) in cases.iter() {
        assert_eq!(pure(&h, "on_created", || outcome(m.try_on_created(&snap(to), &1, token))), *expected);
        for kind in kinds.iter() {
            assert_eq!(pure(&h, "on_transfer", || outcome(m.try_on_transfer(&snap(&active), &snap(to), &1, kind, token))), *expected, "{kind:?}");
        }
    }
    // The sender is never checked: a suspended sender with an active recipient passes.
    assert_eq!(pure(&h, "on_transfer from suspended", || outcome(m.try_on_transfer(&snap(&w1), &snap(&active), &1, &TransferKind::Standard, &t.token))), Ok(()));
    assert_eq!(pure(&h, "on_destroyed", || outcome(m.try_on_destroyed(&snap(&w1), &1, &t.token))), Ok(()));
    assert_eq!(pure(&h, "on_destroyed foreign", || outcome(m.try_on_destroyed(&snap(&w1), &1, &foreign))), Err(perr(PolicyError::WrongToken)));
    assert_eq!(pure(&h, "get_compliance_address", || outcome(m.try_get_compliance_address(&t.token))), Err(perr(PolicyError::NotSupported)));
    h.e.mock_all_auths(); // even fully authorized, no dispatcher binding can be set
    let r = outcome(m.try_set_compliance_address(&t.token, &t.compliance, &t.admin));
    h.e.set_auths(&[]);
    assert_eq!(r, Err(perr(PolicyError::NotSupported)));
    assert!(t.pc().is_suspended(&p), "no forged call changed the suspension");
}

// ------------------------------------------------------------------ AT-13 (OQ-F1)
/// Forced transfers INTO a suspended participant are refused (as in the Q0 feasibility
/// proof); forced transfers OUT of it remain the token manager's power.
fn forced_transfer_into_a_suspended_participant(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, _) = participant_with_both_wallets(&t, 1);
    let s = funded_sender(&t, 2, 100);
    t.mint(&w1, 10).unwrap();
    forced_transfer(&t, &s, &w1, 1).unwrap(); // control while active
    suspend(&t, &p).unwrap();
    refused(&t, &[&s, &w1], perr(SUSPENDED), "forced transfer into the suspended participant", || forced_transfer(&t, &s, &w1, 1));
    forced_transfer(&t, &w1, &s, 4).unwrap();
    assert_eq!(t.state(&[&s, &w1]), (std::vec![103, 7], 110));
}

// ------------------------------------------------------------------ TASK-017 denials
/// `suspend` (like `reactivate`, A4): no signer, the wrong signer, and every party without
/// the operator role (admin, token manager, credential issuers, a removed operator).
fn suspension_entrypoints_are_operator_only(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, _) = participant_with_both_wallets(&t, 1);
    unauthorized(&h, suspend_by(&t, &t.op, &[], &p), &t.op, "no signer");
    unauthorized(&h, suspend_by(&t, &t.op, &[&t.admin], &p), &t.op, "admin signing for the operator");
    for x in [&t.admin, &t.manager, &h.issuer, &w1] {
        assert_eq!(suspend_by(&t, x, &[x], &p), Err(perr(PolicyError::NotOperator)), "no operator role, fully signed");
    }
    assert_eq!(suspend_by(&t, &h.attester, &[], &p), Err(perr(PolicyError::NotOperator)), "attester (membership first)");
    assert!(!t.pc().is_suspended(&p));
    // A removed operator loses suspend and reactivate.
    let op2 = Address::generate(&h.e);
    let pc = t.pc();
    h.signed(&[&t.admin], &t.policy, "add_operator", (op2.clone(),).into_val(&h.e), || outcome(pc.try_add_operator(&op2))).unwrap();
    suspend_by(&t, &op2, &[&op2], &p).unwrap();
    h.signed(&[&t.admin], &t.policy, "remove_operator", (op2.clone(),).into_val(&h.e), || outcome(pc.try_remove_operator(&op2))).unwrap();
    assert_eq!(reactivate_by(&t, &op2, &[&op2], &p, &w1), Err(perr(PolicyError::NotOperator)));
    assert_eq!(suspend_by(&t, &op2, &[&op2], &pid(&h.e, 1)), Err(perr(PolicyError::NotOperator)));
    assert!(t.pc().is_suspended(&p));
}

// ------------------------------------------------------------------ state model (M-07)
fn suspension_state_errors_fail_closed(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, _) = participant_with_both_wallets(&t, 1);
    let never = pid(&h.e, 9);
    assert_eq!(suspend(&t, &never), Err(perr(PolicyError::ParticipantNotEnrolled)));
    assert_eq!(outcome(t.pc().try_is_suspended(&never)), Err(perr(PolicyError::ParticipantNotEnrolled)));
    assert_eq!(reactivate(&t, &p, &w1), Err(perr(PolicyError::NotSuspended)));
    suspend(&t, &p).unwrap();
    assert_eq!(suspend(&t, &p), Err(perr(PolicyError::AlreadySuspended)));
    assert!(h.e.events().all().events().is_empty());
    // Marker lost: every suspension path fails closed, and the hook never reads "active".
    let s = funded_sender(&t, 2, 100);
    h.e.as_contract(&t.policy, || h.e.storage().persistent().remove(&Key::Enrolled(p.clone())));
    assert_eq!(outcome(t.pc().try_is_suspended(&p)), Err(perr(PolicyError::StateMissing)));
    assert_eq!(suspend(&t, &p), Err(perr(PolicyError::StateMissing)));
    assert_eq!(reactivate(&t, &p, &w1), Err(perr(PolicyError::StateMissing)));
    refused(&t, &[&s, &w1], perr(PolicyError::StateMissing), "receipt with lost marker", || t.mint(&w1, 1));
}

// ------------------------------------------------------------------ TTL (L-02)
fn ttl(t: &Token, k: Key) -> u32 {
    t.h.e.as_contract(&t.policy, || t.h.e.storage().persistent().get_ttl(&k))
}

fn instance_ttl(t: &Token) -> u32 {
    t.h.e.as_contract(&t.policy, || t.h.e.storage().instance().get_ttl())
}

/// Brings every entry written so far just below the renewal threshold.
fn age(h: &Harness) -> u32 {
    let seq = h.e.ledger().sequence();
    h.e.ledger().set_sequence_number(seq + TTL_EXTEND_TO - TTL_THRESHOLD + 10);
    TTL_THRESHOLD - 10
}

/// `suspend` extends the operator, the record, the marker and the instance; `reactivate`
/// also the named wallet's link. Other wallets' links and UID slots are not extended.
fn suspend_and_reactivate_extend_exactly_the_entries_they_touch(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, w2) = participant_with_both_wallets(&t, 1);
    let low = age(&h);
    suspend(&t, &p).unwrap();
    let touched = [Key::Operator(t.op.clone()), Key::Participant(p.clone()), Key::Enrolled(p.clone())];
    for k in touched.iter().cloned() {
        assert_eq!(ttl(&t, k), TTL_EXTEND_TO);
    }
    assert_eq!(instance_ttl(&t), TTL_EXTEND_TO);
    for k in [Key::Link(w1.clone()), Key::Link(w2.clone()), Key::AttestUid(w2.clone())] {
        assert_eq!(ttl(&t, k), low, "not touched by suspend");
    }
    let low = age(&h);
    reactivate(&t, &p, &w1).unwrap();
    for k in touched.iter().cloned().chain([Key::Link(w1.clone())]) {
        assert_eq!(ttl(&t, k), TTL_EXTEND_TO);
    }
    for k in [Key::Link(w2.clone()), Key::AttestUid(w2.clone())] {
        assert!(ttl(&t, k) < low, "not touched by reactivate");
    }
}

/// Past every TTL, the suspended record is restored with its value (test host, protocol
/// 23+ semantics) and still enforced; it never reads as active.
fn suspension_survives_archival(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let (p, w1, _) = participant_with_both_wallets(&t, 1);
    let s = funded_sender(&t, 2, 100);
    suspend(&t, &p).unwrap();
    let seq = h.e.ledger().sequence();
    h.e.ledger().set_sequence_number(seq + TTL_EXTEND_TO + 1);
    refused(&t, &[&s, &w1], perr(SUSPENDED), "after archival", || t.mint(&w1, 1));
    assert!(t.pc().is_suspended(&p));
}

// ------------------------------------------------------------------ G-5 (PD-B6)
/// Replacing a wallet's Attest UID writes only the UID slot: it never lifts a suspension.
/// Uses the stand-in Attest source (`test.rs`) for two attestations of one subject.
fn uid_replacement_never_lifts_a_suspension(k: Policy) {
    let h = Harness::new(k);
    let t = wired(&h, "Instawards A");
    let mock = h.e.register(MockAttest, ());
    t.set_attest_source(&mock, &[&h.attester]);
    let (p, w) = (pid(&h.e, 1), Address::generate(&h.e));
    let put = |n: u8, issued: u64| {
        let uid = BytesN::from_array(&h.e, &[n; 32]);
        let a = Attestation {
            uid: uid.clone(),
            schema_uid: h.schema.clone(),
            subject: w.clone(),
            attester: h.attester.clone(),
            value: h.value.clone(),
            nonce: n as u64,
            timestamp: issued,
            expiration_time: Some(NOW + DAY),
            revoked: false,
            revocation_time: None,
        };
        MockAttestClient::new(&h.e, &mock).put(&uid, &a);
        uid
    };
    let (old, new) = (put(1, NOW - 100), put(2, NOW - 50));
    t.enroll(&p, &w, Some(old)).unwrap();
    let s = funded_sender(&t, 2, 100);
    accepted_receipt(&t, &s, &w);
    suspend(&t, &p).unwrap();
    let args = (t.op.clone(), w.clone(), new.clone()).into_val(&h.e);
    h.signed(&[&t.op], &t.policy, "set_attest_uid", args, || outcome(t.pc().try_set_attest_uid(&t.op, &w, &new))).unwrap();
    assert_eq!(t.pc().attest_ref(&w).unwrap().uid, new);
    assert!(t.pc().is_suspended(&p));
    refused(&t, &[&s, &w], perr(SUSPENDED), "after UID replacement", || t.mint(&w, 1));
}
