//! TASK-023 acceptance harness, Q0-independent portion (SOW pp.3-4, A1-A4), and the
//! Q0-independent TASK-008 adversarial cases. Fixtures: `testkit.rs`.
//!
//! Every scenario goes through the unmodified OpenZeppelin reference token with real
//! credential sources and runs twice:
//! - `<scenario>::native`: the policy compiled into the test; the other four contracts are
//!   real WASM (label NATIVE);
//! - `<scenario>::wasm`: the built release policy WASM, which must be the approved artifact;
//!   all five contracts are real WASM (label REAL). Always `#[ignore]`d: it runs with
//!   `--include-ignored` after `stellar contract build`.
//!
//! Prefixes: `a1_`/`a3_` acceptance cases, `neg_` required negatives, `late_` and `iso_`
//! eligibility properties, `adv_` TASK-008 adversarial cases, `obs_` observational.
//!
//! Suspension-dependent parts of A2-A4 are in `pending_q0`: ignored, with `todo!()` bodies,
//! never counted as passing. They wait for written SDF confirmation of Q0 (TASK-007).
//!
//! Every refusal asserts the exact error (the discriminating check), and also unchanged
//! balances and total supply and no events, as the test rules require; the host guarantees
//! the latter two for any failed top-level call. Each negative also shows the same wallet
//! accepted when the defect is absent (control step). Acceptances assert the resulting
//! balances in the A1, A3 and late-wallet scenarios and in the control steps.
extern crate std;

use crate::testkit::*;
use crate::{Participant, ParticipantStatus, PolicyError};
use crate::test::unauthorized_address;
use soroban_sdk::{testutils::Address as _, testutils::Events as _, vec, xdr::ScErrorType, Address, BytesN, Error, IntoVal, Symbol};
use stellar_tokens::rwa::RWAError;

/// The definitive rejection of the SEP-57 interface (304).
fn not_verified() -> Error {
    RWAError::IdentityVerificationFailed.into()
}

fn policy_error(x: PolicyError) -> Error {
    x.into()
}

/// Runs a refused token call: exact error, no events, balances and supply unchanged.
fn refused(t: &Token, watched: &[&Address], expected: Error, what: &str, call: impl FnOnce() -> Result<(), Error>) {
    let before = t.state(watched);
    assert_eq!(call(), Err(expected), "{what}");
    assert!(t.h.e.events().all().events().is_empty(), "{what}: a refused call publishes no event");
    assert_eq!(t.state(watched), before, "{what}: balances and total supply unchanged");
}

/// Refused receipt by `x`, on mint and on a transfer from the eligible `sender`.
fn refused_receipt(t: &Token, sender: &Address, x: &Address, expected: Error) {
    refused(t, &[sender, x], expected, "mint", || t.mint(x, 10));
    refused(t, &[sender, x], expected, "transfer", || t.transfer(sender, x, 10));
}

/// Control step: `x` receives by mint and by transfer (proves the later refusal is caused
/// by the condition under test, not by the setup).
fn accepted_receipt(t: &Token, sender: &Address, x: &Address) {
    let (before, supply) = t.state(&[sender, x]);
    t.mint(x, 1).unwrap();
    t.transfer(sender, x, 1).unwrap();
    assert_eq!(t.state(&[sender, x]), (std::vec![before[0] - 1, before[1] + 2], supply + 1));
}

/// An eligible sender (its own participant, TZID credential) holding `amount`.
fn funded_sender(t: &Token, n: u8, amount: i128) -> Address {
    let s = Address::generate(&t.h.e);
    t.h.issue_tzid(&s, TZID_EXPIRY);
    t.enroll(&pid(&t.h.e, n), &s, None).unwrap();
    t.mint(&s, amount).unwrap();
    s
}

/// An enrolled wallet of a new participant, without any credential yet.
fn enrolled(t: &Token, n: u8) -> Address {
    let w = Address::generate(&t.h.e);
    t.enroll(&pid(&t.h.e, n), &w, None).unwrap();
    w
}

/// The SOW participant: wallet W1 with a TZID credential and wallet W2 = the Attest fixture
/// subject with the genuine Attest v2 attestation, both bound to one participant.
fn participant_with_both_wallets(t: &Token, n: u8) -> (BytesN<32>, Address, Address) {
    let (h, p, w1) = (t.h, pid(&t.h.e, n), Address::generate(&t.h.e));
    h.issue_tzid(&w1, TZID_EXPIRY);
    t.enroll(&p, &w1, None).unwrap();
    t.link(&p, &h.subject, Some(h.uid.clone())).unwrap();
    (p, w1, h.subject.clone())
}

/// Declares each scenario twice: `native` and `wasm` (see the module documentation).
macro_rules! scenarios {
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

scenarios!(
    a1_active_participant_receives_mint_and_transfer_on_tzid_and_attest_wallets,
    neg_tzid_expired_refused_on_mint_and_transfer,
    neg_tzid_revoked_refused_on_mint_and_transfer,
    neg_attest_expired_refused_on_mint_and_transfer,
    neg_attest_revoked_refused_on_mint_and_transfer,
    neg_unlinked_wallet_refused_on_mint_and_transfer,
    neg_unapproved_issuer_refused_on_mint_and_transfer,
    neg_wrong_scope_refused_on_mint_and_transfer,
    neg_unapproved_attester_refused_on_mint_and_transfer,
    neg_sender_without_valid_credential_refused_on_transfer,
    a3_second_token_with_the_same_sources_accepts_the_participant,
    iso_source_configuration_is_token_local_and_sources_are_shared,
    late_linked_wallet_receives_only_with_its_own_credential,
    adv_source_unavailable_is_inconclusive_and_never_blocks_the_other_source,
    adv_batch_with_one_ineligible_recipient_is_rolled_back_entirely,
    adv_refused_delegated_transfer_consumes_no_allowance,
    adv_privileged_policy_entrypoints_refuse_no_signer_and_wrong_signers,
    obs_recover_balance_moves_nothing,
    obs_forced_transfer_verifies_the_recipient_only,
);

/// The policy WASM under the REAL variants is the approved artifact (digest checked).
#[test]
#[ignore = "REAL: requires the built policy WASM (stellar contract build --locked)"]
fn built_policy_wasm_is_the_approved_artifact() {
    let wasm = built_policy_wasm();
    std::println!("policy WASM sha256 {} ({} bytes)", sha256_hex(wasm), wasm.len());
}

// ------------------------------------------------------------------ A1 (Q0-independent in full)
/// A1: mint and transfer to both wallets of an active participant, one wallet with a TZID
/// credential and one with an Attest attestation.
fn a1_active_participant_receives_mint_and_transfer_on_tzid_and_attest_wallets(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let (p, w1, w2) = participant_with_both_wallets(&t, 1);
    assert_eq!(t.pc().participant(&p), Some(Participant { status: ParticipantStatus::Active, wallets: 2 }));
    // Each wallet holds exactly one kind of credential.
    assert!(h.tzid_eligible(&w1) && t.pc().attest_ref(&w1).is_none(), "W1: TZID only");
    assert!(!h.tzid_eligible(&w2) && t.pc().attest_ref(&w2).map(|r| r.uid) == Some(h.uid.clone()), "W2: Attest only");

    t.mint(&w1, 100).unwrap();
    t.mint(&w2, 100).unwrap();
    assert_eq!(t.state(&[&w1, &w2]), (std::vec![100, 100], 200));
    let s = funded_sender(&t, 9, 50);
    t.transfer(&s, &w1, 20).unwrap();
    t.transfer(&s, &w2, 30).unwrap();
    assert_eq!(t.state(&[&s, &w1, &w2]), (std::vec![0, 120, 130], 250));
    // Between the participant's own wallets, in both directions.
    t.transfer(&w1, &w2, 20).unwrap();
    t.transfer(&w2, &w1, 10).unwrap();
    assert_eq!(t.state(&[&w1, &w2]), (std::vec![110, 140], 250));
}

// ------------------------------------------------------------------ negative cases (SOW p.4)
fn neg_tzid_expired_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let x = enrolled(&t, 1);
    h.issue_tzid(&x, NOW + 100);
    accepted_receipt(&t, &s, &x);
    h.set_time(NOW + 100); // eligible while now < expiry
    refused_receipt(&t, &s, &x, not_verified());
}

fn neg_tzid_revoked_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let x = enrolled(&t, 1);
    h.issue_tzid(&x, TZID_EXPIRY);
    accepted_receipt(&t, &s, &x);
    h.revoke_tzid(&x);
    refused_receipt(&t, &s, &x, not_verified());
}

fn neg_attest_expired_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    t.enroll(&pid(&h.e, 1), &h.subject, Some(h.uid.clone())).unwrap();
    h.set_time(ATTEST_EXPIRATION - 1);
    accepted_receipt(&t, &s, &h.subject);
    // At equality the source still returns the attestation; the policy refuses it.
    h.set_time(ATTEST_EXPIRATION);
    refused_receipt(&t, &s, &h.subject, not_verified());
    // After it the source answers `AttestationExpired`: definitive, not unavailability.
    h.set_time(ATTEST_EXPIRATION + 1);
    refused_receipt(&t, &s, &h.subject, not_verified());
}

fn neg_attest_revoked_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    t.enroll(&pid(&h.e, 1), &h.subject, Some(h.uid.clone())).unwrap();
    accepted_receipt(&t, &s, &h.subject);
    h.revoke_attestation(); // the source still returns the record, marked revoked
    refused_receipt(&t, &s, &h.subject, not_verified());
}

/// Valid credentials at both sources never make an unlinked wallet eligible (C4).
fn neg_unlinked_wallet_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let x = Address::generate(&h.e);
    h.issue_tzid(&x, TZID_EXPIRY);
    assert!(h.tzid_eligible(&x));
    refused_receipt(&t, &s, &x, policy_error(PolicyError::WalletNotLinked));
    refused_receipt(&t, &s, &h.subject, policy_error(PolicyError::WalletNotLinked));
    t.enroll(&pid(&h.e, 1), &x, None).unwrap();
    t.enroll(&pid(&h.e, 2), &h.subject, Some(h.uid.clone())).unwrap();
    accepted_receipt(&t, &s, &x);
    accepted_receipt(&t, &s, &h.subject);
}

fn neg_unapproved_issuer_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let x = enrolled(&t, 1);
    h.issue_tzid_by(&Address::generate(&h.e), &x, &h.scope, TZID_EXPIRY);
    refused_receipt(&t, &s, &x, not_verified());
    h.issue_tzid(&x, TZID_EXPIRY);
    accepted_receipt(&t, &s, &x);
}

fn neg_wrong_scope_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let x = enrolled(&t, 1);
    h.issue_tzid_by(&h.issuer, &x, &Symbol::new(&h.e, "otherscope"), TZID_EXPIRY);
    refused_receipt(&t, &s, &x, not_verified());
    h.issue_tzid(&x, TZID_EXPIRY);
    accepted_receipt(&t, &s, &x);
}

/// An attestation whose attester is no longer approved by the token's admin.
fn neg_unapproved_attester_refused_on_mint_and_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    t.enroll(&pid(&h.e, 1), &h.subject, Some(h.uid.clone())).unwrap();
    accepted_receipt(&t, &s, &h.subject);
    t.set_attesters(&[&Address::generate(&h.e)]);
    refused_receipt(&t, &s, &h.subject, not_verified());
}

/// The token verifies the sender as well as the recipient.
fn neg_sender_without_valid_credential_refused_on_transfer(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let r = funded_sender(&t, 9, 0);
    let x = enrolled(&t, 1);
    h.issue_tzid(&x, TZID_EXPIRY);
    t.mint(&x, 50).unwrap();
    t.transfer(&x, &r, 5).unwrap(); // control
    h.revoke_tzid(&x);
    refused(&t, &[&x, &r], not_verified(), "transfer from a revoked sender", || t.transfer(&x, &r, 10));
    // The same for an Attest-credentialed sender whose attestation is revoked.
    t.enroll(&pid(&h.e, 2), &h.subject, Some(h.uid.clone())).unwrap();
    t.mint(&h.subject, 50).unwrap();
    t.transfer(&h.subject, &r, 5).unwrap(); // control
    h.revoke_attestation();
    refused(&t, &[&h.subject, &r], not_verified(), "transfer from a revoked Attest sender", || t.transfer(&h.subject, &r, 10));
}

// ------------------------------------------------------------------ A3, eligibility half
/// A3 (eligibility half): a second token with the same sources accepts the participant.
/// Enrollment is token-local. The suspension half is `pending_q0::a3_*`.
fn a3_second_token_with_the_same_sources_accepts_the_participant(k: Policy) {
    let h = Harness::new(k);
    let (a, b) = (h.token("Instawards A"), h.token("Instawards B"));
    assert_ne!(a.policy, b.policy, "one policy instance per token");
    for t in [&a, &b] {
        assert_eq!(t.pc().tzid_source().unwrap().contract, h.tzid, "shared TZID source");
        assert_eq!(t.pc().attest_source().unwrap().contract, h.attest, "shared Attest source");
    }
    let (p, w1, w2) = participant_with_both_wallets(&a, 1);
    a.mint(&w1, 10).unwrap();
    a.mint(&w2, 10).unwrap();
    // Not enrolled in B yet: valid credentials are not enough.
    refused(&b, &[&w1], policy_error(PolicyError::WalletNotLinked), "B before enrollment", || b.mint(&w1, 10));
    b.enroll(&p, &w1, None).unwrap();
    b.link(&p, &w2, Some(h.uid.clone())).unwrap();
    b.mint(&w1, 7).unwrap();
    b.mint(&w2, 7).unwrap();
    b.transfer(&w1, &w2, 2).unwrap();
    assert_eq!(b.state(&[&w1, &w2]), (std::vec![5, 9], 14));
    assert_eq!(a.state(&[&w1, &w2]), (std::vec![10, 10], 20), "token A unaffected");
    // A participant enrolled only in A is refused by B.
    let q = enrolled(&a, 2);
    h.issue_tzid(&q, TZID_EXPIRY);
    a.mint(&q, 1).unwrap();
    refused(&b, &[&w1, &q], policy_error(PolicyError::WalletNotLinked), "B, enrolled only in A", || b.mint(&q, 1));
    refused(&b, &[&w1, &q], policy_error(PolicyError::WalletNotLinked), "B transfer, enrolled only in A", || b.transfer(&w1, &q, 1));
}

/// Each token's source configuration is its own; the sources themselves are shared.
/// Configuration isolation only: NOT evidence for the suspension half of A3 (`pending_q0`).
fn iso_source_configuration_is_token_local_and_sources_are_shared(k: Policy) {
    let h = Harness::new(k);
    let (a, b) = (h.token("Instawards A"), h.token("Instawards B"));
    let (p, w1, w2) = participant_with_both_wallets(&a, 1);
    b.enroll(&p, &w1, None).unwrap();
    b.link(&p, &w2, Some(h.uid.clone())).unwrap();
    // A's admin approves another TZID issuer and another attester only.
    let other = Address::generate(&h.e);
    a.set_tzid_issuers(&[&other]);
    a.set_attesters(&[&other]);
    for w in [&w1, &w2] {
        refused(&a, &[w], not_verified(), "A after its reconfiguration", || a.mint(w, 1));
        b.mint(w, 1).unwrap();
    }
    // Revocation at a shared source applies to every token that relies on it.
    h.revoke_tzid(&w1);
    refused(&b, &[&w1], not_verified(), "B after revocation at the shared source", || b.mint(&w1, 1));
    b.mint(&w2, 1).unwrap();
}

// ------------------------------------------------------------------ late-linked wallet, eligibility half
/// A wallet linked after the first receipts receives with its own credential; a late
/// wallet without one is refused (credentials are per wallet, never inherited from the
/// participant's other wallets). Inherited suspension (A2, AT-33) is `pending_q0`.
fn late_linked_wallet_receives_only_with_its_own_credential(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let (p, w1, w2) = participant_with_both_wallets(&t, 1);
    t.mint(&w1, 100).unwrap();
    t.mint(&w2, 100).unwrap();
    let s = funded_sender(&t, 9, 100);
    let c = Address::generate(&h.e);
    h.issue_tzid(&c, TZID_EXPIRY);
    t.link(&p, &c, None).unwrap();
    t.mint(&c, 10).unwrap();
    t.transfer(&w1, &c, 10).unwrap();
    t.transfer(&s, &c, 10).unwrap();
    assert_eq!(t.state(&[&w1, &c, &s]), (std::vec![90, 30, 90], 310));
    let d = Address::generate(&h.e);
    t.link(&p, &d, None).unwrap();
    assert_eq!(t.pc().participant(&p), Some(Participant { status: ParticipantStatus::Active, wallets: 4 }));
    refused_receipt(&t, &s, &d, not_verified());
    refused(&t, &[&w1, &d], not_verified(), "own participant's wallet to a wallet without credential", || t.transfer(&w1, &d, 10));
}

// ------------------------------------------------------------------ TASK-008 adversarial (Q0-independent)
/// T-11f through the token with real contracts only: a source that is not the expected
/// contract (here: the other real source, and an address with no contract) is
/// UNAVAILABLE. A wallet that depends on it is refused with `SourceUnavailable` (721), not
/// with a definitive negative, and the other source still satisfies the check.
fn adv_source_unavailable_is_inconclusive_and_never_blocks_the_other_source(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let (_, w1, w2) = participant_with_both_wallets(&t, 1);
    let s = funded_sender(&t, 9, 100);
    t.mint(&w1, 50).unwrap();
    t.mint(&w2, 50).unwrap();
    let unavailable = policy_error(PolicyError::SourceUnavailable);
    let nowhere = Address::generate(&h.e);
    for wrong in [&h.attest, &nowhere] {
        t.set_tzid_source(wrong, &[&h.issuer]);
        refused(&t, &[&w1, &w2], unavailable, "TZID-only wallet, TZID unavailable", || t.mint(&w1, 1));
        refused(&t, &[&w1, &w2], unavailable, "TZID-only recipient, TZID unavailable", || t.transfer(&w2, &w1, 1));
        t.mint(&w2, 1).unwrap(); // the Attest wallet is unaffected
    }
    t.set_tzid_source(&h.tzid, &[&h.issuer]);
    for wrong in [&h.tzid, &nowhere] {
        t.set_attest_source(wrong, &[&h.attester]);
        refused(&t, &[&w1, &w2], unavailable, "Attest-only wallet, Attest unavailable", || t.mint(&w2, 1));
        refused(&t, &[&w1, &w2], unavailable, "Attest-only recipient, Attest unavailable", || t.transfer(&w1, &w2, 1));
        t.transfer(&s, &w1, 1).unwrap(); // the TZID wallet is unaffected
    }
}

/// One ineligible recipient refuses the whole batch with its exact error; earlier items
/// are undone (host rollback of the failed call).
fn adv_batch_with_one_ineligible_recipient_is_rolled_back_entirely(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let w = enrolled(&t, 1);
    h.issue_tzid(&w, TZID_EXPIRY);
    let stranger = Address::generate(&h.e);
    h.issue_tzid(&stranger, TZID_EXPIRY); // a credential, but no link
    t.batch_mint(&[&w, &s], &[5, 5]).unwrap();
    t.batch_transfer(&s, &[&w, &w], &[1, 1]).unwrap();
    assert_eq!(t.state(&[&s, &w]), (std::vec![103, 7], 110));
    let not_linked = policy_error(PolicyError::WalletNotLinked);
    let all = [&s, &w, &stranger];
    refused(&t, &all, not_linked, "batch_mint", || t.batch_mint(&[&w, &stranger], &[5, 5]));
    refused(&t, &all, not_linked, "batch_transfer", || t.batch_transfer(&s, &[&w, &stranger], &[5, 5]));
}

/// A refused `transfer_from` consumes no allowance (exact error is the discriminating
/// check). Also records that the token does not verify the spender (observational).
fn adv_refused_delegated_transfer_consumes_no_allowance(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let w = enrolled(&t, 1);
    h.issue_tzid(&w, TZID_EXPIRY);
    let spender = Address::generate(&h.e); // not enrolled, no credential
    let stranger = Address::generate(&h.e);
    t.approve(&s, &spender, 50).unwrap();
    refused(&t, &[&s, &w, &stranger], policy_error(PolicyError::WalletNotLinked), "transfer_from to an unlinked wallet", || {
        t.transfer_from(&spender, &s, &stranger, 10)
    });
    assert_eq!(t.tc().allowance(&s, &spender), 50, "no allowance consumed");
    h.revoke_tzid(&w);
    refused(&t, &[&s, &w], not_verified(), "transfer_from to a revoked wallet", || t.transfer_from(&spender, &s, &w, 10));
    assert_eq!(t.tc().allowance(&s, &spender), 50, "no allowance consumed");
    h.issue_tzid(&w, TZID_EXPIRY);
    t.transfer_from(&spender, &s, &w, 10).unwrap();
    assert_eq!((t.state(&[&s, &w]), t.tc().allowance(&s, &spender)), ((std::vec![90, 10], 100), 40));
}

/// A genuine authorization failure: not a contract error, and the host's authorization
/// diagnostic names `who` as the missing signer.
fn unauthorized<T: core::fmt::Debug>(h: &Harness, r: Result<T, Error>, who: &Address, what: &str) {
    let err = r.expect_err(what);
    assert!(!err.is_type(ScErrorType::Contract), "{what}: an authorization failure, not a contract error ({err:?})");
    assert_eq!(unauthorized_address(&h.e), Some(who.clone()), "{what}: the host names the missing signer");
}

/// AT-01 to AT-03, AT-15, AT-18 and task-002 ground rule 1 (every privileged entrypoint
/// refuses no signer and a wrong signer), on the policy deployed for a real token, in both
/// variants. Adds to the native unit tests: the REAL WASM, the wrong-signer case of
/// `set_attest_source`, the token manager (role separation) and another token's operator
/// (authority isolation). Each refusal leaves the configuration or the participant state
/// unchanged, and the correct signers then succeed (control).
fn adv_privileged_policy_entrypoints_refuse_no_signer_and_wrong_signers(k: Policy) {
    let h = Harness::new(k);
    let e = &h.e;
    let (t, u) = (h.token("Instawards A"), h.token("Instawards B"));
    let pc = t.pc();
    let x = Address::generate(e);
    let xs = vec![e, x.clone()];

    // Admin entrypoints: no signer, the operator, the token manager, token B's admin.
    let config = || (pc.is_operator(&x), pc.is_operator(&t.op), pc.tzid_source(), pc.attest_source());
    let before = config();
    for wrong in [None, Some(&t.op), Some(&t.manager), Some(&u.admin)] {
        let s: std::vec::Vec<&Address> = wrong.into_iter().collect();
        let what = |f: &str| std::format!("{f} signed by {wrong:?}");
        let r = h.signed(&s, &t.policy, "add_operator", (x.clone(),).into_val(e), || outcome(pc.try_add_operator(&x)));
        unauthorized(&h, r, &t.admin, &what("add_operator"));
        let r = h.signed(&s, &t.policy, "remove_operator", (t.op.clone(),).into_val(e), || outcome(pc.try_remove_operator(&t.op)));
        unauthorized(&h, r, &t.admin, &what("remove_operator"));
        let args = (h.tzid.clone(), xs.clone(), h.scope.clone()).into_val(e);
        let r = h.signed(&s, &t.policy, "set_tzid_source", args, || outcome(pc.try_set_tzid_source(&h.tzid, &xs, &h.scope)));
        unauthorized(&h, r, &t.admin, &what("set_tzid_source"));
        let args = (h.attest.clone(), xs.clone(), h.schema.clone(), h.value.clone()).into_val(e);
        let r = h.signed(&s, &t.policy, "set_attest_source", args, || outcome(pc.try_set_attest_source(&h.attest, &xs, &h.schema, &h.value)));
        unauthorized(&h, r, &t.admin, &what("set_attest_source"));
        assert_eq!(config(), before, "{wrong:?}: configuration unchanged");
    }
    t.set_attesters(&[&h.attester, &x]); // control: the admin alone succeeds
    assert_eq!(pc.attest_source().unwrap().attesters, vec![e, h.attester.clone(), x.clone()]);

    // Operator entrypoints. Missing signatures: genuine authorization failures. A caller
    // without the role in THIS instance (the admin, the token manager, token B's operator),
    // even with complete signatures: `NotOperator`.
    let not_operator = policy_error(PolicyError::NotOperator);
    let outsiders = [(&t.admin, "the admin without the role"), (&t.manager, "the token manager"), (&u.op, "token B's operator")];
    let (p, w1, w2) = (pid(e, 1), Address::generate(e), Address::generate(e));
    for f in ["enroll_participant", "link_wallet"] {
        if f == "link_wallet" {
            t.enroll(&p, &w1, None).unwrap();
        }
        let w = if f == "link_wallet" { &w2 } else { &w1 };
        let bind = |op: &Address, signers: &[&Address]| {
            let args = (op.clone(), p.clone(), w.clone(), None::<BytesN<32>>).into_val(e);
            h.signed(signers, &t.policy, f, args, || match f {
                "enroll_participant" => outcome(pc.try_enroll_participant(op, &p, w, &None)),
                _ => outcome(pc.try_link_wallet(op, &p, w, &None)),
            })
        };
        unauthorized(&h, bind(&t.op, &[]), &t.op, &std::format!("{f}: no signer"));
        unauthorized(&h, bind(&t.op, &[w]), &t.op, &std::format!("{f}: the wallet alone"));
        unauthorized(&h, bind(&t.op, &[&t.op]), w, &std::format!("{f}: the operator alone"));
        for (who, label) in outsiders {
            assert_eq!(bind(who, &[who, w]), Err(not_operator), "{f} by {label}");
        }
        assert_eq!(pc.wallet_participant(w), None, "{f}: nothing bound");
    }
    assert_eq!(pc.participant(&p), Some(Participant { status: ParticipantStatus::Active, wallets: 1 }), "count unchanged");
    t.link(&p, &w2, None).unwrap(); // control

    // UID replacement on the fixture subject's wallet (linked without a UID).
    t.link(&p, &h.subject, None).unwrap();
    let replace = |op: &Address, signers: &[&Address]| {
        let args = (op.clone(), h.subject.clone(), h.uid.clone()).into_val(e);
        h.signed(signers, &t.policy, "set_attest_uid", args, || outcome(pc.try_set_attest_uid(op, &h.subject, &h.uid)))
    };
    unauthorized(&h, replace(&t.op, &[]), &t.op, "set_attest_uid: no signer");
    unauthorized(&h, replace(&t.op, &[&w1]), &t.op, "set_attest_uid: another wallet of the participant");
    for (who, label) in outsiders {
        assert_eq!(replace(who, &[who]), Err(not_operator), "set_attest_uid by {label}");
    }
    assert_eq!(pc.attest_ref(&h.subject), None, "UID slot unchanged");
    replace(&t.op, &[&t.op]).unwrap(); // control: the operator alone
    assert_eq!(pc.attest_ref(&h.subject).unwrap().uid, h.uid);
}

/// OBSERVATIONAL (OQ-F1 neighbourhood, T-05b): the reference token's `forced_transfer`
/// verifies the recipient only (OpenZeppelin 7aa47cd: "`from` is intentionally skipped").
/// A forced transfer into an unlinked or credential-less wallet is refused with the policy's
/// error; one out of a wallet whose credential was revoked is accepted.
fn obs_forced_transfer_verifies_the_recipient_only(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let s = funded_sender(&t, 9, 100);
    let w = enrolled(&t, 1); // no credential yet
    let stranger = Address::generate(&h.e);
    h.issue_tzid(&stranger, TZID_EXPIRY); // a credential, but no link
    refused(&t, &[&s, &stranger], policy_error(PolicyError::WalletNotLinked), "forced transfer to an unlinked wallet", || {
        t.forced_transfer(&s, &stranger, 10)
    });
    refused(&t, &[&s, &w], not_verified(), "forced transfer to a wallet without a credential", || t.forced_transfer(&s, &w, 10));
    h.issue_tzid(&w, TZID_EXPIRY);
    h.revoke_tzid(&s);
    refused(&t, &[&s, &w], not_verified(), "ordinary transfer by the revoked sender", || t.transfer(&s, &w, 10));
    t.forced_transfer(&s, &w, 10).unwrap();
    assert_eq!(t.state(&[&s, &w]), (std::vec![90, 10], 100), "the forced transfer out of the revoked wallet moved");
}

/// OBSERVATIONAL (recovery is out of scope, SOW p.3): with no recovery target, the token's
/// `recover_balance` moves nothing, even to an eligible wallet of the same participant.
fn obs_recover_balance_moves_nothing(k: Policy) {
    let h = Harness::new(k);
    let t = h.token("Instawards A");
    let (p, w1, _) = participant_with_both_wallets(&t, 1);
    t.mint(&w1, 100).unwrap();
    let c = Address::generate(&h.e);
    h.issue_tzid(&c, TZID_EXPIRY);
    t.link(&p, &c, None).unwrap();
    let before = t.state(&[&w1, &c]);
    h.e.mock_all_auths(); // observational: the manager's authorization is not under test
    let r = outcome(t.tc().try_recover_balance(&w1, &c, &t.manager));
    h.e.set_auths(&[]);
    // `recovery_target(w1)` is `None`, so the token refuses with `IdentityMismatch` (313).
    assert_eq!(r, Err(RWAError::IdentityMismatch.into()));
    assert_eq!(t.state(&[&w1, &c]), before, "no balance moved");
}

// ------------------------------------------------------------------ PENDING-Q0
/// Suspension-dependent acceptance cases. They wait for written SDF confirmation of the
/// suspension architecture (Q0) and are implemented by TASK-007 / TASK-015.D2. They are
/// ignored and have no implementation: they are never counted as passing.
mod pending_q0 {
    #[test]
    #[ignore = "PENDING-Q0 (TASK-007): A2 / AT-30, AT-33"]
    fn a2_one_suspension_blocks_new_receipts_on_every_linked_wallet_including_one_linked_afterwards() {
        todo!("mint, batch_mint, transfer, transfer_from, batch_transfer refused on every wallet; event; balances intact")
    }

    #[test]
    #[ignore = "PENDING-Q0 (TASK-007): A3 / AT-29"]
    fn a3_suspension_in_token_a_does_not_affect_token_b() {
        todo!("suspended in A, still accepted by B with the same sources")
    }

    #[test]
    #[ignore = "PENDING-Q0 (TASK-007): A4 / AT-07"]
    fn a4_reactivation_requires_the_operator_and_a_valid_credential_and_emits_an_event() {
        todo!("receipts resume only while credentials are valid")
    }

    #[test]
    #[ignore = "PENDING-Q0 (TASK-007): T-12c / AT-31"]
    fn suspended_participant_can_still_send() {
        todo!("suspension blocks new receipts only (SOW p.4)")
    }

    #[test]
    #[ignore = "PENDING-Q0 (TASK-007): T-12e / AT-32, decision D-2 of policy spec section 12"]
    fn credential_error_precedes_suspension_error() {
        todo!("precedence asserted explicitly once Q0 is confirmed")
    }

    #[test]
    #[ignore = "PENDING-Q0 (TASK-007): T-03b / AT-09"]
    fn reissued_credential_does_not_lift_a_suspension() {
        todo!()
    }

    #[test]
    #[ignore = "PENDING-Q0 (TASK-007, TASK-019): T-12g / AT-14, D-4 hook registration"]
    fn missing_compliance_hook_registration_is_detected() {
        todo!()
    }

    #[test]
    #[ignore = "PENDING-Q0 (TASK-007): T-08a / AT-19"]
    fn direct_hook_calls_with_forged_arguments_change_nothing() {
        todo!()
    }

    #[test]
    #[ignore = "PENDING-Q0 (OQ-F1): T-05b / AT-13, observational"]
    fn forced_transfer_into_a_suspended_participant() {
        todo!()
    }
}
