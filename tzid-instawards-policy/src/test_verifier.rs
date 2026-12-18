//! TASK-005 tests: the dual-source SEP-57 `IdentityVerifier` (TZID OR Attest), plus the
//! TASK-017 slice (TZID source administration) and the TASK-004 slice (per-check Attest
//! evaluation) it needs.
//!
//! Two kinds of credential source are used, and every test says which:
//! - REAL contract WASM, hash-pinned: the TZID reference contract (`evidence/tzid.wasm`,
//!   built with soroban-sdk 23.0.3), Attest Protocol v2 (`testdata/attest-protocol-v2.wasm`,
//!   soroban-sdk 27.0.6, the live Testnet bytes), and the OpenZeppelin reference token and
//!   compliance contracts (`evidence/oz-rwa-*.wasm`, soroban-sdk 28.0.0, built from 7aa47cd).
//! - MOCK sources (`Mock*`, `WrongType`): native test contracts, used only to inject what the
//!   real contracts cannot be made to do on demand: contract errors, aborts, undecodable
//!   answers, attestation contents, and budget exhaustion (an unrecoverable host failure).
//!
//! Calls under test use exact authorization trees or none at all: `verify_identity`
//! is called with NO authorization mocked, so any `require_auth` on that path would fail.
//! Third-party setup (deployments, issuance at a source) uses `mock_all_auths`.
extern crate std;

use super::*;
use crate::storage::Key;
use crate::test::pe;
use crate::verifier::{ATTEST_EXPIRED, ATTEST_NOT_FOUND};
use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{storage::Instance as _, storage::Persistent as _, Address as _, Events as _, Ledger as _, MockAuth, MockAuthInvoke},
    vec,
    xdr::{ContractEventBody, ScError, ScErrorCode, ScVal},
    Bytes, Error, IntoVal, Map, MuxedAddress, TryFromVal, Val,
};
use stellar_tokens::rwa::identity_verifier::IdentityVerifierClient;
use stellar_tokens::rwa::RWAError;

pub(crate) mod tzid_wasm {
    soroban_sdk::contractimport!(
        file = "../evidence/tzid.wasm",
        sha256 = "4d1099dece2cc25af019f58700527af722e2f456d7dcb76dffafc2ea6779348c"
    );
}
mod attest_wasm {
    soroban_sdk::contractimport!(
        file = "testdata/attest-protocol-v2.wasm",
        sha256 = "2b699bf3a0f8c2363bb0b296be8afcaffc424986dafe33a082a058c3fe0950a8"
    );
}
pub(crate) mod token_wasm {
    soroban_sdk::contractimport!(
        file = "../evidence/oz-rwa-token.wasm",
        sha256 = "37ee14ecf5fdc95d40f595a3893daed66f0ff96dac3e04b8786dbe9aab271652"
    );
}
pub(crate) mod compliance_wasm {
    soroban_sdk::contractimport!(
        file = "../evidence/oz-rwa-compliance.wasm",
        sha256 = "09b39402f7d852133537bb617096b7601815a53dc282ad7d9c787043d7f4fcd4"
    );
}

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

// ------------------------------------------------------------------ mock sources
const NORMAL: u32 = 0;
const CONTRACT_ERROR: u32 = 1;
const ABORT: u32 = 2;
const BURN: u32 = 3;

#[contracttype]
enum MKey {
    Mode,
    Claim(Address, Address, Symbol),
    Att(BytesN<32>),
}

fn misbehave(e: &Env) {
    let (mode, code): (u32, u32) = e.storage().instance().get(&MKey::Mode).unwrap_or((NORMAL, 0));
    match mode {
        CONTRACT_ERROR => panic_with_error!(e, Error::from_contract_error(code)),
        ABORT => panic!("mock source abort"),
        BURN => {
            // Consumes the budget until the host stops execution (unrecoverable).
            let mut b = Bytes::from_array(e, &[0u8; 32]);
            loop {
                b = e.crypto().sha256(&b).to_bytes().into();
            }
        }
        _ => {}
    }
}

/// MOCK TZID source: same `is_eligible` signature as the real contract.
#[contract]
pub struct MockTzid;

#[contractimpl]
impl MockTzid {
    pub fn set_mode(e: Env, mode: u32, code: u32) {
        e.storage().instance().set(&MKey::Mode, &(mode, code));
    }
    pub fn set(e: Env, issuer: Address, wallet: Address, scope: Symbol, ok: bool) {
        e.storage().instance().set(&MKey::Claim(issuer, wallet, scope), &ok);
    }
    pub fn is_eligible(e: Env, issuer: Address, wallet: Address, scope: Symbol) -> bool {
        misbehave(&e);
        e.storage().instance().get(&MKey::Claim(issuer, wallet, scope)).unwrap_or(false)
    }
}

/// MOCK Attest source: same `get_attestation` signature as the real contract. Unknown
/// UIDs fail with the real contract's `AttestationNotFound` code.
#[contract]
pub struct MockAttestSource;

#[contractimpl]
impl MockAttestSource {
    pub fn set_mode(e: Env, mode: u32, code: u32) {
        e.storage().instance().set(&MKey::Mode, &(mode, code));
    }
    pub fn put(e: Env, a: Attestation) {
        e.storage().instance().set(&MKey::Att(a.uid.clone()), &a);
    }
    pub fn get_attestation(e: Env, attestation_uid: BytesN<32>) -> Attestation {
        misbehave(&e);
        e.storage()
            .instance()
            .get(&MKey::Att(attestation_uid))
            .unwrap_or_else(|| panic_with_error!(&e, Error::from_contract_error(ATTEST_NOT_FOUND)))
    }
}

/// MOCK source whose answers do not decode as the expected types.
#[contract]
pub struct WrongType;

#[contractimpl]
impl WrongType {
    pub fn is_eligible(_e: Env, _issuer: Address, _wallet: Address, _scope: Symbol) -> u32 {
        7
    }
    pub fn get_attestation(_e: Env, _attestation_uid: BytesN<32>) -> u32 {
        7
    }
}

// ------------------------------------------------------------------ world
struct T {
    e: Env,
    admin: Address,
    op: Address,
    policy: Address,
    /// REAL TZID reference contract (hash-pinned WASM).
    tzid: Address,
    issuer: Address,
    scope: Symbol,
    /// MOCK Attest source (stand-in for contents and failures).
    attest: Address,
    attester: Address,
    schema: BytesN<32>,
    value: String,
}

fn world() -> T {
    let e = Env::default();
    e.ledger().set_timestamp(NOW);
    let admin = Address::generate(&e);
    let op = Address::generate(&e);
    let tzid = e.register(tzid_wasm::WASM, ());
    let attest = e.register(MockAttestSource, ());
    let t = T {
        policy: Address::generate(&e), // replaced below
        issuer: Address::generate(&e),
        scope: Symbol::new(&e, "instawards"),
        attester: Address::generate(&e),
        schema: BytesN::from_array(&e, &[7u8; 32]),
        value: String::from_str(&e, "{\"instawards\":\"eligible\"}"),
        e,
        admin,
        op,
        tzid,
        attest,
    };
    let policy = t.instance(true, true);
    T { policy, ..t }
}

impl T {
    fn c(&self, policy: &Address) -> TzidInstawardsPolicyClient<'_> {
        TzidInstawardsPolicyClient::new(&self.e, policy)
    }
    /// A new policy instance (another token), same admin and operator, optionally
    /// configured with the shared sources.
    fn instance(&self, with_tzid: bool, with_attest: bool) -> Address {
        let e = &self.e;
        let policy = e.register(TzidInstawardsPolicy, (self.admin.clone(), Address::generate(e)));
        e.mock_all_auths(); // setup only
        let c = self.c(&policy);
        c.add_operator(&self.op);
        if with_tzid {
            c.set_tzid_source(&self.tzid, &vec![e, self.issuer.clone()], &self.scope);
        }
        if with_attest {
            c.set_attest_source(&self.attest, &vec![e, self.attester.clone()], &self.schema, &self.value);
        }
        e.set_auths(&[]);
        policy
    }
    /// Admin reconfiguration (setup only; authorization is tested separately).
    fn admin_do(&self, f: impl FnOnce()) {
        self.e.mock_all_auths();
        f();
        self.e.set_auths(&[]);
    }
    /// Issues a claim at the REAL TZID source (issuer authorization mocked: third party).
    fn issue(&self, issuer: &Address, wallet: &Address, scope: &Symbol, expiry: u64) {
        self.e.mock_all_auths();
        tzid_wasm::Client::new(&self.e, &self.tzid).issue(issuer, wallet, scope, &expiry);
        self.e.set_auths(&[]);
    }
    fn revoke(&self, issuer: &Address, wallet: &Address) {
        self.e.mock_all_auths();
        tzid_wasm::Client::new(&self.e, &self.tzid).revoke(issuer, wallet, &self.scope);
        self.e.set_auths(&[]);
    }
    /// Stores an attestation at the MOCK Attest source; returns its UID.
    fn attestation(&self, n: u8, subject: &Address, f: impl FnOnce(&mut Attestation)) -> BytesN<32> {
        let uid = BytesN::from_array(&self.e, &[n; 32]);
        let mut a = Attestation {
            uid: uid.clone(),
            schema_uid: self.schema.clone(),
            subject: subject.clone(),
            attester: self.attester.clone(),
            value: self.value.clone(),
            nonce: n as u64,
            timestamp: NOW - 1_000 + n as u64,
            expiration_time: Some(NOW + DAY),
            revoked: false,
            revocation_time: None,
        };
        f(&mut a);
        MockAttestSourceClient::new(&self.e, &self.attest).put(&a);
        uid
    }
    fn edit_attestation(&self, uid: &BytesN<32>, f: impl FnOnce(&mut Attestation)) {
        let m = MockAttestSourceClient::new(&self.e, &self.attest);
        let mut a = m.get_attestation(uid);
        f(&mut a);
        m.put(&a);
    }
    /// First enrollment with exactly the operator's and the wallet's authorization.
    fn enroll_at(&self, policy: &Address, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>) {
        let args: Vec<Val> = (self.op.clone(), p.clone(), wallet.clone(), uid.clone()).into_val(&self.e);
        let inv = MockAuthInvoke { contract: policy, fn_name: "enroll_participant", args, sub_invokes: &[] };
        self.e.mock_auths(&[MockAuth { address: &self.op, invoke: &inv }, MockAuth { address: wallet, invoke: &inv }]);
        self.c(policy).enroll_participant(&self.op, p, wallet, &uid);
        self.e.set_auths(&[]);
    }
    fn enroll(&self, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>) {
        self.enroll_at(&self.policy, p, wallet, uid)
    }
    /// Additional wallet with exactly the operator's and the wallet's authorization.
    fn link_more(&self, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>) {
        let args: Vec<Val> = (self.op.clone(), p.clone(), wallet.clone(), uid.clone()).into_val(&self.e);
        let inv = MockAuthInvoke { contract: &self.policy, fn_name: "link_wallet", args, sub_invokes: &[] };
        self.e.mock_auths(&[MockAuth { address: &self.op, invoke: &inv }, MockAuth { address: wallet, invoke: &inv }]);
        self.c(&self.policy).link_wallet(&self.op, p, wallet, &uid);
        self.e.set_auths(&[]);
    }
    /// UID replacement with exactly the operator's authorization.
    fn replace_uid(&self, wallet: &Address, uid: &BytesN<32>) {
        let args: Vec<Val> = (self.op.clone(), wallet.clone(), uid.clone()).into_val(&self.e);
        let inv = MockAuthInvoke { contract: &self.policy, fn_name: "set_attest_uid", args, sub_invokes: &[] };
        self.e.mock_auths(&[MockAuth { address: &self.op, invoke: &inv }]);
        self.c(&self.policy).set_attest_uid(&self.op, wallet, uid);
        self.e.set_auths(&[]);
    }
    fn check(&self, wallet: &Address) -> Result<(), Error> {
        check_at(&self.e, &self.policy, wallet)
    }
    /// Points this instance's TZID source at `contract` (same issuer and scope).
    fn tzid_source_at(&self, policy: &Address, contract: &Address) {
        self.admin_do(|| self.c(policy).set_tzid_source(contract, &vec![&self.e, self.issuer.clone()], &self.scope));
    }
    fn attest_source_at(&self, policy: &Address, contract: &Address) {
        self.admin_do(|| self.c(policy).set_attest_source(contract, &vec![&self.e, self.attester.clone()], &self.schema, &self.value));
    }
}

/// `verify_identity` through the OpenZeppelin `IdentityVerifierClient` (the client the
/// reference token uses), with NO authorization mocked. Returns the error of a rejection.
fn check_at(e: &Env, policy: &Address, wallet: &Address) -> Result<(), Error> {
    e.set_auths(&[]);
    match IdentityVerifierClient::new(e, policy).try_verify_identity(wallet) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => panic!("unexpected return-value conversion failure"),
        Err(Ok(err)) => Err(err),
        Err(Err(inv)) => panic!("unexpected invocation error {inv:?}"),
    }
}

fn pid(e: &Env, n: u8) -> BytesN<32> {
    BytesN::from_array(e, &[n; 32])
}

/// The definitive rejection: OpenZeppelin `RWAError::IdentityVerificationFailed` (304).
fn not_verified() -> Result<(), Error> {
    Err(RWAError::IdentityVerificationFailed.into())
}

fn policy_err(x: PolicyError) -> Result<(), Error> {
    Err(pe(x))
}

fn mock_tzid(e: &Env, mode: u32, code: u32) -> Address {
    let m = e.register(MockTzid, ());
    MockTzidClient::new(e, &m).set_mode(&mode, &code);
    m
}

fn mock_attest_mode(t: &T, mode: u32, code: u32) {
    MockAttestSourceClient::new(&t.e, &t.attest).set_mode(&mode, &code);
}


// ------------------------------------------------------------------ OR matrix (real TZID, mock Attest)
#[test]
fn tzid_valid_with_attest_absent_is_eligible() {
    let t = world();
    let w = Address::generate(&t.e);
    t.enroll(&pid(&t.e, 1), &w, None); // no Attest UID recorded for this wallet
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    assert_eq!(t.check(&w), Ok(()));
    // Also with no Attest source configured at all.
    let only_tzid = t.instance(true, false);
    t.enroll_at(&only_tzid, &pid(&t.e, 1), &w, None);
    assert_eq!(check_at(&t.e, &only_tzid, &w), Ok(()));
}

#[test]
fn attest_valid_with_tzid_absent_is_eligible() {
    let t = world();
    let w = Address::generate(&t.e);
    let uid = t.attestation(1, &w, |_| {});
    t.enroll(&pid(&t.e, 1), &w, Some(uid.clone())); // no TZID claim at the real source
    assert_eq!(t.check(&w), Ok(()));
    // Also with no TZID source configured at all.
    let only_attest = t.instance(false, true);
    t.enroll_at(&only_attest, &pid(&t.e, 1), &w, Some(uid));
    assert_eq!(check_at(&t.e, &only_attest, &w), Ok(()));
}

#[test]
fn both_valid_is_eligible() {
    let t = world();
    let w = Address::generate(&t.e);
    let uid = t.attestation(1, &w, |_| {});
    t.enroll(&pid(&t.e, 1), &w, Some(uid));
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    assert_eq!(t.check(&w), Ok(()));
}

#[test]
fn neither_valid_is_rejected_with_the_interface_error() {
    let t = world();
    let w = Address::generate(&t.e);
    t.enroll(&pid(&t.e, 1), &w, None);
    assert_eq!(t.check(&w), not_verified());
    // A recorded UID that the source then returns as revoked: still a definitive negative.
    let w2 = Address::generate(&t.e);
    let uid = t.attestation(2, &w2, |_| {});
    t.enroll(&pid(&t.e, 2), &w2, Some(uid.clone()));
    t.edit_attestation(&uid, |a| a.revoked = true);
    assert_eq!(t.check(&w2), not_verified());
}

// ------------------------------------------------------------------ revocation and expiry at the sources
#[test]
fn tzid_revoked_or_expired_gives_no_positive_result() {
    let t = world();
    let w = Address::generate(&t.e);
    t.enroll(&pid(&t.e, 1), &w, None);
    t.issue(&t.issuer, &w, &t.scope, NOW + 100);
    assert_eq!(t.check(&w), Ok(()));
    // Expiry at the real source: eligible while `now < expiry`.
    t.e.ledger().set_timestamp(NOW + 99);
    assert_eq!(t.check(&w), Ok(()));
    t.e.ledger().set_timestamp(NOW + 100);
    assert_eq!(t.check(&w), not_verified(), "expired at equality");
    // Reissued, then revoked at the real source.
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    assert_eq!(t.check(&w), Ok(()));
    t.revoke(&t.issuer, &w);
    assert_eq!(t.check(&w), not_verified(), "revoked");
    // A revoked TZID credential does not block an independently valid Attest credential.
    t.e.ledger().set_timestamp(NOW);
    let uid = t.attestation(1, &w, |_| {});
    t.replace_uid(&w, &uid);
    assert_eq!(t.check(&w), Ok(()));
}

#[test]
fn attest_revoked_or_expired_gives_no_positive_result() {
    let t = world();
    let w = Address::generate(&t.e);
    let uid = t.attestation(1, &w, |a| a.expiration_time = Some(NOW + 100));
    t.enroll(&pid(&t.e, 1), &w, Some(uid.clone()));
    t.e.ledger().set_timestamp(NOW + 99);
    assert_eq!(t.check(&w), Ok(()), "one second before expiration");
    t.e.ledger().set_timestamp(NOW + 100);
    assert_eq!(t.check(&w), not_verified(), "rejected at equality (stricter than the source)");
    t.e.ledger().set_timestamp(NOW);
    t.edit_attestation(&uid, |a| a.revoked = true);
    assert_eq!(t.check(&w), not_verified(), "revoked records are returned as Ok by Attest");
    // The source's own definitive errors are invalid credentials, not unavailability (D-4).
    t.edit_attestation(&uid, |a| a.revoked = false);
    for code in [ATTEST_EXPIRED, ATTEST_NOT_FOUND] {
        mock_attest_mode(&t, CONTRACT_ERROR, code);
        assert_eq!(t.check(&w), not_verified(), "Attest error {code} is a definitive negative");
    }
    mock_attest_mode(&t, NORMAL, 0);
    assert_eq!(t.check(&w), Ok(()));
}

// ------------------------------------------------------------------ recoverable failures, both directions
/// (name, failure injection, rejection expected when TZID has no claim)
type Case<'a> = (&'a str, &'a dyn Fn(), Result<(), Error>);

#[test]
fn valid_tzid_with_recoverable_attest_failure_is_eligible() {
    let t = world();
    let (ok, other) = (Address::generate(&t.e), Address::generate(&t.e));
    let uid_ok = t.attestation(1, &ok, |_| {});
    let uid_other = t.attestation(2, &other, |_| {});
    t.enroll(&pid(&t.e, 1), &ok, Some(uid_ok));
    t.enroll(&pid(&t.e, 2), &other, Some(uid_other));
    t.issue(&t.issuer, &ok, &t.scope, NOW + DAY); // `ok` has a valid TZID credential; `other` does not
    let wrong = t.e.register(WrongType, ());
    let not_a_contract = Address::generate(&t.e);
    let unavailable = policy_err(PolicyError::SourceUnavailable);
    // (failure injected at the Attest source, rejection expected when TZID has no claim)
    let cases: [Case<'_>; 6] = [
        ("unexpected contract error", &|| mock_attest_mode(&t, CONTRACT_ERROR, 7), unavailable),
        ("abort without error code", &|| mock_attest_mode(&t, ABORT, 0), unavailable),
        ("undecodable answer", &|| t.attest_source_at(&t.policy, &wrong), unavailable),
        ("address is not a contract", &|| t.attest_source_at(&t.policy, &not_a_contract), unavailable),
        ("not found", &|| mock_attest_mode(&t, CONTRACT_ERROR, ATTEST_NOT_FOUND), not_verified()),
        ("expired at the source", &|| mock_attest_mode(&t, CONTRACT_ERROR, ATTEST_EXPIRED), not_verified()),
    ];
    for (name, inject, without_tzid) in cases.iter() {
        mock_attest_mode(&t, NORMAL, 0);
        t.attest_source_at(&t.policy, &t.attest);
        inject();
        assert_eq!(t.check(&ok), Ok(()), "{name}: the valid TZID credential still satisfies the check");
        assert_eq!(t.check(&other), *without_tzid, "{name}: classification when TZID has no claim");
    }
}

#[test]
fn valid_attest_with_recoverable_tzid_failure_is_eligible() {
    let t = world();
    let (ok, other) = (Address::generate(&t.e), Address::generate(&t.e));
    let uid_ok = t.attestation(1, &ok, |_| {});
    t.enroll(&pid(&t.e, 1), &ok, Some(uid_ok)); // `ok` has a valid Attest credential
    t.enroll(&pid(&t.e, 2), &other, None); // `other` has none
    let unavailable = policy_err(PolicyError::SourceUnavailable);
    let sources = [
        ("contract error", mock_tzid(&t.e, CONTRACT_ERROR, 3)),
        ("abort without error code", mock_tzid(&t.e, ABORT, 0)),
        ("undecodable answer", t.e.register(WrongType, ())),
        ("address is not a contract", Address::generate(&t.e)),
    ];
    for (name, src) in sources.iter() {
        t.tzid_source_at(&t.policy, src);
        assert_eq!(t.check(&ok), Ok(()), "{name}: the valid Attest credential still satisfies the check");
        assert_eq!(t.check(&other), unavailable, "{name}: inconclusive, not a definitive negative");
    }
    // Two approved issuers: both answer `false` -> definitive; one fails -> inconclusive.
    let m = mock_tzid(&t.e, NORMAL, 0);
    let second = Address::generate(&t.e);
    t.admin_do(|| t.c(&t.policy).set_tzid_source(&m, &vec![&t.e, t.issuer.clone(), second.clone()], &t.scope));
    assert_eq!(t.check(&other), not_verified(), "both issuers answered false");
    MockTzidClient::new(&t.e, &m).set_mode(&CONTRACT_ERROR, &3);
    assert_eq!(t.check(&other), unavailable);
    // An issuer that answers `true` is enough.
    let m2 = t.e.register(MockTzid, ());
    MockTzidClient::new(&t.e, &m2).set(&second, &other, &t.scope, &true);
    t.admin_do(|| t.c(&t.policy).set_tzid_source(&m2, &vec![&t.e, t.issuer.clone(), second.clone()], &t.scope));
    assert_eq!(t.check(&other), Ok(()));
}

// ------------------------------------------------------------------ issuer, scope, schema, subject
#[test]
fn unapproved_issuers_and_attesters_are_not_accepted() {
    let t = world();
    let w = Address::generate(&t.e);
    let unapproved = Address::generate(&t.e);
    t.enroll(&pid(&t.e, 1), &w, None);
    t.issue(&unapproved, &w, &t.scope, NOW + DAY);
    assert_eq!(t.check(&w), not_verified(), "TZID claim from an unapproved issuer");
    let uid = t.attestation(1, &w, |_| {});
    t.replace_uid(&w, &uid);
    assert_eq!(t.check(&w), Ok(()));
    t.edit_attestation(&uid, |a| a.attester = unapproved.clone());
    assert_eq!(t.check(&w), not_verified(), "attestation from an unapproved attester");
}

#[test]
fn wrong_scope_schema_or_value_is_not_accepted() {
    let t = world();
    let w = Address::generate(&t.e);
    t.enroll(&pid(&t.e, 1), &w, None);
    t.issue(&t.issuer, &w, &Symbol::new(&t.e, "otherscope"), NOW + DAY);
    assert_eq!(t.check(&w), not_verified(), "TZID claim with another scope");
    let uid = t.attestation(1, &w, |_| {});
    t.replace_uid(&w, &uid);
    t.edit_attestation(&uid, |a| a.schema_uid = BytesN::from_array(&t.e, &[9u8; 32]));
    assert_eq!(t.check(&w), not_verified(), "attestation of another schema");
    t.edit_attestation(&uid, |a| {
        a.schema_uid = t.schema.clone();
        a.value = String::from_str(&t.e, "{\"instawards\":\"no\"}");
    });
    assert_eq!(t.check(&w), not_verified(), "non-canonical value");
}

#[test]
fn credentials_of_another_subject_are_not_accepted() {
    let t = world();
    let (w1, w2) = (Address::generate(&t.e), Address::generate(&t.e));
    let p = pid(&t.e, 1);
    t.enroll(&p, &w1, None);
    t.link_more(&p, &w2, None);
    // A TZID credential of the participant's OTHER wallet does not satisfy this wallet.
    t.issue(&t.issuer, &w2, &t.scope, NOW + DAY);
    assert_eq!(t.check(&w2), Ok(()));
    assert_eq!(t.check(&w1), not_verified());
    // The source later returns the recorded UID with another subject.
    let uid = t.attestation(1, &w1, |_| {});
    t.replace_uid(&w1, &uid);
    assert_eq!(t.check(&w1), Ok(()));
    t.edit_attestation(&uid, |a| a.subject = w2.clone());
    assert_eq!(t.check(&w1), not_verified());
}

// ------------------------------------------------------------------ enrollment and state
#[test]
fn missing_enrollment_is_rejected_even_with_valid_credentials() {
    let t = world();
    let w = Address::generate(&t.e);
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    let _ = t.attestation(1, &w, |_| {});
    assert_eq!(t.check(&w), policy_err(PolicyError::WalletNotLinked), "a credential alone never enrolls (C4)");
}

#[test]
fn inconsistent_or_undecodable_participant_state_fails_closed() {
    let t = world();
    let e = &t.e;
    let ws: std::vec::Vec<Address> = (0..3).map(|_| Address::generate(e)).collect();
    for (i, w) in ws.iter().enumerate() {
        t.enroll(&pid(e, i as u8 + 1), w, None);
        t.issue(&t.issuer, w, &t.scope, NOW + DAY);
        assert_eq!(t.check(w), Ok(()));
    }
    e.as_contract(&t.policy, || e.storage().persistent().remove(&Key::Participant(pid(e, 1))));
    assert_eq!(t.check(&ws[0]), policy_err(PolicyError::StateMissing), "record missing");
    e.as_contract(&t.policy, || e.storage().persistent().remove(&Key::Enrolled(pid(e, 2))));
    assert_eq!(t.check(&ws[1]), policy_err(PolicyError::StateMissing), "marker missing");
    e.as_contract(&t.policy, || e.storage().persistent().set(&Key::Participant(pid(e, 3)), &7u32));
    let r = t.check(&ws[2]);
    assert!(r.is_err() && r != policy_err(PolicyError::WalletNotLinked), "undecodable record fails closed: {r:?}");
}

#[test]
fn missing_source_configuration_fails_closed() {
    let t = world();
    let w = Address::generate(&t.e);
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    let none = t.instance(false, false);
    t.enroll_at(&none, &pid(&t.e, 1), &w, None);
    assert_eq!(check_at(&t.e, &none, &w), policy_err(PolicyError::NoSourceConfigured));
    // Attest configured but unavailable, TZID not configured: inconclusive.
    let only_attest = t.instance(false, true);
    let uid = t.attestation(1, &w, |_| {});
    t.enroll_at(&only_attest, &pid(&t.e, 1), &w, Some(uid));
    mock_attest_mode(&t, ABORT, 0);
    assert_eq!(check_at(&t.e, &only_attest, &w), policy_err(PolicyError::SourceUnavailable));
}

// ------------------------------------------------------------------ TZID source administration (TASK-017 slice)
/// The address named by the host's authorization-failure diagnostic event of the last
/// invocation (same evidence rule as `test.rs`, review M-02).
fn unauthorized_address(e: &Env) -> Option<Address> {
    let events = e.host().get_diagnostic_events().ok()?;
    for ev in events.0.iter() {
        let ContractEventBody::V0(body) = &ev.event.body;
        let is_auth_error = body.topics.len() == 2
            && matches!(&body.topics[0], ScVal::Symbol(s) if s.0.to_utf8_string_lossy() == "error")
            && body.topics[1] == ScVal::Error(ScError::Auth(ScErrorCode::InvalidAction));
        if let (true, ScVal::Vec(Some(data))) = (is_auth_error, &body.data) {
            if data.len() == 2 && matches!(&data[0], ScVal::String(s) if s.0.to_utf8_string_lossy() == "Unauthorized function call for address") {
                return Address::try_from_val(e, &Val::try_from_val(e, &data[1]).ok()?).ok();
            }
        }
    }
    None
}

#[test]
fn tzid_source_configuration_is_admin_only_validated_and_evented() {
    let t = world();
    let e = &t.e;
    let new_src = t.e.register(MockTzid, ());
    let issuers = vec![e, t.issuer.clone()];
    let args: Vec<Val> = (new_src.clone(), issuers.clone(), t.scope.clone()).into_val(e);
    let token = t.c(&t.policy).token();
    // Operator, token, an approved issuer and the source contract are not the admin.
    for who in [t.op.clone(), token, t.issuer.clone(), t.tzid.clone()] {
        let inv = MockAuthInvoke { contract: &t.policy, fn_name: "set_tzid_source", args: args.clone(), sub_invokes: &[] };
        e.mock_auths(&[MockAuth { address: &who, invoke: &inv }]);
        let r = t.c(&t.policy).try_set_tzid_source(&new_src, &issuers, &t.scope);
        assert!(r.is_err());
        assert_eq!(unauthorized_address(e), Some(t.admin.clone()), "genuine authorization failure of the admin");
        e.set_auths(&[]);
        assert_eq!(t.c(&t.policy).tzid_source().unwrap().contract, t.tzid, "configuration unchanged");
    }
    // Validation (D-3: InvalidConfig).
    let mut too_many: Vec<Address> = Vec::new(e);
    for _ in 0..MAX_ISSUERS + 1 {
        too_many.push_back(Address::generate(e));
    }
    let bad: [(Vec<Address>, Symbol); 4] = [
        (Vec::new(e), t.scope.clone()),
        (too_many, t.scope.clone()),
        (vec![e, t.issuer.clone(), t.issuer.clone()], t.scope.clone()),
        (issuers.clone(), Symbol::new(e, "")),
    ];
    for (iss, scope) in bad.iter() {
        e.mock_all_auths();
        let r = t.c(&t.policy).try_set_tzid_source(&new_src, iss, scope);
        e.set_auths(&[]);
        assert_eq!(r.err().map(|x| x.ok()), Some(Some(pe(PolicyError::InvalidConfig))));
    }
    // Admin, with exactly the admin's authorization: stored and evented.
    let inv = MockAuthInvoke { contract: &t.policy, fn_name: "set_tzid_source", args: args.clone(), sub_invokes: &[] };
    e.mock_auths(&[MockAuth { address: &t.admin, invoke: &inv }]);
    t.c(&t.policy).set_tzid_source(&new_src, &issuers, &t.scope);
    e.set_auths(&[]);
    let mut data: Map<Symbol, Val> = Map::new(e);
    data.set(Symbol::new(e, "contract"), new_src.clone().into_val(e));
    data.set(Symbol::new(e, "scope"), t.scope.clone().into_val(e));
    let expected_topics: Vec<Val> = vec![e, Symbol::new(e, "tzid_source_set").into_val(e)];
    let all = e.events().all();
    let evs = all.filter_by_contract(&t.policy);
    assert_eq!(evs.events().len(), 1, "one configuration event");
    let ev = &evs.events()[0];
    let ContractEventBody::V0(body) = &ev.body;
    let topics: std::vec::Vec<Val> = body.topics.iter().map(|v| Val::try_from_val(e, v).unwrap()).collect();
    let topics_sdk: Vec<Val> = Vec::from_slice(e, &topics);
    assert_eq!(topics_sdk.to_vals(), expected_topics.to_vals());
    let got: Map<Symbol, Val> = Map::try_from_val(e, &Val::try_from_val(e, &body.data).unwrap()).unwrap();
    assert_eq!(got.keys(), data.keys(), "sparse map payload keyed by field name");
    assert_eq!(Address::try_from_val(e, &got.get(Symbol::new(e, "contract")).unwrap()).unwrap(), new_src);
    assert_eq!(Symbol::try_from_val(e, &got.get(Symbol::new(e, "scope")).unwrap()).unwrap(), t.scope);
    assert_eq!(t.c(&t.policy).tzid_source(), Some(TzidSource { contract: new_src, issuers, scope: t.scope.clone() }));
}

// ------------------------------------------------------------------ unrecoverable host failure
/// Outcome of a check run under a finite budget.
#[derive(Debug, PartialEq)]
enum Limited {
    /// The check returned (accepted or rejected with this result).
    Returned(Result<(), Error>),
    /// The host aborted the whole invocation with `Error(Budget, ExceededLimit)`: neither
    /// the policy's `try_` call nor the test's own top-level `try_` can recover it.
    AbortedBudgetExceeded,
}

fn check_with_budget(t: &T, w: &Address) -> Limited {
    t.e.cost_estimate().budget().reset_limits(100_000_000, 40 * 1024 * 1024);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t.check(w)));
    match r {
        Ok(res) => {
            t.e.cost_estimate().budget().reset_unlimited();
            Limited::Returned(res)
        }
        Err(payload) => {
            let msg = payload
                .downcast_ref::<std::string::String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| std::string::String::from(*s)))
                .unwrap_or_default();
            assert!(msg.contains("Error(Budget, ExceededLimit)"), "unexpected abort: {msg}");
            Limited::AbortedBudgetExceeded
        }
    }
}

/// One wallet with a valid Attest credential at the MOCK source, in a fresh host.
fn attest_holder() -> (T, Address) {
    let t = world();
    let w = Address::generate(&t.e);
    let uid = t.attestation(1, &w, |_| {});
    t.enroll(&pid(&t.e, 1), &w, Some(uid));
    (t, w)
}

#[test]
fn unrecoverable_host_failure_fails_closed_and_is_never_eligibility() {
    // Baseline: the same check fits comfortably in the finite budget.
    let (t, w) = attest_holder();
    assert_eq!(check_with_budget(&t, &w), Limited::Returned(Ok(())));
    // MOCK TZID source exhausts the budget: the whole invocation aborts although the Attest
    // credential is valid (no fallback after an unrecoverable failure; PD-C4).
    let (t, w) = attest_holder();
    let burner = mock_tzid(&t.e, BURN, 0);
    t.tzid_source_at(&t.policy, &burner);
    assert_eq!(check_with_budget(&t, &w), Limited::AbortedBudgetExceeded);
    // MOCK Attest source exhausts the budget and there is no TZID claim: aborts.
    let (t, w) = attest_holder();
    mock_attest_mode(&t, BURN, 0);
    assert_eq!(check_with_budget(&t, &w), Limited::AbortedBudgetExceeded);
    // With a valid TZID credential the Attest source is never read (order D-2), so even an
    // unrecoverable Attest condition cannot block it.
    let (t, w) = attest_holder();
    mock_attest_mode(&t, BURN, 0);
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    assert_eq!(check_with_budget(&t, &w), Limited::Returned(Ok(())));
}

// ------------------------------------------------------------------ live reads, no caching
#[test]
fn credential_changes_are_reflected_on_the_next_check() {
    let t = world();
    let w = Address::generate(&t.e);
    let uid1 = t.attestation(1, &w, |_| {});
    t.enroll(&pid(&t.e, 1), &w, Some(uid1.clone()));
    assert_eq!(t.check(&w), Ok(()));
    t.edit_attestation(&uid1, |a| a.revoked = true);
    assert_eq!(t.check(&w), not_verified(), "revocation at the source");
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    assert_eq!(t.check(&w), Ok(()), "issuance at the TZID source, no policy write");
    t.revoke(&t.issuer, &w);
    assert_eq!(t.check(&w), not_verified());
    // Replacement: the new UID is used; the superseded UID is never consulted again.
    t.edit_attestation(&uid1, |a| a.revoked = false);
    let uid2 = t.attestation(2, &w, |_| {});
    t.replace_uid(&w, &uid2);
    assert_eq!(t.check(&w), Ok(()));
    t.edit_attestation(&uid2, |a| a.revoked = true);
    assert_eq!(t.check(&w), not_verified(), "superseded uid1 is valid at the source but not consulted");
    // A fresh TZID claim, then time passes beyond its expiry.
    t.issue(&t.issuer, &w, &t.scope, NOW + 10);
    assert_eq!(t.check(&w), Ok(()));
    t.e.ledger().set_timestamp(NOW + 10);
    assert_eq!(t.check(&w), not_verified());
}

// ------------------------------------------------------------------ token-instance isolation
#[test]
fn token_instances_are_isolated_with_shared_sources() {
    let t = world();
    let w = Address::generate(&t.e);
    let b = t.instance(true, true); // another token's instance, same shared sources
    t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
    t.enroll(&pid(&t.e, 1), &w, None);
    assert_eq!(t.check(&w), Ok(()));
    assert_eq!(check_at(&t.e, &b, &w), policy_err(PolicyError::WalletNotLinked), "enrollment is instance-local");
    t.enroll_at(&b, &pid(&t.e, 1), &w, None);
    assert_eq!(check_at(&t.e, &b, &w), Ok(()));
    // Configuration is instance-local.
    t.admin_do(|| t.c(&t.policy).set_tzid_source(&t.tzid, &vec![&t.e, Address::generate(&t.e)], &t.scope));
    assert_eq!(t.check(&w), not_verified());
    assert_eq!(check_at(&t.e, &b, &w), Ok(()), "B keeps its configuration");
    // A revocation at the shared source affects every instance that relies on it.
    t.revoke(&t.issuer, &w);
    assert_eq!(check_at(&t.e, &b, &w), not_verified());
}

// ------------------------------------------------------------------ read-only and interface
#[test]
fn verification_is_read_only() {
    let t = world();
    let w = Address::generate(&t.e);
    let p = pid(&t.e, 1);
    let uid = t.attestation(1, &w, |a| a.expiration_time = Some(NOW + 400 * DAY));
    t.enroll(&p, &w, Some(uid));
    // Close to the end of every TTL, where any `extend_ttl` would be visible.
    t.e.ledger().set_sequence_number(t.e.ledger().sequence() + 30 * 17_280 - 1_000);
    let ttls = || {
        t.e.as_contract(&t.policy, || {
            let s = t.e.storage().persistent();
            [
                s.get_ttl(&Key::Link(w.clone())),
                s.get_ttl(&Key::Participant(p.clone())),
                s.get_ttl(&Key::Enrolled(p.clone())),
                s.get_ttl(&Key::AttestUid(w.clone())),
                s.get_ttl(&Key::Operator(t.op.clone())),
                t.e.storage().instance().get_ttl(),
            ]
        })
    };
    let before = ttls();
    // Attest path (no TZID claim), then TZID path.
    for tzid_claim in [false, true] {
        if tzid_claim {
            t.issue(&t.issuer, &w, &t.scope, NOW + DAY);
        }
        assert_eq!(t.check(&w), Ok(()), "no authorization is required");
        assert_eq!(t.e.events().all().filter_by_contract(&t.policy).events().len(), 0, "no events");
        assert_eq!(ttls(), before, "no TTL extension");
    }
    let stranger = Address::generate(&t.e);
    assert!(t.check(&stranger).is_err());
    assert_eq!(t.c(&t.policy).wallet_participant(&stranger), None, "no writes on rejection");
}

#[test]
fn remaining_interface_methods_follow_the_pinned_trait() {
    let t = world();
    let v = IdentityVerifierClient::new(&t.e, &t.policy);
    assert_eq!(v.recovery_target(&Address::generate(&t.e)), None, "recovery out of scope");
    t.e.mock_all_auths();
    let r = v.try_set_claim_topics_and_issuers(&Address::generate(&t.e), &t.op);
    t.e.set_auths(&[]);
    assert_eq!(r.err().map(|x| x.ok()), Some(Some(pe(PolicyError::NotSupported))));
    let r = v.try_claim_topics_and_issuers();
    assert_eq!(r.err().map(|x| x.ok()), Some(Some(RWAError::ClaimTopicsAndIssuersNotSet.into())));
}

// ------------------------------------------------------------------ REAL Attest v2 + REAL TZID
// Same TASK-016 offline fixture as `test_attest_v2.rs` (public test-vector key; no key
// material): Attest v2 at its Testnet ID, Testnet network ID, one genuine delegated
// attestation for SUBJECT.
mod real {
    use super::*;
    const V2: &str = "CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD";
    const TESTNET: &str = "Test SDF Network ; September 2015";
    const SUBJECT: &str = "GAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCF6M";
    const ATTESTER: &str = "GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX";
    const SUBMITTER: &str = "GAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTHCM6";
    const AUTHORITY: &str = "GBKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKK3J";
    const DEADLINE: u64 = 1_800_003_600;
    const EXPIRATION: u64 = 1_800_086_400;
    const VALUE: &str = "{\"credential\":\"fixture\",\"level\":1}";
    const UID_NONCE_0: &str = "7aeb6403e6486a10605031cd28f127f879f273c4aaefec0f944394dd64f5df9e";
    const BLS_PUBKEY_G2: &str = "065d09b2ae318199b6e75e2ba69cf006f528801810c8a58cd58aadb8f1b5444f9eeb0ac72e015faac6504e9a75224f221096004e472e2c2d32a5dfd947ed8fd458841ea4fecf757928ddf31986970e7113ed219357e761e8168fda21b5f594b2079d953926f87438fa5c6cc0eef93d7c7693bae5ae11444faaefeaf448ff63ab266f9f83ae90edc25604f4b09a4d2cbc1211b86f1d36d7bedbd2ca78bc5d56a04234b145d1793421c8b0b709b4c7f51e58aacde80df1c1c10089b0ae64b37a08";
    const SIG_WITH_EXPIRATION: &str = "052697eae45a35851c3aea05edc1bca3a5fa297c9b98fc653acbb8b4c5c2be863e5530d4369f56d9b50819618f86ea620a4d34f1053bf6ec3150bf9dfd1fa8976c5aebddc897e5d9c8e6b341c52d18fccb625f6c11d83499a027eafc20d57a15";

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    struct R {
        e: Env,
        attest: Address,
        tzid: Address,
        subject: Address,
        attester: Address,
        uid: BytesN<32>,
        policy: Address,
        issuer: Address,
        scope: Symbol,
    }

    fn real() -> R {
        let e = Env::default();
        e.ledger().set_timestamp(NOW);
        let nid: [u8; 32] = e.crypto().sha256(&Bytes::from_slice(&e, TESTNET.as_bytes())).to_array();
        e.ledger().set_network_id(nid);
        let attest = e.register_at(&Address::from_str(&e, V2), attest_wasm::WASM, ());
        let ac = attest_wasm::Client::new(&e, &attest);
        let authority = Address::from_str(&e, AUTHORITY);
        let attester = Address::from_str(&e, ATTESTER);
        let subject = Address::from_str(&e, SUBJECT);
        e.mock_all_auths(); // third-party setup only
        ac.initialize(&authority);
        let schema = ac.register(&authority, &String::from_str(&e, "fixture-schema"), &None, &true);
        ac.register_bls_key(&attester, &BytesN::from_array(&e, &unhex::<192>(BLS_PUBKEY_G2)));
        ac.attest_by_delegation(
            &Address::from_str(&e, SUBMITTER),
            &attest_wasm::DelegatedAttestationRequest {
                schema_uid: schema.clone(),
                subject: subject.clone(),
                attester: attester.clone(),
                value: String::from_str(&e, VALUE),
                nonce: 0,
                deadline: DEADLINE,
                expiration_time: Some(EXPIRATION),
                signature: BytesN::from_array(&e, &unhex::<96>(SIG_WITH_EXPIRATION)),
            },
        );
        let uid = BytesN::from_array(&e, &unhex::<32>(UID_NONCE_0));
        let tzid = e.register(tzid_wasm::WASM, ());
        let issuer = Address::generate(&e);
        let scope = Symbol::new(&e, "instawards");
        let admin = Address::generate(&e);
        let op = Address::generate(&e);
        let policy = e.register(TzidInstawardsPolicy, (admin, Address::generate(&e)));
        let pc = TzidInstawardsPolicyClient::new(&e, &policy);
        pc.add_operator(&op);
        pc.set_attest_source(&attest, &vec![&e, attester.clone()], &schema, &String::from_str(&e, VALUE));
        pc.set_tzid_source(&tzid, &vec![&e, issuer.clone()], &scope);
        // Enrollment of the fixture subject (a G-account with no private key, which exact
        // `mock_auths` cannot represent): recording mock, then assert who authorized.
        pc.enroll_participant(&op, &pid(&e, 5), &subject, &Some(uid.clone()));
        let signers: std::vec::Vec<Address> = e.auths().iter().map(|(a, _)| a.clone()).collect();
        assert_eq!(signers, std::vec![op, subject.clone()]);
        e.set_auths(&[]);
        R { e, attest, tzid, subject, attester, uid, policy, issuer, scope }
    }

    #[test]
    fn real_attest_v2_definitive_error_codes_match_the_classification() {
        let r = real();
        let ac = attest_wasm::Client::new(&r.e, &r.attest);
        let unknown = BytesN::from_array(&r.e, &[0xAB; 32]);
        assert_eq!(ac.try_get_attestation(&unknown).err().map(|x| x.ok()), Some(Some(attest_wasm::Error::AttestationNotFound)));
        assert_eq!(attest_wasm::Error::AttestationNotFound as u32, ATTEST_NOT_FOUND);
        r.e.ledger().set_timestamp(EXPIRATION + 1);
        assert_eq!(ac.try_get_attestation(&r.uid).err().map(|x| x.ok()), Some(Some(attest_wasm::Error::AttestationExpired)));
        assert_eq!(attest_wasm::Error::AttestationExpired as u32, ATTEST_EXPIRED);
    }

    #[test]
    fn real_sources_or_semantics_with_expiry_and_revocation() {
        let r = real();
        let (e, s) = (&r.e, &r.subject);
        assert_eq!(check_at(e, &r.policy, s), Ok(()), "real Attest v2 credential, no TZID claim");
        // Expiry: rejected at equality by the policy; after it, the source errors (definitive).
        e.ledger().set_timestamp(EXPIRATION);
        assert_eq!(check_at(e, &r.policy, s), not_verified());
        e.ledger().set_timestamp(EXPIRATION + 1);
        assert_eq!(check_at(e, &r.policy, s), not_verified(), "AttestationExpired is not unavailability");
        // A real TZID credential satisfies the check while the real Attest one has expired.
        e.mock_all_auths();
        tzid_wasm::Client::new(e, &r.tzid).issue(&r.issuer, s, &r.scope, &(EXPIRATION + DAY));
        e.set_auths(&[]);
        assert_eq!(check_at(e, &r.policy, s), Ok(()), "real TZID OR expired real Attest");
        // Revocation at both real sources.
        e.ledger().set_timestamp(NOW);
        e.mock_all_auths();
        tzid_wasm::Client::new(e, &r.tzid).revoke(&r.issuer, s, &r.scope);
        e.set_auths(&[]);
        assert_eq!(check_at(e, &r.policy, s), Ok(()), "Attest valid again at NOW");
        e.mock_all_auths();
        attest_wasm::Client::new(e, &r.attest).revoke(&r.attester, &r.uid);
        e.set_auths(&[]);
        assert_eq!(check_at(e, &r.policy, s), not_verified(), "both revoked");
    }
}

// ------------------------------------------------------------------ REAL reference token + compliance
/// Deploys the pinned OpenZeppelin reference token and compliance (unmodified WASM), a
/// policy instance from `register_policy` bound to that token, and runs mint and transfer
/// through the token. Used with the native policy and with the built policy WASM.
fn token_scenario(e: &Env, register_policy: &dyn Fn(&Env, &Address, &Address) -> Address) {
    e.ledger().set_timestamp(NOW);
    let admin = Address::generate(e);
    let manager = Address::generate(e);
    let op = Address::generate(e);
    e.mock_all_auths(); // token and compliance administration: third party, not under test
    let compliance = e.register(compliance_wasm::WASM, (admin.clone(), manager.clone()));
    let placeholder = Address::generate(e);
    let token = e.register(
        token_wasm::WASM,
        (String::from_str(e, "Instawards Test"), String::from_str(e, "IAT"), admin.clone(), manager.clone(), compliance.clone(), placeholder),
    );
    let policy = register_policy(e, &admin, &token);
    let tc = token_wasm::Client::new(e, &token);
    tc.set_identity_verifier(&policy, &manager);
    compliance_wasm::Client::new(e, &compliance).bind_token(&token, &manager);
    assert_eq!(tc.identity_verifier(), policy, "wiring: the token's verifier is this instance");
    let pc = TzidInstawardsPolicyClient::new(e, &policy);
    assert_eq!(pc.token(), token, "the instance is bound to this token");
    let tzid = e.register(tzid_wasm::WASM, ());
    let issuer = Address::generate(e);
    let scope = Symbol::new(e, "instawards");
    pc.add_operator(&op);
    pc.set_tzid_source(&tzid, &vec![e, issuer.clone()], &scope);
    let tz = tzid_wasm::Client::new(e, &tzid);
    let (a, b, stranger) = (Address::generate(e), Address::generate(e), Address::generate(e));
    for (n, w) in [(1u8, &a), (2u8, &b)] {
        pc.enroll_participant(&op, &pid(e, n), w, &None);
        tz.issue(&issuer, w, &scope, &(NOW + DAY));
    }
    // Mint: eligible recipient accepted; unlinked recipient refused, balances unchanged.
    tc.mint(&a, &100, &manager);
    assert_eq!(tc.balance(&a), 100);
    let r = tc.try_mint(&stranger, &5, &manager);
    assert_eq!(r.err().map(|x| x.ok()), Some(Some(pe(PolicyError::WalletNotLinked))), "policy error surfaces through the token");
    assert_eq!(tc.balance(&stranger), 0);
    // Transfer: both sides verified.
    tc.transfer(&a, MuxedAddress::from(b.clone()), &30);
    assert_eq!((tc.balance(&a), tc.balance(&b)), (70, 30));
    tz.revoke(&issuer, &b, &scope);
    let r = tc.try_transfer(&a, MuxedAddress::from(b.clone()), &10);
    assert_eq!(r.err().map(|x| x.ok()), Some(Some(RWAError::IdentityVerificationFailed.into())), "recipient's credential revoked");
    assert_eq!((tc.balance(&a), tc.balance(&b)), (70, 30), "refused transfer changes no balance");
    let r = tc.try_transfer(&b, MuxedAddress::from(a.clone()), &10);
    assert_eq!(r.err().map(|x| x.ok()), Some(Some(RWAError::IdentityVerificationFailed.into())), "sender is verified too");
    assert_eq!((tc.balance(&a), tc.balance(&b)), (70, 30));
    e.set_auths(&[]);
}

#[test]
fn pinned_reference_token_uses_the_native_policy_as_its_verifier() {
    let e = Env::default();
    token_scenario(&e, &|e, admin, token| e.register(TzidInstawardsPolicy, (admin.clone(), token.clone())));
}

/// The same scenario against the BUILT policy WASM. Requires `stellar contract build`
/// (offline) first; ignored by default so a plain `cargo test` never depends on a build
/// artifact. Run with `cargo test -- --ignored`.
#[test]
#[ignore = "requires the release WASM from `stellar contract build`"]
fn pinned_reference_token_uses_the_built_policy_wasm_as_its_verifier() {
    let path = std::format!("{}/target/wasm32v1-none/release/tzid_instawards_policy.wasm", env!("CARGO_MANIFEST_DIR"));
    let wasm = std::fs::read(&path).expect("built policy WASM");
    let e = Env::default();
    let digest = e.crypto().sha256(&Bytes::from_slice(&e, &wasm)).to_array();
    let hex: std::string::String = digest.iter().map(|b| std::format!("{b:02x}")).collect();
    std::println!("policy WASM under test: {path} sha256 {hex}");
    token_scenario(&e, &|e, admin, token| e.register(wasm.as_slice(), (admin.clone(), token.clone())));
}
