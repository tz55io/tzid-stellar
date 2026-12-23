//! Unit tests for the participant model with a stand-in Attest contract.
//!
//! - Calls under test use exact `mock_auths` trees (no blanket `mock_all_auths`); setup
//!   steps that are not under test (deployment, admin configuration) use `mock_all_auths`.
//! - Outcomes are classified without conversion (review M-02): a policy error code, a
//!   GENUINE authorization failure (identified from the host's own diagnostic event, which
//!   names the address that failed to authorize), any other host error, an invocation
//!   error, or a return-value conversion failure are distinct `Fail` values. A test that
//!   expects a policy code receives exactly that code or fails.
//! - The test host runs the real Soroban authorization-matching logic (contract address,
//!   function name and arguments of each authorized invocation) with mocked signatures.
//!   Signature, nonce and expiration handling on Testnet is out of scope offline.
extern crate std;

use super::*;
use crate::storage::{Key, TTL_EXTEND_TO, TTL_THRESHOLD};
use soroban_sdk::{
    contract, contracterror, contractimpl,
    testutils::{storage::Instance as _, storage::Persistent as _, Address as _, Events as _, Ledger as _, MockAuth, MockAuthInvoke},
    vec,
    xdr::{ContractEventBody, ScError, ScErrorCode, ScErrorType, ScVal},
    Address, BytesN, Env, IntoVal, Map, String, Symbol, TryFromVal, Val, Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum MockAttestError {
    NotFound = 16,
}

/// Stand-in for Attest v2 `get_attestation` (same return type as the real contract).
#[contract]
pub struct MockAttest;

#[contractimpl]
impl MockAttest {
    pub fn put(e: Env, key: BytesN<32>, a: Attestation) {
        e.storage().persistent().set(&key, &a);
    }
    pub fn get_attestation(e: Env, attestation_uid: BytesN<32>) -> Result<Attestation, MockAttestError> {
        e.storage().persistent().get(&attestation_uid).ok_or(MockAttestError::NotFound)
    }
}

const NOW: u64 = 1_800_000_000;

/// Contract error as returned by `try_` calls on functions that panic with an error.
pub(crate) fn pe(x: PolicyError) -> soroban_sdk::Error {
    soroban_sdk::Error::from_contract_error(x as u32)
}

// ------------------------------------------------------------------ outcome classification (M-02)
/// How a call under test failed. Nothing is converted into a policy code.
#[derive(Debug, PartialEq)]
pub(crate) enum Fail {
    /// The policy contract failed with this policy error code.
    Policy(PolicyError),
    /// A contract-type error whose code is not a `PolicyError`.
    OtherContract(soroban_sdk::Error),
    /// A genuine authorization failure: the host's diagnostic event
    /// `error / Error(Auth, InvalidAction)` "Unauthorized function call for address" names
    /// this address, and the call failed with the host's escalated error.
    Unauthorized(Address),
    /// Any other non-contract host error (including undecodable state).
    Host(soroban_sdk::Error),
    /// The invocation error could not be converted into an `Error`.
    Invoke(soroban_sdk::InvokeError),
    /// The call succeeded but its return value could not be converted.
    Conversion,
}

fn perr<T>(x: PolicyError) -> Result<T, Fail> {
    Err(Fail::Policy(x))
}

/// The error the native test host reports when a `require_auth` inside the policy fails
/// (the `Error(Auth, InvalidAction)` raised by the host is escalated through the frame).
fn escalated_auth_error() -> soroban_sdk::Error {
    soroban_sdk::Error::from_type_and_code(ScErrorType::Context, ScErrorCode::InvalidAction)
}

/// The address named by the host's authorization-failure diagnostic event of the LAST
/// top-level invocation (diagnostic events are reset on every invocation), if any.
pub(crate) fn unauthorized_address(e: &Env) -> Option<Address> {
    let events = e.host().get_diagnostic_events().ok()?;
    for ev in events.0.iter() {
        let ContractEventBody::V0(body) = &ev.event.body;
        let is_auth_error = body.topics.len() == 2
            && matches!(&body.topics[0], ScVal::Symbol(s) if s.0.to_utf8_string_lossy() == "error")
            && body.topics[1] == ScVal::Error(ScError::Auth(ScErrorCode::InvalidAction));
        if !is_auth_error {
            continue;
        }
        if let ScVal::Vec(Some(data)) = &body.data {
            let named = data.len() == 2
                && matches!(&data[0], ScVal::String(s) if s.0.to_utf8_string_lossy() == "Unauthorized function call for address");
            if named {
                let v = Val::try_from_val(e, &data[1]).ok()?;
                return Address::try_from_val(e, &v).ok();
            }
        }
    }
    None
}

/// Classifies a `try_` result. Must be called immediately after the invocation.
fn classify<T, C>(e: &Env, r: Result<Result<T, C>, Result<soroban_sdk::Error, soroban_sdk::InvokeError>>) -> Result<T, Fail> {
    match r {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(_)) => Err(Fail::Conversion),
        Err(Ok(err)) if err.is_type(ScErrorType::Contract) => match PolicyError::try_from(err) {
            Ok(p) => Err(Fail::Policy(p)),
            Err(_) => Err(Fail::OtherContract(err)),
        },
        Err(Ok(err)) => match unauthorized_address(e) {
            Some(a) if err == escalated_auth_error() => Err(Fail::Unauthorized(a)),
            _ => Err(Fail::Host(err)),
        },
        Err(Err(inv)) => Err(Fail::Invoke(inv)),
    }
}

// ------------------------------------------------------------------ world
struct W {
    e: Env,
    admin: Address,
    op: Address,
    policy: Address,
    attest: Address,
    attester: Address,
    schema: BytesN<32>,
    value: String,
}

impl W {
    fn c(&self) -> TzidInstawardsPolicyClient<'_> {
        TzidInstawardsPolicyClient::new(&self.e, &self.policy)
    }
    fn mock(&self) -> MockAttestClient<'_> {
        MockAttestClient::new(&self.e, &self.attest)
    }
    /// A second, independently deployed instance (another token) with the SAME admin,
    /// the SAME operator and the same Attest source configuration.
    fn second_instance(&self) -> Address {
        let e = &self.e;
        let policy = e.register(TzidInstawardsPolicy, (self.admin.clone(), Address::generate(e)));
        e.mock_all_auths(); // setup only
        let c = TzidInstawardsPolicyClient::new(e, &policy);
        c.add_operator(&self.op);
        c.set_attest_source(&self.attest, &vec![e, self.attester.clone()], &self.schema, &self.value);
        e.set_auths(&[]);
        policy
    }
}

fn pid(e: &Env, n: u8) -> BytesN<32> {
    BytesN::from_array(e, &[n; 32])
}

fn world() -> W {
    let e = Env::default();
    e.ledger().set_timestamp(NOW);
    let admin = Address::generate(&e);
    let op = Address::generate(&e);
    let token = Address::generate(&e);
    let policy = e.register(TzidInstawardsPolicy, (admin.clone(), token));
    let attest = e.register(MockAttest, ());
    let attester = Address::generate(&e);
    let schema = BytesN::from_array(&e, &[7u8; 32]);
    let value = String::from_str(&e, "{\"instawards\":\"eligible\"}");
    e.mock_all_auths(); // setup only
    let c = TzidInstawardsPolicyClient::new(&e, &policy);
    c.add_operator(&op);
    c.set_attest_source(&attest, &vec![&e, attester.clone()], &schema, &value);
    e.set_auths(&[]);
    W { e, admin, op, policy, attest, attester, schema, value }
}

/// Stores an attestation in the stand-in source; returns its UID.
fn attestation(w: &W, n: u8, subject: &Address, f: impl FnOnce(&mut Attestation)) -> BytesN<32> {
    let uid = BytesN::from_array(&w.e, &[n; 32]);
    let mut a = Attestation {
        uid: uid.clone(),
        schema_uid: w.schema.clone(),
        subject: subject.clone(),
        attester: w.attester.clone(),
        value: w.value.clone(),
        nonce: n as u64,
        timestamp: NOW - 1000 + n as u64,
        expiration_time: Some(NOW + 86_400),
        revoked: false,
        revocation_time: None,
    };
    f(&mut a);
    w.mock().put(&uid, &a);
    uid
}

// ------------------------------------------------------------------ exact authorization trees
/// One signer's authorization: `who` authorizes exactly `fname(args)` on `contract`.
struct Sig {
    who: Address,
    contract: Address,
    fname: &'static str,
    args: Vec<Val>,
}

fn sig(who: &Address, contract: &Address, fname: &'static str, args: &Vec<Val>) -> Sig {
    Sig { who: who.clone(), contract: contract.clone(), fname, args: args.clone() }
}

/// Every signer authorizes the same invocation `fname(args)` on `contract`.
fn sigs(signers: &[&Address], contract: &Address, fname: &'static str, args: &Vec<Val>) -> std::vec::Vec<Sig> {
    signers.iter().map(|a| sig(a, contract, fname, args)).collect()
}

/// Runs `f` with exactly the given authorizations, then clears them.
fn with_auths<R>(e: &Env, auth: &[Sig], f: impl FnOnce() -> R) -> R {
    let invokes: std::vec::Vec<MockAuthInvoke> = auth
        .iter()
        .map(|s| MockAuthInvoke { contract: &s.contract, fn_name: s.fname, args: s.args.clone(), sub_invokes: &[] })
        .collect();
    let auths: std::vec::Vec<MockAuth> = auth.iter().zip(invokes.iter()).map(|(s, i)| MockAuth { address: &s.who, invoke: i }).collect();
    e.mock_auths(&auths);
    let r = f();
    e.set_auths(&[]);
    r
}

fn bind_args(e: &Env, op: &Address, p: &BytesN<32>, wallet: &Address, uid: &Option<BytesN<32>>) -> Vec<Val> {
    (op.clone(), p.clone(), wallet.clone(), uid.clone()).into_val(e)
}

/// Calls `fname` (`enroll_participant` or `link_wallet`) on `policy` with exactly `auth`.
#[allow(clippy::too_many_arguments)]
fn call_bind(e: &Env, policy: &Address, fname: &str, op: &Address, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>, auth: &[Sig]) -> Result<(), Fail> {
    with_auths(e, auth, || {
        let c = TzidInstawardsPolicyClient::new(e, policy);
        let r = if fname == "enroll_participant" { c.try_enroll_participant(op, p, wallet, &uid) } else { c.try_link_wallet(op, p, wallet, &uid) };
        classify(e, r)
    })
}

/// Calls `fname` on the world's policy; every signer authorizes exactly this invocation.
fn bind_call(w: &W, fname: &'static str, op: &Address, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>, signers: &[&Address]) -> Result<(), Fail> {
    let args = bind_args(&w.e, op, p, wallet, &uid);
    call_bind(&w.e, &w.policy, fname, op, p, wallet, uid, &sigs(signers, &w.policy, fname, &args))
}

/// Binds a wallet using the entrypoint the participant's state calls for: first
/// enrollment when the participant has no record yet, otherwise an additional link.
/// (The explicit semantics of each entrypoint are tested separately below.)
fn link(w: &W, op: &Address, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>, signers: &[&Address]) -> Result<(), Fail> {
    let fname = if w.c().participant(p).is_none() { "enroll_participant" } else { "link_wallet" };
    bind_call(w, fname, op, p, wallet, uid, signers)
}

fn replace_at(e: &Env, policy: &Address, op: &Address, wallet: &Address, uid: &BytesN<32>, auth: &[Sig]) -> Result<(), Fail> {
    with_auths(e, auth, || classify(e, TzidInstawardsPolicyClient::new(e, policy).try_set_attest_uid(op, wallet, uid)))
}

fn replace(w: &W, op: &Address, wallet: &Address, uid: &BytesN<32>, signers: &[&Address]) -> Result<(), Fail> {
    let args: Vec<Val> = (op.clone(), wallet.clone(), uid.clone()).into_val(&w.e);
    replace_at(&w.e, &w.policy, op, wallet, uid, &sigs(signers, &w.policy, "set_attest_uid", &args))
}

fn remove_operator(w: &W, operator: &Address, signers: &[&Address]) -> Result<(), Fail> {
    let args: Vec<Val> = (operator.clone(),).into_val(&w.e);
    with_auths(&w.e, &sigs(signers, &w.policy, "remove_operator", &args), || classify(&w.e, w.c().try_remove_operator(operator)))
}

fn add_operator(w: &W, operator: &Address, signers: &[&Address]) -> Result<(), Fail> {
    let args: Vec<Val> = (operator.clone(),).into_val(&w.e);
    with_auths(&w.e, &sigs(signers, &w.policy, "add_operator", &args), || classify(&w.e, w.c().try_add_operator(operator)))
}

// ------------------------------------------------------------------ enrollment
#[test]
fn enrollment_requires_operator_and_wallet_authorization_in_the_same_transaction() {
    let w = world();
    let wallet = Address::generate(&w.e);
    let p = pid(&w.e, 1);
    // The operator authorizes first, so with no signature the operator is the one reported.
    let f = "enroll_participant";
    assert_eq!(bind_call(&w, f, &w.op, &p, &wallet, None, &[&w.op]), Err(Fail::Unauthorized(wallet.clone())), "operator alone is not enough");
    assert_eq!(bind_call(&w, f, &w.op, &p, &wallet, None, &[&wallet]), Err(Fail::Unauthorized(w.op.clone())), "wallet alone is not enough");
    assert_eq!(bind_call(&w, f, &w.op, &p, &wallet, None, &[]), Err(Fail::Unauthorized(w.op.clone())), "no authorization");
    assert_eq!(w.c().wallet_participant(&wallet), None);
    assert_eq!(w.c().participant(&p), None);
    // Same state, same arguments: only the authorization set differs, and it now succeeds.
    bind_call(&w, f, &w.op, &p, &wallet, None, &[&w.op, &wallet]).unwrap();
    assert_eq!(w.c().resolve_participant(&wallet), p);
}

#[test]
fn non_operators_cannot_enroll_including_the_admin_without_the_role() {
    let w = world();
    let wallet = Address::generate(&w.e);
    let p = pid(&w.e, 1);
    let stranger = Address::generate(&w.e);
    assert_eq!(link(&w, &stranger, &p, &wallet, None, &[&stranger, &wallet]), perr(PolicyError::NotOperator));
    assert_eq!(link(&w, &w.admin, &p, &wallet, None, &[&w.admin, &wallet]), perr(PolicyError::NotOperator));
    assert_eq!(w.c().wallet_participant(&wallet), None);
}

#[test]
fn operator_management_is_admin_only() {
    let w = world();
    let x = Address::generate(&w.e);
    assert_eq!(add_operator(&w, &x, &[]), Err(Fail::Unauthorized(w.admin.clone())), "no admin authorization");
    assert_eq!(add_operator(&w, &x, &[&x]), Err(Fail::Unauthorized(w.admin.clone())), "a non-admin cannot add itself");
    assert_eq!(add_operator(&w, &x, &[&w.op]), Err(Fail::Unauthorized(w.admin.clone())), "an operator cannot appoint operators");
    assert!(!w.c().is_operator(&x));
    add_operator(&w, &x, &[&w.admin]).unwrap();
    assert!(w.c().is_operator(&x));
}

/// Review M-01: unauthorized removal, and a removed operator loses every privileged
/// participant operation even when it supplies complete signatures.
#[test]
fn operator_removal_is_admin_only_and_removed_operators_lose_every_privilege() {
    let w = world();
    let p = pid(&w.e, 1);
    let w1 = Address::generate(&w.e);
    let uid0 = attestation(&w, 10, &w1, |_| {});
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, Some(uid0.clone()), &[&w.op, &w1]).unwrap();
    let stranger = Address::generate(&w.e);

    assert_eq!(remove_operator(&w, &w.op, &[]), Err(Fail::Unauthorized(w.admin.clone())), "no authorization");
    assert_eq!(remove_operator(&w, &w.op, &[&w.op]), Err(Fail::Unauthorized(w.admin.clone())), "an operator cannot remove itself");
    assert_eq!(remove_operator(&w, &w.op, &[&stranger]), Err(Fail::Unauthorized(w.admin.clone())), "a third party cannot remove it");
    assert!(w.c().is_operator(&w.op), "unauthorized removals change nothing");

    remove_operator(&w, &w.op, &[&w.admin]).unwrap();
    assert!(!w.c().is_operator(&w.op));
    assert_eq!(remove_operator(&w, &w.op, &[&w.admin]), perr(PolicyError::NotOperator), "removing a non-operator");

    // Every privileged participant operation is refused, with complete signatures.
    let (w2, p2) = (Address::generate(&w.e), pid(&w.e, 2));
    let uid1 = attestation(&w, 11, &w1, |_| {});
    assert_eq!(bind_call(&w, "enroll_participant", &w.op, &p2, &w2, None, &[&w.op, &w2]), perr(PolicyError::NotOperator));
    assert_eq!(bind_call(&w, "link_wallet", &w.op, &p, &w2, None, &[&w.op, &w2]), perr(PolicyError::NotOperator));
    assert_eq!(replace(&w, &w.op, &w1, &uid1, &[&w.op]), perr(PolicyError::NotOperator));
    // State unchanged.
    assert_eq!(w.c().participant(&p), Some(Participant { status: ParticipantStatus::Active, wallets: 1 }));
    assert_eq!(w.c().participant(&p2), None);
    assert_eq!(w.c().wallet_participant(&w2), None);
    assert_eq!(w.c().attest_ref(&w1).unwrap().uid, uid0);
}

/// Review M-01: direct `link_wallet` authorization matrix against an EXISTING participant.
#[test]
fn additional_wallet_link_requires_operator_and_wallet_authorization() {
    let w = world();
    let p = pid(&w.e, 1);
    let (w1, w2, w3) = (Address::generate(&w.e), Address::generate(&w.e), Address::generate(&w.e));
    let stranger = Address::generate(&w.e);
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, None, &[&w.op, &w1]).unwrap();
    let unchanged = |case: &str| {
        assert_eq!(w.c().wallet_participant(&w2), None, "no link created ({case})");
        assert_eq!(w.c().participant(&p).unwrap().wallets, 1, "wallet count unchanged ({case})");
        assert_eq!(w.c().resolve_participant(&w1), p, "existing link intact ({case})");
    };
    let f = "link_wallet";

    assert_eq!(bind_call(&w, f, &w.op, &p, &w2, None, &[&w.op]), Err(Fail::Unauthorized(w2.clone())));
    unchanged("operator authorization only");
    assert_eq!(bind_call(&w, f, &w.op, &p, &w2, None, &[&w2]), Err(Fail::Unauthorized(w.op.clone())));
    unchanged("wallet authorization only");
    assert_eq!(bind_call(&w, f, &w.op, &p, &w2, None, &[]), Err(Fail::Unauthorized(w.op.clone())));
    unchanged("neither authorization");
    assert_eq!(bind_call(&w, f, &stranger, &p, &w2, None, &[&stranger, &w2]), perr(PolicyError::NotOperator));
    unchanged("non-operator and wallet authorization");
    assert_eq!(bind_call(&w, f, &w.admin, &p, &w2, None, &[&w.admin, &w2]), perr(PolicyError::NotOperator));
    unchanged("admin without the operator role");
    // The operator's authorization is bound to the arguments: authorizing a link of w3
    // does not authorize a link of w2.
    let for_w3 = bind_args(&w.e, &w.op, &p, &w3, &None);
    let for_w2 = bind_args(&w.e, &w.op, &p, &w2, &None);
    let mismatched = [sig(&w.op, &w.policy, f, &for_w3), sig(&w2, &w.policy, f, &for_w2)];
    assert_eq!(call_bind(&w.e, &w.policy, f, &w.op, &p, &w2, None, &mismatched), Err(Fail::Unauthorized(w.op.clone())));
    unchanged("operator authorization bound to another wallet");

    // Both valid authorizations.
    bind_call(&w, f, &w.op, &p, &w2, None, &[&w.op, &w2]).unwrap();
    assert_eq!(w.c().resolve_participant(&w2), p);
    assert_eq!(w.c().participant(&p).unwrap().wallets, 2);
}

#[test]
fn bindings_are_permanent_no_relink_to_any_participant() {
    let w = world();
    let wallet = Address::generate(&w.e);
    link(&w, &w.op, &pid(&w.e, 1), &wallet, None, &[&w.op, &wallet]).unwrap();
    assert_eq!(link(&w, &w.op, &pid(&w.e, 1), &wallet, None, &[&w.op, &wallet]), perr(PolicyError::AlreadyLinked));
    assert_eq!(link(&w, &w.op, &pid(&w.e, 2), &wallet, None, &[&w.op, &wallet]), perr(PolicyError::AlreadyLinked));
    assert_eq!(w.c().resolve_participant(&wallet), pid(&w.e, 1));
    assert_eq!(w.c().participant(&pid(&w.e, 1)).unwrap().wallets, 1);
    assert_eq!(w.c().participant(&pid(&w.e, 2)), None);
}

#[test]
fn several_wallets_per_participant_up_to_the_bound() {
    let w = world();
    let p = pid(&w.e, 3);
    for _ in 0..MAX_WALLETS_PER_PARTICIPANT {
        let wallet = Address::generate(&w.e);
        link(&w, &w.op, &p, &wallet, None, &[&w.op, &wallet]).unwrap();
    }
    let extra = Address::generate(&w.e);
    assert_eq!(link(&w, &w.op, &p, &extra, None, &[&w.op, &extra]), perr(PolicyError::TooManyWallets));
    let rec = w.c().participant(&p).unwrap();
    assert_eq!((rec.status, rec.wallets), (ParticipantStatus::Active, MAX_WALLETS_PER_PARTICIPANT));
}

#[test]
fn all_zero_participant_reference_is_refused() {
    let w = world();
    let wallet = Address::generate(&w.e);
    assert_eq!(link(&w, &w.op, &pid(&w.e, 0), &wallet, None, &[&w.op, &wallet]), perr(PolicyError::InvalidParticipantRef));
}

#[test]
fn lifecycle_events_only_and_no_events_on_reads() {
    let w = world();
    let wallet = Address::generate(&w.e);
    link(&w, &w.op, &pid(&w.e, 1), &wallet, None, &[&w.op, &wallet]).unwrap();
    assert_eq!(w.e.events().all().events().len(), 2, "participant_enrolled + wallet_linked");
    let wallet2 = Address::generate(&w.e);
    let uid = attestation(&w, 10, &wallet2, |_| {});
    link(&w, &w.op, &pid(&w.e, 1), &wallet2, Some(uid), &[&w.op, &wallet2]).unwrap();
    assert_eq!(w.e.events().all().events().len(), 2, "wallet_linked + credential_ref_updated");
    w.c().resolve_participant(&wallet);
    assert_eq!(w.e.events().all().events().len(), 0, "reads emit nothing");
}

/// TASK-015.D1: the wire schema of every event, built by hand (not from the event structs),
/// so a change of topics, field names or data format fails here. Data is a map keyed by
/// field name; it is SPARSE: an `Option` field that is `None` is omitted.
#[test]
fn event_topics_and_payloads_match_the_interface() {
    let w = world();
    let e = &w.e;
    let sym = |s: &str| -> Val { Symbol::new(e, s).into_val(e) };
    let data = |pairs: &[(&str, Val)]| -> Val {
        let mut m: Map<Symbol, Val> = Map::new(e);
        for (k, v) in pairs {
            m.set(Symbol::new(e, k), *v);
        }
        m.into_val(e)
    };
    let p = pid(e, 1);
    let pv: Val = p.clone().into_val(e);
    let (w1, w2) = (Address::generate(e), Address::generate(e));
    let uid1 = attestation(&w, 10, &w1, |_| {});
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, Some(uid1.clone()), &[&w.op, &w1]).unwrap();
    assert_eq!(
        e.events().all(),
        vec![
            e,
            (w.policy.clone(), vec![e, sym("participant_enrolled"), pv], data(&[])),
            (w.policy.clone(), vec![e, sym("wallet_linked"), pv], data(&[("wallet", w1.to_val())])),
            (w.policy.clone(), vec![e, sym("credential_ref_updated"), pv], data(&[("new_uid", uid1.to_val()), ("wallet", w1.to_val())])),
        ]
    );
    bind_call(&w, "link_wallet", &w.op, &p, &w2, None, &[&w.op, &w2]).unwrap();
    assert_eq!(e.events().all(), vec![e, (w.policy.clone(), vec![e, sym("wallet_linked"), pv], data(&[("wallet", w2.to_val())]))]);
    let uid2 = attestation(&w, 11, &w1, |_| {});
    replace(&w, &w.op, &w1, &uid2, &[&w.op]).unwrap();
    assert_eq!(
        e.events().all(),
        vec![
            e,
            (
                w.policy.clone(),
                vec![e, sym("credential_ref_updated"), pv],
                data(&[("new_uid", uid2.to_val()), ("old_uid", uid1.to_val()), ("wallet", w1.to_val())])
            )
        ]
    );
    let x = Address::generate(e);
    add_operator(&w, &x, &[&w.admin]).unwrap();
    assert_eq!(e.events().all(), vec![e, (w.policy.clone(), vec![e, sym("operator_added"), x.to_val()], data(&[]))]);
    remove_operator(&w, &x, &[&w.admin]).unwrap();
    assert_eq!(e.events().all(), vec![e, (w.policy.clone(), vec![e, sym("operator_removed"), x.to_val()], data(&[]))]);
    e.mock_all_auths();
    w.c().set_attest_source(&w.attest, &vec![e, w.attester.clone()], &w.schema, &w.value);
    e.set_auths(&[]);
    assert_eq!(
        e.events().all(),
        vec![e, (w.policy.clone(), vec![e, sym("attest_source_set")], data(&[("contract", w.attest.to_val()), ("schema_uid", w.schema.to_val())]))]
    );
}

// ------------------------------------------------------------------ fail-closed state
#[test]
fn resolution_fails_closed() {
    let w = world();
    let wallet = Address::generate(&w.e);
    assert_eq!(w.c().try_resolve_participant(&wallet), Err(Ok(pe(PolicyError::WalletNotLinked))));
    // Inconsistent state: a link whose participant record is missing.
    let orphan = Address::generate(&w.e);
    w.e.as_contract(&w.policy, || {
        w.e.storage().persistent().set(&Key::Link(orphan.clone()), &pid(&w.e, 9));
    });
    assert_eq!(w.c().try_resolve_participant(&orphan), Err(Ok(pe(PolicyError::StateMissing))));
    // ... and it cannot be "repaired" by linking the same wallet again.
    assert_eq!(link(&w, &w.op, &pid(&w.e, 9), &orphan, None, &[&w.op, &orphan]), perr(PolicyError::AlreadyLinked));
}

/// Review L-01. Undecodable entries fail closed, but the SDK's typed conversion aborts
/// before the contract's own checks, so NO specific policy code is guaranteed (the test
/// asserts only that the call fails, is not a success-shaped "not linked", and writes
/// nothing). A marker that decodes but is not `true` is a logical inconsistency the
/// contract detects: exactly `StateMissing`.
#[test]
fn undecodable_participant_state_fails_closed() {
    let w = world();
    let not_absent = |r: &Result<BytesN<32>, Fail>| r.is_err() && *r != perr(PolicyError::WalletNotLinked);
    let resolve = |wallet: &Address| classify(&w.e, w.c().try_resolve_participant(wallet));
    // Undecodable participant record.
    let (w1, w1b) = (Address::generate(&w.e), Address::generate(&w.e));
    link(&w, &w.op, &pid(&w.e, 1), &w1, None, &[&w.op, &w1]).unwrap();
    w.e.as_contract(&w.policy, || w.e.storage().persistent().set(&Key::Participant(pid(&w.e, 1)), &7u32));
    assert!(not_absent(&resolve(&w1)), "undecodable record");
    assert!(bind_call(&w, "link_wallet", &w.op, &pid(&w.e, 1), &w1b, None, &[&w.op, &w1b]).is_err());
    assert_eq!(w.c().wallet_participant(&w1b), None, "nothing linked");
    // Undecodable enrollment marker.
    let (w2, w2b) = (Address::generate(&w.e), Address::generate(&w.e));
    link(&w, &w.op, &pid(&w.e, 2), &w2, None, &[&w.op, &w2]).unwrap();
    w.e.as_contract(&w.policy, || w.e.storage().persistent().set(&Key::Enrolled(pid(&w.e, 2)), &7u32));
    assert!(not_absent(&resolve(&w2)), "undecodable marker");
    assert!(bind_call(&w, "enroll_participant", &w.op, &pid(&w.e, 2), &w2b, None, &[&w.op, &w2b]).is_err());
    assert_eq!(w.c().wallet_participant(&w2b), None, "nothing linked");
    assert_eq!(w.c().participant(&pid(&w.e, 2)).unwrap().wallets, 1, "record not rewritten");
    // Marker that decodes but is not `true`: detected inconsistency.
    let (w3, w3b) = (Address::generate(&w.e), Address::generate(&w.e));
    link(&w, &w.op, &pid(&w.e, 3), &w3, None, &[&w.op, &w3]).unwrap();
    w.e.as_contract(&w.policy, || w.e.storage().persistent().set(&Key::Enrolled(pid(&w.e, 3)), &false));
    assert_eq!(resolve(&w3), perr(PolicyError::StateMissing));
    assert_eq!(bind_call(&w, "link_wallet", &w.op, &pid(&w.e, 3), &w3b, None, &[&w.op, &w3b]), perr(PolicyError::StateMissing));
    assert_eq!(bind_call(&w, "enroll_participant", &w.op, &pid(&w.e, 3), &w3b, None, &[&w.op, &w3b]), perr(PolicyError::StateMissing));
}

fn ttl(w: &W, policy: &Address, k: Key) -> u32 {
    w.e.as_contract(policy, || w.e.storage().persistent().get_ttl(&k))
}

fn instance_ttl(w: &W) -> u32 {
    w.e.as_contract(&w.policy, || w.e.storage().instance().get_ttl())
}

fn advance(w: &W, ledgers: u32) {
    let seq = w.e.ledger().sequence();
    w.e.ledger().set_sequence_number(seq + ledgers);
}

#[test]
fn writes_extend_ttl_of_link_participant_and_uid_entries() {
    let w = world();
    let wallet = Address::generate(&w.e);
    let p = pid(&w.e, 1);
    let uid = attestation(&w, 10, &wallet, |_| {});
    link(&w, &w.op, &p, &wallet, Some(uid), &[&w.op, &wallet]).unwrap();
    for k in [Key::Link(wallet.clone()), Key::Participant(p.clone()), Key::Enrolled(p.clone()), Key::AttestUid(wallet.clone()), Key::Operator(w.op.clone())] {
        assert_eq!(ttl(&w, &w.policy, k), TTL_EXTEND_TO);
    }
    assert_eq!(instance_ttl(&w), TTL_EXTEND_TO);
}

/// Review L-02. `extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO)` acts only when the remaining TTL
/// is at or below the threshold (the 30-day value is a target, not a reset on every
/// write). Each write renews exactly the entries it reads or writes for the participant
/// concerned (operator membership, marker, record, that wallet's link and UID slot) plus the instance; other wallets'
/// links and UID slots are not touched (runbook extension covers them).
#[test]
fn ttl_is_renewed_below_the_threshold_on_exactly_the_entries_each_write_touches() {
    let w = world();
    let p = pid(&w.e, 1);
    let (w1, w2, w3) = (Address::generate(&w.e), Address::generate(&w.e), Address::generate(&w.e));
    let uid1 = attestation(&w, 10, &w1, |_| {});
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, Some(uid1), &[&w.op, &w1]).unwrap();
    let t = |k: Key| ttl(&w, &w.policy, k);
    let op_k = || Key::Operator(w.op.clone());
    let marker = || Key::Enrolled(p.clone());
    let record = || Key::Participant(p.clone());

    // Above the threshold: a write that touches the participant does not extend.
    advance(&w, 1_000);
    bind_call(&w, "link_wallet", &w.op, &p, &w2, None, &[&w.op, &w2]).unwrap();
    for k in [op_k(), marker(), record()] {
        assert_eq!(t(k), TTL_EXTEND_TO - 1_000, "not reset above the threshold");
    }
    assert_eq!(t(Key::Link(w2.clone())), TTL_EXTEND_TO, "new entry extended to the target");

    // Just below the threshold.
    advance(&w, TTL_EXTEND_TO - 1_000 - TTL_THRESHOLD + 1);
    for k in [op_k(), marker(), record(), Key::Link(w1.clone()), Key::AttestUid(w1.clone())] {
        assert_eq!(t(k), TTL_THRESHOLD - 1);
    }
    // link_wallet renews the operator, marker, record and the new link (and the instance).
    bind_call(&w, "link_wallet", &w.op, &p, &w3, None, &[&w.op, &w3]).unwrap();
    for k in [op_k(), marker(), record(), Key::Link(w3.clone())] {
        assert_eq!(t(k), TTL_EXTEND_TO, "renewed by link_wallet");
    }
    assert_eq!(instance_ttl(&w), TTL_EXTEND_TO);
    // ... but not another wallet's link or UID slot, which it neither reads nor writes.
    assert_eq!(t(Key::Link(w1.clone())), TTL_THRESHOLD - 1);
    assert_eq!(t(Key::AttestUid(w1.clone())), TTL_THRESHOLD - 1);

    // set_attest_uid renews that wallet's link and UID slot.
    let uid2 = attestation(&w, 11, &w1, |_| {});
    replace(&w, &w.op, &w1, &uid2, &[&w.op]).unwrap();
    assert_eq!(t(Key::Link(w1.clone())), TTL_EXTEND_TO);
    assert_eq!(t(Key::AttestUid(w1.clone())), TTL_EXTEND_TO);
    assert_eq!(w.c().participant(&p), Some(Participant { status: ParticipantStatus::Active, wallets: 3 }));
}

#[test]
fn archived_state_never_reads_as_absent_or_default() {
    let w = world();
    let p = pid(&w.e, 1);
    let (w1, w2) = (Address::generate(&w.e), Address::generate(&w.e));
    let uid = attestation(&w, 10, &w1, |_| {});
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, Some(uid), &[&w.op, &w1]).unwrap();
    bind_call(&w, "link_wallet", &w.op, &p, &w2, None, &[&w.op, &w2]).unwrap();
    let record = w.c().participant(&p).unwrap();
    let uid_slot = w.c().attest_ref(&w1).unwrap();
    advance(&w, TTL_EXTEND_TO + TTL_THRESHOLD + 10);
    // The entries' TTLs have lapsed. The host either restores them (protocol 23+
    // automatic restoration, emulated by the test host) with their ORIGINAL values, or the
    // call fails. Archived state must never read as absent ("not linked") or as a default.
    // Offline evidence only: Testnet restoration is qualified in TASK-013/025.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.c().try_resolve_participant(&w1)));
    match r {
        Ok(Ok(Ok(got))) => {
            assert_eq!(got, p, "restored with its original value");
            // Review L-02: the complete participant state is preserved, not only the link.
            assert_eq!(w.c().participant(&p), Some(record), "record (status, wallet count) preserved");
            assert_eq!(w.c().wallet_participant(&w2), Some(p.clone()), "other links preserved");
            assert_eq!(w.c().attest_ref(&w1), Some(uid_slot), "UID slot and issuance time preserved");
            assert!(w.c().is_operator(&w.op), "operator membership preserved");
            let marker: Option<bool> = w.e.as_contract(&w.policy, || w.e.storage().persistent().get(&Key::Enrolled(p.clone())));
            assert_eq!(marker, Some(true), "enrollment marker preserved");
            // ... and still enforced.
            let w3 = Address::generate(&w.e);
            assert_eq!(bind_call(&w, "enroll_participant", &w.op, &p, &w3, None, &[&w.op, &w3]), perr(PolicyError::AlreadyEnrolled));
            assert_eq!(bind_call(&w, "link_wallet", &w.op, &pid(&w.e, 2), &w1, None, &[&w.op, &w1]), perr(PolicyError::AlreadyLinked));
        }
        Ok(Ok(Err(_))) => panic!("conversion error"),
        Ok(Err(Ok(err))) => assert_ne!(err, pe(PolicyError::WalletNotLinked), "archived link read as absent"),
        _ => {} // the call failed: fail closed
    }
    assert_ne!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.c().try_wallet_participant(&w1))).ok().and_then(|r| r.ok()).and_then(|r| r.ok()),
        Some(None),
        "archived link must not read as absent"
    );
}

// ------------------------------------------------------------------ Attest UID: validation
#[test]
fn attest_uid_at_enrollment_is_validated_and_stored() {
    let w = world();
    let wallet = Address::generate(&w.e);
    let uid = attestation(&w, 10, &wallet, |_| {});
    link(&w, &w.op, &pid(&w.e, 1), &wallet, Some(uid.clone()), &[&w.op, &wallet]).unwrap();
    let r = w.c().attest_ref(&wallet).unwrap();
    assert_eq!((r.uid, r.issued_at), (uid, NOW - 1000 + 10));
}

#[test]
fn every_attest_acceptance_rule_is_enforced() {
    let w = world();
    let other = Address::generate(&w.e);
    let rogue = Address::generate(&w.e);
    let cases: std::vec::Vec<(u8, PolicyError, std::boxed::Box<dyn Fn(&mut Attestation)>)> = std::vec![
        (20, PolicyError::CredentialSubjectMismatch, std::boxed::Box::new(move |a: &mut Attestation| a.subject = other.clone())),
        (21, PolicyError::CredentialAttesterNotApproved, std::boxed::Box::new(move |a: &mut Attestation| a.attester = rogue.clone())),
        (22, PolicyError::CredentialSchemaMismatch, std::boxed::Box::new(|a: &mut Attestation| a.schema_uid = BytesN::from_array(a.schema_uid.env(), &[8u8; 32]))),
        (23, PolicyError::CredentialValueNotPositive, std::boxed::Box::new(|a: &mut Attestation| a.value = String::from_str(a.value.env(), "{\"instawards\":\"ineligible\"}"))),
        (24, PolicyError::CredentialRevoked, std::boxed::Box::new(|a: &mut Attestation| { a.revoked = true; a.revocation_time = Some(NOW - 1); })),
        (25, PolicyError::CredentialNoExpiration, std::boxed::Box::new(|a: &mut Attestation| a.expiration_time = None)),
        (26, PolicyError::CredentialExpired, std::boxed::Box::new(|a: &mut Attestation| a.expiration_time = Some(NOW))),
        (27, PolicyError::CredentialExpired, std::boxed::Box::new(|a: &mut Attestation| a.expiration_time = Some(NOW - 1))),
        (28, PolicyError::CredentialUidMismatch, std::boxed::Box::new(|a: &mut Attestation| a.uid = BytesN::from_array(a.uid.env(), &[99u8; 32]))),
    ];
    for (n, expected, f) in cases {
        let wallet = Address::generate(&w.e);
        let uid = attestation(&w, n, &wallet, |a| f(a));
        assert_eq!(link(&w, &w.op, &pid(&w.e, 1), &wallet, Some(uid), &[&w.op, &wallet]), perr(expected), "case {n}");
        assert_eq!(w.c().wallet_participant(&wallet), None, "rejected enrollment writes nothing (case {n})");
    }
    // Expiration one second in the future is accepted (boundary).
    let wallet = Address::generate(&w.e);
    let uid = attestation(&w, 29, &wallet, |a| a.expiration_time = Some(NOW + 1));
    link(&w, &w.op, &pid(&w.e, 1), &wallet, Some(uid), &[&w.op, &wallet]).unwrap();
    // Unknown UID at the source (a recoverable source error): no positive result.
    let wallet = Address::generate(&w.e);
    let missing = BytesN::from_array(&w.e, &[77u8; 32]);
    assert_eq!(link(&w, &w.op, &pid(&w.e, 1), &wallet, Some(missing), &[&w.op, &wallet]), perr(PolicyError::CredentialUnavailable));
}

#[test]
fn attest_uid_without_configured_source_is_refused() {
    let e = Env::default();
    let admin = Address::generate(&e);
    let op = Address::generate(&e);
    let policy = e.register(TzidInstawardsPolicy, (admin, Address::generate(&e)));
    e.mock_all_auths();
    let c = TzidInstawardsPolicyClient::new(&e, &policy);
    c.add_operator(&op);
    let wallet = Address::generate(&e);
    let r = c.try_enroll_participant(&op, &pid(&e, 1), &wallet, &Some(BytesN::from_array(&e, &[1u8; 32])));
    assert_eq!(r, Err(Ok(pe(PolicyError::AttestNotConfigured))));
}

// ------------------------------------------------------------------ Attest UID: replacement
#[test]
fn replacement_changes_only_the_uid_slot_and_emits_an_event() {
    let w = world();
    let wallet = Address::generate(&w.e);
    let old = attestation(&w, 10, &wallet, |_| {});
    link(&w, &w.op, &pid(&w.e, 1), &wallet, Some(old.clone()), &[&w.op, &wallet]).unwrap();
    let before = w.c().participant(&pid(&w.e, 1)).unwrap();
    let new = attestation(&w, 11, &wallet, |_| {});
    replace(&w, &w.op, &wallet, &new, &[&w.op]).unwrap();
    assert_eq!(w.e.events().all().events().len(), 1, "credential_ref_updated");
    assert_eq!(w.c().attest_ref(&wallet).unwrap().uid, new);
    assert_eq!(w.c().resolve_participant(&wallet), pid(&w.e, 1), "ownership unchanged");
    assert_eq!(w.c().participant(&pid(&w.e, 1)).unwrap(), before, "participant record (status) unchanged");
}

#[test]
fn replacement_refuses_rollback_same_uid_and_equal_timestamp() {
    let w = world();
    let wallet = Address::generate(&w.e);
    let older = attestation(&w, 10, &wallet, |_| {});
    let current = attestation(&w, 12, &wallet, |_| {});
    link(&w, &w.op, &pid(&w.e, 1), &wallet, Some(current.clone()), &[&w.op, &wallet]).unwrap();
    assert_eq!(replace(&w, &w.op, &wallet, &older, &[&w.op]), perr(PolicyError::CredentialNotNewer), "rollback");
    assert_eq!(replace(&w, &w.op, &wallet, &current, &[&w.op]), perr(PolicyError::CredentialNotNewer), "same uid");
    let same_time = attestation(&w, 13, &wallet, |a| a.timestamp = NOW - 1000 + 12);
    assert_eq!(replace(&w, &w.op, &wallet, &same_time, &[&w.op]), perr(PolicyError::CredentialNotNewer), "equal timestamp");
    assert_eq!(w.c().attest_ref(&wallet).unwrap().uid, current);
}

#[test]
fn replacement_requires_operator_authorization_and_a_linked_wallet() {
    let w = world();
    let wallet = Address::generate(&w.e);
    link(&w, &w.op, &pid(&w.e, 1), &wallet, None, &[&w.op, &wallet]).unwrap();
    let uid = attestation(&w, 10, &wallet, |_| {});
    assert_eq!(replace(&w, &w.op, &wallet, &uid, &[]), Err(Fail::Unauthorized(w.op.clone())), "no operator authorization");
    assert_eq!(replace(&w, &w.op, &wallet, &uid, &[&wallet]), Err(Fail::Unauthorized(w.op.clone())), "the wallet cannot replace on its own");
    assert_eq!(w.c().attest_ref(&wallet), None);
    let stranger = Address::generate(&w.e);
    assert_eq!(replace(&w, &stranger, &wallet, &uid, &[&stranger]), perr(PolicyError::NotOperator));
    let unlinked = Address::generate(&w.e);
    let uid2 = attestation(&w, 11, &unlinked, |_| {});
    assert_eq!(replace(&w, &w.op, &unlinked, &uid2, &[&w.op]), perr(PolicyError::WalletNotLinked));
    replace(&w, &w.op, &wallet, &uid, &[&w.op]).unwrap();
}

#[test]
fn replacement_cannot_point_a_wallet_at_another_subjects_credential() {
    let w = world();
    let wallet = Address::generate(&w.e);
    let victim = Address::generate(&w.e);
    link(&w, &w.op, &pid(&w.e, 1), &wallet, None, &[&w.op, &wallet]).unwrap();
    let theirs = attestation(&w, 10, &victim, |_| {});
    assert_eq!(replace(&w, &w.op, &wallet, &theirs, &[&w.op]), perr(PolicyError::CredentialSubjectMismatch));
}

// ------------------------------------------------------------------ per-token instance isolation
/// Role and storage isolation between instances: A's operator has no role in B and A's
/// links are not visible in B. (Authorization-tree replay across instances is tested in
/// `authorization_bound_to_instance_a_is_rejected_by_instance_b`.)
#[test]
fn instances_are_isolated_per_token() {
    let w = world();
    let token_b = Address::generate(&w.e);
    let admin_b = Address::generate(&w.e);
    let policy_b = w.e.register(TzidInstawardsPolicy, (admin_b, token_b.clone()));
    let b = TzidInstawardsPolicyClient::new(&w.e, &policy_b);
    assert_eq!(b.token(), token_b);
    let wallet = Address::generate(&w.e);
    link(&w, &w.op, &pid(&w.e, 1), &wallet, None, &[&w.op, &wallet]).unwrap();
    assert!(!b.is_operator(&w.op));
    assert_eq!(b.wallet_participant(&wallet), None);
    let args = bind_args(&w.e, &w.op, &pid(&w.e, 1), &wallet, &None);
    let auth = sigs(&[&w.op, &wallet], &policy_b, "enroll_participant", &args);
    assert_eq!(call_bind(&w.e, &policy_b, "enroll_participant", &w.op, &pid(&w.e, 1), &wallet, None, &auth), perr(PolicyError::NotOperator));
}

/// Review M-03 (AT-16). Two instances with the SAME operator role and the SAME wallet.
/// Authorization trees bound to instance A are rejected when invoking instance B (for
/// enrollment, additional linking and UID replacement), leaving B unchanged; correctly
/// bound B authorization then succeeds, and the two instances keep independent state.
/// This is INSTANCE isolation only. End-to-end token suspension isolation (AT-29) depends
/// on suspension (TASK-007, after SDF confirmation) and on token wiring (TASK-019).
#[test]
fn authorization_bound_to_instance_a_is_rejected_by_instance_b() {
    let w = world();
    let (a, b) = (w.policy.clone(), w.second_instance());
    let e = &w.e;
    let cb = TzidInstawardsPolicyClient::new(e, &b);
    assert!(cb.is_operator(&w.op), "the same operator holds the role in both instances");
    let (p, wallet, wallet2) = (pid(e, 1), Address::generate(e), Address::generate(e));
    let (en, li) = ("enroll_participant", "link_wallet");
    let args = bind_args(e, &w.op, &p, &wallet, &None);
    let bound = |op_to: &Address, wallet_to: &Address, f: &'static str, args: &Vec<Val>, wallet: &Address| {
        std::vec![sig(&w.op, op_to, f, args), sig(wallet, wallet_to, f, args)]
    };

    // Enrollment in A with A-bound authorization.
    call_bind(e, &a, en, &w.op, &p, &wallet, None, &bound(&a, &a, en, &args, &wallet)).unwrap();
    // Replayed against B: rejected; mixed bindings too.
    assert_eq!(call_bind(e, &b, en, &w.op, &p, &wallet, None, &bound(&a, &a, en, &args, &wallet)), Err(Fail::Unauthorized(w.op.clone())));
    assert_eq!(call_bind(e, &b, en, &w.op, &p, &wallet, None, &bound(&b, &a, en, &args, &wallet)), Err(Fail::Unauthorized(wallet.clone())));
    assert_eq!(call_bind(e, &b, en, &w.op, &p, &wallet, None, &bound(&a, &b, en, &args, &wallet)), Err(Fail::Unauthorized(w.op.clone())));
    assert_eq!(cb.wallet_participant(&wallet), None, "B unchanged");
    assert_eq!(cb.participant(&p), None, "B unchanged");

    // Correctly bound B authorization succeeds; the instances hold independent records.
    call_bind(e, &b, en, &w.op, &p, &wallet, None, &bound(&b, &b, en, &args, &wallet)).unwrap();
    assert_eq!(cb.resolve_participant(&wallet), p);

    // Additional link: A-bound authorization is rejected by B.
    let args2 = bind_args(e, &w.op, &p, &wallet2, &None);
    call_bind(e, &a, li, &w.op, &p, &wallet2, None, &bound(&a, &a, li, &args2, &wallet2)).unwrap();
    assert_eq!(call_bind(e, &b, li, &w.op, &p, &wallet2, None, &bound(&a, &a, li, &args2, &wallet2)), Err(Fail::Unauthorized(w.op.clone())));
    assert_eq!(cb.wallet_participant(&wallet2), None);
    assert_eq!(cb.participant(&p).unwrap().wallets, 1, "B count unchanged");
    assert_eq!(w.c().participant(&p).unwrap().wallets, 2, "A count independent");

    // UID replacement: A-bound operator authorization is rejected by B.
    let uid = attestation(&w, 10, &wallet, |_| {});
    let rargs: Vec<Val> = (w.op.clone(), wallet.clone(), uid.clone()).into_val(e);
    replace_at(e, &a, &w.op, &wallet, &uid, &[sig(&w.op, &a, "set_attest_uid", &rargs)]).unwrap();
    assert_eq!(replace_at(e, &b, &w.op, &wallet, &uid, &[sig(&w.op, &a, "set_attest_uid", &rargs)]), Err(Fail::Unauthorized(w.op.clone())));
    assert_eq!(cb.attest_ref(&wallet), None, "B UID slot unchanged");
    replace_at(e, &b, &w.op, &wallet, &uid, &[sig(&w.op, &b, "set_attest_uid", &rargs)]).unwrap();
    assert_eq!(cb.attest_ref(&wallet).unwrap().uid, uid);
}

#[test]
fn attest_source_configuration_is_admin_only_and_validated() {
    let w = world();
    let atts = vec![&w.e, w.attester.clone()];
    let before = w.c().attest_source();
    assert_eq!(classify(&w.e, w.c().try_set_attest_source(&w.attest, &atts, &w.schema, &w.value)), Err(Fail::Unauthorized(w.admin.clone())), "no admin auth");
    assert_eq!(w.c().attest_source(), before);
    w.e.mock_all_auths();
    let empty: Vec<Address> = Vec::new(&w.e);
    assert_eq!(w.c().try_set_attest_source(&w.attest, &empty, &w.schema, &w.value), Err(Ok(pe(PolicyError::InvalidConfig))));
    assert_eq!(
        w.c().try_set_attest_source(&w.attest, &atts, &w.schema, &String::from_str(&w.e, "")),
        Err(Ok(pe(PolicyError::InvalidConfig)))
    );
}

// ------------------------------------------------------------------ TASK-015.D1: participant state
#[test]
fn first_enrollment_is_explicit_and_distinct_from_linking() {
    let w = world();
    let p = pid(&w.e, 4);
    let (w1, w2, w3) = (Address::generate(&w.e), Address::generate(&w.e), Address::generate(&w.e));
    // An additional link never creates a participant.
    assert_eq!(bind_call(&w, "link_wallet", &w.op, &p, &w1, None, &[&w.op, &w1]), perr(PolicyError::ParticipantNotEnrolled));
    assert_eq!(w.c().participant(&p), None);
    // Authorized first enrollment creates it as Active with one wallet.
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, None, &[&w.op, &w1]).unwrap();
    assert_eq!(w.c().participant(&p), Some(Participant { status: ParticipantStatus::Active, wallets: 1 }));
    // A second first-enrollment of the same participant is refused; linking is the way.
    assert_eq!(bind_call(&w, "enroll_participant", &w.op, &p, &w2, None, &[&w.op, &w2]), perr(PolicyError::AlreadyEnrolled));
    bind_call(&w, "link_wallet", &w.op, &p, &w3, None, &[&w.op, &w3]).unwrap();
    assert_eq!(w.c().participant(&p).unwrap().wallets, 2);
}

fn remove_key(w: &W, k: Key) {
    w.e.as_contract(&w.policy, || w.e.storage().persistent().remove(&k));
}

#[test]
fn unexpectedly_missing_record_is_never_recreated_as_active() {
    let w = world();
    let p = pid(&w.e, 5);
    let (w1, w2) = (Address::generate(&w.e), Address::generate(&w.e));
    let uid = attestation(&w, 40, &w1, |_| {});
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, Some(uid), &[&w.op, &w1]).unwrap();
    remove_key(&w, Key::Participant(p.clone())); // the enrollment marker remains
    let missing = perr(PolicyError::StateMissing);
    assert_eq!(bind_call(&w, "link_wallet", &w.op, &p, &w2, None, &[&w.op, &w2]), missing, "link");
    assert_eq!(bind_call(&w, "enroll_participant", &w.op, &p, &w2, None, &[&w.op, &w2]), missing, "re-enrollment");
    assert_eq!(w.c().try_resolve_participant(&w1), Err(Ok(pe(PolicyError::StateMissing))), "resolution");
    let uid2 = attestation(&w, 41, &w1, |_| {});
    assert_eq!(replace(&w, &w.op, &w1, &uid2, &[&w.op]), missing, "UID replacement");
    assert_eq!(w.c().participant(&p), None, "nothing was re-created");
    assert_eq!(w.c().wallet_participant(&w2), None, "nothing was linked");
}

#[test]
fn record_without_enrollment_marker_is_inconsistent() {
    let w = world();
    let p = pid(&w.e, 6);
    let (w1, w2) = (Address::generate(&w.e), Address::generate(&w.e));
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, None, &[&w.op, &w1]).unwrap();
    remove_key(&w, Key::Enrolled(p.clone()));
    assert_eq!(bind_call(&w, "link_wallet", &w.op, &p, &w2, None, &[&w.op, &w2]), perr(PolicyError::StateMissing));
    assert_eq!(bind_call(&w, "enroll_participant", &w.op, &p, &w2, None, &[&w.op, &w2]), perr(PolicyError::StateMissing));
    assert_eq!(w.c().try_resolve_participant(&w1), Err(Ok(pe(PolicyError::StateMissing))));
}

/// The documented residual, made reproducible (accepted for this Testnet grant). If BOTH
/// independent entries (record and marker) are lost, the contract cannot distinguish the
/// participant from a never-enrolled one. The contract never deletes either entry and
/// archival restores original values, so this needs storage loss outside the contract's
/// control. There is NO unconditional guarantee for this case: an explicit, operator- and
/// wallet-authorized first enrollment re-creates the participant as Active, its wallet
/// count no longer reflects the surviving historical links, and those links resolve again.
/// The re-creation is visible only through its events.
#[test]
fn documented_residual_if_both_record_and_marker_are_lost() {
    let w = world();
    let p = pid(&w.e, 7);
    let (w1, w2, w3) = (Address::generate(&w.e), Address::generate(&w.e), Address::generate(&w.e));
    bind_call(&w, "enroll_participant", &w.op, &p, &w1, None, &[&w.op, &w1]).unwrap();
    remove_key(&w, Key::Participant(p.clone()));
    remove_key(&w, Key::Enrolled(p.clone()));
    // Until an explicit first enrollment, everything fails closed.
    assert_eq!(w.c().try_resolve_participant(&w1), Err(Ok(pe(PolicyError::StateMissing))), "orphan link fails closed");
    assert_eq!(bind_call(&w, "link_wallet", &w.op, &p, &w2, None, &[&w.op, &w2]), perr(PolicyError::ParticipantNotEnrolled));
    // The limitation: explicit first enrollment succeeds and re-creates an Active record.
    bind_call(&w, "enroll_participant", &w.op, &p, &w3, None, &[&w.op, &w3]).unwrap();
    assert_eq!(w.e.events().all().events().len(), 2, "the re-creation is visible: participant_enrolled + wallet_linked");
    assert_eq!(w.c().participant(&p), Some(Participant { status: ParticipantStatus::Active, wallets: 1 }), "count ignores the surviving link");
    assert_eq!(w.c().resolve_participant(&w1), p, "the surviving historical link resolves again");
    assert_eq!(w.c().resolve_participant(&w3), p);
}

#[test]
fn first_enrollment_requires_both_authorizations() {
    let w = world();
    let p = pid(&w.e, 8);
    let wallet = Address::generate(&w.e);
    let cases: [(&[&Address], &Address); 3] = [(&[&w.op], &wallet), (&[&wallet], &w.op), (&[], &w.op)];
    for (signers, missing) in cases {
        let r = bind_call(&w, "enroll_participant", &w.op, &p, &wallet, None, signers);
        assert_eq!(r, Err(Fail::Unauthorized(missing.clone())), "genuine authorization failure expected");
    }
    assert_eq!(w.c().participant(&p), None);
    assert_eq!(w.c().wallet_participant(&wallet), None);
}
