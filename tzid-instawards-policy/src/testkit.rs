//! TASK-023 acceptance-harness fixtures (test only).
//!
//! One host per scenario with five real, hash-pinned contracts:
//! - the policy under test, either compiled into the test (`Policy::Native`) or the BUILT
//!   release WASM (`Policy::Built`), which must match `APPROVED_POLICY_WASM_SHA256`;
//! - the unmodified OpenZeppelin reference token and compliance (7aa47cd), one pair per token;
//! - the TZID reference contract and Attest Protocol v2, shared by every token (G-2).
//!
//! The contract imports and the Attest fixture are the accepted ones (`test_verifier.rs`,
//! `test_attest_v2.rs`). No contract is mocked.
//!
//! Authorization:
//! - Calls under test run with exact authorization trees and assert the recorded signers:
//!   policy administration and enrollment, and the token's `mint`, `batch_mint`, `transfer`,
//!   `batch_transfer`, `approve`, `transfer_from` and `forced_transfer`.
//! - The exception is the Attest fixture subject, a G-account without a private key, which
//!   exact trees cannot represent. Its calls use the recording mock and assert the recorded
//!   signers (accepted practice in `test_attest_v2.rs`).
//! - `mock_all_auths` is otherwise used only for third-party setup (deploying and wiring the
//!   token and compliance, issuing or revoking credentials at the sources) and for the one
//!   observational call, `recover_balance`.
extern crate std;

use crate::test_attest_v2::{self as fixture, attest_v2};
use crate::test_verifier::{compliance_wasm, token_wasm, tzid_wasm};
use crate::{TzidInstawardsPolicy, TzidInstawardsPolicyClient};
use soroban_sdk::{
    testutils::{Address as _, AuthorizedFunction, Ledger as _, MockAuth, MockAuthInvoke},
    vec, Address, Bytes, BytesN, Env, Error, IntoVal, InvokeError, MuxedAddress, String, Symbol, Val, Vec,
};
use std::sync::OnceLock;

pub const NOW: u64 = fixture::T0;
pub const DAY: u64 = 86_400;
/// Expiration of the genuine Attest fixture attestation (NOW + 1 day).
pub const ATTEST_EXPIRATION: u64 = fixture::EXPIRATION;
/// Default TZID claim expiry: outlives every time shift used by the scenarios.
pub const TZID_EXPIRY: u64 = NOW + 30 * DAY;

/// The release policy WASM of the change under review: TASK-007 candidate (suspension and
/// compliance hooks), PENDING acceptance. Previously accepted: `a945c22e...b7a6` (TASK-005,
/// 799d5d2, 7444972). A production-code change changes it; the digest is recorded here only
/// with that change's acceptance.
pub const APPROVED_POLICY_WASM_SHA256: &str = "43969cc42633e3985996a31fb80401fc377611617d79907f65c26eec9c37ad4b";

/// Which policy implementation the token uses as its identity verifier.
#[derive(Clone, Copy, Debug)]
pub enum Policy {
    /// The crate compiled into the test (the other four contracts are real WASM).
    Native,
    /// The built release WASM: all five contracts are real WASM.
    Built,
}

pub fn sha256_hex(bytes: &[u8]) -> std::string::String {
    let e = Env::default();
    let d = e.crypto().sha256(&Bytes::from_slice(&e, bytes)).to_array();
    d.iter().map(|b| std::format!("{b:02x}")).collect()
}

/// The built release policy WASM, read once and checked against the approved digest.
pub fn built_policy_wasm() -> &'static [u8] {
    static WASM: OnceLock<std::vec::Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        let path = std::format!("{}/target/wasm32v1-none/release/tzid_instawards_policy.wasm", env!("CARGO_MANIFEST_DIR"));
        let wasm = std::fs::read(&path).unwrap_or_else(|err| panic!("{path}: {err}; run `stellar contract build --locked` first"));
        assert_eq!(sha256_hex(&wasm), APPROVED_POLICY_WASM_SHA256, "{path} is not the approved policy WASM");
        wasm
    })
}

/// Flattens a `try_` result: the contract or host error of a refusal, or the value.
/// Conversion and invocation failures are harness defects and panic.
pub fn outcome<T, C: core::fmt::Debug>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Result<T, Error> {
    match r {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(c)) => panic!("return value conversion failed: {c:?}"),
        Err(Ok(err)) => Err(err),
        Err(Err(inv)) => panic!("unexpected invocation error {inv:?}"),
    }
}

pub fn pid(e: &Env, n: u8) -> BytesN<32> {
    BytesN::from_array(e, &[n; 32])
}

/// The shared world: the credential sources and their fixtures.
pub struct Harness {
    pub e: Env,
    pub kind: Policy,
    /// REAL TZID reference contract, shared.
    pub tzid: Address,
    /// The approved TZID issuer and required scope of every token in the harness.
    pub issuer: Address,
    pub scope: Symbol,
    /// REAL Attest Protocol v2 at its Testnet ID, shared, with one genuine delegated
    /// attestation (`uid`) for `subject` (TASK-016 offline fixture, public test-vector key).
    pub attest: Address,
    pub attester: Address,
    pub schema: BytesN<32>,
    pub value: String,
    pub subject: Address,
    pub uid: BytesN<32>,
}

impl Harness {
    pub fn new(kind: Policy) -> Harness {
        let fixture::Ctx { e, attest, subject, attester, uid, schema } = fixture::issued();
        let tzid = e.register(tzid_wasm::WASM, ());
        Harness {
            kind,
            tzid,
            issuer: Address::generate(&e),
            scope: Symbol::new(&e, "instawards"),
            attest,
            attester,
            schema,
            value: String::from_str(&e, fixture::VALUE),
            subject,
            uid,
            e,
        }
    }

    pub fn set_time(&self, t: u64) {
        self.e.ledger().set_timestamp(t);
    }

    /// Third party: the issuer issues a TZID claim at the shared source.
    pub fn issue_tzid_by(&self, issuer: &Address, wallet: &Address, scope: &Symbol, expiry: u64) {
        self.e.mock_all_auths();
        tzid_wasm::Client::new(&self.e, &self.tzid).issue(issuer, wallet, scope, &expiry);
        self.e.set_auths(&[]);
    }

    /// A claim from the approved issuer, with the required scope.
    pub fn issue_tzid(&self, wallet: &Address, expiry: u64) {
        self.issue_tzid_by(&self.issuer, wallet, &self.scope, expiry);
    }

    pub fn revoke_tzid(&self, wallet: &Address) {
        self.e.mock_all_auths();
        tzid_wasm::Client::new(&self.e, &self.tzid).revoke(&self.issuer, wallet, &self.scope);
        self.e.set_auths(&[]);
    }

    pub fn tzid_eligible(&self, wallet: &Address) -> bool {
        tzid_wasm::Client::new(&self.e, &self.tzid).is_eligible(&self.issuer, wallet, &self.scope)
    }

    /// Third party: the attester revokes the fixture attestation at the shared source.
    pub fn revoke_attestation(&self) {
        self.e.mock_all_auths();
        attest_v2::Client::new(&self.e, &self.attest).revoke(&self.attester, &self.uid);
        self.e.set_auths(&[]);
    }

    /// Authorizes exactly `signers` for one invocation (recording mock if the fixture
    /// subject is among them), runs it, and on success asserts that exactly those signers
    /// authorized exactly that invocation.
    pub fn signed<T>(&self, signers: &[&Address], contract: &Address, fn_name: &str, args: Vec<Val>, call: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        let e = &self.e;
        if signers.contains(&&self.subject) {
            e.mock_all_auths();
        } else {
            let inv = MockAuthInvoke { contract, fn_name, args: args.clone(), sub_invokes: &[] };
            let auths: std::vec::Vec<MockAuth> = signers.iter().map(|a| MockAuth { address: a, invoke: &inv }).collect();
            e.mock_auths(&auths);
        }
        let r = call();
        let recorded = e.auths();
        e.set_auths(&[]);
        if r.is_ok() {
            let who: std::vec::Vec<&Address> = recorded.iter().map(|(a, _)| a).collect();
            assert_eq!(who, signers, "exactly these signers authorized {fn_name}");
            for (_, inv) in recorded.iter() {
                let expected = AuthorizedFunction::Contract((contract.clone(), Symbol::new(e, fn_name), args.clone()));
                assert_eq!(inv.function, expected, "authorization bound to this invocation");
                assert!(inv.sub_invocations.is_empty());
            }
        }
        r
    }

    /// Deploys one token: the unmodified OpenZeppelin token and compliance, and a policy
    /// instance bound to that token, configured with the shared sources by its admin.
    pub fn token(&self, name: &str) -> Token<'_> {
        let e = &self.e;
        let (admin, manager, op) = (Address::generate(e), Address::generate(e), Address::generate(e));
        e.mock_all_auths(); // third-party setup: OpenZeppelin deployment and wiring
        let compliance = e.register(compliance_wasm::WASM, (admin.clone(), manager.clone()));
        let token = e.register(
            token_wasm::WASM,
            (String::from_str(e, name), String::from_str(e, "IAT"), admin.clone(), manager.clone(), compliance.clone(), Address::generate(e)),
        );
        compliance_wasm::Client::new(e, &compliance).bind_token(&token, &manager);
        let policy = match self.kind {
            Policy::Native => e.register(TzidInstawardsPolicy, (admin.clone(), token.clone())),
            Policy::Built => e.register(built_policy_wasm(), (admin.clone(), token.clone())),
        };
        token_wasm::Client::new(e, &token).set_identity_verifier(&policy, &manager);
        e.set_auths(&[]);
        let t = Token { h: self, token, compliance, policy, admin, manager, op };
        // Wiring: the token's verifier is this instance and the instance's token is this token.
        assert_eq!(t.tc().identity_verifier(), t.policy);
        assert_eq!(t.tc().compliance(), t.compliance);
        assert_eq!(t.pc().token(), t.token);
        let op = t.op.clone();
        t.as_admin("add_operator", (op.clone(),).into_val(e), || outcome(t.pc().try_add_operator(&op))).unwrap();
        t.set_tzid_issuers(&[&self.issuer]);
        t.set_attesters(&[&self.attester]);
        t
    }
}

/// One token: unmodified OpenZeppelin token and compliance, and its policy instance.
pub struct Token<'a> {
    pub h: &'a Harness,
    pub token: Address,
    pub compliance: Address,
    pub policy: Address,
    /// Token issuer: admin of the token and of the policy instance.
    pub admin: Address,
    /// Token and compliance manager (minter). Not a participant operator.
    pub manager: Address,
    /// Participant operator of this instance only.
    pub op: Address,
}

impl Token<'_> {
    pub fn tc(&self) -> token_wasm::Client<'_> {
        token_wasm::Client::new(&self.h.e, &self.token)
    }
    pub fn pc(&self) -> TzidInstawardsPolicyClient<'_> {
        TzidInstawardsPolicyClient::new(&self.h.e, &self.policy)
    }

    fn as_admin<T>(&self, f: &str, args: Vec<Val>, call: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.h.signed(&[&self.admin], &self.policy, f, args, call)
    }

    /// Admin: the shared TZID source with these approved issuers and the harness scope.
    pub fn set_tzid_issuers(&self, issuers: &[&Address]) {
        self.set_tzid_source(&self.h.tzid.clone(), issuers);
    }
    pub fn set_tzid_source(&self, contract: &Address, issuers: &[&Address]) {
        let e = &self.h.e;
        let mut v: Vec<Address> = Vec::new(e);
        issuers.iter().for_each(|i| v.push_back((*i).clone()));
        let args = (contract.clone(), v.clone(), self.h.scope.clone()).into_val(e);
        self.as_admin("set_tzid_source", args, || outcome(self.pc().try_set_tzid_source(contract, &v, &self.h.scope))).unwrap();
    }

    /// Admin: the shared Attest source with these approved attesters, schema and value.
    pub fn set_attesters(&self, attesters: &[&Address]) {
        self.set_attest_source(&self.h.attest.clone(), attesters);
    }
    pub fn set_attest_source(&self, contract: &Address, attesters: &[&Address]) {
        let (e, h) = (&self.h.e, self.h);
        let mut v: Vec<Address> = Vec::new(e);
        attesters.iter().for_each(|a| v.push_back((*a).clone()));
        let args = (contract.clone(), v.clone(), h.schema.clone(), h.value.clone()).into_val(e);
        self.as_admin("set_attest_source", args, || outcome(self.pc().try_set_attest_source(contract, &v, &h.schema, &h.value))).unwrap();
    }

    /// First enrollment: exactly the operator and the wallet authorize.
    pub fn enroll(&self, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>) -> Result<(), Error> {
        let args = (self.op.clone(), p.clone(), wallet.clone(), uid.clone()).into_val(&self.h.e);
        self.h.signed(&[&self.op, wallet], &self.policy, "enroll_participant", args, || outcome(self.pc().try_enroll_participant(&self.op, p, wallet, &uid)))
    }

    /// Additional wallet: exactly the operator and the wallet authorize.
    pub fn link(&self, p: &BytesN<32>, wallet: &Address, uid: Option<BytesN<32>>) -> Result<(), Error> {
        let args = (self.op.clone(), p.clone(), wallet.clone(), uid.clone()).into_val(&self.h.e);
        self.h.signed(&[&self.op, wallet], &self.policy, "link_wallet", args, || outcome(self.pc().try_link_wallet(&self.op, p, wallet, &uid)))
    }

    /// `mint` by the token manager (exact authorization).
    pub fn mint(&self, to: &Address, amount: i128) -> Result<(), Error> {
        let args = (to.clone(), amount, self.manager.clone()).into_val(&self.h.e);
        self.h.signed(&[&self.manager], &self.token, "mint", args, || outcome(self.tc().try_mint(to, &amount, &self.manager)))
    }

    pub fn batch_mint(&self, to: &[&Address], amounts: &[i128]) -> Result<(), Error> {
        let e = &self.h.e;
        let (tl, al) = (addresses(e, to), Vec::from_slice(e, amounts));
        let args = (tl.clone(), al.clone(), self.manager.clone()).into_val(e);
        self.h.signed(&[&self.manager], &self.token, "batch_mint", args, || outcome(self.tc().try_batch_mint(&tl, &al, &self.manager)))
    }

    /// `transfer` signed by `from` (exact authorization).
    pub fn transfer(&self, from: &Address, to: &Address, amount: i128) -> Result<(), Error> {
        let args = (from.clone(), to.clone(), amount).into_val(&self.h.e);
        self.h.signed(&[from], &self.token, "transfer", args, || outcome(self.tc().try_transfer(from, MuxedAddress::from(to.clone()), &amount)))
    }

    pub fn batch_transfer(&self, from: &Address, to: &[&Address], amounts: &[i128]) -> Result<(), Error> {
        let e = &self.h.e;
        let (tl, al) = (addresses(e, to), Vec::from_slice(e, amounts));
        let args = (from.clone(), tl.clone(), al.clone()).into_val(e);
        self.h.signed(&[from], &self.token, "batch_transfer", args, || outcome(self.tc().try_batch_transfer(from, &tl, &al)))
    }

    pub fn approve(&self, owner: &Address, spender: &Address, amount: i128) -> Result<(), Error> {
        let live_until = self.h.e.ledger().sequence() + 1_000;
        let args = (owner.clone(), spender.clone(), amount, live_until).into_val(&self.h.e);
        self.h.signed(&[owner], &self.token, "approve", args, || outcome(self.tc().try_approve(owner, spender, &amount, &live_until)))
    }

    /// `transfer_from` signed by the spender (exact authorization).
    pub fn transfer_from(&self, spender: &Address, from: &Address, to: &Address, amount: i128) -> Result<(), Error> {
        let args = (spender.clone(), from.clone(), to.clone(), amount).into_val(&self.h.e);
        self.h.signed(&[spender], &self.token, "transfer_from", args, || outcome(self.tc().try_transfer_from(spender, from, to, &amount)))
    }

    /// `forced_transfer` by the token manager (exact authorization).
    pub fn forced_transfer(&self, from: &Address, to: &Address, amount: i128) -> Result<(), Error> {
        let args = (from.clone(), to.clone(), amount, self.manager.clone()).into_val(&self.h.e);
        self.h.signed(&[&self.manager], &self.token, "forced_transfer", args, || outcome(self.tc().try_forced_transfer(from, to, &amount, &self.manager)))
    }

    /// Balances of `accounts` and the total supply.
    pub fn state(&self, accounts: &[&Address]) -> (std::vec::Vec<i128>, i128) {
        (accounts.iter().map(|a| self.tc().balance(a)).collect(), self.tc().total_supply())
    }
}

fn addresses(e: &Env, list: &[&Address]) -> Vec<Address> {
    let mut v = vec![e];
    list.iter().for_each(|a| v.push_back((*a).clone()));
    v
}
