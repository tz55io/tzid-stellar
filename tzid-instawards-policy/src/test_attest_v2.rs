//! Integration with the REAL Attest Protocol v2 bytes (hash-pinned live Testnet WASM,
//! see testdata/README.md). A genuine delegated attestation is created inside the test
//! host from the TASK-016 offline fixture: same contract ID, Testnet network ID, ledger
//! time, schema, attester and BLS signature. The signature was produced with the PUBLIC
//! test-vector key that the Attest repository commits in its own tests; no key material
//! is used here. No network access.
extern crate std;

use super::*;
use crate::test::pe;
use soroban_sdk::{
    testutils::{Ledger as _},
    vec, Address, BytesN, Env, String,
};

pub(crate) mod attest_v2 {
    soroban_sdk::contractimport!(
        file = "testdata/attest-protocol-v2.wasm",
        sha256 = "2b699bf3a0f8c2363bb0b296be8afcaffc424986dafe33a082a058c3fe0950a8"
    );
}

const V2: &str = "CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD";
const TESTNET: &str = "Test SDF Network ; September 2015";
const SUBJECT: &str = "GAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCF6M";
const ATTESTER: &str = "GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX";
const SUBMITTER: &str = "GAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTHCM6";
const AUTHORITY: &str = "GBKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKK3J";
pub(crate) const T0: u64 = 1_800_000_000;
const DEADLINE: u64 = 1_800_003_600;
pub(crate) const EXPIRATION: u64 = 1_800_086_400;
pub(crate) const VALUE: &str = "{\"credential\":\"fixture\",\"level\":1}";
const SCHEMA_REVOCABLE: &str = "a8d02536ee596ff911aa44240886b3f1e3ae2fc21de2cafb7cd8f791fd4df821";
const UID_NONCE_0: &str = "7aeb6403e6486a10605031cd28f127f879f273c4aaefec0f944394dd64f5df9e";
const BLS_PUBKEY_G2: &str = "065d09b2ae318199b6e75e2ba69cf006f528801810c8a58cd58aadb8f1b5444f9eeb0ac72e015faac6504e9a75224f221096004e472e2c2d32a5dfd947ed8fd458841ea4fecf757928ddf31986970e7113ed219357e761e8168fda21b5f594b2079d953926f87438fa5c6cc0eef93d7c7693bae5ae11444faaefeaf448ff63ab266f9f83ae90edc25604f4b09a4d2cbc1211b86f1d36d7bedbd2ca78bc5d56a04234b145d1793421c8b0b709b4c7f51e58aacde80df1c1c10089b0ae64b37a08";
// Fixture case "valid_with_expiration" (nonce 0, deadline T0+3600, expiration T0+86400).
const SIG_WITH_EXPIRATION: &str = "052697eae45a35851c3aea05edc1bca3a5fa297c9b98fc653acbb8b4c5c2be863e5530d4369f56d9b50819618f86ea620a4d34f1053bf6ec3150bf9dfd1fa8976c5aebddc897e5d9c8e6b341c52d18fccb625f6c11d83499a027eafc20d57a15";

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

pub(crate) struct Ctx {
    pub(crate) e: Env,
    pub(crate) attest: Address,
    pub(crate) subject: Address,
    pub(crate) attester: Address,
    pub(crate) uid: BytesN<32>,
    pub(crate) schema: BytesN<32>,
}

/// Real Attest v2 at its Testnet ID with one genuine delegated attestation for SUBJECT.
pub(crate) fn issued() -> Ctx {
    let e = Env::default();
    e.ledger().set_timestamp(T0);
    let nid: [u8; 32] = e.crypto().sha256(&soroban_sdk::Bytes::from_slice(&e, TESTNET.as_bytes())).to_array();
    e.ledger().set_network_id(nid);
    let attest = e.register_at(&Address::from_str(&e, V2), attest_v2::WASM, ());
    let ac = attest_v2::Client::new(&e, &attest);
    let authority = Address::from_str(&e, AUTHORITY);
    let attester = Address::from_str(&e, ATTESTER);
    let subject = Address::from_str(&e, SUBJECT);
    e.mock_all_auths(); // third-party setup only; policy calls below use exact auths
    ac.initialize(&authority);
    let schema = ac.register(&authority, &String::from_str(&e, "fixture-schema"), &None, &true);
    assert_eq!(schema, BytesN::from_array(&e, &unhex::<32>(SCHEMA_REVOCABLE)), "deterministic schema UID");
    ac.register_bls_key(&attester, &BytesN::from_array(&e, &unhex::<192>(BLS_PUBKEY_G2)));
    let req = attest_v2::DelegatedAttestationRequest {
        schema_uid: schema.clone(),
        subject: subject.clone(),
        attester: attester.clone(),
        value: String::from_str(&e, VALUE),
        nonce: 0,
        deadline: DEADLINE,
        expiration_time: Some(EXPIRATION),
        signature: BytesN::from_array(&e, &unhex::<96>(SIG_WITH_EXPIRATION)),
    };
    ac.attest_by_delegation(&Address::from_str(&e, SUBMITTER), &req);
    e.set_auths(&[]);
    let uid = BytesN::from_array(&e, &unhex::<32>(UID_NONCE_0));
    let a = ac.get_attestation(&uid);
    assert_eq!((a.subject.clone(), a.expiration_time, a.revoked, a.timestamp), (subject.clone(), Some(EXPIRATION), false, T0));
    Ctx { e, attest, subject, attester, uid, schema }
}

/// A fresh policy instance (one per token) configured for the real Attest source.
fn policy(c: &Ctx) -> (Address, Address) {
    let e = &c.e;
    let admin = Address::generate(e);
    let op = Address::generate(e);
    let p = e.register(TzidInstawardsPolicy, (admin, Address::generate(e)));
    e.mock_all_auths();
    let pc = TzidInstawardsPolicyClient::new(e, &p);
    pc.add_operator(&op);
    pc.set_attest_source(&c.attest, &vec![e, c.attester.clone()], &c.schema, &String::from_str(e, VALUE));
    e.set_auths(&[]);
    (p, op)
}

fn link(c: &Ctx, policy: &Address, op: &Address) -> Result<(), soroban_sdk::Error> {
    let e = &c.e;
    let p = BytesN::from_array(e, &[5u8; 32]);
    let uid = Some(c.uid.clone());
    // FIRST enrollment (`enroll_participant`) of the fixture subject with the real
    // attestation. The subject is a real G-account without a private key, which exact
    // `mock_auths` cannot represent. Authorize with the recording mock, then assert from
    // `env.auths()` that exactly the operator and the subject authorized the enrollment.
    // (The authorization-negative matrices for both entrypoints are in `test.rs`.)
    e.mock_all_auths();
    let r = TzidInstawardsPolicyClient::new(e, policy).try_enroll_participant(op, &p, &c.subject, &uid);
    if r.is_ok() {
        let signers: std::vec::Vec<Address> = e.auths().iter().map(|(a, _)| a.clone()).collect();
        assert_eq!(signers, std::vec![op.clone(), c.subject.clone()], "operator and wallet authorized the enrollment");
    }
    e.set_auths(&[]);
    match r {
        Ok(_) => Ok(()),
        Err(Ok(err)) => Err(err),
        Err(Err(_)) => panic!("host failure"),
    }
}

use soroban_sdk::testutils::Address as _;

#[test]
fn real_delegated_attestation_is_accepted_and_bound_with_its_issuance_time() {
    let c = issued();
    let (p, op) = policy(&c);
    link(&c, &p, &op).unwrap();
    let r = TzidInstawardsPolicyClient::new(&c.e, &p).attest_ref(&c.subject).unwrap();
    assert_eq!((r.uid, r.issued_at), (c.uid.clone(), T0));
}

#[test]
fn expiration_boundary_is_stricter_than_the_source() {
    let c = issued();
    let ac = attest_v2::Client::new(&c.e, &c.attest);
    // At equality the source still returns the attestation...
    c.e.ledger().set_timestamp(EXPIRATION);
    assert!(ac.try_get_attestation(&c.uid).is_ok(), "source accepts at equality (now > exp is its rule)");
    let (p, op) = policy(&c);
    // ...but the policy rejects it.
    assert_eq!(link(&c, &p, &op), Err(pe(PolicyError::CredentialExpired)));
    // One second earlier it is accepted.
    c.e.ledger().set_timestamp(EXPIRATION - 1);
    let (p2, op2) = policy(&c);
    link(&c, &p2, &op2).unwrap();
    // After expiration the source itself errors: no positive result.
    c.e.ledger().set_timestamp(EXPIRATION + 1);
    assert!(ac.try_get_attestation(&c.uid).is_err());
    let (p3, op3) = policy(&c);
    assert_eq!(link(&c, &p3, &op3), Err(pe(PolicyError::CredentialUnavailable)));
}

#[test]
fn revoked_attestation_returned_as_ok_by_the_source_is_rejected() {
    let c = issued();
    let ac = attest_v2::Client::new(&c.e, &c.attest);
    c.e.mock_all_auths();
    ac.revoke(&c.attester, &c.uid);
    c.e.set_auths(&[]);
    assert!(ac.get_attestation(&c.uid).revoked, "source returns revoked records as Ok");
    let (p, op) = policy(&c);
    assert_eq!(link(&c, &p, &op), Err(pe(PolicyError::CredentialRevoked)));
}

#[test]
fn unapproved_attester_and_wrong_value_are_rejected_against_the_real_source() {
    let c = issued();
    let e = &c.e;
    let (p, op) = policy(&c);
    e.mock_all_auths();
    let pc = TzidInstawardsPolicyClient::new(e, &p);
    pc.set_attest_source(&c.attest, &vec![e, Address::generate(e)], &c.schema, &String::from_str(e, VALUE));
    e.set_auths(&[]);
    assert_eq!(link(&c, &p, &op), Err(pe(PolicyError::CredentialAttesterNotApproved)));
    e.mock_all_auths();
    pc.set_attest_source(&c.attest, &vec![e, c.attester.clone()], &c.schema, &String::from_str(e, "{\"other\":true}"));
    e.set_auths(&[]);
    assert_eq!(link(&c, &p, &op), Err(pe(PolicyError::CredentialValueNotPositive)));
}
