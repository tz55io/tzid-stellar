// Offline compatibility test: vendored Attest SDK 3.0.0 pure functions vs the
// contract-generated fixture (TASK-016 offline validation).
//
// - No network access. No real keys. The only secret used is the PUBLIC BLS
//   test-vector key that the Attest repository commits in
//   contracts/stellar/protocol/tests/testutils.rs; it is read from the fixture
//   file at runtime and never printed.
// - Fixture: test/fixtures/attest-delegation-fixture.json (provenance in
//   test/fixtures/README.md). ATTEST_FIXTURE overrides the path. The fixture
//   SHA-256 is pinned below; a changed fixture fails the run instead of
//   silently re-baselining it.
//
// Run: node --test "test/*.test.mjs"

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

import { bls12_381 } from '@noble/curves/bls12-381.js'
import { Address, nativeToScVal, Networks } from '@stellar/stellar-sdk/base'

import { createAttestMessage, createRevokeMessage } from '../vendor/attest-sdk-3.0.0/src/delegation.ts'
import { signHashedMessage } from '../vendor/attest-sdk-3.0.0/src/utils/bls.ts'
import { generateAttestationUid } from '../vendor/attest-sdk-3.0.0/src/utils/uidGenerator.ts'

const FIXTURE_SHA256 = 'b0ca83cf7984beb3fe910667fc9cc05e5fb54c913d32003385a243d23720ce97'
const LIVE_V2_CONTRACT = 'CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD'
const TESTNET = 'Test SDF Network ; September 2015'

const here = path.dirname(fileURLToPath(import.meta.url))
const fixturePath = process.env.ATTEST_FIXTURE
  ? path.resolve(process.env.ATTEST_FIXTURE)
  : path.resolve(here, 'fixtures/attest-delegation-fixture.json')

if (!existsSync(fixturePath)) {
  throw new Error(`fixture not found; set ATTEST_FIXTURE (looked at ${fixturePath})`)
}
const fixtureBytes = readFileSync(fixturePath)
const fx = JSON.parse(fixtureBytes.toString('utf8'))
// PUBLIC test-vector key (committed upstream). Never used for Testnet. Never logged.
const testVectorSk = Buffer.from(fx.bls_private_key_hex, 'hex')

const sha256hex = (b) => createHash('sha256').update(b).digest('hex')
const pointHex = (p) => Buffer.from(p.toBytes(false)).toString('hex')
const hashToG1 = (msgHex) => bls12_381.shortSignatures.hash(Buffer.from(msgHex, 'hex'))
const pk = () => bls12_381.shortSignatures.getPublicKey(testVectorSk)

// JSON null -> undefined. The vendored function only treats `undefined` as
// "absent"; `null` would reach BigInt(null) and throw.
const toAttestReq = (s) => ({
  type: 'attest',
  schema_uid: Buffer.from(s.schema_uid, 'hex'),
  subject: s.subject,
  attester: s.attester,
  value: s.value,
  nonce: BigInt(s.nonce),
  deadline: BigInt(s.deadline),
  expiration_time: s.expiration_time === null ? undefined : BigInt(s.expiration_time),
})

// Independent reconstruction of Layout C (not vendored code). It is a
// cross-check of the layout understanding that the CLI `message` command
// proposes to use for printing the 32-byte digest.
const be8 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(v)); return b }
const addrHash = (a) => createHash('sha256').update(new Address(a).toScVal().toXDR()).digest()
function referencePreimage(s, contractId, passphrase) {
  const parts = [
    Buffer.from('ATTEST_PROTOCOL_V1_DELEGATED', 'utf8'),
    addrHash(contractId),
    createHash('sha256').update(Buffer.from(passphrase, 'utf8')).digest(),
    Buffer.from(s.schema_uid, 'hex'),
    addrHash(s.subject),
    be8(s.nonce),
    be8(s.deadline),
  ]
  if (s.expiration_time !== null) parts.push(be8(s.expiration_time))
  parts.push(createHash('sha256').update(nativeToScVal(s.value, { type: 'string' }).toXDR()).digest())
  return Buffer.concat(parts)
}

test('fixture is the pinned TASK-016 fixture and binds the live v2 Testnet contract', () => {
  assert.equal(sha256hex(fixtureBytes), FIXTURE_SHA256)
  assert.equal(fx.contract_id, LIVE_V2_CONTRACT)
  assert.equal(fx.network_passphrase, TESTNET)
  assert.equal(Networks.TESTNET, TESTNET)
  assert.equal(sha256hex(Buffer.from(TESTNET, 'utf8')), fx.network_id_hex)
  assert.match(fx.key_label, /public test vector key, never for Testnet/)
})

test('test-vector key derives the committed uncompressed G2 public key', () => {
  assert.equal(Buffer.from(pk().toBytes(false)).toString('hex'), fx.bls_pubkey_g2_uncompressed_hex)
})

for (const c of fx.cases) {
  test(`attest message + signature byte equality: ${c.name}`, () => {
    const s = c.signed
    // Fixture self-consistency: sha256(preimage) == contract message digest.
    assert.equal(sha256hex(Buffer.from(c.preimage_hex, 'hex')), c.message_hex)
    // Independent layout reconstruction == contract preimage.
    assert.equal(referencePreimage(s, c.signed_contract_id, c.signed_network_passphrase).toString('hex'), c.preimage_hex)

    // Vendored message point == hash_to_curve(contract digest), byte for byte.
    const point = createAttestMessage(toAttestReq(s), c.signed_contract_id, c.signed_network_passphrase)
    assert.equal(pointHex(point), pointHex(hashToG1(c.message_hex)))

    // Vendored signature == contract-fixture signature, byte for byte.
    const sig = signHashedMessage(point, testVectorSk)
    assert.equal(sig.length, 96)
    if (c.name === 'signature_compressed_g1_zero_padded') {
      // Fixture holds a 48-byte compressed G1 signature zero-padded to 96 bytes,
      // which the contract rejects (InvalidSignaturePoint). The tool must only
      // ever emit the uncompressed 96-byte form.
      const compressed = Buffer.from(bls12_381.shortSignatures.sign(point, testVectorSk).toBytes(true))
      assert.equal(Buffer.concat([compressed, Buffer.alloc(48)]).toString('hex'), c.signature_hex)
      assert.notEqual(sig.toString('hex'), c.signature_hex)
    } else {
      assert.equal(sig.toString('hex'), c.signature_hex)
    }
    assert.ok(bls12_381.shortSignatures.verify(bls12_381.G1.Point.fromBytes(sig), point, pk()))

    // Where the submitted request differs from the signed one, the submitted
    // request must NOT map to the signed digest (contract: InvalidSignature).
    if (JSON.stringify(c.signed) !== JSON.stringify(c.submitted)) {
      const sub = createAttestMessage(toAttestReq(c.submitted), c.signed_contract_id, c.signed_network_passphrase)
      assert.notEqual(pointHex(sub), pointHex(point))
    }
  })
}

for (const r of fx.revocation) {
  for (const which of ['with_attester_nonce', 'with_revoker_nonce']) {
    test(`revoke message + signature byte equality: ${r.schema} ${which}`, () => {
      const req = {
        type: 'revoke',
        attestation_uid: Buffer.from(r.attestation_uid, 'hex'),
        schema_uid: Buffer.from(r.schema_uid, 'hex'),
        subject: r.subject,
        revoker: r.revoker,
        nonce: BigInt(r[which].nonce),
        deadline: BigInt(r.deadline),
      }
      const point = createRevokeMessage(req, fx.contract_id, fx.network_passphrase)
      assert.equal(pointHex(point), pointHex(hashToG1(r[which].message_hex)))
      assert.equal(signHashedMessage(point, testVectorSk).toString('hex'), r[which].signature_hex)
    })
  }
}

test('attestation UID recomputation equals the on-chain UID (ATTEST/CREATE event)', () => {
  const s = fx.cases.find((c) => c.name === 'valid_no_expiration').signed
  const uid = generateAttestationUid(fx.contract_id, Buffer.from(s.schema_uid, 'hex'), s.subject, s.attester, BigInt(s.nonce))
  assert.equal(uid.toString('hex'), fx.attestation_uid_valid_no_expiration)
  assert.equal(uid.toString('hex'), fx.revocation[0].attestation_uid)
})

test('revocation fixture UIDs are recomputable from (contract, schema, subject, attester, nonce)', () => {
  for (const r of fx.revocation) {
    const hits = []
    for (let n = 0n; n < 8n; n++) {
      const uid = generateAttestationUid(fx.contract_id, Buffer.from(r.schema_uid, 'hex'), r.subject, r.revoker, n)
      if (uid.toString('hex') === r.attestation_uid) hits.push(n)
    }
    assert.equal(hits.length, 1, `${r.schema}: exactly one issuance nonce in [0,8) must reproduce the UID`)
  }
})

// ---- Negative cases ------------------------------------------------------

const base = () => toAttestReq(fx.cases.find((c) => c.name === 'valid_no_expiration').signed)

test('negative: expiration_time null is not treated as absent (throws)', () => {
  assert.throws(() => createAttestMessage({ ...base(), expiration_time: null }, fx.contract_id, TESTNET), /BigInt/)
})

test('negative: expiration_time 0n is NOT absent (different digest than undefined)', () => {
  const a = createAttestMessage({ ...base(), expiration_time: undefined }, fx.contract_id, TESTNET)
  const b = createAttestMessage({ ...base(), expiration_time: 0n }, fx.contract_id, TESTNET)
  assert.notEqual(pointHex(a), pointHex(b))
})

test('negative: network binding (Testnet vs Pubnet passphrase gives different digest)', () => {
  const t = createAttestMessage(base(), fx.contract_id, TESTNET)
  const p = createAttestMessage(base(), fx.contract_id, Networks.PUBLIC)
  assert.notEqual(pointHex(t), pointHex(p))
})

test('negative: contract binding (other contract gives different digest)', () => {
  const a = createAttestMessage(base(), fx.contract_id, TESTNET)
  const b = createAttestMessage(base(), fx.other_contract_id, TESTNET)
  assert.notEqual(pointHex(a), pointHex(b))
})

test('negative: nonce binding (nonce+1 gives different digest)', () => {
  const a = createAttestMessage(base(), fx.contract_id, TESTNET)
  const b = createAttestMessage({ ...base(), nonce: 1n }, fx.contract_id, TESTNET)
  assert.notEqual(pointHex(a), pointHex(b))
})

test('negative: malformed schema_uid / attestation_uid are rejected', () => {
  assert.throws(() => createAttestMessage({ ...base(), schema_uid: Buffer.alloc(31) }, fx.contract_id, TESTNET), /32-byte/)
  assert.throws(() => createAttestMessage({ ...base(), schema_uid: 'a'.repeat(64) }, fx.contract_id, TESTNET), /32-byte/)
  const r = fx.revocation[0]
  const req = { type: 'revoke', attestation_uid: Buffer.alloc(16), schema_uid: Buffer.from(r.schema_uid, 'hex'),
    subject: r.subject, revoker: r.revoker, nonce: 0n, deadline: BigInt(r.deadline) }
  assert.throws(() => createRevokeMessage(req, fx.contract_id, TESTNET), /32-byte/)
})

test('negative: invalid addresses are rejected', () => {
  assert.throws(() => createAttestMessage({ ...base(), subject: 'GNOTAVALIDKEY' }, fx.contract_id, TESTNET))
  assert.throws(() => generateAttestationUid(fx.contract_id, Buffer.alloc(32), 'not-an-address', base().attester, 0n))
  assert.throws(() => generateAttestationUid(fx.contract_id, Buffer.alloc(32), base().subject, base().attester, 0))
})

test('negative: out-of-range u64 nonce/deadline are rejected', () => {
  assert.throws(() => createAttestMessage({ ...base(), nonce: -1n }, fx.contract_id, TESTNET))
  assert.throws(() => createAttestMessage({ ...base(), deadline: 2n ** 64n }, fx.contract_id, TESTNET))
})

test('negative: a signature from a different key does not verify against the test-vector public key', () => {
  const point = createAttestMessage(base(), fx.contract_id, TESTNET)
  const otherSk = Buffer.alloc(32, 0x01) // synthetic scalar, not a key of any deployment
  const sig = signHashedMessage(point, otherSk)
  assert.equal(bls12_381.shortSignatures.verify(bls12_381.G1.Point.fromBytes(sig), point, pk()), false)
})
