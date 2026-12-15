// Core tests: validation, time rules, schema profiles, signing, key policy,
// determinism, UID reconstruction. The clock is injected (no wall-clock use).

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { bls12_381 } from '@noble/curves/bls12-381.js'

import { signHashedMessage } from '../vendor/attest-sdk-3.0.0/src/utils/bls.ts'
import { buildCanonical, computeUid, signCanonical, validateCanonical } from '../src/core.mjs'
import { parseStrictJson } from '../src/strict-json.mjs'
import { parseSecret } from '../src/secret.mjs'
import { validateProfile } from '../src/request.mjs'
import { TEST_VECTOR_G2_PUBKEY_HEX } from '../src/constants.mjs'
import {
  ATTESTER, CONTRACT, SCHEMA, SUBJECT, SYNTH_PUB, T0, evfx, fx, parse, profile, profileText, requestObj,
  synthSecret, testVectorSecret,
} from './helpers.mjs'

const NOW = T0
const P = profile()
const code = (c) => (e) => e && e.code === c
const canonical = (over = {}, now = NOW, prof = P) => parse(buildCanonical(requestObj(now, over), prof, over.nonce ?? '0', now))

// ---- Fixture reproduction through the tool pipeline ---------------------------

test('pipeline reproduces the contract message and signature for both host-captured issuances', () => {
  for (const iss of evfx.issuances) {
    const req = requestObj(NOW, { nonce: iss.nonce, deadline: iss.deadline, expiration_time: iss.expiration_time })
    const c = buildCanonical(req, P, iss.nonce, NOW)
    assert.equal(c.digest_hex, iss.message_hex, 'digest == contract create_attestation_message')
    assert.equal(c.attestation_uid_hex, iss.attestation_uid, 'UID == contract generate_attestation_uid')
    // Signature equality uses the vendored signer directly: the tool's sign path
    // refuses the public test-vector key by design (tested below).
    const { d } = validateCanonical(parse(c), { profile: P, now: NOW })
    assert.equal(signHashedMessage(d.point, testVectorSecret()).toString('hex'), iss.signature_hex)
  }
})

test('pipeline reproduces the TASK-016 fixture case valid_with_expiration', () => {
  const k = fx.cases.find((c) => c.name === 'valid_with_expiration')
  const s = k.signed
  const now = BigInt(s.deadline) - 900n
  const prof = profile({ schema: s.schema_uid, values: [s.value] })
  const req = parse({
    format: 'tzid-attest-signer/request-v1', network: 'testnet', contract_id: k.signed_contract_id, schema_uid: s.schema_uid,
    subject: s.subject, attester: s.attester, value: s.value, nonce: String(s.nonce), deadline: String(s.deadline),
    expiration_time: String(s.expiration_time),
  })
  const c = buildCanonical(req, prof, String(s.nonce), now)
  assert.equal(c.digest_hex, k.message_hex)
  const { d } = validateCanonical(parse(c), { profile: prof, now })
  assert.equal(signHashedMessage(d.point, testVectorSecret()).toString('hex'), k.signature_hex)
})

// ---- Determinism -----------------------------------------------------------------

test('message and sign outputs are deterministic (byte-identical on repeat)', () => {
  const a = JSON.stringify(buildCanonical(requestObj(NOW), P, '0', NOW))
  const b = JSON.stringify(buildCanonical(requestObj(NOW), P, '0', NOW))
  assert.equal(a, b)
  const s1 = JSON.stringify(signCanonical(parse(JSON.parse(a)), P, synthSecret(), SYNTH_PUB, '0', NOW))
  const s2 = JSON.stringify(signCanonical(parse(JSON.parse(a)), P, synthSecret(), SYNTH_PUB, '0', NOW + 10n))
  assert.equal(s1, s2, 'output does not depend on the signing time')
  const signed = JSON.parse(s1)
  assert.equal(signed.signature_hex.length, 192, 'uncompressed 96-byte G1 signature')
  assert.ok(bls12_381.shortSignatures.verify(
    bls12_381.G1.Point.fromBytes(Buffer.from(signed.signature_hex, 'hex')),
    bls12_381.shortSignatures.hash(Buffer.from(signed.digest_hex, 'hex')),
    bls12_381.G2.Point.fromBytes(Buffer.from(SYNTH_PUB, 'hex')),
  ))
})

// ---- Network and contract binding -------------------------------------------------

test('network and contract binding are enforced before hashing', () => {
  assert.throws(() => canonical({ network: 'public' }), code('E_NETWORK'))
  assert.throws(() => canonical({ network: 'Public Global Stellar Network ; September 2015' }), code('E_NETWORK'))
  assert.throws(() => canonical({ contract_id: fx.other_contract_id }), code('E_CONTRACT'))
  assert.throws(() => canonical({ contract_id: 'CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCE' }), code('E_CONTRACT'))
  assert.throws(() => canonical({ network_passphrase: 'Public Global Stellar Network ; September 2015' }), code('E_INPUT'))
})

test('a canonical request rebound to another network is refused', () => {
  const c = canonical()
  c.network_passphrase = 'Public Global Stellar Network ; September 2015'
  assert.throws(() => validateCanonical(c, { profile: P, now: NOW }), code('E_NETWORK'))
})

// ---- Strict input and integer validation --------------------------------------------

test('integers: decimal u64 strings only', () => {
  for (const bad of ['-1', '01', '1e3', '1.0', ' 1', '+1', '0x1', '18446744073709551616', '', '١']) {
    assert.throws(() => canonical({ nonce: bad }), (e) => ['E_INPUT', 'E_NONCE'].includes(e.code), `nonce ${JSON.stringify(bad)}`)
  }
  assert.doesNotThrow(() => canonical({ nonce: '18446744073709551615' }), 'u64 max is a valid nonce')
  assert.throws(() => parseStrictJson('{"nonce": 0}'), code('E_JSON'), 'JSON numbers are refused')
  assert.throws(() => parseStrictJson('{"a": true}'), code('E_JSON'))
  assert.throws(() => parseStrictJson('{"a": null}'), code('E_JSON'))
})

test('JSON: duplicate keys, trailing data, BOM and deep nesting are refused', () => {
  assert.throws(() => parseStrictJson('{"a":"1","a":"2"}'), code('E_JSON'))
  assert.throws(() => parseStrictJson('{"a":"1"} x'), code('E_JSON'))
  assert.throws(() => parseStrictJson('﻿{"a":"1"}'), code('E_JSON'))
  assert.throws(() => parseStrictJson('{"a":{"b":{"c":{"d":{"e":"1"}}}}}'), code('E_JSON'))
  assert.throws(() => parseStrictJson('{"a":"\u0001"}'.replace('\u0001', '\x01')), code('E_JSON'))
  assert.equal(Object.getPrototypeOf(parseStrictJson('{"__proto__":"x"}')), null)
})

test('request fields: unknown, missing, wrong format and wrong types are refused', () => {
  assert.throws(() => canonical({ extra: '1' }), code('E_INPUT'))
  assert.throws(() => canonical({ expiration_time: undefined }), code('E_INPUT'), 'expiration is mandatory')
  assert.throws(() => canonical({ format: 'tzid-attest-signer/request-v0' }), code('E_INPUT'))
  assert.throws(() => canonical({ schema_uid: SCHEMA.toUpperCase() }), code('E_INPUT'))
  assert.throws(() => canonical({ schema_uid: SCHEMA.slice(2) }), code('E_INPUT'))
  assert.throws(() => canonical({ value: ['x'] }), code('E_INPUT'))
})

test('addresses: checksums, contract and muxed subjects, subject == attester', () => {
  const flip = SUBJECT.slice(0, -1) + (SUBJECT.endsWith('M') ? 'N' : 'M')
  assert.throws(() => canonical({ subject: flip }), code('E_INPUT'))
  assert.throws(() => canonical({ subject: CONTRACT }), code('E_INPUT'))
  assert.throws(() => canonical({ subject: 'MAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCAAAAAAAAAAAAAPHG' }), code('E_INPUT'))
  assert.throws(() => canonical({ attester: SUBJECT }), code('E_INPUT'))
})

// ---- Time rules (D4) -------------------------------------------------------------------

test('deadline: in the future and at most 900 s ahead', () => {
  assert.throws(() => canonical({ deadline: String(NOW) }), code('E_TIME'))
  assert.throws(() => canonical({ deadline: String(NOW - 1n) }), code('E_TIME'))
  assert.doesNotThrow(() => canonical({ deadline: String(NOW + 1n) }))
  assert.doesNotThrow(() => canonical({ deadline: String(NOW + 900n) }))
  assert.throws(() => canonical({ deadline: String(NOW + 901n) }), code('E_TIME'))
})

test('expiration: mandatory, finite, more than 3600 s ahead and at most 365 days ahead', () => {
  for (const bad of ['0', String(NOW), String(NOW + 3600n), String(NOW - 1n)]) {
    assert.throws(() => canonical({ expiration_time: bad }), code('E_TIME'), bad)
  }
  assert.doesNotThrow(() => canonical({ expiration_time: String(NOW + 3601n) }))
  assert.doesNotThrow(() => canonical({ expiration_time: String(NOW + 365n * 86400n) }))
  assert.throws(() => canonical({ expiration_time: String(NOW + 365n * 86400n + 1n) }), code('E_TIME'))
  assert.throws(() => canonical({ expiration_time: '' }), code('E_INPUT'))
})

test('sign re-checks the time: a canonical request whose deadline has passed is refused', () => {
  const c = canonical({ deadline: String(NOW + 60n) })
  assert.throws(() => signCanonical(c, P, synthSecret(), SYNTH_PUB, '0', NOW + 60n), code('E_TIME'))
})

// ---- Schema profile (D4) -------------------------------------------------------------

test('value: exact match with the schema profile, byte cap, well-formed UTF-16', () => {
  assert.doesNotThrow(() => canonical({ value: '{"eligible":true}' }))
  assert.throws(() => canonical({ value: '{"eligible": true}' }), code('E_VALUE'), 'no normalisation')
  assert.throws(() => canonical({ value: '{"eligible":false}' }), code('E_VALUE'))
  assert.throws(() => canonical({ value: '\ud800' }), code('E_INPUT'), 'lone surrogate')
  assert.throws(() => canonical({}, NOW, profile({ schema: 'ab'.repeat(32) })), code('E_PROFILE'))
})

test('schema profile validation', () => {
  const v = (o) => () => { const t = profileText(o); validateProfile(parseStrictJson(t), t) }
  assert.throws(v({ max: '257' }), code('E_PROFILE'))
  assert.throws(v({ max: '0' }), code('E_PROFILE'))
  assert.throws(v({ values: [] }), code('E_PROFILE'))
  assert.throws(v({ values: ['a', 'a'] }), code('E_PROFILE'))
  assert.throws(v({ values: [''] }), code('E_PROFILE'))
  assert.throws(v({ values: ['x'.repeat(65)] }), code('E_PROFILE'))
  assert.throws(v({ label: '' }), code('E_PROFILE'))
})

test('a canonical request built with another schema profile is refused by sign', () => {
  const c = canonical()
  const other = profile({ values: [evfx.value, '{"eligible":true}', 'another'] })
  assert.throws(() => signCanonical(c, other, synthSecret(), SYNTH_PUB, '0', NOW), code('E_PROFILE'))
})

// ---- Explicit nonce ------------------------------------------------------------------

test('explicit nonce: --nonce must equal the request nonce at message and at sign', () => {
  assert.throws(() => buildCanonical(requestObj(NOW, { nonce: '3' }), P, '2', NOW), code('E_NONCE'))
  const c = canonical({ nonce: '3' })
  assert.throws(() => signCanonical(c, P, synthSecret(), SYNTH_PUB, '4', NOW), code('E_NONCE'))
  assert.doesNotThrow(() => signCanonical(c, P, synthSecret(), SYNTH_PUB, '3', NOW))
})

// ---- Canonical integrity ----------------------------------------------------------------

test('tampered canonical requests are refused (no blind signing)', () => {
  for (const [k, v] of [
    ['digest_hex', '00'.repeat(32)], ['message_point_hex', '00'.repeat(96)], ['attestation_uid_hex', '00'.repeat(32)],
    ['value', '{"eligible":true}'], ['nonce', '1'], ['expiration_time', String(NOW + 7200n)],
  ]) {
    const c = canonical()
    c[k] = v
    assert.throws(() => signCanonical(c, P, synthSecret(), SYNTH_PUB, c.nonce, NOW), (e) => ['E_CANONICAL', 'E_PROFILE'].includes(e.code), k)
  }
  const c = canonical()
  c.format = 'tzid-attest-signer/signed-v1'
  assert.throws(() => signCanonical(c, P, synthSecret(), SYNTH_PUB, '0', NOW), code('E_CANONICAL'))
})

// ---- Expected public key and key policy ----------------------------------------------------

test('expected public key: mismatch, malformed and identity points are refused', () => {
  const c = canonical()
  const otherPub = Buffer.from(bls12_381.shortSignatures.getPublicKey(new Uint8Array(32).fill(2)).toBytes(false)).toString('hex')
  assert.throws(() => signCanonical(c, P, synthSecret(), otherPub, '0', NOW), code('E_PUBKEY'))
  assert.throws(() => signCanonical(c, P, synthSecret(), SYNTH_PUB.slice(0, 382) + '00', '0', NOW), code('E_INPUT'))
  assert.throws(() => signCanonical(c, P, synthSecret(), '00'.repeat(192), '0', NOW), code('E_INPUT'))
  const compressed = Buffer.from(bls12_381.shortSignatures.getPublicKey(synthSecret()).toBytes(true)).toString('hex')
  assert.throws(() => signCanonical(c, P, synthSecret(), compressed, '0', NOW), code('E_INPUT'))
})

test('the public test-vector key is refused for operational signing (as secret and as --expect-pubkey)', () => {
  const c = canonical()
  assert.equal(TEST_VECTOR_G2_PUBKEY_HEX, fx.bls_pubkey_g2_uncompressed_hex)
  assert.throws(() => signCanonical(c, P, testVectorSecret(), SYNTH_PUB, '0', NOW), code('E_TEST_KEY'))
  assert.throws(() => signCanonical(c, P, testVectorSecret(), TEST_VECTOR_G2_PUBKEY_HEX, '0', NOW), code('E_TEST_KEY'))
  assert.throws(() => signCanonical(c, P, synthSecret(), TEST_VECTOR_G2_PUBKEY_HEX, '0', NOW), code('E_TEST_KEY'))
})

// ---- Secret format ----------------------------------------------------------------------

test('secret format: exactly 64 hex, optional 0x and one trailing newline, valid scalar', () => {
  const ok = (s) => parseSecret(Buffer.from(s))
  assert.deepEqual(ok('01'.repeat(32)), synthSecret())
  assert.deepEqual(ok('01'.repeat(32) + '\n'), synthSecret())
  assert.deepEqual(ok('0x' + '01'.repeat(32)), synthSecret())
  const order = bls12_381.fields.Fr.ORDER
  for (const bad of ['01'.repeat(31) + '0', '01'.repeat(32) + '0', 'zz'.repeat(32), '01'.repeat(16) + '\n' + '01'.repeat(16),
    '01'.repeat(32) + '\n\n', '01'.repeat(32) + '\r\n', ' ' + '01'.repeat(32), '', '00'.repeat(32),
    order.toString(16).padStart(64, '0'), 'ff'.repeat(32), '0X' + '01'.repeat(32)]) {
    assert.throws(() => ok(bad), code('E_SECRET'), JSON.stringify(bad.slice(0, 8)))
  }
})

test('the secret input buffer is zeroed after parsing (success and failure)', () => {
  const a = Buffer.from('01'.repeat(32) + '\n')
  parseSecret(a)
  assert.ok(a.every((b) => b === 0))
  const b = Buffer.from('zz'.repeat(32))
  assert.throws(() => parseSecret(b))
  assert.ok(b.every((x) => x === 0))
})

// ---- UID reconstruction --------------------------------------------------------------------

test('uid: recomputed from the issuance inputs and nonce; --expect mismatch is refused', () => {
  for (const iss of evfx.issuances) {
    const c = canonical({ nonce: iss.nonce })
    assert.equal(computeUid(c).attestation_uid_hex, iss.attestation_uid)
    assert.equal(computeUid(c, iss.attestation_uid).matches_expected, 'true')
  }
  const c = canonical()
  assert.throws(() => computeUid(c, evfx.issuances[1].attestation_uid), code('E_UID_MISMATCH'))
  assert.throws(() => computeUid(c, 'AB'.repeat(32)), code('E_INPUT'))
})

test('uid accepts a signed request and rejects one whose signature does not verify', () => {
  const s = parse(signCanonical(canonical(), P, synthSecret(), SYNTH_PUB, '0', NOW))
  assert.equal(computeUid(s).attestation_uid_hex, evfx.issuances[0].attestation_uid)
  const t = parse({ ...JSON.parse(JSON.stringify(s)), signature_hex: s.signature_hex.replace(/^../, s.signature_hex.startsWith('00') ? '01' : '00') })
  assert.throws(() => computeUid(t), code('E_SIGNATURE'))
})
