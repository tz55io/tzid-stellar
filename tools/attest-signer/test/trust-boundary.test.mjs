// M-01: trust boundary of signed documents and of `uid` / `verify-event`.
//
// These tests pin down DOCUMENTED LIMITATIONS. They assert what the tool does
// NOT authenticate, so that any change to that boundary is deliberate and
// reviewed (a test here failing means the boundary moved; update the README
// section "Trust boundary" together with it). Nothing here is a defect to be
// fixed in this tool: the official Attest message layout and the cryptography
// are fixed, and the gated integration scripts own the external checks.
//
// The official Attest delegated-attestation signature (Layout C) covers only:
// contract, network, schema_uid, subject, nonce, deadline, expiration_time and
// value. It does NOT cover the attester, the schema profile hash or the
// embedded public key, and `verify-event` cannot see the network.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { StrKey } from '@stellar/stellar-sdk/base'

import { buildCanonical, computeUid, signCanonical, validateCanonical } from '../src/core.mjs'
import { verifyIssuanceEvents } from '../src/event.mjs'
import { layoutCPreimage } from '../src/layout.mjs'
import { validateFields } from '../src/request.mjs'
import { SYNTH_PUB, T0, evfx, parse, profile, pubHex, requestObj, synthSecret } from './helpers.mjs'

const P = profile()
const iss = evfx.issuances[0]
const inputs = (over = {}) => requestObj(T0, { deadline: iss.deadline, expiration_time: iss.expiration_time, ...over })
const canonical = parse(buildCanonical(inputs(), P, '0', T0))
const signedWith = (sk, pub, c = canonical) => parse(signCanonical(c, P, sk, pub, '0', T0))
const signed = signedWith(synthSecret(), SYNTH_PUB)
const events = iss.contract_events_xdr_hex.map((x) => Buffer.from(x, 'hex').toString('base64')).join('\n') + '\n'
const TX = 'cd'.repeat(32)
const otherProfileHash = createHash('sha256').update('a different, untrusted schema profile').digest('hex')

test('LIMITATION (M-01): the signed preimage covers exactly the Layout C fields; attester, profile hash and public key are not in it', () => {
  const r = validateFields(canonical, 'canonical request')
  const base = layoutCPreimage(r, r.contract_id, 'Test SDF Network ; September 2015')
  // Changing a covered field changes the preimage...
  for (const over of [{ value: '{"eligible":true}' }, { nonce: '1' }, { deadline: String(BigInt(iss.deadline) - 1n) }]) {
    const r2 = validateFields(parse({ ...canonical, ...over }), 'canonical request')
    assert.notDeepEqual(layoutCPreimage(r2, r2.contract_id, 'Test SDF Network ; September 2015'), base)
  }
  // ...changing the attester does not: the attester is bound on-chain only, by the BLS key registered for it.
  const other = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 7))
  const r3 = validateFields(parse({ ...canonical, attester: other }), 'canonical request')
  assert.deepEqual(layoutCPreimage(r3, r3.contract_id, 'Test SDF Network ; September 2015'), base)
})

test('LIMITATION (M-01): a modified schema_profile_sha256 still passes uid and verify-event; only sign (with the trusted profile) refuses it', () => {
  const tampered = parse({ ...signed, schema_profile_sha256: otherProfileHash })
  assert.notEqual(tampered.schema_profile_sha256, signed.schema_profile_sha256)
  // The signature does not cover the profile hash, so it still verifies.
  assert.doesNotThrow(() => validateCanonical(tampered, { allowSigned: true }))
  // uid: same UID, no refusal; the profile hash is not part of the UID.
  assert.deepEqual(computeUid(tampered), computeUid(signed))
  // verify-event: VERIFIED against the same host-generated event.
  const v = verifyIssuanceEvents(tampered, events, TX)
  assert.equal(v.result, 'VERIFIED')
  assert.deepEqual(v, verifyIssuanceEvents(signed, events, TX))
  // Control: sign, given the trusted profile, refuses the same modification.
  const tamperedCanonical = parse({ ...canonical, schema_profile_sha256: otherProfileHash })
  assert.throws(() => signCanonical(tamperedCanonical, P, synthSecret(), SYNTH_PUB, '0', T0), (e) => e.code === 'E_PROFILE')
})

test('LIMITATION (M-01): bls_pubkey_hex is self-asserted; a document signed by any other key passes uid and verify-event', () => {
  const otherSk = () => new Uint8Array(32).fill(2)
  const otherPub = pubHex(otherSk())
  assert.notEqual(otherPub, SYNTH_PUB)
  const byOtherKey = signedWith(otherSk(), otherPub)
  // The signature verifies against the key embedded in the document itself.
  assert.doesNotThrow(() => validateCanonical(byOtherKey, { allowSigned: true }))
  assert.deepEqual(computeUid(byOtherKey), computeUid(signed))
  assert.deepEqual(verifyIssuanceEvents(byOtherKey, events, TX), verifyIssuanceEvents(signed, events, TX))
  // Swapping in another embedded key without re-signing is refused (internal consistency only).
  assert.throws(() => validateCanonical(parse({ ...signed, bls_pubkey_hex: otherPub }), { allowSigned: true }), (e) => e.code === 'E_SIGNATURE')
})

test('LIMITATION (M-01): the signature does not cover the attester; another attester with recomputed derived fields keeps a valid signature', () => {
  const other = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 7))
  const forOther = parse(buildCanonical(inputs({ attester: other }), P, '0', T0))
  assert.equal(forOther.digest_hex, canonical.digest_hex, 'same signed digest')
  assert.notEqual(forOther.attestation_uid_hex, canonical.attestation_uid_hex, 'different UID')
  const moved = parse({ ...forOther, format: signed.format, bls_pubkey_hex: signed.bls_pubkey_hex, signature_hex: signed.signature_hex })
  assert.doesNotThrow(() => validateCanonical(moved, { allowSigned: true }))
  assert.equal(computeUid(moved).attester, other)
  // Only the event binds the attester here, and the event's provenance is caller-asserted.
  assert.throws(() => verifyIssuanceEvents(moved, events, TX), (e) => e.code === 'E_EVENT_MISMATCH')
})

test('LIMITATION (M-01): verify-event does not authenticate the transaction or the events; tx hash and confirmation are caller-asserted', () => {
  const a = verifyIssuanceEvents(signed, events, 'ab'.repeat(32))
  const b = verifyIssuanceEvents(signed, events, 'ef'.repeat(32))
  assert.equal(a.result, 'VERIFIED')
  assert.equal(b.result, 'VERIFIED')
  assert.equal(a.tx_hash, 'ab'.repeat(32), 'the tx hash is echoed, not checked')
  assert.equal(a.confirmation, 'asserted-by-caller')
  assert.deepEqual({ ...a, tx_hash: '' }, { ...b, tx_hash: '' })
  // An unsigned canonical document is accepted too: verify-event checks consistency, not authorization.
  assert.equal(verifyIssuanceEvents(canonical, events, TX).result, 'VERIFIED')
})
