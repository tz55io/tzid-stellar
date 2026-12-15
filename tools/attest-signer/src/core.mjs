// Pure core of the attest-signer. No I/O, no clock: the caller passes `now`.
//
// Cryptography comes only from the vendored official Attest SDK 3.0.0 pure
// functions (createAttestMessage, signHashedMessage, generateAttestationUid)
// and from @noble/curves (public-key derivation, point decoding, verification).
// No cryptographic primitive is implemented here.

import { createHash } from 'node:crypto'
import { bls12_381 } from '@noble/curves/bls12-381.js'

import { createAttestMessage } from '../vendor/attest-sdk-3.0.0/src/delegation.ts'
import { signHashedMessage } from '../vendor/attest-sdk-3.0.0/src/utils/bls.ts'
import { generateAttestationUid } from '../vendor/attest-sdk-3.0.0/src/utils/uidGenerator.ts'

import { refuse } from './errors.mjs'
import { requireExactKeys } from './strict-json.mjs'
import { layoutCDigest } from './layout.mjs'
import { checkAgainstProfile, checkTimes, parseHex, parseU64, validateFields, validateRequest } from './request.mjs'
import { FORMAT, NETWORK, TESTNET_PASSPHRASE, TEST_VECTOR_G2_PUBKEY_HEX } from './constants.mjs'

const bls = bls12_381.shortSignatures
const hex = (b) => Buffer.from(b).toString('hex')
const pointHex = (p) => hex(p.toBytes(false))
const NETWORK_ID_HEX = createHash('sha256').update(TESTNET_PASSPHRASE, 'utf8').digest('hex')

export const CANONICAL_FIELDS = Object.freeze([
  'format', 'network', 'network_passphrase', 'network_id_hex', 'contract_id', 'schema_uid', 'subject', 'attester',
  'value', 'nonce', 'deadline', 'expiration_time', 'schema_profile_sha256', 'digest_hex', 'message_point_hex',
  'attestation_uid_hex',
])
export const SIGNED_FIELDS = Object.freeze([...CANONICAL_FIELDS, 'bls_pubkey_hex', 'signature_hex'])

function vendorRequest(r) {
  // expiration_time is always a BigInt here: the vendored function treats only
  // `undefined` as absent, and this tool never produces an absent expiration.
  return {
    type: 'attest', schema_uid: r.schema_uid, subject: r.subject, attester: r.attester, value: r.value,
    nonce: r.nonce, deadline: r.deadline, expiration_time: r.expiration_time,
  }
}

// Derived values, computed twice for the digest: by the vendored function and
// by the independent Layout C encoder. A mismatch aborts.
function derive(r) {
  const point = createAttestMessage(vendorRequest(r), r.contract_id, TESTNET_PASSPHRASE)
  const digest = layoutCDigest(r, r.contract_id, TESTNET_PASSPHRASE)
  if (pointHex(bls.hash(digest)) !== pointHex(point)) refuse('E_INTERNAL', 'dual-implementation digest check failed')
  const uid = generateAttestationUid(r.contract_id, r.schema_uid, r.subject, r.attester, r.nonce)
  return { point, digest_hex: hex(digest), message_point_hex: pointHex(point), attestation_uid_hex: hex(uid) }
}

function canonicalObject(r, profile, d) {
  return {
    format: FORMAT.canonical,
    network: NETWORK,
    network_passphrase: TESTNET_PASSPHRASE,
    network_id_hex: NETWORK_ID_HEX,
    contract_id: r.contract_id,
    schema_uid: r.schema_uid.toString('hex'),
    subject: r.subject,
    attester: r.attester,
    value: r.value,
    nonce: r.nonce.toString(),
    deadline: r.deadline.toString(),
    expiration_time: r.expiration_time.toString(),
    schema_profile_sha256: profile.sha256,
    digest_hex: d.digest_hex,
    message_point_hex: d.message_point_hex,
    attestation_uid_hex: d.attestation_uid_hex,
  }
}

export function requireExplicitNonce(r, nonceArg) {
  if (parseU64('--nonce', nonceArg) !== r.nonce) refuse('E_NONCE', '--nonce does not match the request nonce')
}

// `message`: request -> canonical request.
export function buildCanonical(requestObj, profile, nonceArg, now) {
  const r = validateRequest(requestObj)
  requireExplicitNonce(r, nonceArg)
  checkAgainstProfile(r, profile)
  checkTimes(r, now)
  return canonicalObject(r, profile, derive(r))
}

// Re-validates a canonical (or signed) object and recomputes every derived
// field; any drift is refused. `profile` and `now` are optional: `sign` passes
// both, `uid` and `verify-event` pass neither (they run after submission).
export function validateCanonical(o, { profile, now, allowSigned = false } = {}) {
  const signed = allowSigned && o && Object.getPrototypeOf(o) === null && o.format === FORMAT.signed
  requireExactKeys(o, signed ? SIGNED_FIELDS : CANONICAL_FIELDS, 'canonical request')
  if (o.format !== (signed ? FORMAT.signed : FORMAT.canonical)) refuse('E_CANONICAL', 'not a canonical request')
  const r = validateFields(o, 'canonical request')
  if (o.network_passphrase !== TESTNET_PASSPHRASE || o.network_id_hex !== NETWORK_ID_HEX) {
    refuse('E_NETWORK', 'canonical request is not bound to Testnet')
  }
  parseHex('schema_profile_sha256', o.schema_profile_sha256, 32)
  if (profile) {
    if (o.schema_profile_sha256 !== profile.sha256) refuse('E_PROFILE', 'canonical request was built with a different schema profile')
    checkAgainstProfile(r, profile)
  }
  if (now !== undefined) checkTimes(r, now)
  const d = derive(r)
  for (const k of ['digest_hex', 'message_point_hex', 'attestation_uid_hex']) {
    if (o[k] !== d[k]) refuse('E_CANONICAL', 'canonical request does not match its recomputation')
  }
  if (signed) {
    parseHex('bls_pubkey_hex', o.bls_pubkey_hex, 192)
    parseHex('signature_hex', o.signature_hex, 96)
    if (!verifySignature(o.signature_hex, d.point, o.bls_pubkey_hex)) refuse('E_SIGNATURE', 'signature does not verify')
  }
  return { r, d, signed }
}

export function parseExpectedPubkey(v) {
  const b = parseHex('--expect-pubkey', v, 192)
  if (v === TEST_VECTOR_G2_PUBKEY_HEX) refuse('E_TEST_KEY', 'the public test-vector key is refused for operational signing')
  let p
  try {
    p = bls12_381.G2.Point.fromBytes(b)
    p.assertValidity()
  } catch {
    refuse('E_INPUT', '--expect-pubkey is not a valid uncompressed G2 point')
  }
  if (p.is0()) refuse('E_INPUT', '--expect-pubkey is the identity point')
  return p
}

function verifySignature(sigHex, point, pubHex) {
  try {
    const sig = bls12_381.G1.Point.fromBytes(Buffer.from(sigHex, 'hex'))
    const pub = bls12_381.G2.Point.fromBytes(Buffer.from(pubHex, 'hex'))
    return bls.verify(sig, point, pub) === true
  } catch {
    return false
  }
}

// `sign`: canonical request + secret -> signed request.
// `secret` is a 32-byte Uint8Array already format-checked by secret.mjs.
export function signCanonical(canonicalObj, profile, secret, expectPubkeyHex, nonceArg, now) {
  parseExpectedPubkey(expectPubkeyHex)
  const { r, d } = validateCanonical(canonicalObj, { profile, now })
  requireExplicitNonce(r, nonceArg)
  let derived
  try {
    derived = pointHex(bls.getPublicKey(secret))
  } catch {
    refuse('E_SECRET', 'the BLS secret is not a valid scalar')
  }
  if (derived === TEST_VECTOR_G2_PUBKEY_HEX) refuse('E_TEST_KEY', 'the public test-vector key is refused for operational signing')
  if (derived !== expectPubkeyHex) refuse('E_PUBKEY', 'the BLS secret does not match --expect-pubkey')
  const sig = signHashedMessage(d.point, secret)
  if (sig.length !== 96) refuse('E_INTERNAL', 'unexpected signature encoding')
  const signatureHex = hex(sig)
  if (!verifySignature(signatureHex, d.point, expectPubkeyHex)) refuse('E_INTERNAL', 'signature self-verification failed')
  return { ...canonicalObj, format: FORMAT.signed, bls_pubkey_hex: expectPubkeyHex, signature_hex: signatureHex }
}

// `uid`: recompute the attestation UID from the issuance inputs and nonce.
export function computeUid(canonicalObj, expectHex) {
  const { r, d } = validateCanonical(canonicalObj, { allowSigned: true })
  let matches
  if (expectHex !== undefined) {
    parseHex('--expect', expectHex, 32)
    if (expectHex !== d.attestation_uid_hex) refuse('E_UID_MISMATCH', 'recomputed UID does not match --expect')
    matches = true
  }
  const out = {
    format: FORMAT.uid,
    contract_id: r.contract_id,
    schema_uid: r.schema_uid.toString('hex'),
    subject: r.subject,
    attester: r.attester,
    nonce: r.nonce.toString(),
    attestation_uid_hex: d.attestation_uid_hex,
  }
  if (matches) out.matches_expected = 'true'
  return out
}
