// Input validation: the issuance request, the schema profile and the time rules.
// Every check fails closed with a fixed message that never echoes the input.

import { createHash } from 'node:crypto'
import { StrKey } from '@stellar/stellar-sdk/base'

import { refuse } from './errors.mjs'
import { requireExactKeys } from './strict-json.mjs'
import {
  CONTRACT_ALLOWLIST, DEADLINE_MAX_WINDOW, EXPIRATION_MAX_VALIDITY, EXPIRATION_MIN_MARGIN,
  FORMAT, NETWORK, VALUE_MAX_BYTES_CEILING,
} from './constants.mjs'

export const U64_MAX = 2n ** 64n - 1n

export const REQUEST_FIELDS = Object.freeze([
  'format', 'network', 'contract_id', 'schema_uid', 'subject', 'attester', 'value', 'nonce', 'deadline', 'expiration_time',
])

export function parseU64(name, v) {
  if (typeof v !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(v)) refuse('E_INPUT', `${name} must be a decimal u64 string`)
  const b = BigInt(v)
  if (b > U64_MAX) refuse('E_INPUT', `${name} is out of the u64 range`)
  return b
}

export function parseHex(name, v, bytes) {
  const re = new RegExp(`^[0-9a-f]{${bytes * 2}}$`)
  if (typeof v !== 'string' || !re.test(v)) refuse('E_INPUT', `${name} must be ${bytes * 2} lowercase hex characters`)
  return Buffer.from(v, 'hex')
}

function account(name, v) {
  // Checksummed ed25519 account strkey (G...). Contract (C...) and muxed (M...)
  // subjects are out of scope for v1: the vendored UID function only accepts G.
  if (typeof v !== 'string' || !StrKey.isValidEd25519PublicKey(v)) refuse('E_INPUT', `${name} must be a valid G... account strkey`)
  return v
}

export function checkNetwork(v) {
  if (v !== NETWORK) refuse('E_NETWORK', 'network must be "testnet" (Testnet only)')
}

export function checkContract(v) {
  if (typeof v !== 'string' || !StrKey.isValidContract(v)) refuse('E_CONTRACT', 'contract_id must be a valid C... contract strkey')
  if (!CONTRACT_ALLOWLIST.includes(v)) refuse('E_CONTRACT', 'contract_id is not allowlisted (Attest v2 on Testnet only)')
  return v
}

function wellFormedString(name, v) {
  if (typeof v !== 'string' || !v.isWellFormed()) refuse('E_INPUT', `${name} must be a well-formed string`)
  return v
}

// Fields shared by the request and the canonical forms. Returns typed values.
export function validateFields(o, what) {
  checkNetwork(o.network)
  const r = {
    contract_id: checkContract(o.contract_id),
    schema_uid: parseHex('schema_uid', o.schema_uid, 32),
    subject: account('subject', o.subject),
    attester: account('attester', o.attester),
    value: wellFormedString('value', o.value),
    nonce: parseU64('nonce', o.nonce),
    deadline: parseU64('deadline', o.deadline),
    expiration_time: parseU64('expiration_time', o.expiration_time),
  }
  if (r.subject === r.attester) refuse('E_INPUT', `${what}: subject and attester must differ`)
  return r
}

export function validateRequest(o) {
  requireExactKeys(o, REQUEST_FIELDS, 'request')
  if (o.format !== FORMAT.request) refuse('E_INPUT', `request.format must be ${FORMAT.request}`)
  return validateFields(o, 'request')
}

// D4 time rules, relative to the host clock `now` (BigInt unix seconds).
// The deadline is stricter than the contract (which accepts deadline == ledger time).
// The expiration is mandatory and finite (grant decision G-6).
export function checkTimes(r, now) {
  if (typeof now !== 'bigint' || now < 0n) refuse('E_INTERNAL', 'clock unavailable')
  if (!(r.deadline > now)) refuse('E_TIME', 'deadline must be in the future')
  if (r.deadline > now + DEADLINE_MAX_WINDOW) refuse('E_TIME', `deadline must be at most ${DEADLINE_MAX_WINDOW} seconds ahead`)
  if (!(r.expiration_time > now + EXPIRATION_MIN_MARGIN)) {
    refuse('E_TIME', `expiration_time must be more than ${EXPIRATION_MIN_MARGIN} seconds ahead`)
  }
  if (r.expiration_time > now + EXPIRATION_MAX_VALIDITY) {
    refuse('E_TIME', `expiration_time must be at most ${EXPIRATION_MAX_VALIDITY} seconds ahead`)
  }
}

// ---- Schema profile (D4: schema-specific value constraints) -----------------
//
// {
//   "format": "tzid-attest-signer/schema-profile-v1",
//   "schema_uid": "<64 hex>",
//   "label": "<1-64 printable ASCII>",
//   "max_value_bytes": "<decimal, 1..256>",
//   "allowed_values": ["<exact value>", ...]      // 1..16 distinct strings
// }
// The value must equal one allowed value exactly (no normalisation). The
// profile's SHA-256 is bound into the canonical request.

const PROFILE_FIELDS = ['format', 'schema_uid', 'label', 'max_value_bytes', 'allowed_values']

export function validateProfile(o, rawText) {
  requireExactKeys(o, PROFILE_FIELDS, 'schema profile')
  if (o.format !== FORMAT.profile) refuse('E_PROFILE', `schema profile format must be ${FORMAT.profile}`)
  const schema_uid = parseHex('schema profile schema_uid', o.schema_uid, 32).toString('hex')
  if (typeof o.label !== 'string' || !/^[\x20-\x7e]{1,64}$/.test(o.label)) refuse('E_PROFILE', 'schema profile label must be 1-64 printable ASCII characters')
  if (typeof o.max_value_bytes !== 'string' || !/^[1-9][0-9]{0,2}$/.test(o.max_value_bytes)) refuse('E_PROFILE', 'schema profile max_value_bytes must be a decimal string')
  const max = Number(o.max_value_bytes)
  if (max > VALUE_MAX_BYTES_CEILING) refuse('E_PROFILE', `schema profile max_value_bytes must be at most ${VALUE_MAX_BYTES_CEILING}`)
  const vals = o.allowed_values
  if (!Array.isArray(vals) || vals.length < 1 || vals.length > 16) refuse('E_PROFILE', 'schema profile allowed_values must list 1 to 16 values')
  for (const v of vals) {
    if (typeof v !== 'string' || !v.isWellFormed() || v.length === 0) refuse('E_PROFILE', 'schema profile values must be non-empty well-formed strings')
    if (Buffer.byteLength(v, 'utf8') > max) refuse('E_PROFILE', 'schema profile value exceeds max_value_bytes')
  }
  if (new Set(vals).size !== vals.length) refuse('E_PROFILE', 'schema profile values must be distinct')
  return Object.freeze({
    schema_uid, label: o.label, max_value_bytes: max, allowed_values: Object.freeze([...vals]),
    sha256: createHash('sha256').update(rawText, 'utf8').digest('hex'),
  })
}

export function checkAgainstProfile(r, profile) {
  if (r.schema_uid.toString('hex') !== profile.schema_uid) refuse('E_PROFILE', 'schema_uid does not match the schema profile')
  if (Buffer.byteLength(r.value, 'utf8') > profile.max_value_bytes) refuse('E_VALUE', 'value exceeds the schema profile byte cap')
  if (!profile.allowed_values.includes(r.value)) refuse('E_VALUE', 'value is not an allowed value of the schema profile')
}
