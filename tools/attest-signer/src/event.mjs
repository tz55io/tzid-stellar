// `verify-event`: after submission, verify the recomputed UID and every
// issuance field against the ATTEST/CREATE event of the confirmed transaction.
//
// Input: the transaction's contract events as standard XDR `ContractEvent`
// values, one base64 string per line. Only the XDR type is assumed here. Which
// field of a live getTransaction response carries these events, and that the
// transaction is final (status SUCCESS, hash matching the submitted envelope),
// is established by the gated TASK-025 script before it calls this command;
// the live field location is a TASK-013 qualification item. The tool never
// contacts the network.
//
// Event layouts (pinned Attest source c0c4529b, events.rs):
//   issuance (publish_attestation_event):
//     topics = (Symbol "ATTEST", Symbol "CREATE")
//     data   = (uid: BytesN<32>, schema_uid: BytesN<32>, subject: Address,
//               attester: Address, value: String, nonce: u64, timestamp: u64)
//   direct revocation (publish_revocation_event), `verify-revoke-event`:
//     topics = (Symbol "ATTEST", Symbol "REVOKE")
//     data   = (uid: BytesN<32>, schema_uid: BytesN<32>, subject: Address,
//               attester: Address, revoked: bool, revocation_time: u64)
//   The revocation layout is verified locally against events encoded with the
//   SDK from that source definition only; no host-generated or live REVOKE
//   event has been checked yet.

import { Address, StrKey, xdr } from '@stellar/stellar-sdk/base'

import { refuse } from './errors.mjs'
import { parseHex } from './request.mjs'
import { validateCanonical } from './core.mjs'
import { FORMAT, MAX_EVENTS, MAX_EVENTS_BYTES } from './constants.mjs'

const B64 = /^[A-Za-z0-9+/]+={0,2}$/

export function parseEventLines(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > MAX_EVENTS_BYTES) refuse('E_EVENT', 'events input is too large')
  const lines = text.split('\n')
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop()
  if (lines.length === 0) refuse('E_EVENT', 'no events were given')
  if (lines.length > MAX_EVENTS) refuse('E_EVENT', `at most ${MAX_EVENTS} events are accepted`)
  return lines.map((line, i) => {
    if (!B64.test(line) || line.length % 4 !== 0) refuse('E_EVENT', `event line ${i + 1} is not base64`)
    try {
      const ev = xdr.ContractEvent.fromXDR(line, 'base64')
      if (ev.toXDR('base64') !== line) throw new Error('non-canonical')
      return ev
    } catch {
      return refuse('E_EVENT', `event line ${i + 1} is not a canonical ContractEvent XDR`)
    }
  })
}

const isSym = (v, s) => v.switch().name === 'scvSymbol' && v.sym().toString() === s
const kind = (v) => v.switch().name

function eventContract(ev) {
  const id = ev.contractId()
  return id ? StrKey.encodeContract(Buffer.from(id)) : null
}

function isAttestEvent(ev, action) {
  if (ev.type().name !== 'contract' || ev.body().switch() !== 0) return false
  const topics = ev.body().v0().topics()
  return topics.length === 2 && isSym(topics[0], 'ATTEST') && isSym(topics[1], action)
}

// Exactly one ATTEST/<action> event from the allowlisted contract, with a data
// tuple of the expected field types.
function singleEvent(events, contractId, action, expectKinds) {
  const matches = []
  events.forEach((ev, index) => {
    if (isAttestEvent(ev, action) && eventContract(ev) === contractId) matches.push({ ev, index })
  })
  if (matches.length === 0) refuse('E_EVENT_MISSING', `no ATTEST/${action} event from the allowlisted contract`)
  if (matches.length > 1) refuse('E_EVENT_AMBIGUOUS', `more than one ATTEST/${action} event from the contract`)
  const { ev, index } = matches[0]
  const data = ev.body().v0().data()
  if (kind(data) !== 'scvVec' || !data.vec() || data.vec().length !== expectKinds.length) {
    refuse('E_EVENT', `event data is not the ${expectKinds.length}-field ${action === 'CREATE' ? 'issuance' : 'revocation'} tuple`)
  }
  data.vec().forEach((v, i) => { if (kind(v) !== expectKinds[i]) refuse('E_EVENT', 'event data has unexpected field types') })
  return { fields: data.vec(), index }
}

export function verifyIssuanceEvents(canonicalObj, eventsText, txHash) {
  parseHex('--tx-hash', txHash, 32)
  const { r, d } = validateCanonical(canonicalObj, { allowSigned: true })
  const events = parseEventLines(eventsText)

  const { fields, index } = singleEvent(events, r.contract_id, 'CREATE',
    ['scvBytes', 'scvBytes', 'scvAddress', 'scvAddress', 'scvString', 'scvU64', 'scvU64'])
  const mismatch = (what) => refuse('E_EVENT_MISMATCH', `event ${what} does not match the request`)
  const [uid, schema, subject, attester, value, nonce, timestamp] = fields

  if (uid.bytes().length !== 32 || uid.bytes().toString('hex') !== d.attestation_uid_hex) mismatch('UID')
  if (schema.bytes().length !== 32 || !schema.bytes().equals(r.schema_uid)) mismatch('schema_uid')
  if (Address.fromScVal(subject).toString() !== r.subject) mismatch('subject')
  if (Address.fromScVal(attester).toString() !== r.attester) mismatch('attester')
  if (!Buffer.from(value.str()).equals(Buffer.from(r.value, 'utf8'))) mismatch('value')
  if (BigInt(nonce.u64().toString()) !== r.nonce) mismatch('nonce')
  const ts = BigInt(timestamp.u64().toString())
  if (ts === 0n || ts > r.deadline) refuse('E_EVENT_MISMATCH', 'event timestamp is not within the signed deadline')
  if (!(ts < r.expiration_time)) refuse('E_EVENT_MISMATCH', 'event timestamp is not before the expiration time')

  return {
    format: FORMAT.event,
    result: 'VERIFIED',
    tx_hash: txHash,
    contract_id: r.contract_id,
    attestation_uid_hex: d.attestation_uid_hex,
    nonce: r.nonce.toString(),
    ledger_timestamp: ts.toString(),
    event_index: String(index),
    events_total: String(events.length),
    confirmation: 'asserted-by-caller',
  }
}

// `verify-revoke-event`: after a confirmed direct revoke(attester, uid), verify
// the ATTEST/REVOKE event against the original issuance document. As for
// issuance, the caller asserts the transaction's confirmation and provenance.
export function verifyRevocationEvents(canonicalObj, eventsText, txHash) {
  parseHex('--tx-hash', txHash, 32)
  const { r, d } = validateCanonical(canonicalObj, { allowSigned: true })
  const events = parseEventLines(eventsText)
  const { fields, index } = singleEvent(events, r.contract_id, 'REVOKE',
    ['scvBytes', 'scvBytes', 'scvAddress', 'scvAddress', 'scvBool', 'scvU64'])
  const mismatch = (what) => refuse('E_EVENT_MISMATCH', `revocation event ${what} does not match the issuance`)
  const [uid, schema, subject, attester, revoked, time] = fields
  if (uid.bytes().length !== 32 || uid.bytes().toString('hex') !== d.attestation_uid_hex) mismatch('UID')
  if (schema.bytes().length !== 32 || !schema.bytes().equals(r.schema_uid)) mismatch('schema_uid')
  if (Address.fromScVal(subject).toString() !== r.subject) mismatch('subject')
  if (Address.fromScVal(attester).toString() !== r.attester) mismatch('attester')
  if (revoked.b() !== true) refuse('E_EVENT_MISMATCH', 'revocation event does not mark the attestation as revoked')
  const ts = BigInt(time.u64().toString())
  if (ts === 0n) refuse('E_EVENT_MISMATCH', 'revocation event has no revocation time')
  return {
    format: FORMAT.revokeEvent,
    result: 'VERIFIED',
    tx_hash: txHash,
    contract_id: r.contract_id,
    attestation_uid_hex: d.attestation_uid_hex,
    revocation_time: ts.toString(),
    event_index: String(index),
    events_total: String(events.length),
    confirmation: 'asserted-by-caller',
  }
}
