// verify-event tests against ATTEST/CREATE events captured from the pinned
// Attest source running in the Soroban test host (test/fixtures/README.md).
// Negative cases mutate the real event with the XDR library and re-encode it.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Address, xdr } from '@stellar/stellar-sdk/base'

import { buildCanonical } from '../src/core.mjs'
import { verifyIssuanceEvents } from '../src/event.mjs'
import { T0, evfx, fx, parse, profile, requestObj } from './helpers.mjs'

const P = profile()
const TX = 'ab'.repeat(32)
const code = (c) => (e) => e && e.code === c
const iss = (n) => evfx.issuances[n]
const canonicalFor = (n, over = {}) =>
  parse(buildCanonical(requestObj(T0, { nonce: iss(n).nonce, deadline: iss(n).deadline, expiration_time: iss(n).expiration_time, ...over }), P, over.nonce ?? iss(n).nonce, T0))
const b64 = (hex) => Buffer.from(hex, 'hex').toString('base64')
const realEvent = (n) => xdr.ContractEvent.fromXDR(Buffer.from(iss(n).contract_events_xdr_hex[0], 'hex'))
const lines = (...evs) => evs.map((e) => (typeof e === 'string' ? e : e.toXDR('base64'))).join('\n') + '\n'

function mutateData(n, i, scv) {
  const ev = realEvent(n)
  const vec = ev.body().v0().data().vec()
  vec[i] = scv
  ev.body().v0().data(xdr.ScVal.scvVec(vec))
  return ev
}

test('the captured events are the pinned contract issuance events', () => {
  assert.equal(evfx.contract_id, fx.contract_id)
  assert.equal(iss(0).attestation_uid, fx.attestation_uid_valid_no_expiration, 'nonce 0 UID matches the TASK-016 fixture')
  for (const n of [0, 1]) assert.equal(iss(n).contract_events_xdr_hex.length, 1)
})

test('verified: each issuance against its own confirmed event', () => {
  for (const n of [0, 1]) {
    const out = verifyIssuanceEvents(canonicalFor(n), lines(b64(iss(n).contract_events_xdr_hex[0])), TX)
    assert.equal(out.result, 'VERIFIED')
    assert.equal(out.attestation_uid_hex, iss(n).attestation_uid)
    assert.equal(out.nonce, iss(n).nonce)
    assert.equal(out.ledger_timestamp, String(evfx.ledger_timestamp))
    assert.equal(out.tx_hash, TX)
    assert.equal(out.confirmation, 'asserted-by-caller')
  }
})

test('verified among unrelated events (other topics, other contracts)', () => {
  const other = realEvent(0)
  other.body().v0().topics([xdr.ScVal.scvSymbol('ATTEST'), xdr.ScVal.scvSymbol('REVOKE')])
  const foreign = realEvent(0)
  foreign.contractId(Buffer.alloc(32, 7))
  const out = verifyIssuanceEvents(canonicalFor(0), lines(other, foreign, realEvent(0)), TX)
  assert.equal(out.event_index, '2')
  assert.equal(out.events_total, '3')
})

test('the event of another issuance (other nonce) does not verify', () => {
  assert.throws(() => verifyIssuanceEvents(canonicalFor(0), lines(realEvent(1)), TX), code('E_EVENT_MISMATCH'))
  assert.throws(() => verifyIssuanceEvents(canonicalFor(1), lines(realEvent(0)), TX), code('E_EVENT_MISMATCH'))
})

test('missing, ambiguous and foreign-contract events are refused', () => {
  const foreign = realEvent(0)
  foreign.contractId(Buffer.alloc(32, 7))
  assert.throws(() => verifyIssuanceEvents(canonicalFor(0), lines(foreign), TX), code('E_EVENT_MISSING'))
  assert.throws(() => verifyIssuanceEvents(canonicalFor(0), lines(realEvent(0), realEvent(0)), TX), code('E_EVENT_AMBIGUOUS'))
  const sys = realEvent(0)
  sys.type(xdr.ContractEventType.system())
  assert.throws(() => verifyIssuanceEvents(canonicalFor(0), lines(sys), TX), code('E_EVENT_MISSING'))
})

test('each mismatching data field is refused', () => {
  const C = canonicalFor(0)
  const cases = [
    [0, xdr.ScVal.scvBytes(Buffer.alloc(32, 1)), 'E_EVENT_MISMATCH'],
    [1, xdr.ScVal.scvBytes(Buffer.alloc(32, 2)), 'E_EVENT_MISMATCH'],
    [2, new Address(evfx.attester).toScVal(), 'E_EVENT_MISMATCH'],
    [3, new Address(evfx.subject).toScVal(), 'E_EVENT_MISMATCH'],
    [4, xdr.ScVal.scvString('{"eligible":true}'), 'E_EVENT_MISMATCH'],
    [5, xdr.ScVal.scvU64(new xdr.Uint64(1n)), 'E_EVENT_MISMATCH'],
    [6, xdr.ScVal.scvU64(new xdr.Uint64(BigInt(iss(0).deadline) + 1n)), 'E_EVENT_MISMATCH'],
    [6, xdr.ScVal.scvU64(new xdr.Uint64(0n)), 'E_EVENT_MISMATCH'],
    [5, xdr.ScVal.scvU32(0), 'E_EVENT'],
    [0, xdr.ScVal.scvBytes(Buffer.alloc(31, 1)), 'E_EVENT_MISMATCH'],
  ]
  for (const [i, v, c] of cases) {
    assert.throws(() => verifyIssuanceEvents(C, lines(mutateData(0, i, v)), TX), code(c), `field ${i}`)
  }
})

test('event timestamp at or after the expiration is refused', () => {
  const C = canonicalFor(0, { deadline: String(T0 + 900n), expiration_time: String(T0 + 3601n) })
  const ev = mutateData(0, 6, xdr.ScVal.scvU64(new xdr.Uint64(T0 + 3601n)))
  assert.throws(() => verifyIssuanceEvents(C, lines(ev), TX), (e) => e.code === 'E_EVENT_MISMATCH')
})

test('malformed event input is refused', () => {
  const C = canonicalFor(0)
  assert.throws(() => verifyIssuanceEvents(C, '', TX), code('E_EVENT'))
  assert.throws(() => verifyIssuanceEvents(C, 'not base64!\n', TX), code('E_EVENT'))
  assert.throws(() => verifyIssuanceEvents(C, 'AAAA\n', TX), code('E_EVENT'))
  const wrongType = xdr.ScVal.scvU32(1).toXDR('base64')
  assert.throws(() => verifyIssuanceEvents(C, wrongType + '\n', TX), code('E_EVENT'))
  const trailing = Buffer.concat([Buffer.from(iss(0).contract_events_xdr_hex[0], 'hex'), Buffer.alloc(4)]).toString('base64')
  assert.throws(() => verifyIssuanceEvents(C, trailing + '\n', TX), code('E_EVENT'))
  assert.throws(() => verifyIssuanceEvents(C, lines(realEvent(0)), 'xyz'), code('E_INPUT'))
  const many = Array(65).fill(realEvent(0).toXDR('base64')).join('\n')
  assert.throws(() => verifyIssuanceEvents(C, many, TX), code('E_EVENT'))
  const data = realEvent(0)
  data.body().v0().data(xdr.ScVal.scvVec(data.body().v0().data().vec().slice(0, 6)))
  assert.throws(() => verifyIssuanceEvents(C, lines(data), TX), code('E_EVENT'))
})
