// Issuance-tooling additions (TASK-025, TASK-024 ceremony): schema-uid,
// pubkey, keygen and verify-revoke-event. Synthetic data only; the only key
// material is the synthetic scalar from helpers.mjs, keys generated in this
// process, and the PUBLIC upstream test vector (which must be refused).

import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { bls12_381 } from '@noble/curves/bls12-381.js'
import { StrKey, xdr, Address } from '@stellar/stellar-sdk/base'

import { buildCanonical } from '../src/core.mjs'
import { verifyRevocationEvents } from '../src/event.mjs'
import { keygen, newSecretHexBytes, pubkeyDocument, requirePipeStdout } from '../src/keys.mjs'
import { schemaUid } from '../src/schema.mjs'
import { parseSecret } from '../src/secret.mjs'
import { CONTRACT, SYNTH_PUB, T0, evfx, fx, parse, profile, profileText, requestObj, root, synthSecret, synthSecretHex } from './helpers.mjs'

const BIN = path.join(root, 'bin/attest-signer.mjs')
const dir = mkdtempSync(path.join(tmpdir(), 'attest-signer-issuance-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const file = (name, text, mode = 0o600) => {
  const p = path.join(dir, name)
  writeFileSync(p, text)
  chmodSync(p, mode)
  return p
}
const runs = []
function cli(args, { input } = {}) {
  const r = spawnSync(process.execPath, [BIN, ...args], {
    cwd: dir, timeout: 20000, input, encoding: input === undefined ? 'utf8' : undefined,
    stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', LANG: 'C' },
  })
  runs.push(r)
  return r
}
const refusal = (r, code) => {
  assert.equal(r.status, 2, String(r.stderr))
  assert.equal(String(r.stdout), '')
  assert.match(String(r.stderr), new RegExp(`^attest-signer: ${code}: `))
}
const code = (fn, c) => assert.throws(fn, (e) => e.code === c)

// ---------------------------------------------------------------- schema-uid
// Vectors from the pinned contract in the Soroban test host
// (attest-delegation-fixture.json, registered by zz_offline_fixture_test.rs as
// register(AUTHORITY, "fixture-schema", None, revocable)).
const FIXTURE_AUTHORITY = 'GBKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKK3J'

test('schema-uid equals the contract-generated UIDs (revocable and non-revocable)', () => {
  assert.equal(schemaUid('fixture-schema', FIXTURE_AUTHORITY, 'true').schema_uid_hex, fx.schema_uid_revocable)
  assert.equal(schemaUid('fixture-schema', FIXTURE_AUTHORITY, 'false').schema_uid_hex, fx.schema_uid_non_revocable)
  const d = file('def.txt', 'fixture-schema')
  const r = cli(['schema-uid', '--definition-file', d, '--authority', FIXTURE_AUTHORITY, '--revocable', 'true'])
  assert.equal(r.status, 0, r.stderr)
  const o = JSON.parse(r.stdout)
  assert.equal(o.schema_uid_hex, fx.schema_uid_revocable)
  assert.equal(o.resolver, 'none')
})

test('schema-uid refuses ambiguous definitions and invalid inputs', () => {
  for (const bad of ['', 'fixture-schema\n', ' fixture-schema', 'fixture\tschema', 'fixtüre', 'x'.repeat(1025)]) {
    code(() => schemaUid(bad, FIXTURE_AUTHORITY, 'true'), 'E_SCHEMA')
  }
  code(() => schemaUid('fixture-schema', CONTRACT, 'true'), 'E_INPUT')
  code(() => schemaUid('fixture-schema', FIXTURE_AUTHORITY, 'yes'), 'E_INPUT')
  refusal(cli(['schema-uid', '--definition-file', file('nl.txt', 'fixture-schema\n'), '--authority', FIXTURE_AUTHORITY, '--revocable', 'true']), 'E_SCHEMA')
  refusal(cli(['schema-uid', '--definition-file', file('big.txt', 'x'.repeat(1025)), '--authority', FIXTURE_AUTHORITY, '--revocable', 'true']), 'E_IO')
})

// ---------------------------------------------------------------- pubkey
test('pubkey derives the uncompressed G2 key from stdin and checks --expect-pubkey', () => {
  assert.equal(pubkeyDocument(synthSecret()).bls_pubkey_hex, SYNTH_PUB)
  assert.equal(pubkeyDocument(synthSecret(), SYNTH_PUB).matches_expected, 'true')
  const other = Buffer.from(bls12_381.shortSignatures.getPublicKey(new Uint8Array(32).fill(2)).toBytes(false)).toString('hex')
  code(() => pubkeyDocument(synthSecret(), other), 'E_PUBKEY')
  const r = cli(['pubkey'], { input: synthSecretHex + '\n' })
  assert.equal(r.status, 0, String(r.stderr))
  assert.equal(JSON.parse(r.stdout).bls_pubkey_hex, SYNTH_PUB)
  assert.equal(JSON.parse(cli(['pubkey', '--expect-pubkey', SYNTH_PUB], { input: synthSecretHex }).stdout).matches_expected, 'true')
  refusal(cli(['pubkey', '--expect-pubkey', other], { input: synthSecretHex }), 'E_PUBKEY')
  refusal(cli(['pubkey', '--expect-pubkey', 'ab'.repeat(96)], { input: synthSecretHex }), 'E_INPUT')
})

test('pubkey refuses the public test-vector key, malformed secrets and secret arguments', () => {
  refusal(cli(['pubkey'], { input: fx.bls_private_key_hex }), 'E_TEST_KEY')
  refusal(cli(['pubkey'], { input: '00'.repeat(32) }), 'E_SECRET')
  refusal(cli(['pubkey'], { input: 'zz'.repeat(32) }), 'E_SECRET')
  refusal(cli(['pubkey', '--secret', synthSecretHex]), 'E_ARGV')
  refusal(cli(['pubkey', synthSecretHex]), 'E_ARGV')
})

// ---------------------------------------------------------------- keygen
// Node's own child 'pipe' stdio is a socket pair; a shell pipeline gives the
// FIFO that the ceremony uses (keygen | sed | security -i).
function keygenThroughShellPipe() {
  const r = spawnSync('/bin/sh', ['-c', '"$0" "$1" keygen | /bin/cat', process.execPath, BIN], {
    cwd: dir, timeout: 20000, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', LANG: 'C' },
  })
  runs.push(r)
  return r
}

test('keygen writes one valid, fresh secret to a pipe only', () => {
  const a = keygenThroughShellPipe()
  const b = keygenThroughShellPipe()
  for (const r of [a, b]) {
    assert.equal(r.status, 0, String(r.stderr))
    assert.equal(r.stderr.length, 0)
    assert.equal(r.stdout.length, 65)
    assert.match(r.stdout.toString('latin1'), /^[0-9a-f]{64}\n$/)
    parseSecret(Buffer.from(r.stdout)).fill(0)
  }
  assert.notEqual(a.stdout.toString('latin1'), b.stdout.toString('latin1'))
  // The generated secret works end to end: pubkey derives a valid key from it.
  const p = cli(['pubkey'], { input: a.stdout })
  assert.equal(p.status, 0, String(p.stderr))
  assert.equal(JSON.parse(p.stdout).bls_pubkey_hex.length, 384)
  assert.ok(!String(p.stdout).includes(a.stdout.toString('latin1').trim()), 'pubkey output must not contain the secret')
})

test('keygen refuses a terminal and a regular file before generating', () => {
  code(() => requirePipeStdout({ isTTY: true }), 'E_KEYGEN')
  refusal(cli(['keygen'], { input: '' }), 'E_KEYGEN') // a socket pair is not a pipe
  const fd = openSync(file('sink', ''), 'w')
  const r = spawnSync(process.execPath, [BIN, 'keygen'], { stdio: ['ignore', fd, 'pipe'], env: { PATH: '/usr/bin:/bin' } })
  closeSync(fd)
  assert.equal(r.status, 2)
  assert.match(String(r.stderr), /E_KEYGEN/)
  let generated = false
  code(() => keygen({ checkSink: () => requirePipeStdout({ isTTY: true }), random: () => { generated = true; return new Uint8Array(32).fill(1) } }), 'E_KEYGEN')
  assert.equal(generated, false, 'no secret is generated when the sink is refused')
})

test('keygen validates the scalar and zeroes its buffers', () => {
  code(() => newSecretHexBytes(() => new Uint8Array(32)), 'E_SECRET')
  code(() => newSecretHexBytes(() => new Uint8Array(32).fill(0xff)), 'E_SECRET')
  code(() => newSecretHexBytes(() => new Uint8Array(31).fill(1)), 'E_KEYGEN')
  const src = new Uint8Array(32).fill(1)
  const out = newSecretHexBytes(() => src)
  assert.equal(out.toString('latin1'), synthSecretHex + '\n')
  assert.ok(src.every((x) => x === 0), 'the raw scalar is zeroed')
  let seen
  keygen({ checkSink: () => {}, random: () => new Uint8Array(32).fill(1), write: (b) => { seen = b; assert.equal(b.toString('latin1'), synthSecretHex + '\n'); return b.length } })
  assert.ok(seen.every((x) => x === 0), 'the written buffer is zeroed after use')
})

// ---------------------------------------------------------------- verify-revoke-event
const iss = evfx.issuances[0]
const canonical = parse(buildCanonical(requestObj(T0, { deadline: iss.deadline, expiration_time: iss.expiration_time }), profile(), '0', T0))
const UID = canonical.attestation_uid_hex
const sym = (s) => xdr.ScVal.scvSymbol(s)
const bytes = (h) => xdr.ScVal.scvBytes(Buffer.from(h, 'hex'))
const addr = (a) => new Address(a).toScVal()
const u64 = (v) => xdr.ScVal.scvU64(new xdr.Uint64(BigInt(v)))
function revokeEvent({ contract = CONTRACT, action = 'REVOKE', uid = UID, schema = evfx.schema_uid, subject = evfx.subject, attester = evfx.attester,
  revoked = xdr.ScVal.scvBool(true), time = u64(1800000100), extra = [] } = {}) {
  const data = xdr.ScVal.scvVec([bytes(uid), bytes(schema), addr(subject), addr(attester), revoked, time, ...extra])
  return new xdr.ContractEvent({
    ext: new xdr.ExtensionPoint(0), contractId: StrKey.decodeContract(contract), type: xdr.ContractEventType.contract(),
    body: new xdr.ContractEventBody(0, new xdr.ContractEventV0({ topics: [sym('ATTEST'), sym(action)], data })),
  }).toXDR('base64')
}
const TX = 'ab'.repeat(32)
const lines = (...l) => l.join('\n') + '\n'

test('verify-revoke-event accepts exactly one matching ATTEST/REVOKE event', () => {
  const o = verifyRevocationEvents(canonical, lines(revokeEvent()), TX)
  assert.equal(o.result, 'VERIFIED')
  assert.equal(o.attestation_uid_hex, UID)
  assert.equal(o.revocation_time, '1800000100')
  assert.equal(o.confirmation, 'asserted-by-caller')
  // Unrelated events (the issuance event, another contract's revoke) are ignored.
  const createEv = Buffer.from(iss.contract_events_xdr_hex[0], 'hex').toString('base64')
  const otherContract = revokeEvent({ contract: 'CBTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGM2VL' })
  assert.equal(verifyRevocationEvents(canonical, lines(createEv, otherContract, revokeEvent()), TX).event_index, '2')
  const c = file('canonical.json', JSON.stringify(canonical))
  const r = cli(['verify-revoke-event', '--request', c, '--events', file('rev.b64', lines(revokeEvent())), '--tx-hash', TX])
  assert.equal(r.status, 0, r.stderr)
  assert.equal(JSON.parse(r.stdout).result, 'VERIFIED')
})

test('verify-revoke-event refuses every mismatch, a missing or duplicated event and malformed data', () => {
  const other = 'GAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTHCM6'
  const cases = [
    [lines(revokeEvent({ uid: 'cd'.repeat(32) })), 'E_EVENT_MISMATCH'],
    [lines(revokeEvent({ schema: 'cd'.repeat(32) })), 'E_EVENT_MISMATCH'],
    [lines(revokeEvent({ subject: other })), 'E_EVENT_MISMATCH'],
    [lines(revokeEvent({ attester: other })), 'E_EVENT_MISMATCH'],
    [lines(revokeEvent({ revoked: xdr.ScVal.scvBool(false) })), 'E_EVENT_MISMATCH'],
    [lines(revokeEvent({ time: u64(0) })), 'E_EVENT_MISMATCH'],
    [lines(revokeEvent({ action: 'CREATE' })), 'E_EVENT_MISSING'],
    [lines(revokeEvent({ contract: 'CBTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGM2VL' })), 'E_EVENT_MISSING'],
    [lines(revokeEvent(), revokeEvent()), 'E_EVENT_AMBIGUOUS'],
    [lines(revokeEvent({ revoked: u64(1) })), 'E_EVENT'],
    [lines(revokeEvent({ extra: [u64(1)] })), 'E_EVENT'],
  ]
  for (const [ev, c] of cases) code(() => verifyRevocationEvents(canonical, ev, TX), c)
  code(() => verifyRevocationEvents(canonical, lines(revokeEvent()), 'zz'), 'E_INPUT')
  const tampered = parse({ ...canonical, attestation_uid_hex: 'cd'.repeat(32) })
  code(() => verifyRevocationEvents(tampered, lines(revokeEvent()), TX), 'E_CANONICAL')
})

test('no secret appears in any output of these commands', () => {
  for (const r of runs) {
    for (const s of [synthSecretHex, fx.bls_private_key_hex]) {
      assert.ok(!String(r.stdout).includes(s), 'secret leaked to stdout')
      assert.ok(!String(r.stderr).includes(s), 'secret leaked to stderr')
    }
  }
  assert.ok(profileText().length > 0)
})
