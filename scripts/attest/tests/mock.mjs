// Offline mock of the Stellar CLI, the Testnet RPC (via curl) and the macOS `security` tool,
// for scripts/attest/tests/run.sh. It never opens a network connection and never touches a
// real keystore or Keychain.
//
// It models the POLICY of the Attest v2 contract (pinned source c0c4529b): immutable BLS key
// registration, schema registration and UID, exact attester nonce, signature deadline,
// mandatory future expiration, BLS signature verification over the official message, UID
// derivation, and direct revocation by the original attester on a revocable schema. Every
// envelope, result, meta and event is real XDR, so lib.sh decodes it with the real Stellar CLI
// (`stellar xdr decode` is passed through) and the signer verifies real ContractEvent XDR.
//
// Usage (from the generated wrappers): node mock.mjs <stellar|curl|security> <signer dir> <real stellar> [args...]
// State: $HOME/stub/{state.json, control.json, log}. Faults come from control.json.

import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'

const [who, SIGNER_DIR, REAL_STELLAR, ...argv] = process.argv.slice(2)
const D = path.join(process.env.HOME, 'stub')
const TESTNET = 'Test SDF Network ; September 2015'
const req = createRequire(path.join(SIGNER_DIR, 'package.json'))
const imp = (spec) => import(pathToFileURL(req.resolve(spec)).href)
const sdk = await imp('@stellar/stellar-sdk/base')
const { bls12_381 } = await imp('@noble/curves/bls12-381.js')
const { Address, Keypair, Operation, StrKey, TransactionBuilder, Account, nativeToScVal, xdr } = sdk.default ?? sdk
const { createAttestMessage } = await import(pathToFileURL(path.join(SIGNER_DIR, 'vendor/attest-sdk-3.0.0/src/delegation.ts')).href)
const { generateAttestationUid } = await import(pathToFileURL(path.join(SIGNER_DIR, 'vendor/attest-sdk-3.0.0/src/utils/uidGenerator.ts')).href)

const load = (n, d) => { try { return JSON.parse(fs.readFileSync(path.join(D, n), 'utf8')) } catch { return d } }
const save = (n, o) => { fs.writeFileSync(path.join(D, n + '.tmp'), JSON.stringify(o)); fs.renameSync(path.join(D, n + '.tmp'), path.join(D, n)) }
const log = (s) => fs.appendFileSync(path.join(D, 'log'), s + '\n')
const CTL = load('control.json', {})
const sha256 = (b) => crypto.createHash('sha256').update(b).digest()
const now = () => Math.floor(Date.now() / 1000) + (CTL.clock_offset ?? 0)
const out = (s) => process.stdout.write(s)
const fail = (msg, code = 1) => { process.stderr.write(msg + '\n'); process.exit(code) }

class ContractError extends Error { constructor(code) { super(`Error(Contract, #${code})`); this.code = code } }
const E = { SCHEMA_NOT_FOUND: 3, ATTESTATION_NOT_FOUND: 5, NOT_AUTHORIZED: 6, ALREADY_INITIALIZED: 13, NOT_REVOCABLE: 15,
  INVALID_NONCE: 19, EXPIRED_SIGNATURE: 20, INVALID_SIGNATURE: 21, INVALID_DEADLINE: 23, INVALID_POINT: 25,
  BLS_NOT_REGISTERED: 26, SCHEMA_EXISTS: 28, ALREADY_REVOKED: 29 }

function world() {
  return load('state.json', { ledger: 7000000, seq: {}, bls: {}, schemas: {}, nonces: {}, attestations: {}, txs: {}, pending: {} })
}
const keypair = (alias) => Keypair.fromRawEd25519Seed(sha256(Buffer.from('stub-alias:' + alias)))

// ---------------------------------------------------------------- argument model (Attest v2 spec)
const addrV = (a) => new Address(a).toScVal()
const bytesV = (h) => xdr.ScVal.scvBytes(Buffer.from(h, 'hex'))
const u64V = (v) => xdr.ScVal.scvU64(new xdr.Uint64(BigInt(v)))
const strV = (s) => nativeToScVal(s, { type: 'string' })
const boolV = (b) => xdr.ScVal.scvBool(b === 'true')
const sym = (s) => xdr.ScVal.scvSymbol(s)
const SPEC = {
  register: [['caller', addrV], ['schema_definition', strV], ['resolver', null], ['revocable', boolV]],
  register_bls_key: [['attester', addrV], ['public_key', bytesV]],
  attest_by_delegation: [['submitter', addrV], ['request', 'request']],
  revoke: [['revoker', addrV], ['attestation_uid', bytesV]],
  get_attester_nonce: [['attester', addrV]],
  get_bls_key: [['attester', addrV]],
  get_schema: [['schema_uid', bytesV]],
  get_attestation: [['attestation_uid', bytesV]],
}
function requestV(j) {
  const r = JSON.parse(j)
  const want = ['attester', 'deadline', 'expiration_time', 'nonce', 'schema_uid', 'signature', 'subject', 'value']
  if (JSON.stringify(Object.keys(r).sort()) !== JSON.stringify(want)) throw new Error('error: invalid request struct')
  const f = { attester: addrV(r.attester), deadline: u64V(r.deadline), expiration_time: r.expiration_time === null ? xdr.ScVal.scvVoid() : u64V(r.expiration_time),
    nonce: u64V(r.nonce), schema_uid: bytesV(r.schema_uid), signature: bytesV(r.signature), subject: addrV(r.subject), value: strV(r.value) }
  return xdr.ScVal.scvMap(want.map((k) => new xdr.ScMapEntry({ key: sym(k), val: f[k] })))
}
function parseCall(args) {
  const [fn, ...rest] = args
  if (!SPEC[fn]) throw new Error(`error: unknown function ${fn}`)
  const kv = {}
  for (let i = 0; i < rest.length; i += 2) {
    if (!rest[i].startsWith('--') || rest[i + 1] === undefined) throw new Error('error: malformed arguments')
    kv[rest[i].slice(2)] = rest[i + 1]
  }
  const vals = SPEC[fn].map(([name, enc]) => {
    if (enc === null) { if (kv[name] !== undefined) throw new Error('error: resolver not modelled'); return xdr.ScVal.scvVoid() }
    if (kv[name] === undefined) throw new Error(`error: missing --${name}`)
    return enc === 'request' ? requestV(kv[name]) : enc(kv[name])
  })
  for (const k of Object.keys(kv)) if (!SPEC[fn].some(([n]) => n === k)) throw new Error(`error: unexpected --${k}`)
  return { fn, kv, vals }
}

// ---------------------------------------------------------------- contract policy
function schemaUid(def, authority, revocable) {
  return sha256(Buffer.concat([strV(def).toXDR(), new Address(authority).toScVal().toXDR(), Buffer.from([revocable ? 1 : 0])])).toString('hex')
}
function event(contract, topics, data) {
  return new xdr.ContractEvent({ ext: new xdr.ExtensionPoint(0), contractId: StrKey.decodeContract(contract), type: xdr.ContractEventType.contract(),
    body: new xdr.ContractEventBody(0, new xdr.ContractEventV0({ topics: topics.map(sym), data: xdr.ScVal.scvVec(data) })) })
}
// Executes fn on world w (mutated). Returns { ret: ScVal, json, events }. Throws ContractError.
function execute(w, contract, source, fn, kv, auth = true) {
  const need = (a) => { if (auth && source !== a) throw new Error('auth') }
  const t = now()
  switch (fn) {
    case 'register_bls_key': {
      need(kv.attester)
      if (w.bls[kv.attester]) throw new ContractError(E.ALREADY_INITIALIZED)
      try { const p = bls12_381.G2.Point.fromBytes(Buffer.from(kv.public_key, 'hex')); p.assertValidity(); if (p.is0()) throw 0 } catch { throw new ContractError(E.INVALID_POINT) }
      w.bls[kv.attester] = { key: kv.public_key, registered_at: t }
      return { ret: xdr.ScVal.scvVoid(), events: [event(contract, ['BLS_KEY', 'REGISTER'], [addrV(kv.attester), bytesV(kv.public_key), u64V(t)])] }
    }
    case 'register': {
      need(kv.caller)
      const rev = kv.revocable === 'true'
      const uid = schemaUid(kv.schema_definition, kv.caller, rev)
      if (w.schemas[uid]) throw new ContractError(E.SCHEMA_EXISTS)
      w.schemas[uid] = { authority: kv.caller, definition: kv.schema_definition, resolver: null, revocable: rev }
      return { ret: bytesV(uid), json: uid, events: [] }
    }
    case 'attest_by_delegation': {
      need(kv.submitter)
      const r = JSON.parse(kv.request)
      if (!w.schemas[r.schema_uid]) throw new ContractError(E.SCHEMA_NOT_FOUND)
      const key = w.bls[r.attester]
      if (!key) throw new ContractError(E.BLS_NOT_REGISTERED)
      if (BigInt(r.nonce) !== BigInt(w.nonces[r.attester] ?? 0)) throw new ContractError(E.INVALID_NONCE)
      if (t > r.deadline) throw new ContractError(E.EXPIRED_SIGNATURE)
      if (r.expiration_time !== null && r.expiration_time <= t) throw new ContractError(E.INVALID_DEADLINE)
      const vr = { type: 'attest', schema_uid: Buffer.from(r.schema_uid, 'hex'), subject: r.subject, attester: r.attester, value: r.value,
        nonce: BigInt(r.nonce), deadline: BigInt(r.deadline), expiration_time: r.expiration_time === null ? undefined : BigInt(r.expiration_time) }
      const point = createAttestMessage(vr, contract, TESTNET)
      let ok = false
      try {
        ok = bls12_381.shortSignatures.verify(bls12_381.G1.Point.fromBytes(Buffer.from(r.signature, 'hex')), point,
          bls12_381.G2.Point.fromBytes(Buffer.from(key.key, 'hex')))
      } catch { ok = false }
      if (!ok) throw new ContractError(E.INVALID_SIGNATURE)
      const uid = Buffer.from(generateAttestationUid(contract, vr.schema_uid, r.subject, r.attester, vr.nonce)).toString('hex')
      w.attestations[uid] = { uid, schema_uid: r.schema_uid, subject: r.subject, attester: r.attester, value: r.value, nonce: r.nonce,
        timestamp: t, expiration_time: r.expiration_time, revoked: false, revocation_time: null }
      w.nonces[r.attester] = (w.nonces[r.attester] ?? 0) + 1
      const ev = event(contract, ['ATTEST', 'CREATE'], [bytesV(uid), bytesV(r.schema_uid), addrV(r.subject), addrV(r.attester), strV(r.value), u64V(r.nonce), u64V(t)])
      return { ret: xdr.ScVal.scvVoid(), events: CTL.duplicate_create_event ? [ev, ev] : CTL.no_events ? [] : [ev] }
    }
    case 'revoke': {
      need(kv.revoker)
      const a = w.attestations[kv.attestation_uid]
      if (!a) throw new ContractError(E.ATTESTATION_NOT_FOUND)
      if (a.attester !== kv.revoker) throw new ContractError(E.NOT_AUTHORIZED)
      if (a.revoked) throw new ContractError(E.ALREADY_REVOKED)
      if (!w.schemas[a.schema_uid]?.revocable) throw new ContractError(E.NOT_REVOCABLE)
      a.revoked = true; a.revocation_time = t
      return { ret: xdr.ScVal.scvVoid(), events: [event(contract, ['ATTEST', 'REVOKE'],
        [bytesV(a.uid), bytesV(a.schema_uid), addrV(a.subject), addrV(a.attester), xdr.ScVal.scvBool(true), u64V(t)])] }
    }
    case 'get_attester_nonce': return { json: CTL.u64_as_string ? String(w.nonces[kv.attester] ?? 0) : (w.nonces[kv.attester] ?? 0) }
    case 'get_bls_key': { const k = w.bls[kv.attester]; if (!k) throw new ContractError(E.BLS_NOT_REGISTERED); return { json: CTL.wrong_onchain_key ? { ...k, key: 'ab'.repeat(192) } : k } }
    case 'get_schema': { const s = w.schemas[kv.schema_uid]; if (!s) throw new ContractError(E.SCHEMA_NOT_FOUND); return { json: s } }
    case 'get_attestation': {
      const a = w.attestations[kv.attestation_uid]; if (!a) throw new ContractError(E.ATTESTATION_NOT_FOUND)
      return { json: CTL.tamper_readback ? { ...a, value: 'tampered' } : a }
    }
  }
  throw new Error('unreachable')
}

// ---------------------------------------------------------------- stellar
function flags(args) {
  const i = args.indexOf('--')
  const head = i < 0 ? args : args.slice(0, i)
  const f = {}
  for (let k = 0; k < head.length; k++) {
    const a = head[k]
    if (!a.startsWith('--')) continue
    if (a.includes('=')) { f[a.slice(2, a.indexOf('='))] = a.slice(a.indexOf('=') + 1); continue }
    const v = head[k + 1]
    if (v === undefined || v.startsWith('--')) f[a.slice(2)] = true
    else { f[a.slice(2)] = v; k++ }
  }
  return { f, call: i < 0 ? [] : args.slice(i + 1) }
}
const stdin = () => fs.readFileSync(0, 'utf8').trim()
function requireNet(f) {
  if (f['rpc-url'] !== 'https://soroban-testnet.stellar.org' || f['network-passphrase'] !== TESTNET) fail('error: stub requires the explicit Testnet flags', 1)
}

function stellar(args) {
  log('stellar ' + args.map((a) => (a.length > 120 ? a.slice(0, 40) + '...' : a)).join(' '))
  if (args[0] === '--version') return out('stellar 28.1.0 (stub)\nstellar-xdr 28.0.0\n')
  if (args[0] === 'xdr' && args[1] === 'decode') {
    const r = spawnSync(REAL_STELLAR, args, { encoding: 'utf8', env: { HOME: process.env.HOME, PATH: '/usr/bin:/bin' } })
    process.stdout.write(r.stdout); process.stderr.write(r.stderr); process.exit(r.status ?? 1)
  }
  if (args[0] === 'keys' && args[1] === 'address') {
    if ((CTL.missing_aliases ?? []).includes(args[2])) fail(`error: identity ${args[2]} not found`)
    return out(keypair(args[2]).publicKey() + '\n')
  }
  const { f, call } = flags(args)
  if (args[0] === 'contract' && args[1] === 'fetch') {
    requireNet(f)
    fs.writeFileSync(f['out-file'], CTL.wrong_wasm ? 'not the pinned wasm' : 'stub attest v2 wasm')
    return
  }
  if (args[0] === 'contract' && args[1] === 'invoke') {
    requireNet(f)
    const w = world()
    const source = keypair(f.source).publicKey()
    let c
    try { c = parseCall(call) } catch (e) { fail(e.message) }
    if (f.send === 'no') {
      try {
        const r = execute(w, f.id, source, c.fn, c.kv)
        return out(r.json !== undefined ? JSON.stringify(r.json) + '\n' : '')
      } catch (e) { fail(e instanceof ContractError ? `error: transaction simulation failed: HostError: ${e.message}` : String(e.message)) }
    }
    if (f['build-only']) {
      const seq = String(w.seq[source] ?? 1000)
      const tx = new TransactionBuilder(new Account(source, seq), { fee: '100', networkPassphrase: TESTNET })
        .addOperation(Operation.invokeContractFunction({ contract: f.id, function: c.fn, args: c.vals })).setTimeout(300).build()
      w.pending[tx.hash().toString('hex')] = { fn: c.fn, kv: c.kv, contract: f.id, source }
      save('state.json', w)
      return out(tx.toXDR() + '\n')
    }
    fail('error: stub supports only --send=no and --build-only')
  }
  if (args[0] === 'tx') {
    requireNet(f)
    const env = stdin()
    const tx = TransactionBuilder.fromXDR(env, TESTNET)
    const w = world()
    const p = w.pending[tx.hash().toString('hex')]
    if (args[1] === 'simulate') {
      if (!p) fail('error: unknown envelope')
      try { execute(structuredClone(w), p.contract, p.source, p.fn, p.kv) } catch (e) {
        fail(e instanceof ContractError ? `error: transaction simulation failed: HostError: ${e.message}` : 'error: simulation failed')
      }
      return out(env + '\n')
    }
    if (args[1] === 'sign') { tx.sign(keypair(f['sign-with-key'])); return out(tx.toXDR() + '\n') }
    if (args[1] === 'hash') return out(tx.hash().toString('hex') + '\n')
  }
  fail('error: stub: unsupported stellar command')
}

// ---------------------------------------------------------------- curl (JSON-RPC)
function curl(args) {
  const body = JSON.parse(args[args.indexOf('-d') + 1])
  const url = args[args.length - 1]
  log('rpc ' + body.method)
  if (url !== 'https://soroban-testnet.stellar.org') fail('curl: (6) stub: unexpected URL', 6)
  const w = world()
  const reply = (result) => out(JSON.stringify({ jsonrpc: '2.0', id: 1, result }))
  switch (body.method) {
    case 'getNetwork': return reply({ passphrase: TESTNET, protocolVersion: 30, friendbotUrl: 'https://friendbot.stellar.org/' })
    case 'getLatestLedger': return reply({ id: 'x', protocolVersion: 30, sequence: w.ledger })
    case 'sendTransaction': {
      const env = body.params.transaction
      const tx = TransactionBuilder.fromXDR(env, TESTNET)
      const h = tx.hash().toString('hex')
      const p = w.pending[h]
      if (!p || tx.signatures.length !== 1 || !Keypair.fromPublicKey(tx.source).verify(tx.hash(), tx.signatures[0].signature())) {
        fs.appendFileSync(path.join(D, 'violations'), 'unsigned, unknown or mis-signed envelope sent\n')
        return reply({ status: 'ERROR', hash: h, latestLedger: w.ledger, errorResultXdr: result(false).toXDR('base64') })
      }
      w.ledger += 1
      w.seq[tx.source] = String(BigInt(tx.sequence))
      let rec
      try {
        if (CTL.fail_on_ledger) throw new ContractError(CTL.fail_on_ledger)
        const r = execute(w, p.contract, p.source, p.fn, p.kv)
        rec = record(env, h, w.ledger, 'SUCCESS', r.ret, r.events)
      } catch (e) {
        if (!(e instanceof ContractError)) throw e
        rec = record(env, h, w.ledger, 'FAILED', null, [])
      }
      w.txs[h] = rec
      delete w.pending[h]
      save('state.json', w)
      return reply({ status: 'PENDING', hash: h, latestLedger: w.ledger - 1, latestLedgerCloseTime: String(now()) })
    }
    case 'getTransaction': {
      const rec = w.txs[body.params.hash]
      if (!rec || CTL.never_confirm) return reply({ status: 'NOT_FOUND', latestLedger: w.ledger })
      // events_elsewhere: the right events, but outside events.contractEventsXdr (must not be accepted)
      return reply(CTL.events_elsewhere ? { ...rec, events: { transactionEventsXdr: [] }, contractEventsXdr: rec.events.contractEventsXdr } : rec)
    }
  }
  fail('curl: stub: unsupported method')
}
function result(ok) {
  const op = xdr.OperationResult.opInner(xdr.OperationResultTr.invokeHostFunction(ok
    ? xdr.InvokeHostFunctionResult.invokeHostFunctionSuccess(Buffer.alloc(32)) : xdr.InvokeHostFunctionResult.invokeHostFunctionTrapped()))
  return new xdr.TransactionResult({ feeCharged: xdr.Int64.fromString('100'),
    result: ok ? xdr.TransactionResultResult.txSuccess([op]) : xdr.TransactionResultResult.txFailed([op]), ext: new xdr.TransactionResultExt(0) })
}
function record(env, h, ledger, status, ret, events) {
  const meta = new xdr.TransactionMeta(4, new xdr.TransactionMetaV4({ ext: new xdr.ExtensionPoint(0), txChangesBefore: [],
    operations: [new xdr.OperationMetaV2({ ext: new xdr.ExtensionPoint(0), changes: [], events })], txChangesAfter: [],
    sorobanMeta: ret ? new xdr.SorobanTransactionMetaV2({ ext: new xdr.SorobanTransactionMetaExt(0), returnValue: ret }) : null,
    events: [], diagnosticEvents: [] }))
  return { latestLedger: ledger, status, txHash: h, applicationOrder: 1, feeBump: false, envelopeXdr: env,
    resultXdr: result(status === 'SUCCESS').toXDR('base64'), resultMetaXdr: meta.toXDR('base64'), diagnosticEventsXdr: [],
    events: { transactionEventsXdr: [], contractEventsXdr: [events.map((e) => e.toXDR('base64'))] }, ledger, createdAt: String(now()) }
}

// ---------------------------------------------------------------- security (Keychain)
function security(args) {
  log('security ' + args.filter((a) => !/^[0-9a-f]{64}$/.test(a)).join(' '))
  if (args[0] !== 'find-generic-password' || !args.includes('-w')) fail('security: stub: unsupported command')
  const svc = args[args.indexOf('-s') + 1], acct = args[args.indexOf('-a') + 1]
  const items = load('keychain.json', {})
  const v = items[`${svc}/${acct}`]
  if (v === undefined) fail('security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.', 44)
  out(v + '\n')
}

if (who === 'stellar') stellar(argv)
else if (who === 'curl') curl(argv)
else if (who === 'security') security(argv)
else fail('stub: unknown tool')
