// CLI tests: spawn bin/attest-signer.mjs with synthetic inputs in a temporary
// directory. Every run's stdout and stderr is scanned for the secrets used.

import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

import { buildCanonical } from '../src/core.mjs'
import { checkRuntime, readBounded } from '../src/cli.mjs'
import { MAX_EVENTS_BYTES, MAX_JSON_BYTES } from '../src/constants.mjs'
import { readSecretFromStdin } from '../src/secret.mjs'
import { SYNTH_PUB, T0, evfx, fx, profile, profileText, requestObj, root, synthSecretHex } from './helpers.mjs'

const BIN = path.join(root, 'bin/attest-signer.mjs')
const dir = mkdtempSync(path.join(tmpdir(), 'attest-signer-cli-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const SECRETS = [synthSecretHex, fx.bls_private_key_hex]
const runs = []
function cli(args, { input, stdinFd } = {}) {
  const r = spawnSync(process.execPath, [BIN, ...args], {
    cwd: dir,
    timeout: 20000,
    input,
    stdio: [stdinFd ?? 'pipe', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin', LANG: 'C' },
    encoding: 'utf8',
  })
  runs.push(r)
  return r
}
const file = (name, text, mode = 0o600) => {
  const p = path.join(dir, name)
  writeFileSync(p, text)
  chmodSync(p, mode)
  return p
}
const refusedWith = (r, code) => {
  assert.equal(r.status, 2, r.stderr)
  assert.equal(r.stdout, '', 'nothing on stdout on refusal')
  assert.match(r.stderr, new RegExp(`^attest-signer: ${code}: [^\\n]+\\n$`))
}

const NOW = BigInt(Math.floor(Date.now() / 1000))
const PROFILE = file('profile.json', profileText())
const REQUEST = file('request.json', JSON.stringify(requestObj(NOW)))
const message = () => cli(['message', '--network', 'testnet', '--request', REQUEST, '--schema-profile', PROFILE, '--nonce', '0'])

test('message -> sign -> uid: valid, deterministic, uncompressed signature, UID equals the contract UID', () => {
  const m1 = message()
  const m2 = message()
  assert.equal(m1.status, 0, m1.stderr)
  assert.equal(m1.stdout, m2.stdout, 'message is deterministic')
  const canonical = file('canonical.json', m1.stdout)
  const signArgs = ['sign', '--request', canonical, '--schema-profile', PROFILE, '--nonce', '0', '--expect-pubkey', SYNTH_PUB]
  const s1 = cli(signArgs, { input: synthSecretHex + '\n' })
  const s2 = cli(signArgs, { input: synthSecretHex })
  assert.equal(s1.status, 0, s1.stderr)
  assert.equal(s1.stdout, s2.stdout, 'sign is deterministic')
  const signed = JSON.parse(s1.stdout)
  assert.equal(signed.format, 'tzid-attest-signer/signed-v1')
  assert.match(signed.signature_hex, /^[0-9a-f]{192}$/)
  const signedPath = file('signed.json', s1.stdout)
  const u = cli(['uid', '--request', signedPath, '--expect', evfx.issuances[0].attestation_uid])
  assert.equal(u.status, 0, u.stderr)
  assert.equal(JSON.parse(u.stdout).attestation_uid_hex, evfx.issuances[0].attestation_uid)
  refusedWith(cli(['uid', '--request', signedPath, '--expect', evfx.issuances[1].attestation_uid]), 'E_UID_MISMATCH')
})

test('sign reads the secret from a 0600 file, and refuses group/world-readable files and non-pipe stdin', () => {
  const canonical = file('canonical2.json', message().stdout)
  const args = ['sign', '--request', canonical, '--schema-profile', PROFILE, '--nonce', '0', '--expect-pubkey', SYNTH_PUB]
  const withFd = (p, mode) => {
    chmodSync(p, mode)
    const fd = openSync(p, 'r')
    try { return cli(args, { stdinFd: fd }) } finally { closeSync(fd) }
  }
  const key = file('bls.key', synthSecretHex + '\n')
  assert.equal(withFd(key, 0o600).status, 0)
  assert.equal(withFd(key, 0o400).status, 0)
  refusedWith(withFd(key, 0o640), 'E_SECRET')
  refusedWith(withFd(key, 0o604), 'E_SECRET')
  const devnull = openSync('/dev/null', 'r')
  try { refusedWith(cli(args, { stdinFd: devnull }), 'E_SECRET') } finally { closeSync(devnull) }
  refusedWith(cli(args, { input: '' }), 'E_SECRET')
  refusedWith(cli(args, { input: synthSecretHex.slice(2) }), 'E_SECRET')
  refusedWith(cli(args, { input: synthSecretHex + '0' }), 'E_SECRET')
  refusedWith(cli(args, { input: 'S' + 'A'.repeat(55) }), 'E_SECRET')
  refusedWith(cli(args, { input: synthSecretHex.repeat(3) }), 'E_SECRET')
})

test('I-01: secret files must be owner-only 0600 or 0400; execute, special and group/world bits are refused; size is checked first', () => {
  const canonical = file('canonical-modes.json', message().stdout)
  const args = ['sign', '--request', canonical, '--schema-profile', PROFILE, '--nonce', '0', '--expect-pubkey', SYNTH_PUB]
  const withFd = (p, mode) => {
    chmodSync(p, mode)
    const fd = openSync(p, 'r')
    try { return cli(args, { stdinFd: fd }) } finally { closeSync(fd) }
  }
  const key = file('bls-modes.key', synthSecretHex + '\n')
  assert.equal(withFd(key, 0o600).status, 0)
  assert.equal(withFd(key, 0o400).status, 0)
  let tested = 0
  for (const mode of [0o700, 0o500, 0o610, 0o601, 0o660, 0o644, 0o4600, 0o2600, 0o1600]) {
    // Special bits may be refused or silently cleared for unprivileged users;
    // only modes the OS actually applied are meaningful here.
    try { chmodSync(key, mode) } catch { continue }
    if ((statSync(key).mode & 0o7777) !== mode) continue
    const r = withFd(key, mode)
    refusedWith(r, 'E_SECRET')
    assert.match(r.stderr, /owner-only/, mode.toString(8))
    tested++
  }
  assert.ok(tested >= 7, `refused modes tested: ${tested}`)
  const big = file('bls-big.key', synthSecretHex + '\n' + 'a'.repeat(4096))
  const r = withFd(big, 0o600)
  refusedWith(r, 'E_SECRET')
  assert.match(r.stderr, /too large \(checked before reading\)/)
})

test('L-02: every option is a singleton; repeated options are refused before any file or secret is read', () => {
  const canonical = file('canonical-dup.json', message().stdout)
  const M = ['--network', 'testnet', '--request', REQUEST, '--schema-profile', PROFILE, '--nonce', '0']
  const S = ['--request', canonical, '--schema-profile', PROFILE, '--nonce', '0', '--expect-pubkey', SYNTH_PUB]
  const cases = [
    ['message', [...M, '--nonce', '0'], 'nonce'],
    ['message', [...M, '--nonce', '1'], 'nonce'],
    ['message', [...M, '--nonce=0'], 'nonce'],
    ['message', [...M, '--request', REQUEST], 'request'],
    ['message', [...M, '--schema-profile', PROFILE], 'schema-profile'],
    ['message', [...M, '--network', 'testnet'], 'network'],
    ['message', ['--network', 'public', ...M], 'network'],
    ['sign', [...S, '--expect-pubkey', SYNTH_PUB], 'expect-pubkey'],
    ['sign', [...S, '--nonce', '0'], 'nonce'],
    ['sign', [...S, '--request', canonical], 'request'],
    ['sign', [...S, '--schema-profile', PROFILE], 'schema-profile'],
    ['uid', ['--request', canonical, '--request', canonical], 'request'],
    ['uid', ['--request', canonical, '--expect', evfx.issuances[0].attestation_uid, '--expect', evfx.issuances[0].attestation_uid], 'expect'],
    ['verify-event', ['--request', canonical, '--events', REQUEST, '--tx-hash', 'cd'.repeat(32), '--tx-hash', 'ab'.repeat(32)], 'tx-hash'],
    ['verify-event', ['--request', canonical, '--events', REQUEST, '--events', REQUEST, '--tx-hash', 'cd'.repeat(32)], 'events'],
  ]
  for (const [cmd, args, name] of cases) {
    const r = cli([cmd, ...args], { input: synthSecretHex })
    refusedWith(r, 'E_ARGV')
    assert.ok(r.stderr.includes(`--${name} may be given only once`), `${cmd} ${name}: ${r.stderr}`)
  }
  // Without the duplicate, the same message invocation succeeds.
  assert.equal(cli(['message', ...M]).status, 0)
})

test('L-03: inputs are regular files read with a bounded size; devices, FIFOs, directories and oversized files are refused', () => {
  const at = (n, b) => { const p = path.join(dir, n); writeFileSync(p, b); return p }
  // Unit: the limit is exact, and enforced on read size.
  assert.equal(readBounded(at('exact.bin', Buffer.alloc(100, 0x61)), 100, 'x').length, 100)
  assert.throws(() => readBounded(at('over.bin', Buffer.alloc(101, 0x61)), 100, 'x'), (e) => e.code === 'E_IO' && /size limit/.test(e.message))
  assert.throws(() => readBounded('/dev/zero', 100, 'x'), (e) => e.code === 'E_IO' && /not a regular file/.test(e.message))
  // The size is checked from stat before the file is opened: an unreadable oversized file is refused for its size.
  const locked = at('locked-over.bin', Buffer.alloc(101, 0x61))
  chmodSync(locked, 0o000)
  assert.throws(() => readBounded(locked, 100, 'x'), (e) => e.code === 'E_IO' && /size limit/.test(e.message))
  chmodSync(locked, 0o600)
  const lockedSmall = at('locked-small.bin', Buffer.alloc(10, 0x61))
  chmodSync(lockedSmall, 0o000)
  assert.throws(() => readBounded(lockedSmall, 100, 'x'), (e) => e.code === 'E_IO' && /cannot read/.test(e.message))
  chmodSync(lockedSmall, 0o600)
  // CLI, oversized files of each kind.
  const bigJson = at('big-request.json', '{"a":"' + 'x'.repeat(MAX_JSON_BYTES) + '"}')
  const bigEvents = at('big-events.b64', 'A'.repeat(MAX_EVENTS_BYTES + 1))
  const canonical = file('canonical-io.json', message().stdout)
  const M = (req, prof) => ['message', '--network', 'testnet', '--request', req, '--schema-profile', prof, '--nonce', '0']
  for (const r of [cli(M(bigJson, PROFILE)), cli(M(REQUEST, bigJson)),
    cli(['verify-event', '--request', canonical, '--events', bigEvents, '--tx-hash', 'cd'.repeat(32)])]) {
    refusedWith(r, 'E_IO')
    assert.match(r.stderr, /size limit/)
  }
  // Non-regular paths: an infinite device, a directory and a FIFO (which must not block).
  const sub = path.join(dir, 'a-directory')
  mkdirSync(sub, { recursive: true })
  const fifo = path.join(dir, 'a-fifo')
  assert.equal(spawnSync('/usr/bin/mkfifo', [fifo]).status, 0)
  for (const p of ['/dev/zero', '/dev/urandom', sub, fifo]) {
    const r = cli(M(p, PROFILE))
    assert.notEqual(r.status, null, `${p}: the read must not hang`)
    refusedWith(r, 'E_IO')
    assert.match(r.stderr, /not a regular file/)
  }
  refusedWith(cli(['verify-event', '--request', canonical, '--events', '/dev/zero', '--tx-hash', 'cd'.repeat(32)]), 'E_IO')
})

test('a terminal is refused as the secret source', () => {
  assert.throws(() => readSecretFromStdin({ isTTY: true }), (e) => e.code === 'E_SECRET')
})

test('sign: wrong --expect-pubkey, test-vector key and nonce mismatch are refused before any output', () => {
  const canonical = file('canonical3.json', message().stdout)
  const base = ['sign', '--request', canonical, '--schema-profile', PROFILE]
  const other = fx.bls_pubkey_g2_uncompressed_hex
  refusedWith(cli([...base, '--nonce', '0', '--expect-pubkey', other], { input: synthSecretHex }), 'E_TEST_KEY')
  refusedWith(cli([...base, '--nonce', '0', '--expect-pubkey', SYNTH_PUB], { input: fx.bls_private_key_hex }), 'E_TEST_KEY')
  const wrongPub = SYNTH_PUB.replace(/^../, '00')
  refusedWith(cli([...base, '--nonce', '0', '--expect-pubkey', wrongPub], { input: synthSecretHex }), 'E_INPUT')
  refusedWith(cli([...base, '--nonce', '1', '--expect-pubkey', SYNTH_PUB], { input: synthSecretHex }), 'E_NONCE')
  refusedWith(cli([...base, '--expect-pubkey', SYNTH_PUB], { input: synthSecretHex }), 'E_ARGV')
})

test('argument guard: secret-like options, seeds and stray 64-hex values are refused without echo', () => {
  const canonical = file('canonical4.json', message().stdout)
  const base = ['sign', '--request', canonical, '--schema-profile', PROFILE, '--nonce', '0', '--expect-pubkey', SYNTH_PUB]
  for (const extra of [['--secret', 'x'], ['--key=abc'], ['--sk', 'x'], ['--private-key', 'x'], ['--seed', 'x'], ['--debug']]) {
    const r = cli([...base, ...extra], { input: synthSecretHex })
    refusedWith(r, 'E_ARGV')
  }
  const seed = 'S' + 'B'.repeat(55)
  const r1 = cli([...base, seed], { input: synthSecretHex })
  refusedWith(r1, 'E_ARGV')
  assert.ok(!r1.stderr.includes(seed))
  // As the value of an accepted option (the parser alone would accept it).
  const r1b = cli(['uid', '--request', seed])
  refusedWith(r1b, 'E_ARGV')
  assert.match(r1b.stderr, /secret seed/)
  refusedWith(cli(['uid', `--request=${seed}`]), 'E_ARGV')
  const r1c = cli(['uid', '--request', synthSecretHex])
  refusedWith(r1c, 'E_ARGV')
  assert.match(r1c.stderr, /64-hex/)
  const r2 = cli(['message', '--network', 'testnet', '--request', REQUEST, '--schema-profile', PROFILE, '--nonce', synthSecretHex])
  refusedWith(r2, 'E_ARGV')
  const r3 = cli(['uid', '--request', canonical, `--unknown-${synthSecretHex.slice(0, 10)}`])
  refusedWith(r3, 'E_ARGV')
  assert.ok(!r3.stderr.includes('unknown-'), 'unknown option names are not echoed')
  refusedWith(cli(['submit', '--request', canonical]), 'E_ARGV')
  refusedWith(cli(['uid', canonical]), 'E_ARGV')
})

test('message: network, contract and profile refusals', () => {
  refusedWith(cli(['message', '--network', 'public', '--request', REQUEST, '--schema-profile', PROFILE, '--nonce', '0']), 'E_NETWORK')
  const other = file('other-contract.json', JSON.stringify(requestObj(NOW, { contract_id: fx.other_contract_id })))
  refusedWith(cli(['message', '--network', 'testnet', '--request', other, '--schema-profile', PROFILE, '--nonce', '0']), 'E_CONTRACT')
  const prof = file('profile-other.json', profileText({ values: ['{"eligible":true}'] }))
  refusedWith(cli(['message', '--network', 'testnet', '--request', REQUEST, '--schema-profile', prof, '--nonce', '0']), 'E_VALUE')
  const dup = file('dup.json', readFileSync(REQUEST, 'utf8').replace('{', '{"nonce":"0",'))
  refusedWith(cli(['message', '--network', 'testnet', '--request', dup, '--schema-profile', PROFILE, '--nonce', '0']), 'E_JSON')
  refusedWith(cli(['message', '--network', 'testnet', '--request', path.join(dir, 'missing.json'), '--schema-profile', PROFILE, '--nonce', '0']), 'E_IO')
})

test('verify-event via the CLI against the host-captured event', () => {
  const P = profile()
  const iss = evfx.issuances[0]
  const c = buildCanonical(requestObj(T0, { deadline: iss.deadline, expiration_time: iss.expiration_time }), P, '0', T0)
  const cp = file('c-event.json', JSON.stringify(c))
  const ev = file('events.b64', Buffer.from(iss.contract_events_xdr_hex[0], 'hex').toString('base64') + '\n')
  const r = cli(['verify-event', '--request', cp, '--events', ev, '--tx-hash', 'cd'.repeat(32)])
  assert.equal(r.status, 0, r.stderr)
  assert.equal(JSON.parse(r.stdout).result, 'VERIFIED')
  const ev1 = file('events1.b64', Buffer.from(evfx.issuances[1].contract_events_xdr_hex[0], 'hex').toString('base64') + '\n')
  refusedWith(cli(['verify-event', '--request', cp, '--events', ev1, '--tx-hash', 'cd'.repeat(32)]), 'E_EVENT_MISMATCH')
})

test('runtime pin: any Node other than v24.10.0 is refused', () => {
  assert.throws(() => checkRuntime('v24.9.0'), (e) => e.code === 'E_RUNTIME')
  assert.throws(() => checkRuntime('v25.0.0'), (e) => e.code === 'E_RUNTIME')
  assert.doesNotThrow(() => checkRuntime('v24.10.0'))
})

test('network guard (application-level): network and process modules, global network APIs and low-level bindings are blocked in the CLI process', () => {
  const guard = path.join(root, 'src/net-guard.mjs')
  const script = `
    import ${JSON.stringify(guard)}
    import { createRequire } from 'node:module'
    const out = []
    for (const m of ['node:net', 'node:tls', 'node:http', 'node:https', 'node:http2', 'node:dgram', 'node:dns', 'node:child_process', 'node:worker_threads', 'net', 'https']) {
      try { await import(m); out.push('open:' + m) } catch { out.push('blocked') }
    }
    const req = createRequire(import.meta.url)
    try { req('node:net'); out.push('open:require') } catch { out.push('blocked') }
    for (const f of [() => fetch('http://127.0.0.1/'), () => new WebSocket('ws://127.0.0.1/'),
      () => process.binding('tcp_wrap'), () => process._linkedBinding('x'), () => process.dlopen({}, '/nonexistent')]) {
      try { f(); out.push('open:global') } catch { out.push('blocked') }
    }
    console.log(JSON.stringify(out))`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.ok(out.every((x) => x === 'blocked'), r.stdout)
})

test('no run printed any secret on stdout or stderr', () => {
  assert.ok(runs.length > 20)
  for (const r of runs) {
    for (const s of SECRETS) {
      assert.ok(!r.stdout.includes(s) && !r.stderr.includes(s), 'secret leaked to output')
      assert.ok(!r.stdout.toLowerCase().includes(s.toLowerCase()))
    }
  }
})


test('runtime module graph: a full message/sign/uid/verify-event run never loads the SDK network stack', () => {
  const P = profile()
  const iss = evfx.issuances[0]
  const c = buildCanonical(requestObj(T0, { deadline: iss.deadline, expiration_time: iss.expiration_time }), P, '0', T0)
  const cp = file('graph-c.json', JSON.stringify(c))
  const ev = file('graph-events.b64', Buffer.from(iss.contract_events_xdr_hex[0], 'hex').toString('base64') + '\n')
  const req = file('graph-r.json', JSON.stringify(requestObj(NOW)))
  const script = `
    import { registerHooks } from 'node:module'
    const seen = new Set()
    registerHooks({ resolve(s, ctx, next) { const r = next(s, ctx); seen.add(r.url); return r } })
    await import(${JSON.stringify(path.join(root, 'src/net-guard.mjs'))})
    const { main } = await import(${JSON.stringify(path.join(root, 'src/cli.mjs'))})
    const sink = { write() {} }
    const out = { chunks: [], write(s) { this.chunks.push(s) } }
    const io = { stdout: out, stderr: sink }
    const codes = []
    codes.push(main(['message', '--network', 'testnet', '--request', ${JSON.stringify(req)}, '--schema-profile', ${JSON.stringify(PROFILE)}, '--nonce', '0'], io))
    const { writeFileSync } = await import('node:fs')
    writeFileSync(${JSON.stringify(path.join(dir, 'graph-canonical.json'))}, out.chunks.pop())
    codes.push(main(['sign', '--request', ${JSON.stringify(path.join(dir, 'graph-canonical.json'))}, '--schema-profile', ${JSON.stringify(PROFILE)}, '--nonce', '0', '--expect-pubkey', ${JSON.stringify(SYNTH_PUB)}],
      { ...io, readSecret: () => new Uint8Array(32).fill(1) }))
    codes.push(main(['uid', '--request', ${JSON.stringify(cp)}], io))
    codes.push(main(['verify-event', '--request', ${JSON.stringify(cp)}, '--events', ${JSON.stringify(ev)}, '--tx-hash', '${'ef'.repeat(32)}'], io))
    console.log(JSON.stringify({ codes, seen: [...seen] }))`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', cwd: root })
  assert.equal(r.status, 0, r.stderr)
  const { codes, seen } = JSON.parse(r.stdout)
  assert.deepEqual(codes, [0, 0, 0, 0])
  const pkgs = new Set(seen.filter((u) => u.includes('/node_modules/')).map((u) => u.split('/node_modules/').pop().split('/').slice(0, 2).join('/').replace(/^([^@][^/]*)\/.*$/, '$1')))
  for (const banned of ['axios', 'follow-redirects', 'form-data', 'smol-toml', 'eventsource', 'eventsource-parser', 'feaxios', 'https-proxy-agent', 'agent-base', 'proxy-from-env']) {
    assert.ok(!pkgs.has(banned), `${banned} must not be loaded`)
  }
  assert.ok(pkgs.has('@stellar/stellar-sdk') && pkgs.has('@noble/curves'), [...pkgs].join(','))
})
