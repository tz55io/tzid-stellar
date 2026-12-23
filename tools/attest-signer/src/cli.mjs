// Command-line layer: argument guard, strict parsing, file reading, dispatch.
// Output: one JSON document on stdout on success; on refusal, nothing on
// stdout and one fixed line on stderr (exit 2). Unexpected errors print only
// the error class (exit 1), never the message or the stack.

import { closeSync, constants as FS, fstatSync, openSync, readSync, statSync } from 'node:fs'
import { parseArgs } from 'node:util'

import { Refusal, refuse } from './errors.mjs'
import { parseStrictJson } from './strict-json.mjs'
import { validateProfile } from './request.mjs'
import { buildCanonical, computeUid, parseExpectedPubkey, requireExplicitNonce, signCanonical, validateCanonical } from './core.mjs'
import { verifyIssuanceEvents, verifyRevocationEvents } from './event.mjs'
import { readSecretFromStdin } from './secret.mjs'
import { keygen, pubkeyDocument } from './keys.mjs'
import { MAX_DEFINITION_BYTES, schemaUid } from './schema.mjs'
import { MAX_EVENTS_BYTES, MAX_JSON_BYTES, NODE_VERSION, TOOL } from './constants.mjs'

export const USAGE = `usage:
  ${TOOL} message      --network testnet --request <request.json> --schema-profile <profile.json> --nonce <u64>
  ${TOOL} sign         --request <canonical.json> --schema-profile <profile.json> --nonce <u64> --expect-pubkey <g2 hex> < secret
  ${TOOL} uid          --request <canonical-or-signed.json> [--expect <uid hex>]
  ${TOOL} verify-event --request <canonical-or-signed.json> --events <events.b64> --tx-hash <hex>
  ${TOOL} verify-revoke-event --request <canonical-or-signed.json> --events <events.b64> --tx-hash <hex>
  ${TOOL} schema-uid   --definition-file <file> --authority <G...> --revocable true|false
  ${TOOL} pubkey       [--expect-pubkey <g2 hex>] < secret
  ${TOOL} keygen       | <pipe into the Keychain>

Testnet only. Offline: no network, no transaction submission. The BLS secret is
read from stdin only (a pipe, or an owner-only 0600/0400 file), never from
arguments; keygen writes a new secret only to a pipe. Each option may be given once.`

const COMMANDS = {
  message: { network: true, request: true, 'schema-profile': true, nonce: true },
  sign: { request: true, 'schema-profile': true, nonce: true, 'expect-pubkey': true },
  uid: { request: true, expect: false },
  'verify-event': { request: true, events: true, 'tx-hash': true },
  'verify-revoke-event': { request: true, events: true, 'tx-hash': true },
  'schema-uid': { 'definition-file': true, authority: true, revocable: true },
  pubkey: { 'expect-pubkey': false },
  keygen: {},
}
// Options whose value may legitimately be a 64-hex string.
const HEX64_OPTIONS = new Set(['--expect', '--tx-hash'])

// Refuses secret-looking arguments before parsing. Never echoes a token.
export function guardArgv(argv) {
  for (let i = 0; i < argv.length; i++) {
    const t = String(argv[i])
    const [flag, inline] = t.startsWith('--') && t.includes('=') ? [t.slice(0, t.indexOf('=')), t.slice(t.indexOf('=') + 1)] : [t, undefined]
    if (/^--?(key|secret|sk|seed|priv|private|mnemonic|password)/i.test(flag)) refuse('E_ARGV', 'secret-like options are not accepted; the BLS secret is read from stdin only')
    const values = inline !== undefined ? [inline] : [t]
    const owner = inline !== undefined ? flag : String(argv[i - 1] ?? '')
    for (const v of values) {
      if (/^S[A-Z2-7]{55}$/.test(v)) refuse('E_ARGV', 'a Stellar secret seed is not accepted in arguments')
      if (/^(0x)?[0-9a-fA-F]{64}$/.test(v) && !HEX64_OPTIONS.has(owner)) refuse('E_ARGV', 'a 64-hex value is only accepted for --expect or --tx-hash')
    }
  }
}

// Bounded read of a regular file. The size limit is enforced before reading
// (stat) and again during reading (at most max + 1 bytes are ever read), so a
// device, FIFO, directory or growing file can never cause an unbounded read.
// The file is opened non-blocking (a FIFO swapped in after the stat cannot
// block the open) and re-checked with fstat on the opened descriptor.
export function readBounded(path, max, what) {
  let st
  try {
    st = statSync(path)
  } catch {
    refuse('E_IO', `cannot read the ${what} file`)
  }
  if (!st.isFile()) refuse('E_IO', `the ${what} path is not a regular file`)
  if (st.size > max) refuse('E_IO', `the ${what} file exceeds the size limit`)
  let fd
  try {
    fd = openSync(path, FS.O_RDONLY | FS.O_NONBLOCK)
  } catch {
    refuse('E_IO', `cannot read the ${what} file`)
  }
  try {
    const st2 = fstatSync(fd)
    if (!st2.isFile() || st2.ino !== st.ino || st2.dev !== st.dev) refuse('E_IO', `the ${what} file changed while being opened`)
    if (st2.size > max) refuse('E_IO', `the ${what} file exceeds the size limit`)
    const buf = Buffer.alloc(max + 1)
    let n = 0
    for (;;) {
      let k
      try {
        k = readSync(fd, buf, n, buf.length - n, null)
      } catch {
        refuse('E_IO', `cannot read the ${what} file`)
      }
      if (k === 0) break
      n += k
      if (n > max) refuse('E_IO', `the ${what} file exceeds the size limit`)
    }
    return buf.subarray(0, n)
  } finally {
    closeSync(fd)
  }
}

function readText(path, max, what) {
  const b = readBounded(path, max, what)
  const s = b.toString('utf8')
  if (!Buffer.from(s, 'utf8').equals(b)) refuse('E_IO', `the ${what} file is not valid UTF-8`)
  return s
}

const readJson = (path, what) => parseStrictJson(readText(path, MAX_JSON_BYTES, what))

function readProfile(path) {
  const text = readText(path, MAX_JSON_BYTES, 'schema profile')
  return validateProfile(parseStrictJson(text), text)
}

const nowSeconds = () => BigInt(Math.floor(Date.now() / 1000))
const json = (o) => JSON.stringify(o, null, 2) + '\n'

export function checkRuntime(version = process.version) {
  if (version !== NODE_VERSION) refuse('E_RUNTIME', `Node ${NODE_VERSION} is required`)
}

export function run(argv, io = {}) {
  const readSecret = io.readSecret ?? readSecretFromStdin
  const now = io.now ?? nowSeconds
  checkRuntime(io.version)
  guardArgv(argv)
  const [cmd, ...rest] = argv
  if (cmd === '--help' || cmd === 'help') return USAGE + '\n'
  const spec = COMMANDS[cmd]
  if (!spec || !Object.prototype.hasOwnProperty.call(COMMANDS, cmd)) refuse('E_ARGV', `unknown command (see --help)`)
  let values
  let tokens
  try {
    const options = Object.fromEntries(Object.keys(spec).map((k) => [k, { type: 'string' }]))
    ;({ values, tokens } = parseArgs({ args: rest, options, strict: true, allowPositionals: false, tokens: true }))
  } catch {
    refuse('E_ARGV', 'invalid arguments (see --help)')
  }
  // Every option is a singleton: parseArgs would silently keep the last value.
  const seen = new Set()
  for (const t of tokens) {
    if (t.kind !== 'option') continue
    if (seen.has(t.name)) refuse('E_ARGV', `--${t.name} may be given only once`)
    seen.add(t.name)
  }
  for (const [k, required] of Object.entries(spec)) {
    if (required && values[k] === undefined) refuse('E_ARGV', `--${k} is required`)
  }

  if (cmd === 'message') {
    if (values.network !== 'testnet') refuse('E_NETWORK', '--network must be testnet (Testnet only)')
    const profile = readProfile(values['schema-profile'])
    return json(buildCanonical(readJson(values.request, 'request'), profile, values.nonce, now()))
  }
  if (cmd === 'sign') {
    const profile = readProfile(values['schema-profile'])
    const canonical = readJson(values.request, 'request')
    // Validate everything that does not need the secret before reading it.
    parseExpectedPubkey(values['expect-pubkey'])
    const { r } = validateCanonical(canonical, { profile, now: now() })
    requireExplicitNonce(r, values.nonce)
    const secret = readSecret()
    try {
      return json(signCanonical(canonical, profile, secret, values['expect-pubkey'], values.nonce, now()))
    } finally {
      secret.fill(0)
    }
  }
  if (cmd === 'uid') {
    return json(computeUid(readJson(values.request, 'request'), values.expect))
  }
  if (cmd === 'schema-uid') {
    return json(schemaUid(readText(values['definition-file'], MAX_DEFINITION_BYTES, 'schema definition'), values.authority, values.revocable))
  }
  if (cmd === 'pubkey') {
    if (values['expect-pubkey'] !== undefined) parseExpectedPubkey(values['expect-pubkey'])
    const secret = readSecret()
    try {
      return json(pubkeyDocument(secret, values['expect-pubkey']))
    } finally {
      secret.fill(0)
    }
  }
  if (cmd === 'keygen') {
    ;(io.keygen ?? keygen)()
    return ''
  }
  const events = readText(values.events, MAX_EVENTS_BYTES, 'events')
  const verify = cmd === 'verify-event' ? verifyIssuanceEvents : verifyRevocationEvents
  return json(verify(readJson(values.request, 'request'), events, values['tx-hash']))
}

export function main(argv, io = {}) {
  const out = io.stdout ?? process.stdout
  const err = io.stderr ?? process.stderr
  try {
    out.write(run(argv, io))
    return 0
  } catch (e) {
    if (e instanceof Refusal) {
      err.write(`${TOOL}: ${e.code}: ${e.message}\n`)
      return 2
    }
    err.write(`${TOOL}: E_INTERNAL: unexpected ${e && e.constructor ? e.constructor.name : 'error'}\n`)
    return 1
  }
}
