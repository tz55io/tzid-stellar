// BLS key ceremony helpers (TASK-024). Key generation and public-key
// derivation come only from @noble/curves; no primitive is implemented here.
//
// - keygen writes a new secret (64 hex characters and one newline) to stdout,
//   and only when stdout is a pipe: never a terminal, a file or a socket. The
//   ceremony pipes it straight into the macOS Keychain. The secret is never
//   turned into a JS string, and the buffers this module owns are zeroed after
//   use (best effort, as in secret.mjs).
// - pubkey derives the uncompressed G2 public key from a secret read with
//   secret.mjs (stdin only), so the operator can prove that the stored secret
//   is the one whose public key is registered on-chain.

import { fstatSync, writeSync } from 'node:fs'
import { bls12_381 } from '@noble/curves/bls12-381.js'

import { refuse } from './errors.mjs'
import { parseSecret } from './secret.mjs'
import { FORMAT, TEST_VECTOR_G2_PUBKEY_HEX } from './constants.mjs'

const bls = bls12_381.shortSignatures
const HEX = Buffer.from('0123456789abcdef', 'latin1')

export function derivePubkeyHex(secret) {
  let hex
  try {
    hex = Buffer.from(bls.getPublicKey(secret).toBytes(false)).toString('hex')
  } catch {
    refuse('E_SECRET', 'the BLS secret is not a valid scalar')
  }
  if (hex === TEST_VECTOR_G2_PUBKEY_HEX) refuse('E_TEST_KEY', 'the public test-vector key is refused for operational use')
  return hex
}

// `pubkey`: secret (32 bytes, already validated) -> public document.
export function pubkeyDocument(secret, expectHex) {
  const pub = derivePubkeyHex(secret)
  if (expectHex !== undefined && expectHex !== pub) refuse('E_PUBKEY', 'the BLS secret does not match --expect-pubkey')
  const out = { format: FORMAT.pubkey, scheme: 'bls12-381-min-sig-g2-uncompressed', bls_pubkey_hex: pub }
  if (expectHex !== undefined) out.matches_expected = 'true'
  return out
}

// stdout must be a pipe. A terminal would display the secret, and a file or
// socket would store or send it somewhere the ceremony does not control.
export function requirePipeStdout({ fd = 1, isTTY = process.stdout.isTTY } = {}) {
  if (isTTY) refuse('E_KEYGEN', 'refusing to write a secret to a terminal; pipe it into the Keychain')
  let st
  try {
    st = fstatSync(fd)
  } catch {
    refuse('E_KEYGEN', 'stdout is not writable')
  }
  if (!st.isFIFO()) refuse('E_KEYGEN', 'stdout must be a pipe (the secret is never written to a file)')
}

// Returns the secret as 65 bytes: 64 lowercase hex characters and "\n".
export function newSecretHexBytes(random = () => bls12_381.utils.randomSecretKey()) {
  const sk = random()
  const out = Buffer.alloc(65)
  try {
    if (!(sk instanceof Uint8Array) || sk.length !== 32) refuse('E_KEYGEN', 'unexpected secret key encoding')
    for (let i = 0; i < 32; i++) {
      out[2 * i] = HEX[sk[i] >> 4]
      out[2 * i + 1] = HEX[sk[i] & 15]
    }
    out[64] = 0x0a
    // Same acceptance rule as every consumer of the secret (non-zero, below the
    // group order), checked on a copy that parseSecret zeroes.
    parseSecret(Buffer.from(out)).fill(0)
    return out
  } catch (e) {
    out.fill(0)
    throw e
  } finally {
    sk.fill?.(0)
  }
}

export function keygen({ write = (b) => writeSync(1, b), checkSink = requirePipeStdout, random } = {}) {
  checkSink()
  const b = newSecretHexBytes(random)
  try {
    let n = 0
    while (n < b.length) n += write(b.subarray(n))
  } finally {
    b.fill(0)
  }
}
