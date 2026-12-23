// Protected BLS secret input.
//
// - stdin only: never argv, environment or config; a terminal is refused;
// - a regular file on stdin must be owned by the current user and be
//   owner-only: mode 0600 or 0400 exactly in its permission bits (owner read,
//   optional owner write; no execute bit, no group or world access); its size
//   is checked before reading;
// - any other stdin must be a pipe or a socket, read with a bounded buffer;
// - format: optional "0x", exactly 64 hex characters, optional single "\n";
// - the scalar must be non-zero and below the BLS12-381 group order;
// - every byte buffer this module owns is zeroed after use, on success and on
//   refusal. This is BEST-EFFORT clearing, NOT guaranteed erasure: the BigInt
//   scalars inside @noble/curves, V8/GC copies, the kernel pipe buffer, the
//   producing process, swap and core dumps are outside the tool's control.
// Error messages are fixed and never include the input.

import { fstatSync, readSync } from 'node:fs'
import { bls12_381 } from '@noble/curves/bls12-381.js'
import { refuse } from './errors.mjs'

const MAX_INPUT = 80
const ORDER = bls12_381.fields.Fr.ORDER

function hexNibble(c) {
  if (c >= 0x30 && c <= 0x39) return c - 0x30
  if (c >= 0x61 && c <= 0x66) return c - 0x57
  if (c >= 0x41 && c <= 0x46) return c - 0x37
  return -1
}

// Parses the raw stdin bytes into a 32-byte scalar. Zeroes `raw` in all cases.
export function parseSecret(raw) {
  try {
    let start = 0
    let end = raw.length
    if (end > 0 && raw[end - 1] === 0x0a) end--
    if (end - start >= 2 && raw[0] === 0x30 && (raw[1] === 0x78)) start = 2
    if (end - start !== 64) refuse('E_SECRET', 'the BLS secret must be exactly 64 hex characters on stdin')
    const out = new Uint8Array(32)
    for (let i = 0; i < 32; i++) {
      const hi = hexNibble(raw[start + 2 * i])
      const lo = hexNibble(raw[start + 2 * i + 1])
      if (hi < 0 || lo < 0) {
        out.fill(0)
        refuse('E_SECRET', 'the BLS secret must be hex')
      }
      out[i] = (hi << 4) | lo
    }
    let s = 0n
    for (const b of out) s = (s << 8n) | BigInt(b)
    if (s === 0n || s >= ORDER) {
      out.fill(0)
      refuse('E_SECRET', 'the BLS secret is not a valid scalar')
    }
    return out
  } finally {
    raw.fill(0)
  }
}

// Reads the secret from file descriptor 0 with the checks above.
export function readSecretFromStdin({ isTTY = process.stdin.isTTY, fd = 0, uid = process.getuid?.() } = {}) {
  if (isTTY) refuse('E_SECRET', 'refusing to read the BLS secret from a terminal; pipe it on stdin')
  let st
  try {
    st = fstatSync(fd)
  } catch {
    refuse('E_SECRET', 'stdin is not readable')
  }
  if (st.isFile()) {
    const perm = st.mode & 0o7777
    if (perm !== 0o600 && perm !== 0o400) refuse('E_SECRET', 'the BLS secret file must be owner-only: mode 0600 or 0400 (no execute, group or world bits)')
    if (uid !== undefined && st.uid !== uid) refuse('E_SECRET', 'the BLS secret file must be owned by the current user')
    if (st.size > MAX_INPUT) refuse('E_SECRET', 'the BLS secret file is too large (checked before reading)')
  } else if (!st.isFIFO() && !st.isSocket()) {
    refuse('E_SECRET', 'stdin must be a pipe or a regular file')
  }
  const buf = Buffer.alloc(MAX_INPUT + 1)
  let n = 0
  try {
    for (;;) {
      let k
      try {
        k = readSync(fd, buf, n, buf.length - n, null)
      } catch (e) {
        if (e && e.code === 'EAGAIN') continue
        throw e
      }
      if (k === 0) break
      n += k
      if (n > MAX_INPUT) refuse('E_SECRET', 'the BLS secret must be exactly 64 hex characters on stdin')
    }
    return parseSecret(buf.subarray(0, n))
  } finally {
    buf.fill(0)
  }
}
