// Independent reference encoder of the Attest v2 delegated-attestation
// preimage (Layout C), used only as a dual-implementation cross-check of the
// vendored createAttestMessage. It is not a cryptographic primitive: it
// concatenates encodings and uses node:crypto SHA-256.
//
//   "ATTEST_PROTOCOL_V1_DELEGATED" || sha256(contract ScAddress XDR) ||
//   sha256(network passphrase) || schema_uid (raw 32) || sha256(subject XDR) ||
//   nonce_be8 || deadline_be8 || expiration_be8 || sha256(value ScVal::String XDR)
//
// The expiration is always present in this tool (mandatory, G-6).

import { createHash } from 'node:crypto'
import { Address, nativeToScVal } from '@stellar/stellar-sdk/base'

const sha256 = (b) => createHash('sha256').update(b).digest()
const be8 = (v) => {
  const b = Buffer.alloc(8)
  b.writeBigUInt64BE(v)
  return b
}
const addressHash = (a) => sha256(new Address(a).toScVal().toXDR())

export function layoutCPreimage(r, contractId, passphrase) {
  return Buffer.concat([
    Buffer.from('ATTEST_PROTOCOL_V1_DELEGATED', 'utf8'),
    addressHash(contractId),
    sha256(Buffer.from(passphrase, 'utf8')),
    r.schema_uid,
    addressHash(r.subject),
    be8(r.nonce),
    be8(r.deadline),
    be8(r.expiration_time),
    sha256(nativeToScVal(r.value, { type: 'string' }).toXDR()),
  ])
}

export function layoutCDigest(r, contractId, passphrase) {
  return sha256(layoutCPreimage(r, contractId, passphrase))
}
