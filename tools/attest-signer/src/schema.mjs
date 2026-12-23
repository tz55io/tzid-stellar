// Schema UID, recomputed offline before and after registration.
//
// Pinned Attest source c0c4529b, utils.rs generate_schema_uid:
//   sha256( ScVal::String(definition) XDR || ScVal::Address(authority) XDR
//           [|| ScVal::Address(resolver) XDR] || [revocable as u8] )
// This tool supports only schemas without a resolver (the Instawards schema has
// none). The authority is the registering account (`caller`).

import { createHash } from 'node:crypto'
import { Address, StrKey, nativeToScVal } from '@stellar/stellar-sdk/base'

import { refuse } from './errors.mjs'
import { FORMAT } from './constants.mjs'

export const MAX_DEFINITION_BYTES = 1024

// The definition is used byte for byte. It must be printable ASCII on one line,
// so the exact same string reaches the contract through a CLI argument.
export function validateDefinition(text) {
  if (typeof text !== 'string' || text.length === 0) refuse('E_SCHEMA', 'the schema definition is empty')
  if (Buffer.byteLength(text, 'utf8') > MAX_DEFINITION_BYTES) refuse('E_SCHEMA', 'the schema definition is too long')
  if (!/^[\x20-\x7e]+$/.test(text)) refuse('E_SCHEMA', 'the schema definition must be one line of printable ASCII (no trailing newline)')
  if (text !== text.trim()) refuse('E_SCHEMA', 'the schema definition must not start or end with spaces')
  return text
}

export function schemaUid(definition, authority, revocable) {
  validateDefinition(definition)
  if (typeof authority !== 'string' || !StrKey.isValidEd25519PublicKey(authority)) refuse('E_INPUT', '--authority must be a G... account')
  if (revocable !== 'true' && revocable !== 'false') refuse('E_INPUT', '--revocable must be true or false')
  const preimage = Buffer.concat([
    nativeToScVal(definition, { type: 'string' }).toXDR(),
    new Address(authority).toScVal().toXDR(),
    Buffer.from([revocable === 'true' ? 1 : 0]),
  ])
  return {
    format: FORMAT.schemaUid,
    schema_uid_hex: createHash('sha256').update(preimage).digest('hex'),
    definition_sha256: createHash('sha256').update(definition, 'utf8').digest('hex'),
    authority,
    resolver: 'none',
    revocable,
  }
}
