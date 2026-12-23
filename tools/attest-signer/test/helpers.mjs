// Shared test helpers. Synthetic data only; the only key material is
// (a) a synthetic scalar (32 x 0x01) that belongs to no deployment, and
// (b) the PUBLIC upstream test-vector key, read from the labelled fixture.

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { bls12_381 } from '@noble/curves/bls12-381.js'

import { parseStrictJson } from '../src/strict-json.mjs'
import { validateProfile } from '../src/request.mjs'

export const here = path.dirname(fileURLToPath(import.meta.url))
export const root = path.resolve(here, '..')
export const fixturePath = path.join(here, 'fixtures/attest-delegation-fixture.json')
export const eventsPath = path.join(here, 'fixtures/attest-issuance-events.json')
export const fx = JSON.parse(readFileSync(fixturePath, 'utf8'))
export const evfx = JSON.parse(readFileSync(eventsPath, 'utf8'))

export const CONTRACT = 'CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD'
export const SUBJECT = evfx.subject
export const ATTESTER = evfx.attester
export const SCHEMA = evfx.schema_uid
export const T0 = 1_800_000_000n

export const synthSecret = () => new Uint8Array(32).fill(1)
export const synthSecretHex = '01'.repeat(32)
export const pubHex = (sk) => Buffer.from(bls12_381.shortSignatures.getPublicKey(sk).toBytes(false)).toString('hex')
export const SYNTH_PUB = pubHex(synthSecret())
// PUBLIC test vector (labelled in the fixture). Never used for Testnet.
export const testVectorSecret = () => new Uint8Array(Buffer.from(fx.bls_private_key_hex, 'hex'))

export function profileText({ schema = SCHEMA, values = [evfx.value, '{"eligible":true}'], max = '64', label = 'test profile' } = {}) {
  return JSON.stringify({ format: 'tzid-attest-signer/schema-profile-v1', schema_uid: schema, label, max_value_bytes: max, allowed_values: values })
}
export const profile = (opts) => {
  const t = profileText(opts)
  return validateProfile(parseStrictJson(t), t)
}

// A request that is valid at `now` (BigInt seconds).
export function requestObj(now, over = {}) {
  const base = {
    format: 'tzid-attest-signer/request-v1',
    network: 'testnet',
    contract_id: CONTRACT,
    schema_uid: SCHEMA,
    subject: SUBJECT,
    attester: ATTESTER,
    value: evfx.value,
    nonce: '0',
    deadline: String(now + 600n),
    expiration_time: String(now + 86400n),
  }
  return parse({ ...base, ...over })
}

// Round-trip through the strict parser so objects have the same shape as file input.
export const parse = (o) => parseStrictJson(JSON.stringify(o))
