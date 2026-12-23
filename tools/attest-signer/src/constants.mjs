// Compiled-in policy for the attest-signer. Changing any value here is a
// reviewed code change, never a runtime option.

export const TOOL = 'attest-signer'

// D7: exact runtime pin. The vendored .ts files run through Node's built-in
// type stripping, whose behaviour is pinned with the runtime.
export const NODE_VERSION = 'v24.10.0'

// Testnet only. The passphrase is never taken from input.
export const NETWORK = 'testnet'
export const TESTNET_PASSPHRASE = 'Test SDF Network ; September 2015'

// Attest Protocol v2 on Testnet (TASK-016): the only contract the tool signs for.
// Deployed WASM SHA-256 (recorded for traceability; verified by the gated
// scripts, not by this offline tool): 2b699bf3a0f8c2363bb0b296be8afcaffc424986dafe33a082a058c3fe0950a8
export const CONTRACT_ALLOWLIST = Object.freeze(['CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD'])

// D4 limits (seconds).
export const DEADLINE_MAX_WINDOW = 900n
export const EXPIRATION_MIN_MARGIN = 3600n
export const EXPIRATION_MAX_VALIDITY = 365n * 86400n
// Absolute ceiling for any schema profile's value byte cap.
export const VALUE_MAX_BYTES_CEILING = 256

// Uncompressed G2 public key of the PUBLIC BLS test vector committed upstream
// in daccred/attestprotocol contracts/stellar/protocol/tests/testutils.rs.
// Only the public key is compiled in. Any secret that derives it is refused
// for operational signing, and it is refused as --expect-pubkey.
export const TEST_VECTOR_G2_PUBKEY_HEX =
  '065d09b2ae318199b6e75e2ba69cf006f528801810c8a58cd58aadb8f1b5444f9eeb0ac72e015faac6504e9a75224f22' +
  '1096004e472e2c2d32a5dfd947ed8fd458841ea4fecf757928ddf31986970e7113ed219357e761e8168fda21b5f594b2' +
  '079d953926f87438fa5c6cc0eef93d7c7693bae5ae11444faaefeaf448ff63ab266f9f83ae90edc25604f4b09a4d2cbc' +
  '1211b86f1d36d7bedbd2ca78bc5d56a04234b145d1793421c8b0b709b4c7f51e58aacde80df1c1c10089b0ae64b37a08'

export const FORMAT = Object.freeze({
  request: 'tzid-attest-signer/request-v1',
  profile: 'tzid-attest-signer/schema-profile-v1',
  canonical: 'tzid-attest-signer/canonical-v1',
  signed: 'tzid-attest-signer/signed-v1',
  uid: 'tzid-attest-signer/uid-v1',
  event: 'tzid-attest-signer/event-verification-v1',
  revokeEvent: 'tzid-attest-signer/revocation-event-verification-v1',
  pubkey: 'tzid-attest-signer/bls-pubkey-v1',
  schemaUid: 'tzid-attest-signer/schema-uid-v1',
})

// Size limits for every file the tool reads.
export const MAX_JSON_BYTES = 65536
export const MAX_EVENTS_BYTES = 262144
export const MAX_EVENTS = 64
