/**
 * Stellar-specific types for the Attest Protocol SDK
 */

/**
 * Delegated attestation request.
 *
 * The literal `type: 'attest'` discriminator is used by submitRawTx and
 * downstream dispatch logic to route the request to attestByDelegation
 * rather than relying on structural property sniffing (see H-SDK-2).
 */
export interface DelegatedAttestationRequest {
  /** Discriminator distinguishing attestation requests from revocation requests. */
  type: 'attest'
  /** The address of the original attester (who signed off-chain) */
  attester: string
  /** Expiration timestamp for this signed request */
  deadline: bigint
  /** Optional expiration time for the attestation itself */
  expiration_time: bigint | undefined
  /** The nonce for this attestation (must be the next expected nonce for the attester) */
  nonce: bigint
  /** The unique identifier of the schema this attestation follows */
  schema_uid: Buffer
  /** BLS12-381 G1 signature of the request data (96 bytes) */
  signature: Buffer
  /** The address of the entity that is the subject of this attestation */
  subject: string
  /** The value or content of the attestation */
  value: string
}

/**
 * Delegated revocation request.
 *
 * The literal `type: 'revoke'` discriminator is used by submitRawTx and
 * downstream dispatch logic to route the request to revokeByDelegation
 * rather than relying on structural property sniffing (see H-SDK-2).
 */
export interface DelegatedRevocationRequest {
  /** Discriminator distinguishing revocation requests from attestation requests. */
  type: 'revoke'
  /** The unique identifier of the attestation to revoke */
  attestation_uid: Buffer
  /** Expiration timestamp for this signed request */
  deadline: bigint
  /** The nonce of the attestation to revoke */
  nonce: bigint
  /** The address of the original attester (who signed off-chain) */
  revoker: string
  /** The unique identifier of the schema */
  schema_uid: Buffer
  /** BLS12-381 G1 signature of the request data (96 bytes) */
  signature: Buffer
  /** The address of the entity that is the subject of the attestation to revoke */
  subject: string
}
