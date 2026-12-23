/**
 * BLS (Boneh-Lynn-Shacham) Cryptography Utilities
 *
 * Functions for BLS key generation, signing, and verification
 * using the BLS12-381 curve for delegated attestations.
 * @packageDocumentation
 */

import { bls12_381 } from '@noble/curves/bls12-381.js'
import type { WeierstrassPoint } from '@noble/curves/abstract/weierstrass.js'

/**
 * The core BLS pairing curve we support is short signatures.
 * @internal
 */
const curve = bls12_381.shortSignatures

/**
 * Sign a hashed message with a BLS private key.
 * The message should be pre-hashed and mapped to a point on the curve.
 *
 * @param {WeierstrassPoint<bigint>} message - The message to sign (as a point on the G1 curve).
 * @param {Uint8Array} privateKey - The BLS private key.
 * @returns {Buffer} The signature as a Buffer.
 * @see {@link createAttestationMessage}
 * @see {@link createRevocationMessage}
 * @example
 * ```typescript
 * import { createAttestationMessage } from 'common/utils';
 *
 * const { privateKey } = generateBlsKeys();
 * const attestationData = {
 *   schemaId: 'schema123',
 *   recipient: 'GABCDEF...',
 *   data: Buffer.from('attestation data')
 * };
 *
 * // Generate the message point using createAttestationMessage
 * const messagePoint = createAttestationMessage(attestationData);
 * const signature = signHashedMessage(messagePoint, privateKey);
 * console.log('Signature:', signature.toString('hex'));
 * ```
 */
export function signHashedMessage(message: WeierstrassPoint<bigint>, privateKey: Uint8Array): Buffer {
  const signature = curve.sign(message, privateKey)
  return Buffer.from(signature.toBytes(false))
}
