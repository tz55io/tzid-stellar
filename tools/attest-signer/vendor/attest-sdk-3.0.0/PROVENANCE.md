# Provenance: vendored Attest Protocol Stellar SDK 3.0.0 pure functions

## Source

| Item | Value |
| --- | --- |
| Repository | `daccred/attestprotocol` (GitHub) |
| Commit | `c0c4529b58550528ef8972d17b1b3f1ab244e595` |
| Package | `packages/stellar-sdk` (`@attestprotocol/stellar-sdk` 3.0.0, never published to npm) |
| Licence | MIT (repository root `LICENSE`, copied verbatim as `LICENSE`; `package.json` declares `"license": "MIT"`) |
| Archive | GitHub source tarball, SHA-256 `6ef74ab3b94ae1eecb23f9368880716ba2b172346920fcfeec7bf539287f70fc`; its pax header carries `comment=c0c4529b58550528ef8972d17b1b3f1ab244e595` |
| Extraction check | Every original file below was hashed both inside the tarball (`tar -xzOf`) and in the extracted tree; the hashes are identical |

npm `@attestprotocol/stellar-sdk` 2.0.2 is NOT the source: its message layout is
incompatible with the deployed v2 contract.

## Scope

Only the four pure functions used by the tool, and the private helpers they call:

| Function | Purpose |
| --- | --- |
| `createAttestMessage` | Layout C preimage -> sha256 -> hash_to_curve G1 point (delegated attestation) |
| `createRevokeMessage` | Layout D preimage -> sha256 -> hash_to_curve G1 point (delegated revocation) |
| `signHashedMessage` | BLS12-381 min-sig signature, uncompressed 96-byte G1 |
| `generateAttestationUid` | Layout A keccak256 attestation UID |

Excluded on purpose: `getAttesterNonce`, `createDelegatedAttestationRequest`,
`createDelegatedRevocationRequest` (RPC-dependent; the latter also maps a falsy
`expirationTime` of 0 to "absent"), the client, indexer, schema registry,
`generateBlsKeys`, `verifySignature`, `generateSchemaUid`, `formatUid`,
`parseFormattedUid`, and every other export.

## Transitive imports (runtime)

| Vendored file | Runtime imports |
| --- | --- |
| `src/delegation.ts` | `@stellar/stellar-sdk/base` (`Address`, `nativeToScVal`), `@noble/curves/bls12-381.js` (`bls12_381`), `@noble/hashes/sha2.js` (`sha256`) |
| `src/utils/bls.ts` | `@noble/curves/bls12-381.js` (`bls12_381`) |
| `src/utils/uidGenerator.ts` | `@stellar/stellar-sdk/base` (`Address`, `nativeToScVal`), `@noble/hashes/sha3.js` (`keccak_256`), `@noble/hashes/sha2.js` (`sha256`) |
| `src/types.ts` | none (type-only; erased at runtime) |

Type-only imports: `WeierstrassPoint` (`@noble/curves/abstract/weierstrass.js`)
and the two request interfaces from `./types`. The keccak implementation is
`@noble/hashes` `keccak_256`, the one the SDK itself uses (not `js-sha3`). The
global `Buffer` is Node's own; the SDK's `common/buffer.ts` shim is not needed on
Node and is not vendored.

## Files

| Vendored path | Original path (at the commit) | Original SHA-256 | Vendored SHA-256 |
| --- | --- | --- | --- |
| `LICENSE` | `LICENSE` | `3cafdbde67eea010639cae3b009646d8ce62c64cf0c7e22a4c732d368f72a2a2` | `3cafdbde67eea010639cae3b009646d8ce62c64cf0c7e22a4c732d368f72a2a2` |
| `src/delegation.ts` | `packages/stellar-sdk/src/delegation.ts` | `55cfc1c62b86a29babbdc4fd071512d53936430f33b9095fc24fd39272066b3c` | `4909782bfcea6ed9a41ffa0edcde85cfcff249487bfa5c3116d58b87a0209de5` |
| `src/utils/bls.ts` | `packages/stellar-sdk/src/utils/bls.ts` | `ece26949753b50e52bb418de98fde8647fae40ee65139e0063d91a1bb4a5babd` | `1cc9ef8ffed7e429eccfbcc2ece0c4c72d28e8abe9cfc8f838e1f875ff889345` |
| `src/utils/uidGenerator.ts` | `packages/stellar-sdk/src/utils/uidGenerator.ts` | `4e8301511ed661451049046e0f01682dc7cb8dcdfb05dabe1707d7df0392502b` | `fc39a0c9b309990e4bdbacaa2f22b69b003d072695d7c89f0cace01f09a9b2ed` |
| `src/types.ts` | `packages/stellar-sdk/src/types.ts` | `3e4780a90b6742dbc494339dd936d59b67d52188b30ef594c258cf418e47ec51` | `e2a1f01ece16ec7dd1cc0b46c63fed68b9b55da5b50f2b540a04ea44cdf04706` |

## Diff summary

Function bodies, comments and constants are byte-identical to the original. The
only changes are whole-line removals of code outside the scope above and five
import lines (three for type stripping, two module specifiers for D3).

| File | Kept original lines | Removed | Changed |
| --- | --- | --- | --- |
| `src/delegation.ts` | 1-16, 18-20, 23-149 | line 17 (`Client as ProtocolClient` import, only used by the RPC helpers); lines 150-217 (`getAttesterNonce`, `createDelegatedAttestationRequest`, `createDelegatedRevocationRequest`) | line 21: `import { ... } from './types'` -> `import type { ... } from './types.ts'`; line 22: `import { WeierstrassPoint }` -> `import type { WeierstrassPoint }`; line 17: `'@stellar/stellar-sdk'` -> `'@stellar/stellar-sdk/base'` (D3) |
| `src/utils/bls.ts` | 1-9, 12-17, 43-73 | line 10 (`VerificationResult, BlsKeyPair` type import, unused after extraction); lines 18-42 (`VerifyAggregateSignatureParams`, `generateBlsKeys`); lines 74-266 (`validateG1PointFormat`, `verifySignature` and the rest) | line 11: `import { WeierstrassPoint }` -> `import type { WeierstrassPoint }` |
| `src/utils/uidGenerator.ts` | 1-103 | lines 104-185 (`generateSchemaUid`, `formatUid`, `parseFormattedUid`) | line 14: `'@stellar/stellar-sdk'` -> `'@stellar/stellar-sdk/base'` (D3) |
| `src/types.ts` | 1-4, 92-144 | line 5 (`IProtocolConfig` import from `@attestprotocol/core`) and every interface other than `DelegatedAttestationRequest` and `DelegatedRevocationRequest` | none |

Why `/base` (decision D3, approved 2026-12-15): `@stellar/stellar-sdk/base`
re-exports the same `Address` and `nativeToScVal` from `@stellar/stellar-base`,
without loading the SDK's RPC and Horizon clients (axios, eventsource). The
change is the module specifier only; the fixture regression is byte-identical.

Why `import type`: the files run directly under Node's built-in TypeScript type
stripping (Node 24.10.0, no build step, no TypeScript dependency). Type
stripping keeps an `import` without the `type` keyword as a value import, and
`WeierstrassPoint` / the request interfaces do not exist at runtime
(`'WeierstrassPoint' in import('@noble/curves/abstract/weierstrass.js')` is
`false`), so the unmodified lines fail with a missing-export error. The upstream
build (tsup/esbuild, vitest) elides these imports automatically; the semantics
are the same. `./types.ts` carries the explicit extension Node requires for
relative specifiers.

## Reproduce

From the extracted tarball root (`daccred-attestprotocol-c0c4529/`), with
`S=packages/stellar-sdk/src`:

```sh
cp LICENSE "$V/LICENSE"
{ sed -n 1,16p $S/delegation.ts; sed -n 18,20p $S/delegation.ts
  echo "import type { DelegatedAttestationRequest, DelegatedRevocationRequest } from './types.ts'"
  echo "import type { WeierstrassPoint } from '@noble/curves/abstract/weierstrass.js'"
  sed -n 23,149p $S/delegation.ts; } > "$V/src/delegation.ts"
# D3: module specifier only
sed -i.bak "s#from '@stellar/stellar-sdk'\$#from '@stellar/stellar-sdk/base'#" "$V/src/delegation.ts" && rm "$V/src/delegation.ts.bak"
sed -n 1,103p $S/utils/uidGenerator.ts > "$V/src/utils/uidGenerator.ts"
sed -i.bak "s#from '@stellar/stellar-sdk'\$#from '@stellar/stellar-sdk/base'#" "$V/src/utils/uidGenerator.ts" && rm "$V/src/utils/uidGenerator.ts.bak"
{ sed -n 1,9p $S/utils/bls.ts
  echo "import type { WeierstrassPoint } from '@noble/curves/abstract/weierstrass.js'"
  sed -n 12,17p $S/utils/bls.ts; sed -n 43,73p $S/utils/bls.ts; } > "$V/src/utils/bls.ts"
{ sed -n 1,4p $S/types.ts; sed -n 92,144p $S/types.ts; } > "$V/src/types.ts"
shasum -a 256 "$V"/LICENSE "$V"/src/*.ts "$V"/src/utils/*.ts   # compare with the table above
```

## Verification

`test/compat.test.mjs` (node:test) runs these vendored files against the
TASK-016 contract fixture (`test/fixtures/attest-delegation-fixture.json`) (SHA-256
`b0ca83cf7984beb3fe910667fc9cc05e5fb54c913d32003385a243d23720ce97`): 34/34 pass,
byte equality for all 17 attestation message points and signatures, the 4
revocation message points and signatures, and the attestation UIDs. `test/supply-chain.test.mjs` recomputes
the vendored hashes in the table above.

## Updating

Do not edit these files by hand. To update, re-vendor from a new pinned commit
with the recipe above, record new hashes here, and re-run the fixture test.
