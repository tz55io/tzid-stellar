# Test data (third-party, test-only)

| File | What | Provenance | Integrity |
|---|---|---|---|
| `attest-protocol-v2.wasm` | Attest Protocol v2 contract bytes, as deployed on Stellar Testnet at `CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD` | Fetched with a read-only RPC call (`stellar contract fetch`) in TASK-016. The reviewer independently confirmed the same hash on 2026-12-14. Equals the hash in `contracts.json` of `daccred/attestprotocol` at `c0c4529b58550528ef8972d17b1b3f1ab244e595`. | SHA-256 `2b699bf3a0f8c2363bb0b296be8afcaffc424986dafe33a082a058c3fe0950a8`, enforced by `contractimport!(sha256 = …)` in `src/test_attest_v2.rs` |
| `ATTEST-PROTOCOL-LICENSE` | MIT licence of `daccred/attestprotocol` | Copied from the repository root at the pinned commit | — |

- These files are used only by tests. They are never deployed by this repository and never linked into the policy WASM.
- Source-to-WASM provenance is **not** established: no reproducible build of the live bytes was attempted.
- The delegated-attestation inputs and signature in `src/test_attest_v2.rs` come from the offline validation fixture of TASK-016. That fixture was produced with the **public** test-vector BLS key that the Attest repository commits in its own tests. No key material is included here, only the public key and signatures.
