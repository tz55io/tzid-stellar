# TZID on Stellar: external credentials for SEP-57 tokens

Reference contracts and Testnet evidence showing that an unmodified
[SEP-57](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0057.md)
token can read eligibility from an external credential source at the time of
each check, instead of requiring a signed claim copied into the holder's
identity contract.

This is a lab, not a product. Everything here runs on Stellar Testnet with
fictitious identities and no personal data. Nothing is offered for sale.

## Status

| Piece | State |
| --- | --- |
| TZID reference contract (issue, revoke, `is_eligible`) | Deployed on Testnet, unit test passing |
| TZID adapter implementing OpenZeppelin's `IdentityVerifier` | Deployed, nine cases on Testnet (C1 to C9) |
| Baseline of the OpenZeppelin reference stack, one identity with two wallets | Run on Testnet (P1 to P3) |
| Attest Protocol adapter | Not built |
| Two credential sources in one token | Not built |
| Participant model and token-scoped participant suspension | Not built. Today the adapter checks credentials per wallet. |

The TZID contract is a minimal reference. It is not an identity backend and it
does not implement SEP-57 by itself. The adapter is what plugs it into a SEP-57
token.

## What the evidence shows

- **Adapter (C1 to C9).** The OpenZeppelin RWA token example, compiled without
  changes at commit `7aa47cd` (v0.8.0), uses `tzid-rwa-verifier` as its identity
  verifier. A mint is accepted with a valid credential and refused with no
  credential, an untrusted issuer, a wrong scope, an expired credential or a
  revoked one. Expiry and revocation happen at the source, with no action on
  the token.
- **Baseline (P1 to P3).** On the full OpenZeppelin reference stack, two wallets
  point to the same identity. Freezing wallet A in the token leaves wallet B able
  to receive a mint and a transfer. Revocation by the credential issuer blocks
  both wallets, and it applies to every token that trusts that issuer.

The full write-up, with transaction hashes, is in
[evidence/EVIDENCE.md](evidence/EVIDENCE.md) (in Portuguese). A few controls in
the logs are simulations only and are marked as such.

## Contracts on Testnet

| Contract | Address |
| --- | --- |
| TZID reference | [CDG5TMZJL74BDUJX24HRFAUMGITYH3SRSTT6F7T4UQ72LK4SGRMLALPH](https://stellar.expert/explorer/testnet/contract/CDG5TMZJL74BDUJX24HRFAUMGITYH3SRSTT6F7T4UQ72LK4SGRMLALPH) |
| TZID adapter (`IdentityVerifier`) | [CCI73HN3CSZOT6W7X7MLRHNGZXGICZAGC625IALBUVR6ROJDON3HAE2U](https://stellar.expert/explorer/testnet/contract/CCI73HN3CSZOT6W7X7MLRHNGZXGICZAGC625IALBUVR6ROJDON3HAE2U) |
| OpenZeppelin token wired to the adapter | [CAYOQADKEDLBE3LVFTFS5QVKZZ533AM5AAPYRPBTM2R3R6QVLXHNLMRH](https://stellar.expert/explorer/testnet/contract/CAYOQADKEDLBE3LVFTFS5QVKZZ533AM5AAPYRPBTM2R3R6QVLXHNLMRH) |
| Probe that records mint decisions | [CANORVXQK4M2PTGCLUUI7LJQJ2L3QS6LBUYHFF44XJK3Q6DUA3GJD6VD](https://stellar.expert/explorer/testnet/contract/CANORVXQK4M2PTGCLUUI7LJQJ2L3QS6LBUYHFF44XJK3Q6DUA3GJD6VD) |
| OpenZeppelin token on the full reference stack (baseline) | [CCECALTW74PLXPRY4NST6NRDU72AZYKYLTDE5PMFFCDPZ6GEG3YQSN67](https://stellar.expert/explorer/testnet/contract/CCECALTW74PLXPRY4NST6NRDU72AZYKYLTDE5PMFFCDPZ6GEG3YQSN67) |

Contract instances and code had their time-to-live extended on 30 November 2026
to roughly the end of March 2027. Testnet is reset from time to time, so check
that the contracts still exist before relying on these links.

## Layout

| Path | What it is |
| --- | --- |
| `tzid-reference/` | TZID reference contract. `Cargo.lock` pins `ed25519-dalek` to 2.2.0; without it the test does not compile. |
| `tzid-rwa-verifier/` | Adapter from TZID to OpenZeppelin's `IdentityVerifier` trait. Imports `evidence/tzid.wasm` by SHA-256. |
| `rwa-probe/` | Calls `mint` with `try_invoke_contract` and publishes the token's decision as an event, so refusals land on the ledger. |
| `oz-claim-issuer-revocable/` | OpenZeppelin's claim-issuer example plus one owner-only function exposing the library's `set_claim_revoked`. Used only for the baseline. |
| `scripts/` | `lab.sh` (helpers), `oz_tzid_cases.sh` (C1 to C9), `oz_participant_case.sh` (P1 to P3). |
| `evidence/` | Logs, the compiled WASM files with their hashes, and the write-up. |

## Checking the evidence

You need no keys for this. Every case in the write-up has a transaction hash
that can be opened on [stellar.expert](https://stellar.expert/explorer/testnet).
To check that a binary in `evidence/` is the one on Testnet:

```sh
stellar contract fetch --network testnet \
  --id CCI73HN3CSZOT6W7X7MLRHNGZXGICZAGC625IALBUVR6ROJDON3HAE2U -o adapter-onchain.wasm
shasum -a 256 adapter-onchain.wasm evidence/tzid-rwa-verifier.wasm
```

## Building

Requirements: Rust with the `wasm32v1-none` target and the Stellar CLI
(28.1.0 in the lab).

```sh
# TZID reference: soroban-sdk 23, plain cargo
cargo test  --manifest-path tzid-reference/Cargo.toml
cargo build --manifest-path tzid-reference/Cargo.toml --target wasm32v1-none --release

# Adapter, probe and baseline claim issuer: soroban-sdk 28 refuses a plain
# `cargo build`, so use the Stellar CLI
(cd tzid-rwa-verifier && stellar contract build)
(cd rwa-probe && stellar contract build)
(cd oz-claim-issuer-revocable && stellar contract build)
```

On hashes:

- The three soroban-sdk 28 contracts were built with `stellar contract build`
  and rustc 1.100.1. Rebuilding with that toolchain gave the same SHA-256 as
  the files in `evidence/`.
- `evidence/tzid.wasm` was built with `cargo build` and rustc 1.98.0. It embeds
  the build machine's cargo registry path, so its hash only repeats on a
  machine with the same path. Compare it with the deployed contract instead,
  using `stellar contract fetch` as shown under Checking the evidence.

## Replaying the cases

The scripts are the record of what was run, not an installer. They use the
lab's contracts and the lab's keys: five funded Testnet identities in the
Stellar CLI config (`lab-rafael`, `lab-bruno`, `lab-emissor-confiavel`,
`lab-emissor-falso`, `lab-operador`) and the addresses in `scripts/lab.sh`.
With other keys, the operator and issuer calls fail on authorization. To run
your own copy, deploy the contracts and update those addresses first.

- `scripts/oz_tzid_cases.sh` replays C1 to C9. It waits about four minutes for a
  credential to expire.
- `scripts/oz_participant_case.sh` replays P1 to P3. It needs `OZ_REPO` set to a
  checkout of `OpenZeppelin/stellar-contracts` at commit `7aa47cd`, built for
  `wasm32v1-none`, with its `sign-claim` example built, and
  `oz-claim-issuer-revocable` built as above. While
  `evidence/oz-stack/ids.env` exists, it reuses the lab's stack; remove that
  file to deploy a fresh one. That path has not been tested by a third party.

Running the scripts overwrites their logs in `evidence/`, and
`oz_participant_case.sh` also overwrites the WASM files in
`evidence/oz-stack/`. Copy them elsewhere first if you want to keep them.

Two things learned the hard way, both documented in the evidence:

- When an `Address` argument is passed as a CLI alias, the Stellar CLI signs
  that address's authorization with the local key. A forgery control must pass
  the victim as a raw `G...` address and sign only the envelope.
- A simulation records authorization without validating signatures. A control
  that must fail on authorization has to be submitted to the network.

## Fresh deployment with your own accounts

`scripts/fresh/` deploys a new copy of both stacks on Testnet with your own identities and
reruns C1-C9 and P1-P3, without the lab's contract IDs or keys. It checks the network fail
closed against an allowlisted RPC, keeps secrets out of arguments, logs and child-process
environments, verifies every WASM hash before upload, classifies every outcome from the
ledger's own transaction result and writes only to a new `runs/` directory. Writes require a
local execution gate, which is an operator acknowledgment, not proof of an independent
review. The fresh scripts use a guarded probe (`rwa-probe-guarded/`) instead of the
historical one. See [scripts/fresh/README.md](scripts/fresh/README.md). The scripts in
`scripts/*.sh`, `rwa-probe/` and `evidence/` remain the historical record of the lab runs.

Both stacks were deployed fresh and C1-C9 and P1-P3 rerun on Testnet in December 2026, at
revision `a8e0b2d`, with new dedicated accounts. The runs were made by the project operator,
not a third party, and were independently verified. Contract IDs, transaction hashes and
results are in [evidence/task-013/README.md](evidence/task-013/README.md).

Commit `a8e0b2d` is the historical execution revision. Published commit `7516bf8`
contains the identical file tree, with rewritten commit identity metadata.

## License

The code in this repository is released under the Apache License 2.0. See
[LICENSE](LICENSE).

`oz-claim-issuer-revocable/src/lib.rs` is derived from the `claim-issuer`
example in [OpenZeppelin/stellar-contracts](https://github.com/OpenZeppelin/stellar-contracts),
and the `evidence/oz-rwa-*.wasm` and `evidence/oz-stack/rwa_*_example.wasm` files are
unmodified builds of that repository's examples at commit `7aa47cd`. That
repository is released under the MIT License, which continues to apply to
those parts.
A copy of that license is in `oz-claim-issuer-revocable/LICENSE-OpenZeppelin`
and `evidence/oz-stack/LICENSE-OpenZeppelin`.
