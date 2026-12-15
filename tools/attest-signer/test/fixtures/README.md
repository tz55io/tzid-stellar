# Test fixtures

These files are test data only. Both are pinned by SHA-256 in
`test/supply-chain.test.mjs`; do not edit them by hand.

## `attest-delegation-fixture.json`

- **SHA-256:** `b0ca83cf7984beb3fe910667fc9cc05e5fb54c913d32003385a243d23720ce97`
- **Contents:**
  - contract-generated messages, preimages and signatures for 17 delegated-attestation cases;
  - 4 delegated-revocation cases;
  - the attestation UIDs.
- **How it was generated:** a scratch-only test, never upstreamed, ran the pinned Attest Protocol source in the Soroban test host.
  - The contract was registered at the Testnet v2 contract ID, with the Testnet network ID.
  - Source pin: `daccred/attestprotocol@c0c4529b58550528ef8972d17b1b3f1ab244e595`, MIT.
- **Signing key:** the Attest repository's **PUBLIC test-vector BLS key**, which upstream commits in `contracts/stellar/protocol/tests/testutils.rs`.

> **The PUBLIC test-vector key is excluded from operational signing.**
>
> - The fixture carries the key in `bls_private_key_hex`, labelled in `key_label` as a public test vector that is never used for Testnet.
> - It is a published value. It protects nothing and must never be registered on any network.
> - `attest-signer sign` refuses this key, whether it is given as the secret or as `--expect-pubkey` (`E_TEST_KEY`).
> - The refusal compares against the compiled-in *public* key in `src/constants.mjs`.
> - Only `.gitleaks.toml` at the repository root makes a secret-scanner exception for this key. All of these must hold together (`condition = "AND"`):
>   - the rule is the default `generic-api-key` rule (the exception is rule-targeted, so gitleaks never skips the whole file);
>   - the path is this one file;
>   - the match is this field carrying this exact published value.
> - Any other value in the field, the same value in any other file or field, and any other secret in this file are still reported.
> - Positive and negative controls were run with gitleaks 8.30.1, in both directory and git modes. `test/supply-chain.test.mjs` pins the configuration's shape.

## `attest-issuance-events.json`

- **SHA-256:** `f4075dcbdb345b3f601fa0e07a7b41c7116f6072e3e2f8e73bcf8387a6bf2b1f`
- **Contents:** the host-generated `ATTEST/CREATE` contract events, as `ContractEvent` XDR in hex, for two sequential delegated issuances (nonces 0 and 1) with an expiration.
- **How it was generated:** by a scratch-only test, under the same pin and in the same test host.
  - The events were captured with `env.events().all()`.
  - The capture checked that each UID equals the contract's own `generate_attestation_uid`, and that the stored attestation carries the expiration.
- **No secret.** The file contains no key material. The signatures in it were made with the public test-vector key above.
- **Limits of this data:** it proves the XDR layout of the event as the contract emits it. It does not prove where a live RPC response carries these events. That location is a TASK-013 qualification item, and the gated TASK-025 script must establish it before it calls `verify-event`.
