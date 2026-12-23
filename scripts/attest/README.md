# Attest issuance on Testnet (TASK-025)

`attest.sh` performs the gated on-chain steps for Attest Protocol v2 on Stellar **Testnet**. It uses the live contract `CA2QET2K…RAUCD` (WASM `2b699bf3…0950a8`), and the WASM hash is rechecked on-chain before every step.

| Action | What it does | Source account |
|---|---|---|
| `register-bls-key` | Registers the attester's BLS public key (TASK-024 ceremony, once; immutable). `ATTESTER_ADDRESS` and `ATTESTER_BLS_PUBKEY` must already be pinned by a reviewed commit; the alias must resolve to that attester and the Keychain item must derive exactly that key. The key must not be registered yet. | attester |
| `register-schema` | Registers the revocable, resolver-less schema in `schema-definition.txt`. The UID is recomputed offline and must equal the returned value. | attester |
| `issue --input <approved.json>` | Reads the attester nonce, then: <br>• builds and signs the delegated attestation (`tools/attest-signer`, secret from the Keychain); <br>• simulates it; <br>• submits `attest_by_delegation`; <br>• confirms it; <br>• verifies the `ATTEST/CREATE` event; <br>• reads the stored attestation back. | submitter |
| `revoke --issuance <run>` | Direct `revoke(attester, uid)` of a confirmed issuance (decision D5). Then it verifies the `ATTEST/REVOKE` event and reads back `revoked = true`. | attester |

`--simulate-only` runs every check and the simulation, and submits nothing. It needs no execution gate.

**Scope.** This tooling depends only on the accepted **TASK-015.D1** interface (Attest source `{contract, attesters, schema_uid, positive_value}`). It does not depend on, and does not implement, the suspension work of TASK-015.D2, which is blocked on Q0.

## Reuse

- **`scripts/fresh/lib.sh`, unchanged.** It provides:
  - the Testnet-only network policy and RPC allowlist;
  - the CLI wrapper (keystore aliases only, no secret-shaped arguments, redacted logs);
  - `ledger_tx`: build-only → simulate → sign → hash → `sendTransaction` → `getTransaction`, classified from the ledger's own result;
  - receipts and reads.
- **`tools/attest-signer`.** It does all message building, BLS signing, UID derivation, schema-UID derivation and event verification, offline.

## Inputs

- **Config.** Copy `attest.env.example` to a private file, mode 600. It holds aliases only, plus the execution gate `TZ_EXEC_GATE_A_COMMIT`.
- **Pins.** `pins.env` holds reviewed public values: the contract, the WASM hash, the attester address, its BLS public key, the schema UID and the profile hash. Each one is filled by a reviewed commit after the step that produces it: the attester and key after the Keychain ceremony and before `register-bls-key`, the schema values after `register-schema`. Every mode, including `--simulate-only`, refuses pins or reviewed inputs that differ from `HEAD`, so a simulation and the gated execution of a commit use the same values.
- **Profile.** `profile.json` is the reviewed schema profile. Its allowed value is the canonical positive value `{"eligible":true}`. It is added with `SCHEMA_UID` and `PROFILE_SHA256`.
- **Approved issuance input.** All fields are strings: `{"format":"tzid-attest-issuance/approved-v1","subject":"G…","value":"{\"eligible\":true}","expiration_time":"<unix>"}`.
  - The nonce is read on-chain immediately before signing.
  - The deadline is set to now + 600 s.
- **BLS secret.** It lives in a Keychain item: service `TZ_ATTEST_KEYCHAIN_SERVICE`, account = the attester alias. It is piped to the signer and never enters a variable, an argument, the environment or a log.

## Trust boundary

The signer proves internal consistency only (its README, "Trust boundary"). Before `issue` relies on its output, `issue` checks each of these independently:

| # | Check | Where |
|---|---|---|
| 1 | The profile's SHA-256 equals the pin. The registered schema is the pinned, revocable schema of the attester, with no resolver. | `trusted_profile` |
| 2 | The attester alias resolves to the pinned attester | `pinned_attester` |
| 3 | `get_bls_key(attester)` equals the pinned key, and the Keychain key must match it (`sign --expect-pubkey`) | `onchain_key`, `sign` |
| 4 | The request is built from the approved input, the pins and the nonce read on-chain. The signed document must carry exactly those values, and the stored attestation is compared with the approved input. | `act_issue` |
| 5 | The hash of the submitted envelope is the hash confirmed. The envelope's contract and function are verified. | `ledger_tx` / `confirm_tx` |
| 6 | `getTransaction` returned `SUCCESS` | `require_success` |
| 7 | The events are the `events.contractEventsXdr` of that confirmed receipt | `extract_events` |

## Live formats still to qualify

The first `--simulate-only` run qualifies these. A mismatch fails closed, before any submission.
- The CLI's JSON encoding of the `request` struct argument (u64 as JSON numbers).
- The read output of `get_bls_key`, `get_schema` and `get_attestation`: one-line JSON, with BytesN as hex.

`events.contractEventsXdr` (an array per operation) was observed in the TASK-013 receipts. A live `ATTEST/CREATE` or `ATTEST/REVOKE` event has not been checked yet.

## Tests

```sh
bash scripts/attest/tests/run.sh
```

- The tests run offline against `tests/mock.mjs`. It models the Attest v2 policy and produces real XDR, decoded by the real CLI 28.1.0.
- They need Node 24.10.0 and the signer's frozen install.
- `scripts/fresh` is taken from this tree, or else from commit `a8e0b2d`.
