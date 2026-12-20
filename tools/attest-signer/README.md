# attest-signer

`attest-signer` is an offline tool for issuing TZID credentials through Attest Protocol v2 on Stellar **Testnet**. It does four things:

1. Builds the delegated-attestation message.
2. Signs it with the attester's BLS12-381 key.
3. Recomputes the attestation UID.
4. After submission, checks the issuance event against the request.

**What it never does.**

- It has no network code, no RPC, no Horizon client, no simulation and no transaction submission. An application-level guard also blocks network modules in its process (see "Offline guarantee"). That guard is not an operating-system sandbox.
- It never holds a Stellar account secret.
- Reading the attester nonce, submitting `attest_by_delegation` and fetching the confirmed transaction are the job of the gated script `scripts/attest/attest.sh`, done with the Stellar CLI. It calls this tool as a pure step in between.

The cryptography comes only from upstream code. The tool uses four pure functions from the official Attest SDK 3.0.0, pinned to commit `c0c4529b` and vendored with provenance under `vendor/attest-sdk-3.0.0/`:

- `createAttestMessage`
- `signHashedMessage`
- `generateAttestationUid`
- `createRevokeMessage` (vendored and regression-tested, but not exposed)

It also uses `@noble/curves` for key derivation, point decoding and verification. The tool implements no cryptographic primitive of its own.

## Fixed bindings

| Binding | Value |
| --- | --- |
| Network | Testnet only. The passphrase `Test SDF Network ; September 2015` is compiled in, and `--network` accepts only `testnet`. |
| Contract | Attest v2 on Testnet only: `CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD` (deployed WASM SHA-256 `2b699bf3…0950a8`) |
| Runtime | Node `v24.10.0` exactly; any other version is refused. pnpm `10.11.0` for installation. |
| Deadline | Must be later than now, and at most 900 s ahead (stricter than the contract, which accepts a deadline equal to the ledger time) |
| Expiration | **Mandatory**. More than 3600 s ahead, and at most 365 days ahead |
| Value | Must equal one of the values allowed by the schema profile, byte for byte. Each profile caps the value size, and no cap may exceed 256 bytes. |
| Subjects | `G…` accounts only (v1). The subject and the attester must be different accounts. |

## Install (frozen, no scripts, no global side effects)

```sh
cd tools/attest-signer
pnpm install --frozen-lockfile --ignore-scripts --config.manage-package-manager-versions=false
```

- `.npmrc` sets `ignore-scripts`, `engine-strict` and `save-exact`.
- `package.json` deliberately has no `packageManager` field. When that field names a different version, pnpm downloads it into the global pnpm directory.
- Run pnpm with an isolated `HOME`/store if you need zero writes outside the project.

## Commands

The output is one JSON document on stdout.

On a refusal, the tool prints nothing on stdout. It writes one line, `attest-signer: <CODE>: <message>`, on stderr and exits with code 2.

Unexpected errors exit with code 1 and print only the error class.

Each option may be given **only once**. A repeated option is refused (`E_ARGV`) before any file or secret is read, even when both values are equal. The argument parser would otherwise silently keep the last value.

```sh
B="node bin/attest-signer.mjs"

# 1. Build the canonical request (after reading the attester's nonce with the Stellar CLI)
$B message --network testnet --request request.json --schema-profile profile.json --nonce "$NONCE" > canonical.json

# 2. Sign. The secret comes from stdin only (Keychain shown; D6)
security find-generic-password -s "$ITEM" -w \
  | $B sign --request canonical.json --schema-profile profile.json --nonce "$NONCE" --expect-pubkey "$G2_PUBKEY_HEX" > signed.json

# 3. Expected UID (before submission; again after it, with --expect)
$B uid --request signed.json [--expect "$UID_HEX"]

# 4. After a confirmed submission: verify the issuance event
$B verify-event --request signed.json --events events.b64 --tx-hash "$TX_HASH"

# 5. After a confirmed direct revoke(attester, uid): verify the ATTEST/REVOKE event
$B verify-revoke-event --request signed.json --events events.b64 --tx-hash "$TX_HASH"

# Schema UID before registration (no resolver; authority = the registering account)
$B schema-uid --definition-file schema-definition.txt --authority "$G" --revocable true

# Key ceremony (TASK-024): a new secret goes only to a pipe; the public key is derived from stdin
$B keygen | <pipe into the Keychain>
security find-generic-password -s "$SERVICE" -a "$ALIAS" -w | $B pubkey [--expect-pubkey "$G2_PUBKEY_HEX"]
```

- **`keygen`** writes 64 hex characters and a newline, and only when stdout is a pipe (a FIFO).
  - A terminal, a file or a socket is refused before any key is generated.
  - The key comes from `@noble/curves` (`bls12_381.utils.randomSecretKey`). It is checked with the same rules as every secret input, and its buffers are zeroed after use (best effort).
- **`pubkey`** reads the secret like `sign` does. It refuses the public test-vector key, and checks `--expect-pubkey` if given.
- **`schema-uid`** reproduces the contract's `generate_schema_uid`. It equals both contract-generated UIDs in the fixture (revocable and non-revocable).
  - The definition is used byte for byte: one line of printable ASCII, with no trailing newline.
- **`verify-revoke-event`** checks the `(uid, schema_uid, subject, attester, revoked, revocation_time)` tuple, with the same rules as `verify-event`.
  - It was verified locally against events encoded from the pinned source's layout. No live or host-generated `REVOKE` event has been checked yet.

### Inputs

**Files.**

- Every input path (`--request`, `--schema-profile`, `--events`) must be a **regular file**. Devices (for example `/dev/zero`), FIFOs and directories are refused (`E_IO`) without blocking.
- Size limits are checked before reading, from `stat`, and again while reading: at most limit + 1 bytes are ever read.

| Input | Limit |
| --- | --- |
| JSON input | 64 KiB |
| Events file | 256 KiB, at most 64 events |
| Secret on stdin | 80 bytes |

**`request.json`.** Every value is a JSON string. Numbers, booleans and `null` are refused. Unknown fields, missing fields and duplicate keys are refused.

```json
{
  "format": "tzid-attest-signer/request-v1",
  "network": "testnet",
  "contract_id": "CA2QET2KOUGAECEVYQEQT3SLDDZRUMAQHI7MMDTFVJY62WTHUTERAUCD",
  "schema_uid": "<64 lowercase hex>",
  "subject": "G...",
  "attester": "G...",
  "value": "<exact value>",
  "nonce": "<decimal u64>",
  "deadline": "<decimal u64 unix seconds>",
  "expiration_time": "<decimal u64 unix seconds>"
}
```

**`profile.json` (the schema profile).** Its SHA-256 is bound into the canonical request.

```json
{
  "format": "tzid-attest-signer/schema-profile-v1",
  "schema_uid": "<64 lowercase hex>",
  "label": "<1-64 printable ASCII>",
  "max_value_bytes": "<1..256>",
  "allowed_values": ["<exact value>"]
}
```

- No operational profile ships with the tool. The Instawards eligibility schema is not registered on Testnet yet.
- Its profile (for example, `allowed_values: ["{\"eligible\":true}"]`) is added once the schema UID exists. That addition is a reviewed change.

**Nonce (explicit).**

- The tool never reads, caches or predicts a nonce.
- The nonce must appear in the request **and** be repeated with `--nonce` at both `message` and `sign`; any mismatch is refused.
- The gated script reads `get_attester_nonce` right before it builds the request, and issues strictly one request at a time per attester.

### What `sign` checks before signing

Before the secret is read:
- `--expect-pubkey` must be a valid, non-identity uncompressed G2 point.
- It must not be the public test-vector key.
- The canonical request is re-validated, and every derived field is recomputed (no blind signing):
  - the digest, by both the vendored function and an independent Layout C encoder;
  - the G1 message point;
  - the UID.
- The schema profile hash and the time rules are re-checked.
- `--nonce` must equal the request nonce.

The secret itself:
- It is read from stdin. A terminal is refused.
- A regular file on stdin must be owned by the current user and **owner-only**: permission bits exactly `0600` or `0400`.
  - Refused: any execute bit, setuid, setgid, sticky, and any group or world bit.
  - Its size is checked before it is read.
- Any other stdin must be a pipe or a socket, read through a bounded buffer.
- It must be exactly 64 hex characters, with an optional `0x` and one optional trailing newline.
- It must be a non-zero scalar below the group order.
- Memory clearing is **best effort, not guaranteed erasure** (see below).

**Secret memory: best effort, not guaranteed erasure.**

- **What the tool does:**
  - It never turns the secret into a JS string.
  - It zeroes the byte buffers it owns as soon as it is done with them: the stdin read buffer, the parsed input and the 32-byte scalar. This happens on success and on refusal.
- **What it cannot erase:**
  - BigInt copies of the scalar inside `@noble/curves`, which are immutable and freed only by the garbage collector.
  - Copies the V8 heap or the garbage collector may have made.
  - The kernel pipe buffer.
  - The process that produced the secret (for example `security`).
  - Swap, core dumps and hibernation images.
- **What protects the key:** host controls (D6), not the tool. These are:
  - the Keychain;
  - FileVault with encrypted swap;
  - core dumps disabled;
  - a dedicated, non-shared operator account.

After the secret is read:
- The public key derived from the secret is refused if it is the **public test-vector key** (`E_TEST_KEY`).
- It must equal `--expect-pubkey` (`E_PUBKEY`).
- The signature is the uncompressed 96-byte G1 form, and it is verified against `--expect-pubkey` before it is printed.
- Signing is deterministic: the same canonical request and key always give byte-identical output.

### Argument guard

These are refused before parsing, and the offending token is never echoed:

- options named like `--key`, `--secret`, `--sk`, `--seed`, `--priv*`, `--mnemonic` or `--password`;
- any `S…` Stellar secret seed;
- any 64-hex value that is not the value of `--expect` or `--tx-hash`.

After parsing, a repeated option is refused (see "Commands").

### `verify-event`: UID and issuance check against the confirmed event

**Input:** the confirmed transaction's contract events, as standard `ContractEvent` XDR, one base64 string per line.

**Checks:**

1. Exactly one `ATTEST`/`CREATE` event must come from the allowlisted contract. If there is none, or more than one, the command refuses.
2. Every field of the event must equal the request:
   - the recomputed UID;
   - `schema_uid`, `subject`, `attester` and `value`;
   - `nonce`;
   - the ledger timestamp, which must be non-zero, at or before the signed deadline, and before the expiration.

**Caller's responsibility:**

- The tool cannot see the network. The output records `"confirmation": "asserted-by-caller"`.
- The gated script must pass only the events of a transaction whose `getTransaction` status is `SUCCESS`, and whose hash matches the submitted envelope (the same rule as `scripts/fresh` in TASK-001).
- Which field of a live RPC response carries the contract events is a **TASK-013 qualification item**. The tool assumes only the XDR type.

**Evidence status:**

| | Status |
| --- | --- |
| **Verified locally** | `verify-event` accepts the `ATTEST/CREATE` events that the pinned contract emits in the Soroban test host (`test/fixtures/attest-issuance-events.json`), and refuses every mismatch. |
| **Pending live qualification (TASK-013)** | The same check against a real Testnet transaction: where `getTransaction` carries the events, and whether live events match the host-generated encoding. No live event has been checked. A local pass is not evidence of live behaviour. |

## Trust boundary of signed documents (M-01)

The tool proves **internal consistency**, not authorization. Read this before writing any script that consumes its output.

**What the official Attest signature covers.** The BLS signature is over the Layout C digest. The message layout and algorithms are the official ones, and this tool does not change them. The digest covers exactly:

| Covered by the signature | Not covered by the signature |
| --- | --- |
| `contract_id` | `attester` (bound only on-chain: the contract checks the signature with the BLS key registered for the attester named in the call) |
| network (passphrase hash) | `schema_profile_sha256` |
| `schema_uid` | `bls_pubkey_hex` (the key embedded in the document) |
| `subject` | `attestation_uid_hex`, `digest_hex`, `message_point_hex` (derived values: recomputed, never trusted, but not evidence of anything) |
| `nonce` | `format`, `network` (labels) |
| `deadline`, `expiration_time` | |
| `value` | |

**What each command does not establish:**

- **`schema_profile_sha256`:**
  - Checked against a supplied profile only by `message` and `sign`.
  - `uid` and `verify-event` accept any well-formed 32-byte hash. A modified hash still passes both, and the signature still verifies (regression: `test/trust-boundary.test.mjs`).
- **`bls_pubkey_hex`:**
  - `uid` and `verify-event` verify a signed document's signature against the key **embedded in that document**. That proves only that someone holding *some* key signed it.
  - A document signed with any other key passes both commands.
  - Nothing here compares the key with the attester's key registered on-chain.
- **`attester`:**
  - Not part of the signed message. Changing it, and recomputing the derived fields, keeps the signature valid.
  - Only the event comparison in `verify-event` binds it, and the event's provenance is asserted by the caller.
- **`uid`:** a deterministic recomputation from contract, schema, subject, attester and nonce. It does not show that an attestation exists, was authorized, or was issued.
- **`verify-event`:**
  - It checks that caller-supplied events are consistent with the document. It also accepts an unsigned canonical document.
  - `--tx-hash` is echoed, not checked: the tool cannot tell which transaction the events came from.
  - The output records `"confirmation": "asserted-by-caller"`.

**Required of the gated integration script.** These checks are implemented by `scripts/attest/attest.sh` (its README maps each one to code). Before relying on any output of this tool, the script must independently verify each of the following:

1. **Schema profile.** The profile used is the trusted, reviewed profile for the registered schema. Compare its SHA-256 against a pinned value, not against the document.
2. **Attester.** The attester is the expected, dedicated attester account.
3. **Public key.** The key is the BLS public key **registered on-chain** for that attester, and it equals `--expect-pubkey` and `bls_pubkey_hex`.
4. **Original inputs.** The issuance inputs (subject, value, schema, deadline, expiration, nonce) are the ones the operator approved, carried from the original request, not re-read from a signed document.
5. **Transaction identity.** The submitted envelope's hash equals `--tx-hash`.
6. **Confirmation.** `getTransaction` returned `SUCCESS` for that hash.
7. **Event provenance.** The events passed to `verify-event` are exactly the contract events of that confirmed transaction, extracted from the live response (location to be qualified in TASK-013).

## Offline guarantee (application level)

- **No network code.** The tool contains no network, RPC or submission code. The static import allowlist (supply-chain test) enforces this.
- **Runtime guard.** `src/net-guard.mjs` is installed before any other module. It is an **in-process, application-level** guard:
  - It refuses to resolve network, process-spawning and worker modules.
  - It makes `fetch`, `WebSocket`, `EventSource` and `XMLHttpRequest` throw.
  - It makes `process.binding`, `process._linkedBinding` and `process.dlopen` throw.
- **Not an operating-system sandbox.** The guard runs in the same process as the code it constrains, so it protects against accidental or incidental network use, not against deliberately hostile code.
  - OS-level isolation is a host control. An example is running the gated scripts on a host or in a sandbox without network access.

## Key handling (D6)

- **Storage.** Use the macOS Keychain on operator hosts. An owner-only `0600` (or `0400`) file is acceptable only on a dedicated encrypted host. Never store the key in a repository, the environment, argv, logs or shell history, and never run the gated script with `set -x`.
- **Lifecycle.** The BLS key is registered once per attester and cannot be changed. If it is exposed:
  - abandon that attester address;
  - register a new attester;
  - revoke the affected attestations directly.
- **Ceremony:** `keygen` piped into the Keychain, `pubkey` to derive and check the public key, then `scripts/attest/attest.sh register-bls-key`. Each step is founder-executed and needs its own authorization.

## Revocation (D5)

The TASK-025 negative case uses the contract's direct `revoke(attester, uid)`, authorized by the attester's Stellar account through the Stellar CLI. No BLS signature is involved.

This tool only supplies the UID (`uid`). It exposes no delegated revocation command.

## Tests

```sh
node --test "test/*.test.mjs"
```

| File | Covers |
| --- | --- |
| `compat.test.mjs` | Byte equality with the contract-generated fixture: 17 attestation and 4 revocation cases, plus UIDs |
| `core.test.mjs` | Validation, D4 time rules, schema profiles, explicit nonce, canonical integrity, key policy, determinism, UID |
| `event.test.mjs` | `verify-event` against host-generated `ATTEST/CREATE` events, including every mismatch and every malformed case |
| `cli.test.mjs` | The spawned CLI: secret input and owner-only file modes, argument guard, repeated options, bounded regular-file reads, refusals, network guard, the runtime module graph, and secret-leak scanning of all output |
| `trust-boundary.test.mjs` | Documented limitations (M-01): the modified profile hash, the self-asserted key, the uncovered attester, and the caller-asserted transaction and confirmation |
| `issuance.test.mjs` | `schema-uid` against the contract-generated UIDs; `pubkey`; `keygen` (pipe only, fresh valid scalars, zeroed buffers); `verify-revoke-event` with every mismatch |
| `supply-chain.test.mjs` | Lockfile (45 packages), the approved overrides, package policy, vendored hashes, fixture pins, the static import and low-level API allowlist, and the gitleaks exception's shape and patterns |

Fixtures and their provenance are documented in `test/fixtures/README.md`.

## Dependencies

- **Direct:** `@stellar/stellar-sdk` 16.4.1 (npm tag `lts-16`; only its `/base` entry point is used), `@noble/curves` 2.0.1 and `@noble/hashes` 2.0.1.
- **Lock:** 45 packages in total. Seven transitive packages are pinned by overrides (decision D2, approved subject to advisory review).
  - Five keep the upstream Attest lock versions.
  - Two were moved to advisory-free patch releases in the scoped remediation of 2026-12-15:
    - `follow-redirects` 1.16.0 → 1.16.3, fixing GHSA-q3jh-wrc6-jgq8, GHSA-8r9p-f939-6h3c and GHSA-mrwp-f3q8-3g9p;
    - `smol-toml` 1.8.0 → 1.9.1, fixing GHSA-r4xh-jqrq-34v2.
  - No other version changed.
- **Runtime module graph.** One full `message` / `sign` / `uid` / `verify-event` run loads 7 packages and 118 module files:

| Package | Files | Role |
| --- | --- | --- |
| `@stellar/stellar-sdk` | 70 | All under `lib/esm/base`, including its generated XDR definitions |
| `@stellar/js-xdr` | 26 | The XDR codec, loaded from its `src/` (outside `lib/esm/base`) |
| `@noble/curves` | 8 | 2.0.1 |
| `@noble/hashes` | 10 | 2.0.1, and the SDK's 2.4.0 |
| `@noble/ed25519` | 1 | 3.2.0, the SDK's |
| `base32.js` | 2 | |
| `bignumber.js` | 1 | |

  So "only `/base`" describes the SDK's own code, not everything it loads.
- **Never loaded:** the SDK's HTTP and streaming stack (`axios`, `follow-redirects`, `form-data`, `eventsource`, `feaxios`, proxy agents) and `smol-toml`. A test enforces this.
- **SDK 16.3.0 → 16.4.1 (2026-12-15).** This replaced the SDK's exact `axios` pin, 1.18.0 (12 advisories), with 1.20.0, closing all 12.
  - The lock changed in exactly two packages: the SDK and `axios`.
  - The SDK's `/base` code changed only by additive XDR union arms and a raised spec-name limit (`generated/curr_generated.js`), plus an asset-ordering helper (`asset.js`) that is loaded but never called by the tool.
  - Outputs are byte-identical and the loaded module files are identical.
  - The npm advisory check reports no advisory for any of the 45 locked packages.
  - Even so, `axios` stays install-only: the tool never imports or loads it, and that is tested.
- **Rejected alternative:** `@stellar/stellar-base` 15.0.0, evaluated in an isolated copy.
  - Its outputs were byte-identical.
  - It is deprecated on npm ("rolled into @stellar/stellar-sdk").
  - It would grow the loaded module graph from 7 to 37 packages, including `sha.js` and a second, older copy of `@noble/curves` (1.9.7) and `@noble/hashes` (1.8.0).
  - It removes only 4 packages in total (45 → 41).

## Licence

TZ55-authored code is Apache-2.0, the same licence as this repository. The vendored Attest SDK code stays under its MIT licence (`vendor/attest-sdk-3.0.0/LICENSE`).
