# Fresh deployment and replay (C1-C9, P1-P3)

These scripts let anyone deploy a **new** copy of the lab stacks on Stellar Testnet with
their **own** accounts and rerun the C1-C9 and P1-P3 cases. They never use the lab's
historical contract IDs or keys.

The original scripts in `scripts/*.sh`, the historical probe in `rwa-probe/` and the files
in `evidence/` are the historical record of the 29-30 November 2026 runs. They are not
modified, and nothing here writes to them.

| Script | What it does | Network effect |
|---|---|---|
| `preflight.sh` | Checks environment, config, tool versions, denylist digest, the allowlisted RPC, identities, WASM hashes, signer toolchain and gate status | read-only |
| `keys.sh` | Creates and/or funds dedicated Testnet identities; only with `--create` [`--fund`] and a typed confirmation | writes (Testnet friendbot) |
| `deploy_c.sh` / `cases_c.sh` | C1-C9 stack: TZID reference, compliance, TZID adapter, OpenZeppelin RWA token, guarded probe; then the nine cases | writes; gated |
| `deploy_p.sh` / `cases_p.sh` | P1-P3: full OpenZeppelin reference stack, one participant with two wallets, guarded probe; then the three cases | writes; gated |
| `tests/run.sh` | Offline tests against a policy-modelling mock | none |

This tooling was remediated after the independent review of 2026-12-14. The findings and
their status are tracked privately. Revision `a8e0b2d` was independently reviewed before its
Testnet use. Both stacks were then deployed and run on Testnet in December 2026; see
[evidence/task-013/README.md](../../evidence/task-013/README.md).

## Requirements (exact)

| Tool | Version | Notes |
|---|---|---|
| Stellar CLI | **28.1.0** | Checked by every script; any other version fails closed. Install with `cargo install --locked stellar-cli --version 28.1.0`, or a package manager that provides exactly 28.1.0, then confirm with `stellar --version`. |
| Rust toolchain | **1.100.1** | Only for P1-P3. `cases_p.sh` builds `tools/claim-signer` itself with this toolchain (pinned in `tools/claim-signer/rust-toolchain.toml`) and `--locked`, and refuses any other version. |
| bash | 3.2 or later | macOS `/bin/bash` is supported. |
| curl, jq, git, shasum, python3 | system versions | `python3` only validates StrKeys and decodes public addresses. |

## Usage

```sh
cp scripts/fresh/config.example.env ~/tzid-fresh.env && chmod 600 ~/tzid-fresh.env   # edit aliases; never put secrets in it
scripts/fresh/keys.sh --config ~/tzid-fresh.env --create --fund   # optional, interactive
scripts/fresh/preflight.sh --config ~/tzid-fresh.env

TZ_DRY_RUN=1 scripts/fresh/deploy_c.sh --config ~/tzid-fresh.env  # plan only, nothing sent
scripts/fresh/deploy_c.sh --config ~/tzid-fresh.env               # needs the C execution gate
scripts/fresh/cases_c.sh  --config ~/tzid-fresh.env --run runs/<...-c-stack-...>
scripts/fresh/deploy_p.sh --config ~/tzid-fresh.env               # needs the P execution gate
scripts/fresh/cases_p.sh  --config ~/tzid-fresh.env --run runs/<...-p-stack-...>
```

C7 waits about four minutes for a credential to expire.

## Safety model

What each control guarantees, and what it does not.

**Testnet only, fail closed (network policy).**
- The configured passphrase must be exactly `Test SDF Network ; September 2015`.
- The RPC URL must be https, with no credentials, query or fragment.
- It must also be listed verbatim in `trusted-rpc.txt`. That file is tracked, so adding an endpoint is a reviewed change.
- `curl` runs with `-q` (no `.curlrc`), https-only protocols, no redirects, no proxy and a minimal environment.
- `getNetwork` must return a well-formed JSON-RPC result reporting the Testnet passphrase, and `getLatestLedger` must return a sequence. The manifest records the endpoint, protocol version and starting ledger.
- Every CLI call carries an explicit `--rpc-url` and `--network-passphrase`.
- **Not guaranteed:** an RPC's self-reported passphrase does not authenticate the evidence. Every recorded transaction hash can be rechecked against an independent RPC or explorer.

**Environment and configuration.**
- `TZ_DRY_RUN` is the only value read from the environment. It must be 0 or 1, and it is read-only from startup.
- Any other `TZ_*`, and any `STELLAR_*` or `SOROBAN_*`, variable aborts the run.
- Proxy and CA variables are not passed to child processes.
- The config file is parsed, never executed. It must not be group- or world-writable.
- Unknown keys, duplicate keys, command substitution and secret-shaped values are refused. Secret-shaped means a Stellar seed, raw hex key material or a 12+ word phrase.
- Aliases must match `^[a-z0-9][a-z0-9-]{0,62}$`.

**Child processes and secrets.**
- `stellar`, `curl`, `git`, `jq`, `python3` and the claim signer run under `env -i`. They get only `HOME` (for the keystore), `PATH=/usr/bin:/bin` and the locale; the signer does not even get `HOME`.
- The CLI wrapper refuses seed- and phrase-shaped arguments and secret-bearing or overwriting flags (`--secret*`, `--seed`, `--phrase`, `--as-secret`, `--overwrite`, Lab and Ledger signing).
- `--source`, `--source-account` and `--sign-with-key` must be keystore aliases.
- All CLI output is redacted before it reaches a log.
- Every role must resolve to its own address. Use dedicated, disposable Testnet identities only.

**Claim signer (P1-P3).**
- There is no configurable signer path.
- `cases_p.sh` runs only after the execution gate has confirmed a clean, tracked tree.
- It then builds `tools/claim-signer` from that tree into the run's private directory:
  - The version check and the build both run **from the signer directory**.
  - The pinned toolchain is selected explicitly (`RUSTUP_TOOLCHAIN=1.100.1`), so neither the caller's directory nor the machine's default toolchain can change it.
  - The build uses `--locked`.
  - Any Cargo configuration (`.cargo/config[.toml]`) in the signer directory, any ancestor or an explicit `CARGO_HOME` aborts the run.
- The actual `rustc` and `cargo` versions and the binary's SHA-256 are recorded in `summary.env`. The hash is re-verified immediately before each use.
- The signer runs with an empty environment. It reads the dedicated claim identity's secret from the keystore through a pipe, and refuses any key other than that identity's public key.
- **Not guaranteed:** the scripts cannot prevent a process running as your user from replacing the binary between the check and its execution. Keep the claim identity disposable.

**Local execution gate, not independent approval.**
- `TZ_EXEC_GATE_C_COMMIT` and `TZ_EXEC_GATE_P_COMMIT` are operator acknowledgments, one per stack. They must equal `HEAD`.
- The tree must be fully clean: no staged, unstaged or untracked changes.
- Every operational file (scripts, manifests, denylist, RPC allowlist, signer source and lockfile, WASMs) must be tracked, and no ignored files may sit under `scripts/fresh` or `tools/claim-signer`.
- Any Git error fails closed.
- Set a gate value **only after** the independent approval of that exact commit for that stack (SEC-0) has been recorded outside this repository.
- **Not guaranteed:** the scripts cannot verify that approval. The gate prevents running an unacknowledged or modified revision; it is not proof of review.

**Evidence classification.**
- Every transaction step goes build-only → simulate → sign (envelope by the source only) → hash → **RPC `sendTransaction`** → **RPC `getTransaction`**.
- Results are decoded offline with `stellar xdr decode`: the envelope, the result, the meta and the diagnostic events.

| Outcome | Meaning |
|---|---|
| `BUILD_FAILED`, `SIMULATION_FAILED`, `SIGNING_FAILED` | Never submitted. Never counted as a rejection. |
| `SUBMISSION_FAILED` | **Only** a definitive, structured pre-acceptance refusal from `sendTransaction` for this submission. The response must name exactly this hash and include `latestLedger`. It is either `TRY_AGAIN_LATER`, or `ERROR` with an `errorResultXdr` that decodes to a failed `TransactionResult` (never `tx_success`). A refusal applies only to the hash it was returned for. A missing hash, an incomplete response or an invalid `errorResultXdr` is not a refusal: the transaction is classified from `getTransaction` alone and stays `INDETERMINATE` without a final status. |
| `LEDGER_SUCCESS` | `getTransaction` returned `SUCCESS` for this hash. The envelope must invoke the expected contract and function. The detail is the return value (for the probe, the token's mint decision). |
| `LEDGER_REJECTED` | `getTransaction` returned `FAILED` for this hash, with the same envelope check. The detail is `trapped`, followed by `auth:<addresses>` or `contract:<code>` from the target contract's decoded diagnostic events. It can instead be followed by `auth-unexpected:<subtypes>` (an Auth error other than `InvalidAction`), `auth-unattributed`, `no-error-event` or `inconclusive`. |
| `INDETERMINATE` | Everything else: `DUPLICATE` without a confirmed final status, timeout or transport failure, a malformed or unknown response, a hash or target mismatch. |
| `SIM_ACCEPTED`, `SIM_REJECTED`, `SIM_ERROR` | Labelled simulation-only observations, never ledger evidence. |
| `READ_OK`, `READ_FAILED` | Final-state reads by simulation: balances, frozen flag, total supply, probe role. |

- Each row in `cases.tsv` states its expected outcome and detail.
- The run stops and fails on the first unexpected observation, such as an unexpected success, a wrong error code or a missing result. It also fails if any required row is missing.
- A failed CLI command is never evidence of a policy rejection.
- **Impersonation controls (C6, C9)** must be `LEDGER_REJECTED trapped:auth:<impersonated address>`.
  - The failing address comes from the target contract's `Auth/InvalidAction` diagnostic event (`{"error":{"auth":"invalid_action"}}`), the error the host reports for a failed `require_auth`.
  - Any other Auth subtype from the target (for example `InternalError`), alone or mixed with `InvalidAction`, gives `auth-unexpected` and does not pass.
  - Auth errors from other contracts are ignored. An auth error for any other address, or missing or undecodable events, does not pass.
  - The envelope check (target contract and function) is unchanged.
- **Formats:**
  - The decoded JSON shapes (`TransactionEnvelope`, `TransactionResult`, `DiagnosticEvent`, `return_value`) were verified offline with `stellar xdr encode/decode` (CLI 28.1.0).
  - The auth-failure event content matches the historical live run (`evidence/14-oz-tzid-cases.log`).
  - The offline tests decode fixtures encoded by the real CLI 28.1.0: `Auth/InvalidAction`, `Auth/InternalError`, another contract's event, and failed, success and truncated `TransactionResult`s.
  - **Still to qualify against a live RPC (TASK-013):**
    - where `getTransaction` returns diagnostic events (`events.diagnosticEventsXdr` or `diagnosticEventsXdr`), and whether the provider returns them at all;
    - that a live impersonation failure carries `Auth/InvalidAction`;
    - the `sendTransaction` refusal fields.
  - Without these, the impersonation controls stay inconclusive and the run fails; it never passes.

**Guarded probe (evidence window).**
- The historical probe (`rwa-probe/`) let *any* caller start a mint through its manager role. It is **not** deployed by these scripts.
- `rwa-probe-guarded/` fixes the token and a controller (the operator) at construction, and requires the controller's authorization for `attempt_mint`.
- The mint decisions it records (0, 302, 304) have the same meaning as in the historical runs.
- **Lifecycle:**
  - Before the grant is submitted, cleanup is armed and `cases-*/probe-role.state` is written as `pending`. The grant's transaction hash is added as soon as it is known.
  - The grant and the revocation are tracked separately:
    - `grant_tx` is the original grant's hash. It is recorded once, by a hook that accepts only `grant_role`, and is never overwritten.
    - `revoke_tx` and `revoke_outcome` describe the most recent revocation attempt.
    - The pre-submission hook is consumed by the next transaction, so an interrupted grant's hook never applies to a cleanup transaction.
  - On normal completion the role is revoked, and `has_role` must read `none`.
  - **Role absence** is established only by `has_role` (`Option<u32>`) printing exactly one line, the JSON `null`.
    - This is decided from the raw CLI output, before any quote stripping. The internal value `none` is never read from the CLI.
    - A bare JSON number from 0 to 4294967295 (no quotes, no leading zeros) is a role index and means present; `0` is a valid index.
    - Everything else is inconclusive (`READ_FAILED inconclusive-output`) and never counts as absence. This includes `"null"`, `none`, `"none"` and `nu"ll`, empty, multi-line or malformed output, and a failed read.
  - On a failure, `die`, or an ordinary interruption (`INT`, `TERM`, `HUP`), cleanup waits (bounded) for a pending grant's final status, revokes unless absence is established, and re-checks `has_role`.
  - The state ends as `revoked` or `not-granted`, or as `unresolved` when absence cannot be verified, or when a grant has no final status and could still apply. `unresolved` also prints a warning.
- **Abrupt termination** (`kill -9`, power loss, a closed terminal session that delivers no signal) runs no cleanup and prints **no** warning. Always check `probe-role.state` after an interrupted run.

**Recovery: probe role not verified as removed.** Use this when `probe-role.state` is not `revoked` or `not-granted`, or after any abrupt termination.
1. **Identify** the token, probe, admin, `grant_tx`, `revoke_tx` and `revoke_outcome` from `probe-role.state` (or `deployment.env`), and your admin alias from the config.
2. **Grant status:** if `grant_tx` is set, query `getTransaction` for it on the allowlisted RPC.
   - `NOT_FOUND` does not prove the grant will never apply: it can still land until its envelope's time bounds expire.
   - Decode the envelope (`stellar xdr decode --type TransactionEnvelope`) to read `cond`. Re-check until the status is `SUCCESS` or `FAILED`, or the time bounds have passed.
3. **Role check** (read-only):
   ```sh
   stellar contract invoke --rpc-url <allowlisted RPC> --network-passphrase 'Test SDF Network ; September 2015' \
     --source <admin-alias> --id <TOKEN> --send=no -- has_role --account <PROBE> --role manager
   ```
   Exactly `null`, unquoted, means no role. Any other output proves nothing, including empty output, `"null"` and `none`: repeat the check.
4. **Revoke** if a role index is returned (same flags, `--send=yes`):
   ```sh
   … -- revoke_role --account <PROBE> --role manager --caller <ADMIN G-address>
   ```
   Confirm the transaction hash with `getTransaction` (`SUCCESS`).
5. **Re-check** steps 2 and 3 until the grant is final (or expired) and `has_role` reads `null`.
6. **Record** the UTC time, hashes and results in `runs/<run>/RECOVERY.txt`, outside the checksummed files.
   - The case run stays **FAIL**: a recovered run is never promoted as passing evidence.
   - Re-run on a fresh deployment.

While the role remains, only the controller (the operator identity) can mint through the probe, a power the operator already has as token manager.

**Run directories and integrity.**
- Runs are written only under `<repo>/runs/`, which must be a real directory you own and that is not group- or world-writable.
- Each deployment creates a new `runs/<UTC>-<commit>-<stack>-stack-p<pid>[-dryrun]/` with mode 700. An existing directory aborts.
- `--run` must name a direct child of `runs/` with the right stack: physical path, owned, private, no symlinks inside.
- Deployment metadata is accepted only from exact per-stack allowlists. Missing, duplicate or unexpected keys are refused, and contract IDs get full StrKey checksum validation.
- The metadata is bound to `deployed.tsv` (upload and deploy transaction hashes), to `manifest.env` (written last, `status=complete`, same commit and RPC) and to `SHA256SUMS`.
- The deployment record's `SHA256SUMS` also covers its confirmed upload and deploy receipts. Cases refuse a deployment whose deploy (or upload) transaction has no confirmed receipt.
- Cases run once per deployment, into `cases-c/` or `cases-p/`, with `summary.env`, `receipts/`, `probe-role.state`, `evidence-manifest.tsv` and their own `SHA256SUMS`.
- **`evidence-manifest.tsv`** lists:
  - the network context (passphrase, RPC, protocol, ledgers);
  - every deployed contract ID with its code hash and upload and deploy transactions;
  - every case transaction with its outcome and receipt files;
  - a reference to the deployment's checksum file.
- **Independent on-chain re-verification** of these receipts is deferred to TASK-013.
- **Not guaranteed:** checksums give integrity, not authenticity. Anyone who can write to the run directory can regenerate them. Evidence is promoted to `evidence/` only through TASK-013, with operator approval.

**Historical IDs refused.**
- `historical-ids.txt` must be present and match its reviewed digest, which is pinned in `lib.sh`.
- It must contain exactly 13 valid contract StrKeys.
- Every contract ID used or returned is validated and checked against it.

## Differences from the historical experiment (29-30 November 2026)

The cases (C1-C9, P1-P3), the deployed historical WASMs and the simulation-only steps are unchanged. The following differences are deliberate:

| Area | Historical | Fresh scripts |
|---|---|---|
| Probe | `rwa-probe`: any caller, token passed per call | `rwa-probe-guarded`: fixed token and controller, controller authorization required |
| Probe role | granted at deployment, never removed | granted only for the evidence window; revoked and verified; lifecycle persisted |
| Identities | one lab key held several roles | every role needs its own dedicated, disposable Testnet identity |
| Claim signing | OZ `rwa-sign-claim` with the secret as an argument | `tools/claim-signer`: secret on stdin, built from tracked source, hash-verified, expected public key |
| Transactions | `--send=yes` for most steps | build-only → simulate → sign → hash → RPC `sendTransaction` → `getTransaction`, for every step |
| Expected results | written in labels; observations logged | asserted per row; the run fails on the first mismatch or missing row; final balances and supply asserted |
| Network | `--network testnet` alias | allowlisted RPC with explicit passphrase on every call; endpoint and ledgers recorded |
| Records | logs under `evidence/` | checksummed run records under `runs/`; promotion only through TASK-013 |

## Provenance: reproducible deployment vs reproducible build

**Reproducible deployment (what these scripts provide).**
- Anyone can deploy the *same bytes* that were deployed on 30 November 2026, plus the new guarded probe, to fresh contracts with their own accounts, and rerun the cases.
- Each WASM is checked against `wasm.sha256` before upload, and the hash returned by the upload is checked again.

**Byte-for-byte reproducible build (not claimed).**

| Artifact | Built from | Rebuild expected to match? |
|---|---|---|
| `tzid-rwa-verifier.wasm`, `rwa-probe.wasm` (historical, not deployed here), `oz-stack/oz_claim_issuer_revocable.wasm` | this repo, soroban-sdk 28.0.0, rustc 1.100.1, `stellar contract build` | The lab reported identical hashes on rebuild; not independently verified. |
| `scripts/fresh/artifacts/rwa-probe-guarded.wasm` | `rwa-probe-guarded/`, soroban-sdk 28.0.0, rustc 1.100.1, `stellar contract build --locked` (CLI 28.1.0) | Two builds in separate target directories on the builder machine matched; cross-machine reproducibility not established. |
| `tzid.wasm` | `tzid-reference`, soroban-sdk 23.0.3, rustc 1.98.0, `cargo build` | No: it embeds the build machine's cargo registry path. Compare with the on-chain code instead (`stellar contract fetch`). |
| `oz-rwa-token.wasm`, `oz-rwa-compliance.wasm`, `oz-stack/rwa_*_example.wasm` | OpenZeppelin/stellar-contracts 7aa47cd, unmodified examples | Not guaranteed: that repository pins `channel = "stable"`, not an exact toolchain. |

- The binaries are **not** described as audited, and source reproducibility is **not** claimed unless established independently.
- The SDK split (23.0.3 for `tzid-reference`, 28.0.0 elsewhere) is kept as is; no dependency was upgraded.
- The claim signer gained one direct dependency, `zeroize`, at the version already in its lockfile.

## Tests

```sh
bash scripts/fresh/tests/run.sh
cargo test --locked --manifest-path tools/claim-signer/Cargo.toml
cargo test --locked --manifest-path rwa-probe-guarded/Cargo.toml
```

**`tests/run.sh`.**
- It runs against temporary copies of these scripts, the WASMs and the signer source, each in its own temporary Git repository. Temporary commits are made only inside those disposable fixtures.
- The environment is cleared (`env -i`), `HOME` is temporary, and `PATH` puts the mocks before `/usr/bin:/bin`.
- `tests/stub/mock.py` replaces the Stellar CLI, the RPC, `sleep`, `date`, `cargo`, `rustc` and the claim signer. It never opens a network connection.
- **Virtual clock:** a fixed fixture time base (2030-03-17) is shared by the mocked `date` and the mocked ledger, and advances only through mocked waiting. Results therefore don't depend on wall-clock time or machine pauses, and the deliberate C7 expiry is still exercised. The production clock and credential policy are unchanged.
- The mock models the C1-C9 and P1-P3 **policy**: claims, issuers, scope, expiry, revocation, freeze, roles, authorization and balances. The expected outcomes are therefore checked against independently computed results.
- It injects faults to show that construction, simulation, signing, submission, lost-result, unexpected-success and wrong-code failures are classified correctly and fail the run.

**The claim-signer tests** check:
- the message layout against a real signature from the historical P1-P3 run (`evidence/15-oz-participant.log`);
- nonce placement, overflow, size limits and secret-free errors;
- the built binary end to end, with synthetic stdin.
