# TZID Instawards — Threat model

- **Version:** v0.4.1 (TASK-003); earlier versions below.
  - **v0.4.1 (documentation only, 2026-12-22):** v0.4 **accepted internally** by the founder with TASK-007 at `392b0ca`, after the independent review; OQ-F1 decided (refuse); assumption 5 restated for founder decision FD-DEPLOY. Written SDF confirmation of Q0 is still pending and is not implied. No threat, control or test changes.
  - **v0.4 (TASK-007): accepted internally on 2026-12-22 after the independent review (mandatory threat-model review for suspension rules).** Status of the suspension threats after the implementation of Q0 option B under founder decision FD-Q0 of 2026-12-22 (T-02d, T-02e, T-03b, T-05b, T-08a, T-12a to T-12g) and their AT rows. Written SDF confirmation is still pending. Evidence: `participant-interface.md` §14. Tested means offline, against the native policy and the built release WASM through the unmodified token and compliance.
- **v0.2.1 (TASK-003).** **v0.2 accepted** by the founder on 2026-12-15, after the independent Codex B closure review.
  - v0.1 received PASS WITH CONDITIONS in the independent review of 2026-12-15 (Codex B: M-04, L-03, L-04, L-05).
  - v0.2 applied those corrections.
  - v0.2.1 applies only the two non-blocking documentation corrections from the closure review: C-01 (TASK-001 status, §3.7 and §3.8) and C-02 (TTL renewal at or below the threshold, T-13c). No threat, control or test changes.
  - **v0.3 (TASK-005):** status of the credential-source threats after the dual-source verifier (T-01a, T-03a, T-11a, T-11f, T-11g, T-11k, T-14c, new T-11l) and their AT rows. **Accepted** with TASK-005 on 2026-12-15 (independent Codex B review); T-11l accepted within the grant scope.
  - **v0.3.1:** TASK-001 status synchronized in §3.7 and §3.8: CR-01 to CR-03 independently resolved; TASK-001 accepted and committed at `a8e0b2d`; SEC-0 approved for the C and P stacks at that exact commit. TASK-024 and TASK-013 qualifications remain outstanding; deployment is not authorized.
- **Companion:** `policy-specification.md` v0.5.1 and `participant-interface.md` r4.1 (v0.5 and r4 accepted internally with TASK-007 on 2026-12-22). Their PD and G identifiers are referenced here.
- **Inputs:**
  - the SOW (pp. 2-4);
  - the independent security review of 2026-12-14 (findings H-01 to H-06, M-01 to M-10, L-01 to L-04) and its remediation;
  - the TASK-001 re-review and closure review of 2026-12-15 (RR-01 to RR-06, CR-01 to CR-03; §3.8);
  - the TASK-003/006/015.D1 review of 2026-12-15;
  - the TASK-016 Attest analysis and offline validation.
- **Q0 convention:** **Option B** (verifier and compliance-module hooks in one contract per token) is the architecture implemented and **accepted internally** under founder decision FD-Q0 (2026-12-22). Written SDF confirmation is still pending; D-1 to D-4 (policy spec §12) are the disclosed differences from the SOW text. Deployment: assumption 5. Rows where the architectures differ are analysed for both:
  - **[B]** Option B
  - **[A]** Option A: suspension inside `verify_identity`
- **Grant scope:** the policy decisions G-1 to G-7 are grant-specific choices for this deliverable. They are not universal limitations of Soroban, SEP-57 or the TZID protocol. Threats that a future TZID protocol would face with different choices are out of scope here.

## 1. System and trust boundaries

```
 Holder wallets ──(transfer / transfer_from / batch)──▶ SEP-57 token (unmodified OZ 7aa47cd)
                                                         │  verify_identity(sender), verify_identity(recipient)
                                                         ▼
 Operator ──(enroll, link, set_attest_uid, suspend*)──▶ TZID policy instance (ONE PER TOKEN)
 Admin ──(operators, sources)──────────────────────────▶   ├─ IdentityVerifier: enrollment + live credential checks
                                                           └─ ComplianceModule hooks [B]*: recipient suspension
 Compliance (unmodified OZ) ──on_created / on_transfer [B]──▶ policy instance
 Policy instance ──live reads──▶ TZID reference contract (shared)   ──▶ Attest v2 (shared, external)
 Off-chain: operator identity confirmation · credential issuers · Attest attester BLS signing (tools/attest-signer)
 Tooling: scripts/fresh (deploy, cases), claim signer, guarded probe, RPC endpoint
 (* suspension deployed on Testnet only under assumption 5)
```

The OpenZeppelin compliance hooks are `on_created` and `on_transfer`; the hook kinds are `Created` and `Transferred`.

**Trust boundaries:**
- **TB1:** token ↔ policy
- **TB2:** compliance ↔ policy [B]
- **TB3:** policy ↔ credential sources
- **TB4:** operator's off-chain confirmation ↔ on-chain link
- **TB5:** issuer and attester off-chain signing ↔ on-chain credential
- **TB6:** operator tooling and RPC ↔ Testnet
- **TB7:** run records ↔ promoted evidence

**Assets:**
- eligibility decisions;
- participant suspension state;
- wallet links, enrollment markers, participant records and participant references;
- credential references (Attest UIDs and their issuance times);
- configuration (approved sources, issuers, attesters, schema, positive value, operators);
- holders' balances;
- evidence integrity;
- privacy of the person ↔ reference mapping;
- the signing keys used by the tooling.

**The policy holds no power over balances.** It cannot move, burn, seize or freeze tokens. It can only make the token **refuse an operation** by failing a check:
- **Sending and receiving:** the reference token verifies both the sender and the recipient of a transfer. A wallet that is not enrolled, or has no valid credential, can neither send nor receive. This holds under both architectures.
- **Suspension [B]:** suspension additionally refuses **receipts** (mints and incoming transfers) of every wallet of the participant.
- **Suspension [A]:** suspension also refuses **sends**.

Issuer powers over balances (forced transfer, freezes) belong to the token's own roles, not to the policy (SOW p.4).

**Isolation:**
- Each instance stores its own enrollment, references, operators and (later) suspension. That is **storage isolation by contract instance**: it is implemented and tested.
- Whether a token is actually wired to its intended instance, and to no other, is a separate property: **token wiring** (TASK-019). End-to-end cross-token suspension isolation needs both (AT-29).

## 2. Actors and capabilities

| Actor | Legitimate capability | If compromised |
|---|---|---|
| Admin (token issuer), per instance | configure sources, issuers, attesters, schema and value; appoint and remove operators | T-01 |
| Operator, per instance | enroll participants and link wallets (with the wallet's co-signature); replace Attest UIDs; suspend and reactivate [deployment: assumption 5] | T-02 |
| TZID credential issuer | issue, expire and revoke its own claims | T-03 |
| Attest attester | sign delegated attestations (BLS); revoke its own (revocable schema) | T-04 |
| Token manager (OZ) | mint, forced transfer, freezes, `set_identity_verifier`, `set_compliance` | T-05 |
| Compliance manager (OZ) | register and remove modules (`add_module_to` / `remove_module_from`) | T-06 [B] |
| Holder | own wallet signatures; transfers | T-07 |
| Third party | call any public entrypoint; submit transactions | T-08 |
| RPC provider | serves simulation, submission and reads | T-09 |
| Evidence operator (tooling) | runs `scripts/fresh` with keystore identities | T-10 |

## 3. Threats

**Legend:**
- **Mitigation** references spec sections or remediation items.
- **AT** is the abuse-test ID for TASK-008. Rows without an abuse test name the review or runbook procedure that verifies them.
- **Status** uses these labels only (as of 2026-12-15):
  - **Tested:** implemented and covered by an offline regression test (§7 names it).
  - **Partially tested:** implemented, but the tests cover only the part stated.
  - **Planned:** not implemented; the owner task implements it.
  - **Operational:** a procedure or assumption outside the contract, verified by the named procedure.
  - **Pending live qualification:** offline evidence exists, but Testnet qualification is required before the control is promoted as evidence.
- **Owner** is the task that implements or verifies.

### 3.1 Compromised or malicious roles

| ID | Threat | Impact | Mitigation | Residual | AT | Status | Owner |
|---|---|---|---|---|---|---|---|
| T-01a | Admin approves a rogue TZID issuer, Attest attester or schema, or sets a permissive positive value | Ineligible wallets accepted in that token | Admin-only configuration; per-token instances limit the blast radius to one token; **monitoring reads and compares the full configuration after every `attest_source_set`**, because the event does not carry the attesters or the positive value (L-04; interface §8) | Admin is trusted by the SOW; detection only | AT-01 | Admin-only configuration: Tested (Attest and TZID sources). Monitoring of `attest_source_set` and `tzid_source_set`: Planned (019, 025) | 017, 019 |
| T-01b | Admin appoints a rogue operator or itself as operator | Rogue enrollments, links, UID replacements, suspensions | Operator set is admin-only and evented (`operator_added`, `operator_removed`); acting requires the role; a removed operator loses every privileged operation | Visible, not preventable | AT-02 | Tested (role management and removal); detection: Planned (019) | 006, 017 |
| T-01c | Admin acts as operator without the role, or a removed operator keeps acting | Bypasses role separation | `require_operator` checks membership **before** authorization | — | AT-03 | Tested | 006, 017 |
| T-02a | Operator links wrong wallets to a participant | Wrong person gains eligibility (still needs its own credential) | Wallet co-signature in the same transaction, on enrollment **and** on every additional link (PD-B1); events; permanent binding means the error is visible and cannot be silently undone | **Permanent** (G-4): a wrong link cannot be removed in this grant; mitigated by credential revocation at the source. The wallet's signature proves control of the wallet, not who the person is. | AT-04 | Tested (co-signature); association: Operational | 006 |
| T-02b | A compromised operator creates a second participant reference for the same person (to escape a suspension). This differs from a legitimate participant linking a new wallet to its existing reference, which inherits the participant's state. | Suspension bypass | Off-chain trust assumption (policy spec §11): one reference per person per instance; `participant_enrolled` makes every new reference visible | Not preventable on-chain without personal data | — | Operational: the runbook (025) requires the operator's person → reference register to be checked before each first enrollment; enrollment events are reviewed during the evidence window | 003, 025 |
| T-02c | Operator replaces a wallet's Attest UID with another valid attestation | Changes which credential is consulted | Replacement writes only the UID slot (G-5); subject must equal the wallet; strictly newer issuance (no rollback); event | Operator can pick among valid, newer attestations of that wallet | AT-05 | Tested | 006 |
| T-02d | Operator mass-suspends participants [B/A] | Denial of receipts in that token | Evented; per-token scope; reactivation needs role + valid credential | Griefing possible by a trusted role | AT-06 | Tested (per-token scope, event, operator-only; griefing by a trusted role remains); detection: Planned (019) | 007, 019 |
| T-02e | Operator reactivates a bad actor [B/A] | Receipts resume | Requires a valid credential on a linked wallet at reactivation (PD-S3); each receipt still needs that wallet's credential | Operator trust | AT-07 | Tested | 007 |
| T-03a | TZID issuer issues claims to anyone | Ineligible wallets have a credential | Enrollment still needs the operator and the wallet (C4); the issuer must be approved per instance | Issuer trust | AT-08 | Tested: issuer approval per instance and enrollment requirement | 005 |
| T-03b | TZID issuer re-issues after revocation to lift a suspension | Suspension bypass | Suspension is independent of credentials; reissuance never clears it (PD-C5) | — | AT-09 | Tested (TZID re-issuance, UID replacement, source reconfiguration) | 007 |
| T-03c | TZID reference contract upgraded by its admin (upgradeable, TASK-000) | Source semantics change | Source contract pinned per instance; upgrade is visible | Dependency trust | — | Operational: before each evidence window, the deployment check re-reads the TZID reference contract's WASM hash and compares it with the pinned one (019) | 005, 019 |
| T-04a | Attest attester's BLS key leaked | Forged attestations for any subject under that attester | Approved-attester list per instance (the admin removes the attester); the key is immutable per address, so it is rotated by using a new attester address; disposable Testnet attester | Window until removal | AT-10 | Attester approval: Tested. Removal procedure: Operational (024, 025) | 004, 024 |
| T-04b | Attester issues an attestation with a non-positive or ambiguous value | Misread eligibility | Dedicated schema plus exact canonical positive value (PD-C3) | — | AT-11 | Tested (stand-in and real WASM) | 004, 006 |
| T-05a | Token manager replaces the identity verifier or compliance contract | Policy bypassed entirely | Issuer power (SOW p.4); the wiring check fails; monitored events (policy spec §8) | Detection only | AT-12 | Planned | 019 |
| T-05b | Token manager forced-transfers into a suspended participant [B] | Receipt during suspension | Hook sees `Forced`; **refused** (OQ-F1, policy spec v0.5); forced transfers out remain an issuer power | Decided by the founder, 2026-12-22 (OQ-F1: refuse) | AT-13 | Tested | 007 |
| T-06 | Compliance manager removes the module from `Created` or `Transferred`, or substitutes another module [B] | Suspension silently stops on that path (D-4) | Wiring check of both hook lists and module identity (name and WASM hash); negative suspension controls before "usable"; monitoring (policy spec §8) | Detection only | AT-14 | Tested offline (removal of either registration is detected and the negative control then fails); deployment script: Planned (019); Testnet: 009 | 019, 009 |

### 3.2 Enrollment and authorization

| ID | Threat | Impact | Mitigation | AT | Status | Owner |
|---|---|---|---|---|---|---|
| T-07a | Wallet spoofing: enroll or link a wallet without its owner | Someone else's wallet is enrolled | `wallet.require_auth()` in the same transaction, on `enroll_participant` and `link_wallet` (PD-B1) | AT-15 | Tested (both entrypoints, genuine host authorization failures) | 006 |
| T-07b | Authorization replay across instances or tokens | Reuse of an operator's or a wallet's authorization in another token's instance | Soroban authorization entries bind the contract address, function and arguments; per-token instances have different addresses; nonces and expiration bind signed entries | AT-16 | Tested offline: trees bound to instance A are rejected by instance B (same operator, same wallet) for enrollment, linking and UID replacement. Pending live qualification: signed-entry nonce and expiration replay (013). | 006, 013 |
| T-07c | Relink or reassignment to escape a suspension or change ownership | Suspension bypass | Permanent binding; no unlink, relink or retirement (G-4) | AT-17 | Tested | 006 |
| T-07d | Holder self-enrolls | Bypasses operator confirmation | Operator role required | AT-18 | Tested | 006 |
| T-08a | Third party calls policy hooks directly with forged arguments [B] | Side effects or state changes | Hooks are pure checks (no writes, no events); a forged call only fails the caller's own call; foreign `token` argument rejected | AT-19 | Tested (every hook and kind; whole-ledger snapshot unchanged, no events) | 007 |
| T-08b | Third party floods enrollment or replacement | Storage growth | Operator-only writes; wallets per participant capped at 16 | AT-20 | Tested | 006 |

### 3.3 Credentials and sources

| ID | Threat | Impact | Mitigation | AT | Status | Owner |
|---|---|---|---|---|---|---|
| T-11a | Unapproved issuer, wrong scope or wrong schema accepted | Ineligible receipt | Per-source checks (PD-C2, PD-C3) | AT-21 | Tested (Attest and TZID) | 004, 005 |
| T-11b | Expired credential accepted at the boundary | Receipt at the expiry instant | Policy rejects at `now >= expiration` (stricter than Attest's `now > exp`, L-04 of 2026-12-14); finite expiration mandatory (G-6) | AT-22 | Tested (stand-in and real WASM) | 004, 006 |
| T-11c | Revoked Attest attestation accepted (returned as `Ok`) | Ineligible receipt | `!revoked` checked on every read | AT-23 | Tested (real WASM) | 004, 006 |
| T-11d | UID rollback to a superseded, still-valid attestation | Undo of a renewal or downgrade | Strictly newer issuance required; same UID refused (G-5) | AT-24 | Tested (under the continuity assumption of T-11j) | 006 |
| T-11e | UID pointing at another subject's attestation | Borrowed credential | `subject == wallet` and UID equality | AT-25 | Tested | 006 |
| T-11f | Source unavailable: a recoverable contract error | False positive or denial | No positive result from that source; another approved source may pass (PD-C4). The enrollment helper rejects on any failure; it must not be reused as the verifier's decision (interface §12) | AT-26 | Tested: enrollment side (`CredentialUnavailable`) and verifier OR semantics in both directions, with each failure classified (interface §13) | 005 |
| T-11g | Source unavailable at transaction level (archived entry not restored, resource or footprint limits) | Whole transaction fails, even if the other source would pass | Documented; no fallback promised (PD-C4); TTL maintenance of Attest entries before evidence windows | AT-27 | Partially tested offline: budget exhaustion at either source aborts and never accepts. Archived entries and footprint: Pending live qualification | 005, 025 |
| T-11h | Attest Testnet reset | All attestations gone | SOW fallback: self-deploy the official contracts; re-issue; source migration procedure (interface §5) | — | Operational: before each evidence window, the runbook confirms that the Attest contract and its WASM hash are as pinned (025) | 016, 025 |
| T-11i | Deployed Attest WASM differs from the reviewed source | Unknown semantics | WASM hash pinned; interface and behaviour tested against the live bytes; provenance gap disclosed | AT-28 | Tested (4 real-WASM tests); source-to-WASM provenance not established | 004 |
| T-11j | Admin replaces the Attest source (or it is reset), and the new source interprets stored UIDs or timestamps differently | A stored UID reads a different attestation; the rollback guard compares timestamps from different sources | Every read applies every validity check; source replacement is evented and monitored; migration procedure (interface §5); a semantic change means a new instance (PD-Q5). No historical UID registry in this grant. | AT-24, AT-28 | Operational (assumption §4.6; runbook 025) | 003, 025 |
| T-11k | Revoking one credential leaves another approved credential valid | A participant stays eligible after one revocation | Intended OR semantics (PD-C4): eligibility ends only when **no** approved source gives a positive result; suspension, not revocation, is the per-participant stop (PD-C5) | AT-26 | Tested: one revoked credential leaves another valid one effective, and eligibility ends when none is valid | 005 |
| T-11l | An unrecoverable failure at the first source (TZID: archived instance or code, resource limits) blocks a valid Attest credential | A participant with a valid Attest credential is refused while the TZID source is unusable (fail closed, never a false positive) | Order D-2 (TZID first) makes the converse impossible: a valid TZID credential is never blocked by Attest. The runbook extends the TZID source's TTL before evidence windows | AT-27 | Residual, accepted. Tested offline (`unrecoverable_host_failure_fails_closed_and_is_never_eligibility`); runbook Planned (025) | 005, 025 |

### 3.4 Suspension semantics (Q0)

| ID | Threat | [B] preferred conditional | [A] alternative | AT | Status | Owner |
|---|---|---|---|---|---|---|
| T-12a | Cross-token suspension leakage | Storage isolation by instance (Tested) plus correct token wiring (Planned, 019) | Same | AT-29 | Tested offline (two wired tokens, shared sources); live wiring: Planned (019) | 007, 019 |
| T-12b | Suspended participant keeps receiving | Hooks reject on `Created` and `Transferred` for the recipient | `verify_identity` rejects | AT-30 | Tested | 007 |
| T-12c | Suspended participant can still send | Intended (SOW p.4 "receipts only") | **Cannot send**: suspension acts as a freeze (contradicts p.4) | AT-31 | Tested | 007 |
| T-12d | Integrator relies on a direct `verify_identity` call | Direct verifier succeeds while the recipient is suspended (D-3): documented; integrators must use the token path or the suspension query | Detects it | AT-30, AT-31 | Tested (`is_suspended` query); integrator documentation 010 | 007, 010 |
| T-12e | Error precedence misleads the evidence | Credential error may precede suspension (D-2); A2 uses wallets with valid credentials | Literal order | AT-32 | Tested | 007, 009 |
| T-12f | Late link evades suspension | Suspension is keyed by participant, so a new wallet inherits it. `link_wallet` keeps the participant's status (interface I-3). | Same | AT-33 | Tested | 007 |
| T-12g | Hook registration missing or substituted (D-4) | Path unprotected: wiring check and negative controls | n/a | AT-14 | Tested offline; deployment script Planned | 019 |

### 3.5 State, TTL and archival

| ID | Threat | Mitigation | AT | Status | Owner |
|---|---|---|---|---|---|
| T-13a | Missing participant state read as "active", or re-created as active | **Enrollment-marker state machine** (interface §3): the marker and the record are independent entries. If exactly one is present, every path fails with `StateMissing` and nothing is re-created. Only the explicit first enrollment creates a participant. A link to a participant that is not enrolled is `StateMissing` (G-7). **Residual:** if **both** entries were lost, an explicit authorized first enrollment re-creates the participant as `Active` (wallet count reset, surviving links resolve again); visible only through `participant_enrolled`. Accepted for this Testnet grant; no unconditional guarantee is claimed. | AT-34 | Tested (including the residual) | 006 |
| T-13b | Archived entry read as absent or default | Persistent storage only; the host restores with original values, or the call fails | AT-35 | Tested offline (the test host restores; the full state is preserved and still enforced). Pending live qualification (013, 025) | 006 |
| T-13c | Independent TTLs lapse at different times: links, UID slots, marker, record, operator membership | Each write extends the instance and exactly the entries it reads or writes, including the acting operator's membership and the marker, but only when its remaining TTL is at or below the 7-day threshold (interface §9). Other wallets' entries and idle operators' entries rely on the runbook extension. | AT-36 | Partially tested: write-time maintenance, renewal just below the threshold and no reset above it are tested. Runbook extension: Planned (025). Thresholds: Pending live qualification | 006, 025 |
| T-13d | Undecodable or corrupt state | Decoding fails closed (the call errors, nothing is written). **No specific policy code is guaranteed** (L-01); a marker that decodes but is not `true` is exactly `StateMissing`. | AT-37 | Tested | 006 |
| T-13e | Attest instance-storage pressure blocks schema registration | Register the schema early (TASK-024) | — | Operational: TASK-024 evidence records the schema registration before the evidence window | 024 |

### 3.6 Privacy

| ID | Threat | Mitigation | Residual | Status | Owner |
|---|---|---|---|---|---|
| T-14a | Personal data on-chain | Opaque, random, per-instance references; no personal data stored or emitted (PD-P1). Storage keys and event payloads contain only references, addresses and UIDs. | — | Tested (exact event payloads, `event_topics_and_payloads_match_the_interface`); storage layout reviewed (Codex B, 2026-12-15) | 006 |
| T-14b | Predictable, hashed or reused references | References are 32 bytes from a cryptographically secure generator, generated off-chain separately for each instance, never derived from identifiers. The contract refuses only all-zero; it cannot verify entropy or uniqueness. | Operator discipline | Operational: the runbook (025) prescribes the generator; enrollment events are reviewed for repeated references | Operator, 025 |
| T-14c | Correlation | No per-check events; lifecycle events only | Wallets of one participant are correlatable within an instance; credentials are public at their sources (SOW p.4); lifecycle events reveal the reference | Tested (`lifecycle_events_only_and_no_events_on_reads`; `verify_identity` emits nothing: `verification_is_read_only`) | 005, 006 |
| T-14d | Leak of the operator's off-chain person → reference mapping | Kept off-chain by the operator; never in the repository or the evidence | Re-identification of every participant of that instance | Operational: the runbook (025) defines where the mapping is stored and who can access it; evidence review (013) confirms that it contains no mapping | Operator, 025, 013 |

### 3.7 Tooling and evidence (TASK-001 review of 2026-12-14)

The status column reflects the TASK-001 re-review, the closure review and the independent verification of CR-01 to CR-03, all on 2026-12-15 (§3.8).
- **TASK-001 is accepted and committed:** `a8e0b2daedcad62026f5826721e9bdfd084ad95e`.
- **SEC-0 is approved for the C and P stacks at that exact commit.** Any other revision needs a new approval.
- **Deployment authorization has not been granted.**
- The TASK-024 operational qualification and the TASK-013 live qualification remain **outstanding**; offline resolution does not satisfy them.

| ID | Threat | Mitigation (remediation) | Residual | Status | Owner |
|---|---|---|---|---|---|
| T-15a | Substituted claim signer receives the seed (H-01) | No signer-path config; built from tracked source with pinned toolchain and `--locked`; build and version checks share the trusted directory, explicitly selected toolchain and restricted environment (RR-01); hash re-verified before use; empty environment; expected public key | Same-user tampering between check and use (R-3); the toolchain itself is trusted | RR-01 resolved (closure review) | 001 |
| T-15b | Deployment metadata alters execution (H-02) | Exact per-stack allowlists; StrKey checksums; readonly mode; records bound by receipts and checksums | — | Remediated in TASK-001; not separately re-opened | 001 |
| T-15c | Unreviewed revision deployed (H-03) | Clean tree; tracked operational files; Git errors fail closed; the execution gate is an operator acknowledgment, not an approval; independent approval recorded in TASK-027 | Gate cannot verify approval (R-2) | Operational (027): SEC-0 approved for the C and P stacks at `a8e0b2d` only; deployment not authorized | 001, 027 |
| T-15d | Public mint through the probe (H-04) | Guarded probe: fixed token and controller; controller authorization; role only during the evidence window; probe lifecycle persisted and cleanup armed **before** submission; signal-safe cleanup; unresolved state and recovery procedure (RR-03) | Operator can mint during the window (already a manager power) | RR-03 resolved: CR-01 independently resolved (interrupted cleanup no longer overwrites the recorded grant hash; an empty or malformed role read is inconclusive, not absence). Live qualification: **outstanding** (013) | 001, 013 |
| T-15e | False negative or false positive evidence (H-05) | Structured submission; authoritative transaction outcome by `getTransaction`; `INDETERMINATE` otherwise (RR-02); expected outcome per row; run fails on mismatch or missing rows; structured authorization attribution from decoded diagnostic events (RR-04) | RPC JSON shapes unverified live (fails closed, R-5) | RR-02 resolved: CR-02 independently verified as resolved (a malformed refusal is no longer classified as definitive). RR-04 resolved: CR-03 independently verified as resolved (only the exact authorization diagnostic satisfies the impersonation control). Live qualification of the RPC and diagnostic shapes: **outstanding** (013) | 001, 013, 025 |
| T-15f | RPC misdirection (M-01) | Allowlisted endpoint; strict URL; hardened curl; full JSON-RPC validation; ledger recorded | RPC trust (R-1); recheck by transaction hash | Remediated in TASK-001 | 001 |
| T-15g | Secret leakage (M-02, L-01) | Alias grammar; secret-, seed- and phrase-shaped refusals; minimal child environments; redaction; zeroized buffers | Copies outside our control (R-6) | Remediated in TASK-001 | 001 |
| T-15h | Evidence path tampering (M-03) | Physical `runs/` root; no symlinks; checksummed records; receipts in the deployment record, linked through the evidence manifest (RR-06) | Integrity, not authenticity (R-7); independent on-chain re-verification is TASK-013 | RR-06 resolved for TASK-001; on-chain verification Planned (013) | 001, 013 |
| T-15i | Historical ID reuse (M-04) | Digest-pinned denylist; StrKey validation | — | Remediated in TASK-001 | 001 |
| T-15j | Attest BLS signing key misuse (`tools/attest-signer`) | Official SDK pure functions (validated); secret on stdin only; dedicated disposable attester; no submission inside the tool | Key is immutable per attester address | Planned (implementation in progress, TASK-025) | 025, 024 |
| T-15k | Vulnerable dependencies | Offline RustSec scan before deployment; reachability notes; patch bumps need approval; scoped `serde_json` 1.0.154 → 1.0.157 in the claim signer only | Snapshot-based; npm side pending | Dependency patch accepted (closure review); release disposition in 027 | 001, 025, 027 |
| T-15l | Test-harness timing (C5 window) misread as a policy failure | Shared virtual fixture clock (RR-05) | Test-only | RR-05 resolved (closure review) | 001 |

### 3.8 TASK-001 re-review (2026-12-15): remediation status

Sources: the Codex A closure review of 2026-12-15, the independent verification of the CR-01 to CR-03 corrections (2026-12-15) and the founder's acceptance of TASK-001. This document does not resolve any item itself; it records the status of each.

- CR-01, CR-02 and CR-03: independently resolved (Codex A: TASK-001 PASS).
- **TASK-001: accepted and committed** at `a8e0b2daedcad62026f5826721e9bdfd084ad95e`.
- **SEC-0: approved for the C and P stacks at that exact commit.** Deployment authorization has **not** been granted.
- **Outstanding:** the TASK-024 operational qualification and the TASK-013 live qualification.
- The live qualification requirements (TASK-013, TASK-025) remain outstanding and are not satisfied by the offline verification.

| Item | Remediation | Threat | Status |
|---|---|---|---|
| RR-01 | Signer toolchain integrity | T-15a | Resolved |
| RR-02 | Structured submission; authoritative outcome; `INDETERMINATE` | T-15e | Resolved (with CR-02); live qualification 013 |
| RR-03 | Probe lifecycle armed before submission; cleanup; unresolved-state recovery | T-15d | Resolved (with CR-01); live qualification 013 |
| RR-04 | Structured authorization attribution from diagnostic events | T-15e | Resolved (with CR-03); live qualification 013 |
| RR-05 | Virtual fixture clock | T-15l | Resolved |
| RR-06 | Receipts and evidence-manifest binding | T-15h | Resolved for TASK-001; on-chain verification 013 |
| CR-01 | Preserve the grant transaction hash through interrupted cleanup; treat empty or malformed role reads as inconclusive | T-15d | Resolved (independently verified) |
| CR-02 | Require a matching transaction hash and structurally valid refusal evidence; otherwise `INDETERMINATE` | T-15e | Resolved (independently verified) |
| CR-03 | Require the exact `Auth/InvalidAction` diagnostic for the expected contract and address; reject other authorization subtypes | T-15e | Resolved (independently verified) |

## 4. Assumptions

1. The operator confirms holders off-chain and issues one participant reference per person per instance. References come from a cryptographically secure generator and are never reused.
2. The SOW-trusted issuer roles (admin, token manager, compliance manager) are not adversarial, but their actions must be **visible**.
3. TZID and Attest semantics are as pinned. Upgrades or resets are detected before evidence windows.
4. Testnet only: all identities are dedicated and disposable; no Mainnet assets.
5. Suspension (option B) is accepted internally under FD-Q0 (2026-12-22); written SDF confirmation is pending. FD-DEPLOY (founder, 2026-12-22) allows its deployment **on Stellar Testnet only** (never Mainnet), and only for the commit named by SEC-1 (TASK-028), after the wiring checks (policy spec §8) pass, and under an individual operational authorization for each deployment and transaction. FD-DEPLOY does not authorize any deployment by itself. If SDF requires a different architecture, the Testnet deployment and its evidence are redone.
6. **Credential continuity** (L-03):
   - The configured Attest source keeps its contract and semantics.
   - An attestation's issuance `timestamp` is immutable.
   - The admin configures sources correctly.
   - The rollback guard (strictly newer issuance) relies on these.
   - A source change follows the migration procedure (interface §5) or uses a new instance.

## 5. Open items for review

1. OQ-F1 (forced transfers into a suspended participant): **decided** by the founder on 2026-12-22: refuse, as implemented in v0.4. Forced transfers out remain the token manager's power.
2. Whether the operator should co-sign UID replacements with the wallet. Currently operator-only, because the subject is bound by the attestation.
3. The monitoring scope during the evidence window: configuration events (interface §8), token and compliance rewiring (policy spec §8), and enrollment events (T-02b, T-14b).

## 6. Review history

- **v0.1** (2026-12-15): first complete draft. Independent review (Codex B): **PASS WITH CONDITIONS**.
  - M-04: traceability and remediation status.
  - L-03: credential continuity.
  - L-04: configuration monitoring.
  - L-05: terminology and residual risks.
- **v0.2** (2026-12-15):
  - status labels on every threat;
  - corrected AT-16 and AT-36 claims;
  - the enrollment-marker state machine and the simultaneous-loss residual;
  - RR-01 to RR-06 and outstanding CR-01 to CR-03;
  - privacy owners and verification;
  - threats T-11j, T-11k and T-14d;
  - complete AT traceability (§7).
  - The AT-01 to AT-37 identifiers are unchanged.
  - Codex B closure review: corrections accepted, with two non-blocking documentation corrections. **Accepted** by the founder (2026-12-15).
- **v0.2.1** (2026-12-15):
  - C-01: TASK-001 status. CR-02 and CR-03 independently resolved; CR-01 awaits targeted independent verification; TASK-001 not formally accepted; live qualification preserved.
  - C-02: TTL renewal occurs when the remaining TTL is at or below the threshold (the host compares `current_ttl <= threshold`).
- **v0.3** (2026-12-15, TASK-005): credential-source threats updated with the verifier evidence; new residual T-11l (order asymmetry). Independent Codex B review: approved; **accepted** with TASK-005 (Q0-independent). T-11l accepted within the grant scope.
- **v0.3.1** (2026-12-15): TASK-001 status synchronized (§3.7, §3.8, T-15c, T-15d): CR-01 to CR-03 independently resolved; TASK-001 accepted and committed at `a8e0b2daedcad62026f5826721e9bdfd084ad95e`; SEC-0 approved for the C and P stacks at that commit; TASK-024 and TASK-013 qualifications outstanding; deployment not authorized. No threat, control or test changes.
- **v0.4** (2026-12-22, TASK-007): suspension threats and AT rows after the option-B implementation. Independent review: PASS. **Accepted** internally by the founder with `392b0ca`.
- **v0.4.1** (2026-12-22): documentation only. Status labels, OQ-F1 decided, assumption 5 restated for FD-DEPLOY. §3.7 and §3.8 stay the TASK-001 record of 2026-12-15. No threat, control or test changes.

## 7. Abuse-test traceability (AT-01 to AT-37)

Test names refer to `tzid-instawards-policy/src/test.rs`, to `src/test_attest_v2.rs` where marked "(real WASM)", or to `src/test_verifier.rs` (TASK-005, v0.3). Offline suite: 34/34 accepted (2026-12-15); with TASK-005, 57 passed plus 1 built-WASM test run separately.

| AT | Threat | Status | Evidence or verification procedure | Owner |
|---|---|---|---|---|
| AT-01 | T-01a, T-11j | Partially tested | `attest_source_configuration_is_admin_only_and_validated`, `tzid_source_configuration_is_admin_only_validated_and_evented`; monitoring procedure (interface §8): Planned | 017, 019 |
| AT-02 | T-01b | Tested | `operator_management_is_admin_only`, `operator_removal_is_admin_only_and_removed_operators_lose_every_privilege`, `event_topics_and_payloads_match_the_interface` | 006, 017 |
| AT-03 | T-01c | Tested | `non_operators_cannot_enroll_including_the_admin_without_the_role`, `additional_wallet_link_requires_operator_and_wallet_authorization`, `operator_removal_is_admin_only_and_removed_operators_lose_every_privilege` | 006 |
| AT-04 | T-02a | Tested (co-signature); association Operational | `enrollment_requires_operator_and_wallet_authorization_in_the_same_transaction`, `additional_wallet_link_requires_operator_and_wallet_authorization`, `bindings_are_permanent_no_relink_to_any_participant` | 006 |
| AT-05 | T-02c | Tested | `replacement_changes_only_the_uid_slot_and_emits_an_event`, `replacement_refuses_rollback_same_uid_and_equal_timestamp`, `replacement_cannot_point_a_wallet_at_another_subjects_credential`, `replacement_requires_operator_authorization_and_a_linked_wallet` | 006 |
| AT-06 | T-02d | Tested | `a2_*` (scope, event), `a3_*`, `suspension_entrypoints_are_operator_only` | 007 |
| AT-07 | T-02e | Tested | `a4_reactivation_requires_the_operator_and_a_valid_credential_and_emits_an_event` | 007 |
| AT-08 | T-03a | Tested | `unapproved_issuers_and_attesters_are_not_accepted`, `missing_enrollment_is_rejected_even_with_valid_credentials` | 005 |
| AT-09 | T-03b | Tested | `reissued_credential_does_not_lift_a_suspension`, `uid_replacement_never_lifts_a_suspension` | 007 |
| AT-10 | T-04a | Partially tested | `every_attest_acceptance_rule_is_enforced` (unapproved attester), `unapproved_attester_and_wrong_value_are_rejected_against_the_real_source` (real WASM); attester removal: runbook 024/025 | 004, 024 |
| AT-11 | T-04b | Tested | `every_attest_acceptance_rule_is_enforced`, `unapproved_attester_and_wrong_value_are_rejected_against_the_real_source` (real WASM) | 004, 006 |
| AT-12 | T-05a | Planned; verifier binding Tested offline | Wiring check (policy spec §8): Planned (019). Offline: the unmodified token's verifier is the instance and the instance's token is the token (`pinned_reference_token_uses_the_native_policy_as_its_verifier`, and the built-WASM variant) | 019 |
| AT-13 | T-05b | Tested (OQ-F1: refused) | `forced_transfer_into_a_suspended_participant` | 007 |
| AT-14 | T-06, T-12g | Tested offline; deployment script and Testnet Planned | `missing_compliance_hook_registration_is_detected` | 019, 009 |
| AT-15 | T-07a | Tested | `enrollment_requires_operator_and_wallet_authorization_in_the_same_transaction`, `first_enrollment_requires_both_authorizations`, `additional_wallet_link_requires_operator_and_wallet_authorization` | 006 |
| AT-16 | T-07b | Tested offline; Pending live qualification | `authorization_bound_to_instance_a_is_rejected_by_instance_b` (host matching, mocked signatures); signed-entry replay on Testnet: 013 | 006, 013 |
| AT-17 | T-07c | Tested | `bindings_are_permanent_no_relink_to_any_participant` | 006 |
| AT-18 | T-07d | Tested | `non_operators_cannot_enroll_including_the_admin_without_the_role`, `additional_wallet_link_requires_operator_and_wallet_authorization` | 006 |
| AT-19 | T-08a | Tested | `direct_hook_calls_with_forged_arguments_change_nothing` | 007 |
| AT-20 | T-08b | Tested | `several_wallets_per_participant_up_to_the_bound` | 006 |
| AT-21 | T-11a | Tested | `every_attest_acceptance_rule_is_enforced`, `unapproved_issuers_and_attesters_are_not_accepted`, `wrong_scope_schema_or_value_is_not_accepted`, `credentials_of_another_subject_are_not_accepted` | 004, 005 |
| AT-22 | T-11b | Tested | `every_attest_acceptance_rule_is_enforced`, `expiration_boundary_is_stricter_than_the_source` (real WASM) | 004, 006 |
| AT-23 | T-11c | Tested | `every_attest_acceptance_rule_is_enforced`, `revoked_attestation_returned_as_ok_by_the_source_is_rejected` (real WASM) | 004, 006 |
| AT-24 | T-11d, T-11j | Tested (same source); source change Operational | `replacement_refuses_rollback_same_uid_and_equal_timestamp`; migration procedure (interface §5) | 006, 025 |
| AT-25 | T-11e | Tested | `replacement_cannot_point_a_wallet_at_another_subjects_credential`, `every_attest_acceptance_rule_is_enforced` | 006 |
| AT-26 | T-11f, T-11k | Tested | `every_attest_acceptance_rule_is_enforced`; `valid_tzid_with_recoverable_attest_failure_is_eligible`, `valid_attest_with_recoverable_tzid_failure_is_eligible`, `tzid_revoked_or_expired_gives_no_positive_result`, `credential_changes_are_reflected_on_the_next_check`, `real::real_sources_or_semantics_with_expiry_and_revocation` (real WASM) | 005 |
| AT-27 | T-11g, T-11l | Partially tested offline; Pending live qualification | `unrecoverable_host_failure_fails_closed_and_is_never_eligibility` (budget exhaustion); archived entries and footprint on Testnet: 013, 025 | 005, 025 |
| AT-28 | T-11i, T-11j | Tested | 4 real-WASM tests in `test_attest_v2.rs`; provenance gap disclosed | 004 |
| AT-29 | T-12a | Tested offline; live wiring Planned (019) | `a3_suspension_in_token_a_does_not_affect_token_b`; instance isolation: `instances_are_isolated_per_token`, `authorization_bound_to_instance_a_is_rejected_by_instance_b`, `token_instances_are_isolated_with_shared_sources` (eligibility) | 007, 019 |
| AT-30 | T-12b, T-12d | Tested | `a2_*`, `credential_error_precedes_suspension_error` (D-3) | 007 |
| AT-31 | T-12c, T-12d | Tested | `suspended_participant_can_still_send` | 007 |
| AT-32 | T-12e | Tested | `credential_error_precedes_suspension_error` | 007, 009 |
| AT-33 | T-12f | Tested | `a2_*` (late link) | 007 |
| AT-34 | T-13a | Tested | `first_enrollment_is_explicit_and_distinct_from_linking`, `unexpectedly_missing_record_is_never_recreated_as_active`, `record_without_enrollment_marker_is_inconsistent`, `resolution_fails_closed`, `documented_residual_if_both_record_and_marker_are_lost` | 006 |
| AT-35 | T-13b | Tested offline; Pending live qualification | `archived_state_never_reads_as_absent_or_default` | 006, 013, 025 |
| AT-36 | T-13c | Partially tested; runbook Planned; thresholds Pending live qualification | `writes_extend_ttl_of_link_participant_and_uid_entries`, `ttl_is_renewed_below_the_threshold_on_exactly_the_entries_each_write_touches` | 006, 025 |
| AT-37 | T-13d | Tested | `undecodable_participant_state_fails_closed` | 006 |

**Threats verified by review or runbook rather than by an abuse test:** T-02b, T-03c, T-11h, T-11j, T-13e, T-14a (storage layout), T-14b, T-14d, T-15b, T-15c, T-15f, T-15g and T-15i. The status column of each row names the procedure.
