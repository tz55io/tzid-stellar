# TASK-013: fresh Testnet reruns of C1–C9 and P1–P3

| | |
|---|---|
| Network | Stellar Testnet, `Test SDF Network ; September 2015`, protocol 30 |
| Repository revision executed | `a8e0b2daedcad62026f5826721e9bdfd084ad95e` |
| Tooling | `scripts/fresh/` at that revision; Stellar CLI 28.1.0; claim signer built from `tools/claim-signer` with rustc 1.100.1 |
| Stack C (C1–C9) | executed 2026-12-16, 01:51–01:58 UTC |
| Stack P (P1–P3) | executed 2026-12-18, 02:21–02:26 UTC |
| Who executed | The project founder, as operator, with fresh, dedicated Testnet accounts |
| Verification | Independently reviewed and accepted for both stacks, including on-chain re-verification |
| Report status | Prepared 2026-12-18 for independent review. Not yet submitted. |

## 1. Objective and scope

This report shows that the public scripts in `scripts/fresh/` deploy a **new** copy of both lab stacks on Testnet and rerun the C1–C9 and P1–P3 cases. The runs used accounts that never took part in the lab, and none of the lab's contract IDs or keys.

- No new functionality was built for this task.
- The 29–30 November 2026 evidence in `evidence/` (outside this folder) is unchanged. This report does not relabel it.

The milestone evidence in the Statement of Work reads, verbatim:

> "A third party can deploy a fresh stack and rerun C1–C9 and P1–P3 using their own Testnet accounts"

**How these runs relate to that sentence:**
- **Who ran them.** Both runs are **operator executions by the founder with fresh, dedicated Testnet accounts**. They were then independently verified. They are **not** executions by a third party; no independent third-party rerun has taken place.
- **What they demonstrate.** They show that the public tooling reproduces both stacks from scratch with new accounts, and the independent verification shows that the resulting evidence is correct on-chain.
- **Who decides.** Whether this satisfies the milestone evidence is for SDF to decide. **SDF has not accepted this deliverable**, and this report does not declare Milestone 1 complete.

## 2. Execution summary

| | Stack C | Stack P | Total |
|---|---|---|---|
| Contract instances deployed | 5 | 9 | **14** |
| Outer transactions | 31 | 37 | **68** |
| …of which SUCCESS | 29 | 37 | **66** |
| …of which FAILED, as expected (C6 and C9 forgery controls) | 2 | 0 | **2** |
| Expected observations matched | 32/32 | 26/26 | **58/58** |
| Ledger rows | 24 | 20 | 44 |
| Simulation-only controls | 3 | 1 | 4 |
| Read-only observations | 5 | 5 | 10 |
| Probe manager role | granted, revoked, absent | granted, revoked, absent | |

The 68 outer transactions break down as follows:
- **Deployment phase (24):**
  - Stack C: 1 WASM upload, 5 contract creations and 1 setup call;
  - Stack P: 9 contract creations and 8 setup calls.
- **Case phase (44):**

| Class | Count | Meaning |
|---|---|---|
| Ledger-confirmed operation | 21 | The operation itself succeeded on the ledger: issue, revoke, freeze, transfer, claim storage, role grant and revoke. |
| Probe transaction, inner mint accepted | 11 | The probe transaction succeeded and recorded decision `0`. The mint happened. |
| **Probe transaction recording a refused inner mint** | **10** | The probe transaction **succeeded**. It records the token's refusal code (`302` or `304`) as its return value. The refused mint was reverted inside the transaction, and the final balances confirm it. |
| Ledger-rejected transaction | 2 | The outer transaction **failed** on the ledger, as expected: the C6 and C9 forgery attempts. |

**Decision codes:**
- `0`: accepted.
- `302`: `AddressFrozen`.
- `304`: `IdentityVerificationFailed`.
- `354`: `NotAllowed`, returned by the claim issuer for a revoked claim.
- `#2000`: the caller lacks the required role.

**Why the probe is needed.** A refused mint reverts its transaction, so the refusal would leave nothing on the ledger. Every mint decision therefore goes through the guarded probe (`rwa-probe-guarded`), which calls `mint` with `try_invoke_contract` and returns the token's decision.

## 3. Accounts and contracts

All accounts are dedicated, disposable Testnet identities created for these runs. Only public addresses appear here.

| Role | Address |
|---|---|
| Token and registry admin | `GDHSZKUO5AWEJ2OCK4QSNXFXQ6XHCIS6XC32AI5KQQH6ZO7RYM6R4LM5` |
| Operator, also the probe controller | `GDVKJU62W4NC7QP32RZQPPXGTFSLRYGUXZBV7FII7OAE43JD4BWPLA7S` |
| Trusted issuer (C), claim-issuer owner (P) | `GCTO6O6ERLKKR6VFOPO3OQWR6IDB7IQQBM4HZMMJXGSB7EQTTR7MNGZE` |
| Untrusted issuer (C3) | `GAQFRIWQEU4GWZTQUWQ2CQVSOI73JYLKIGN5CNVU3UA3LK34F5WBVI3W` |
| Holder A / wallet A | `GCT3BRCTXFQZDTXVAG6E2F63NCL2TVFBQULTCYRFRQL6OGVSRD7CYKTQ` |
| Wallet B, same participant as A (P only) | `GB25FJLOQ4DMVBBDJGEGNADTH6SYIOWDKDZC7FPL5FKV7RI2GM5ZQ7VX` |
| Other holder, also the C6/C9 forger | `GDSXVOYLR7MEUODA7MBOF4O2WECREMFCY2QR5ZC6PM5Y2G5Z7FXGG3YS` |
| Claim-signing key (P; signs claims, sends no transactions) | `GC2HDOKKY5V7JVXHBSOE7P24ZZIH4DVIBGQIOZMQGGVVKQAAFLUUUHFA` (raw `b471b94ac76bf4d6e70c9c4fbf5cce507e0ea809a087659031ab5540002ae94a`) |

**Contract instances.** Each WASM SHA-256 below equals the approved hash in `scripts/fresh/wasm.sha256`, and equals the code fetched on-chain. Upload and deploy transactions are in `contracts.tsv`.

| Stack | Key | Contract ID | WASM SHA-256 |
|---|---|---|---|
| C | TZID reference | `CCBZHDI7YF6M4NFXVXAGW62ULLHPEOYFGDBWIWXNIG5UMVBR7QUQ55R3` | `4d1099dece2cc25af019f58700527af722e2f456d7dcb76dffafc2ea6779348c` |
| C | Compliance | `CBKNBRCKP772KXYCK5SIYCK2KE74TBF43JBFOI5T42OO3LKMV5OX7F5U` | `09b39402f7d852133537bb617096b7601815a53dc282ad7d9c787043d7f4fcd4` |
| C | TZID adapter (`IdentityVerifier`) | `CBRPDHUPJ6LTK5THSNXCTGK7B6FGPHOQATBIMOCMWRDV7EOF4J4XQS55` | `1c466c114c934ea26435ff2976a08907fce1029508d39c9177c3452ebd015f92` |
| C | OpenZeppelin RWA token | `CB4JP5GCH46OMPB5FMEYBCQE2ZCP5JUVCFNNOXLCHWQ4MP3ZITUAFNEA` | `37ee14ecf5fdc95d40f595a3893daed66f0ff96dac3e04b8786dbe9aab271652` |
| C | Guarded probe | `CA432X5ECA4MF6SWXYZN5KCUCNE7WPJZPLBBE6N3ULGZC7ML77MAZZMP` | `963c76422010074683a0e2eb4a93a7d738367e5a2ed73f6132380ec0d8e1858f` |
| P | Claim topics and issuers | `CCTDBXUQL5YUWJUWPCL65IIQ4N7VN54KDMMP4YMKWHRDS5BWWC3FRF4B` | `96c8b23ed3b449bb8422eeadf450da0fc7dbc3d1d5f512a9a740d542cec1c56a` |
| P | Claim issuer (revocable) | `CBFWXUFRRMGCLLAFSURVWS5BWI3YATUXKYX3IKDHTTQMRZHI5RVDZWPC` | `32f416fe1c6b953ffbe76d37b8213871c9977c74bcb2adaa9b526413a17f3472` |
| P | Identity A (wallets A and B) | `CBHEES6M6Q5QYI23LNUTCY65FSXCOEE464NUNPFN36K4QQCWBH4XGHXN` | `416d66fb1801cdda26187fcfff841c082b745aff0bd8d02558e04588378f17ef` |
| P | Identity of the other holder | `CAHBM7IHCKEHYHGEIJRVV6SGI7IBQMAUYZCBD4MP4KAHBRZ6PPO56335` | `416d66fb1801cdda26187fcfff841c082b745aff0bd8d02558e04588378f17ef` |
| P | Identity registry | `CDEHHPKSBLKEQFNS5D2RBPD2OOGPA3HQNYVOSNFID7QDE7REDVYEHTGU` | `bc773426a7850dca73ca66f86c4454b40ca0faa58480466c1691ae09d8165f86` |
| P | Identity verifier | `CCF55U6KZMZ7VUMVUZNFU5GQBDYDR3RDEV2X67WY35JP6D2JTA3W7TKB` | `ddd0308f0f376ea407a45b0a7384a52d2f7cae82530199c3d65f7adca90d1518` |
| P | Compliance | `CDQZA5EPCUDAMFWLRNTYFPMPL2ZFZ7CNXXTJ5LTPZ6NTS5FZNC2ZKVAP` | `09b39402f7d852133537bb617096b7601815a53dc282ad7d9c787043d7f4fcd4` |
| P | OpenZeppelin RWA token | `CCP7WGLDOOITIZLB7MGXSTNTVXAB3WDBWP65ONT43NOFCFPNCKJSOTWK` | `37ee14ecf5fdc95d40f595a3893daed66f0ff96dac3e04b8786dbe9aab271652` |
| P | Guarded probe | `CBSS7CSENIK5VAXID76K4Y7QAXMUTKLQEFYZVAVKYIPDRHS2YZY2WYU6` | `963c76422010074683a0e2eb4a93a7d738367e5a2ed73f6132380ec0d8e1858f` |

**Previously installed code.**
- 13 of the 14 instances use code that was **already installed on Testnet** before these runs, so the CLI sent no upload transaction for them.
- The only upload is Stack C's guarded probe, transaction `cfecb5c1a17a4ff104563d82bd85ebf09ccee1427c51188ed8acf50404136f9e`. Stack P's probe reused that code.
- For the 13 already-installed instances, the deployed code is established by the creation transaction's executable hash and by fetching the code on-chain, not by an upload in these runs.

**Setup operations:**
- **Stack C:** one setup call: bind token to compliance, `fb3ca3a5fdc53c8a98b0d1d1ff1e1c995e5af424cd848796c64ca759174a1491`.
- **Stack P:** eight setup calls, each decoded and checked against `scripts/fresh/deploy_p.sh` lines 52–59 for function, contract, source and arguments, in order:
  1. claim topic 1;
  2. trusted issuer for topic 1;
  3. allow the claim-signing key;
  4. wallet A → identity A;
  5. wallet B → **the same** identity A;
  6. other holder → its own identity;
  7. bind token to registry;
  8. bind token to compliance.

  Their hashes are in `transactions.tsv`.

## 4. Stack C results (C1–C9)

**Modes:**
- **ledger**: a transaction confirmed by `getTransaction`;
- **probe**: a ledger transaction whose return value is the token's mint decision;
- **simulation**: a simulation only, never submitted;
- **read**: a read-only simulation.

| Case | Step | Mode | Expected | Observed | Transaction |
|---|---|---|---|---|---|
| setup | grant `manager` role to the probe | ledger | success | success | `b4360f366d96f4f50d2fe0423eeef0ab1fbb6c14bc2c7bc3288c231d32f7c0ca` |
| C1 | issue `rwa_l42` to holder A (+30 days) | ledger | success | success | `defb6030b5885eaa9972ac42c22b5fd28ead7ab0570a7fe68ba0a2aa6db71084` |
| C1 | mint 100 to holder A | probe | 0 | 0 | `e80ec4efcd6099a87d1d5c1fcd1b314f2738be8563ca2c3794bbd8643a78c4fe` |
| C2 | mint 50 to other holder, no credential | probe | 304 | 304 | `fe511d2d9881270b8c7382af5e2bb7f9a512a1e44710aa6ecd8b37594ab45ba6` |
| C3 | untrusted issuer issues `rwa_l42` | ledger | success | success | `2381a138a12b4a71cfdebe610656a7d92f57c161af463c6f853872e43d00aba0` |
| C3 | mint 50 with untrusted-issuer credential | probe | 304 | 304 | `c3ba0fd6773b7fd42cd393599abc0009e0d1158dd302b5bc58e5206b757bf335` |
| C4 | trusted issuer issues wrong scope `rwa_l99` | ledger | success | success | `28bec66af9d1f81363ad073c911b774a107733679035d90a7066da627127d442` |
| C4 | mint 50 with wrong scope | probe | 304 | 304 | `113453593fdd1a09ac1e03c6a18d92d6bff582c48c35f8473663add9693b08f2` |
| C5 | issue `rwa_l42` to other holder (expires in 240 s) | ledger | success | success | `dc785b986a5dbfab8f3f649e5e92de9c0a79ccb140b9f0078694f008c35b9e57` |
| C5 | mint 50 to other holder | probe | 0 | 0 | `37b246d03e4637129516055350c80d3abfa7793fff5c0c3d626160d6bce74990` |
| C5 | transfer 10, holder A → other holder | ledger | success | success | `0748247a685234bcfae70d9a7d800dfe10c14af88fcf6d49defe85133b272a92` |
| C6 | freeze other holder | ledger | success | success | `62e29cc8a381bcc07e1776cd3237221472fd472c00ebb7b039b2f0f713cbaa6b` |
| C6 | mint 1 to frozen holder | probe | 302 | 302 | `b0b968f1c3b136241b6aebdd67fc04a92452b6888217b6a5f851d6e5685367ea` |
| C6 | transfer 1 to frozen holder | simulation | `#302` | `#302` | — |
| C6 | holder unfreezes itself with its own role | simulation | `#2000` | `#2000` | — |
| C6 | holder unfreezes itself impersonating the operator | ledger (FAILED) | `Auth/InvalidAction` for the operator | `Auth/InvalidAction` for `GDVKJU62…LA7S` | `e1c7c8e20e0070566ec32acd6398144ebe1495dec7282b6c306d50ce2dbd1137` |
| C6 | unfreeze other holder | ledger | success | success | `3decd5be97c9180e5efc55225dc1c5931e357c69fa0dcaa22405b421869d27ac` |
| C6 | mint 1 to unfrozen holder | probe | 0 | 0 | `6dfc7b9c7b558292bc151470920a9fc66b165ccdb711eb5809abc73b1211074b` |
| C7 | mint 1 after expiry | probe | 304 | 304 | `88589757d1240ddeb17f1230bc7ff96f68f05d52c6f1fb97b727cd4c72254173` |
| C7 | transfer 1 after expiry | simulation | `#304` | `#304` | — |
| C8 | re-issue `rwa_l42` to other holder (+30 days) | ledger | success | success | `c0470c41c672744dc333822eb44b6541a2ac5954534d531724ee23b2cb733701` |
| C8 | mint 1 with re-issued credential | probe | 0 | 0 | `b6c14f754b9441f5448b0769247df3773adbbfc433222542e9e93581f7fe06c1` |
| C8 | trusted issuer revokes the credential | ledger | success | success | `24841bc93f53d7d647f6e131c0d821d0d5d3a70f02f24c0e03bbd5351862ea59` |
| C8 | mint 1 after revocation | probe | 304 | 304 | `4ffe4824e95677b4cb0321b9c4c59fccee7ae95b7a8607f5d1e9fa626e35aeaa` |
| C9 | holder adds the untrusted issuer to the adapter's list, impersonating the admin | ledger (FAILED) | `Auth/InvalidAction` for the admin | `Auth/InvalidAction` for `GDHSZKUO…4LM5` | `e348146b51e9c38d59e5b4b7c9b8030d284845f551f207fb489c8045e7ee04a1` |
| C9 | mint 1 after the attempt | probe | 304 | 304 | `975370b55a93e6f736064d0ded26d9edf59c70def8cdf00b62f28ac868e2ccd4` |
| teardown | revoke `manager` role from the probe | ledger | success | success | `95168aa0bd59dac9a48d8f2744e2c5b2d632f6086667ae6b95f8025f4cbe4503` |
| teardown | probe holds no role (`has_role`) | read | `null` | `null` | — |
| final | balances, frozen flag, supply | read | see §7 | as expected | — |

**Notes on C6, C7 and C9:**
- **Forgery controls (C6, C9).** Both forged transactions were signed only by the forger. Each failed on the target contract with `Auth/InvalidAction`, naming exactly the impersonated address. No other Auth subtype appeared.
- **Expiry (C7).** The C7 mint ran 18 seconds after the C5 credential's expiry, by ledger time. Mints before the expiry returned 0.

## 5. Stack P results (P1–P3): one participant, two wallets

In the OpenZeppelin reference model, the participant is the `Identity` contract. Wallets A and B are both bound to identity A; the other holder has its own identity. This binding was confirmed on-chain: `stored_identity(A)` and `stored_identity(B)` both return identity A.

| Case | Step | Mode | Expected | Observed | Transaction |
|---|---|---|---|---|---|
| setup | grant `manager` role to the probe | ledger | success | success | `8e531398b0ff0285a5fa26aa62ae417218429cf0d03838a7c57bfe8fa18ccfd2` |
| setup | wallet A stores the signed claim in identity A | ledger | success | claim ID `4b689fce…ed91` | `2ae9d2baa25e802694219a0e84c87ae915cfdea0bb3a249dafc275647d6b2d96` |
| setup | other holder stores the signed claim in its identity | ledger | success | claim ID `4b689fce…ed91` | `01cabf6e13f564542f91d893239f2d9b0042ed538744bf2c7a1e63ab343fda52` |
| P1 | mint 100 to wallet A | probe | 0 | 0 | `d2c859221c1259086a2b44ac125e0e491a001c601c7a45598adb3848f5aecb0c` |
| P1 | mint 100 to wallet B | probe | 0 | 0 | `26af12bd272f41d0888eb61611e162261ffb34b9d6d2f67cc10a284562be1589` |
| P1 | mint 100 to other holder | probe | 0 | 0 | `1d7bdcb8c88eedddd0bdf2f0bbde3d4837961df94e40e29904df9662409efda3` |
| P2 | freeze wallet A | ledger | success | success | `18689b449bc9162841f49c2982af1a6a2da6b1118b294507dc9b9b97fc9c6786` |
| P2 | mint 1 to frozen wallet A | probe | 302 | 302 | `0486ec75458fe6c83166fb0084c4a0a3947b7bf4b085b50f8fd269c8c3b8b8c5` |
| P2 | **mint 1 to wallet B, same participant** | probe | 0 | **0** | `b37a5d8fbb9870224da377915a836124e97bce12dedaed8633aaef72f4132a13` |
| P2 | **transfer 5, other holder → wallet B** | ledger | success | **success** | `0edc080ebc6e15be61f6157f327b06ae8a66368d7c626e3c538506bdf2043fba` |
| P2 | transfer 1, wallet B → other holder | ledger | success | success | `0ed0eee63ea764fbea76621a0f179fbdb4095fe66dc6ffe7f33770f62afcb3e0` |
| P2 | unfreeze wallet A | ledger | success | success | `07828e3202a4268f938ef13a82fe56404d37641ba3cd0168aa79bdd76822fc48` |
| P3 | issuer revokes identity A's claim | ledger | success | success | `07a20dbbd2e9da88689b2347edbaa9b0b568875e83da8918235e09955deb59c1` |
| P3 | **mint 1 to wallet A** | probe | 304 | **304** | `b3e1337c804ff298ec7ef1ea1191fa3354dafa3f1268e901446ac15dfa2ff1bf` |
| P3 | **mint 1 to wallet B** | probe | 304 | **304** | `189cbb6ee01a22b9fb2261f69fdbe93afe84078170106b8c56aef4920608cdd2` |
| P3 | mint 1 to other holder (other participant) | probe | 0 | 0 | `7594e60747144f940080ad3f689f19cdffcf98babdbb55a165c0211b2f2dcc3b` |
| P3 | transfer 1, wallet B → other holder, with the claim revoked | simulation | `#304` | `#304` | — |
| P3 | issuer restores identity A's claim | ledger | success | success | `40a7792081446fb8cf59bfd3b88ff889d4ef9aa8e7feacd25ddb45ee50de1039` |
| P3 | mint 1 to wallet A after restore | probe | 0 | 0 | `057689e38f4c44410d085fd564b326c00ba0f670c89b6db926132b0711936621` |
| P3 | mint 1 to wallet B after restore | probe | 0 | 0 | `2b2133c3d5e575f63df3a0ceb02c34e169bfacacf8b08d9623d1e29eecee854f` |
| teardown | revoke `manager` role from the probe | ledger | success | success | `7c2fb11c826de48c00dadd746c5e8923b413a49e645f6480ad5f66969d78c5e5` |
| teardown | probe holds no role (`has_role`) | read | `null` | `null` | — |
| final | balances and supply | read | see §7 | as expected | — |

**Identity and wallet-specific restrictions, as observed:**
- **The token freeze is per wallet (P2).** With wallet A frozen, wallet B of the same participant still received a mint and a transfer, and still sent. The `302` comes from the token itself.
- **The issuer's claim revocation is per identity (P3).** After the issuer revoked identity A's claim, **both** wallets A and B were refused. The decoded diagnostics show the cause chain: the claim issuer returns `354`, so the identity verifier refuses, so the token returns `304`. The other participant was unaffected. After the restore, both wallets were accepted again.
- **Mint events.** The token emitted `mint` events only for decision `0`.

**What this does and does not establish:**
- These runs reproduce the behavior of the unmodified OpenZeppelin reference.
- They do **not** establish the participant-level, token-scoped suspension planned for Milestone 2. That policy does not exist in the reference and is not exercised here.

## 6. Claim signature verification (Stack P)

The claim signer is built by `cases_p.sh` from `tools/claim-signer` at the executed revision. The binary's SHA-256 is `9761acda67a1fc61c594414b57a269385f388f3ba252570c1abae6c44e899b01`; it equals the pinned value and was re-checked before each use. The signing key is allowed on-chain by setup call 3.

Each `add_claim` envelope carries `signature = public key (32 bytes) || Ed25519 signature (64 bytes)` and `data = created_at (u64) || valid_until (u64)`, both big-endian. The signed message is:

```text
0x01 || sha256("Test SDF Network ; September 2015")
     || ScAddress(claim issuer) || ScAddress(identity)   (each 00000012 00000001 || 32-byte contract ID)
     || topic (u32 BE) = 1 || nonce (u32 BE) = 0 || data
```

**Results:**
- **Both signatures verify:** identity A's claim and the other identity's claim, each against the key above.
- **Validity window:** exactly 30 days for each claim:
  - identity A: 2026-12-18 02:24:17 → 2027-01-17 02:24:17 UTC;
  - other identity: 2026-12-18 02:24:27 → 2027-01-17 02:24:27 UTC.
- **Negative control:** identity A's signature does **not** verify over the other identity's message. The other identity was accepted on-chain only with its own signature.
- **Revoke and restore:** the issuer's revoke and restore (P3) use exactly identity A's claim `data`.

All inputs to this check are in `claim-signatures.tsv`: message components, public key, signature and message digest.

## 7. Final accounting and privilege removal

**Final state, read by simulation after each run:**

| Stack | Final state | Derivation |
|---|---|---|
| C | holder A **90**; other holder **62**, not frozen; total supply **152** | Accepted mints 100 (C1) + 50 (C5) + 1 (C6) + 1 (C8) = 152. A: 100 − 10. Other: 50 + 10 + 1 + 1. |
| P | wallet A **101**; wallet B **106**; other holder **97**; total supply **304** | Accepted mints 3 × 100 + 1 (P2 B) + 1 (P3 other) + 1 + 1 (after restore) = 304. A: 100 + 1. B: 100 + 1 + 5 − 1 + 1. Other: 100 − 5 + 1 + 1. |

Refused mints changed no balance.

**Privilege removal:**
- The guarded probe held the token's `manager` role only for the evidence window.
- In each stack the role was granted, then revoked, and `has_role(probe, manager)` read exactly `null`, both at teardown and in the independent re-check.

| Stack | Grant | Revoke |
|---|---|---|
| C | `b4360f36…c0ca` | `95168aa0…4503` |
| P | `8e531398…cfd2` | `7c2fb11c…c5e5` |

- The probe also requires its controller's authorization for every mint attempt.
- The token's own admin and operator roles remain, as in any deployment.

## 8. Independent on-chain reconciliation

**Integrity:**
- **Per stack:** the private records of each stack were checked against complete SHA-256 inventories taken before analysis: 93 files (Stack C) and 551 files (Stack P).
- **Both stacks, 2026-12-18:** **644/644** files verified unchanged before promotion.

**Transactions (68/68 independently reconciled):**
- every hash is recomputed from its envelope;
- every envelope signature verifies with Ed25519 against the expected source account;
- every outer status and return value is decoded from the ledger's own result and meta;
- **Endpoints:** checked against Horizon Testnet and against a Testnet RPC other than the one that produced the evidence (`soroban-testnet.stellar.org`).
- **Totals:** 66 SUCCESS and the 2 expected FAILED.

**Contracts and setup:**
- **Contracts:** 14/14 instances. For each:
  - the code fetched on-chain equals the approved WASM hash;
  - the contract ID is re-derived from the deployer and salt in the creation envelope.

  For Stack P, the constructor arguments were also decoded and matched against `deploy_p.sh`.
- **Setup:** 9/9 setup calls decoded and checked against the scripts, with ordinal *k* bound to the *k*-th call.

**Observations and state:**
- **Observations:** 58/58 expected observations matched, with ledger rows, probe decisions, simulation-only controls and reads kept separate (§4, §5).
- **Final state:** balances, supply, frozen flags, identity bindings and role absence re-read independently.

**Who reviewed:** an independent reviewer that neither prepared nor executed the runs, and held no keys (Codex A, a separate AI review agent).
- Stack C was accepted on 2026-12-16 and Stack P on 2026-12-18.
- Both acceptances found no material findings and confirmed the on-chain re-verification. The founder accepted both reviews.

## 9. Live qualification Q1–Q7

These items qualify, against the live network, behaviors that the offline test suite could only model. Each disposition below is bounded exactly as stated.

| Item | Disposition |
|---|---|
| **Q1** `getTransaction` field locations | **Qualified** (both stacks). Receipts carry `envelopeXdr`, `resultXdr` and `resultMetaXdr`. Diagnostic events are returned at the top level in `diagnosticEventsXdr`; `events` holds only `contractEventsXdr` and `transactionEventsXdr`. The byte encoding of `resultMetaXdr` differs between providers, in ledger-entry change order and a node-local timing metric, so it is compared semantically. |
| **Q2** Soroban auth-failure diagnostics | **Qualified** on Stack C (C6, C9): `Auth/InvalidAction` from the target contract, attributed to exactly the impersonated address. Not applicable to Stack P, which has no authorization-failure case. |
| **Q3** `sendTransaction` response | **Accepted path qualified:** 53/53 responses `PENDING`, with the locally computed hash and a numeric `latestLedger`. **The refusal branches (`ERROR` / `TRY_AGAIN_LATER` with `errorResultXdr`) and the ambiguous-response branches remain qualified offline only**; no refusal occurred live. |
| **Q4** `has_role` raw output | **Absence qualified:** exactly `null`, at teardown and in the independent re-checks. **The role-present form (a bare role index), which is parsed only on cleanup paths, remains qualified offline only**; no cleanup path occurred live. |
| **Q5** return-value decoding | **Qualified:** 44/44 decoded return values (`void`, `0`, `302`, `304`, claim-ID `bytes`) equal the recorded values |
| **Q6** independent on-chain re-verification | **Satisfied** for both stacks (§8) |
| **Q7** no secret material | **Qualified,** with the binary-scanning limitation in §11 |

## 10. Evidence in this folder and how to verify it

| File | What it is |
|---|---|
| `cases-c.tsv`, `cases-p.tsv` | The case tables recorded by `cases_c.sh` and `cases_p.sh`, unchanged: every row with mode, expected outcome, observed outcome, transaction hash and verdict |
| `transactions.tsv` | All 68 transactions: stack, phase, step, hash, ledger, close time, source, operation, outer status, decoded return, recorded outcome and evidence class. Derived offline from the transaction receipts. |
| `contracts.tsv` | The 14 instances, with WASM hash and upload and deploy transactions |
| `claim-signatures.tsv` | The inputs and results of §6 |
| `SHA256SUMS` | Checksums of the other files in this folder |

**What is kept privately:**
- the complete run records: RPC receipts, run manifests, logs and checksum lists;
- the deployment checksum-list digests, which are Stack C `2c8ad867…09db` and Stack P `b101df2d31877d5a2e227e4bad5109b34887f2f4080285b4e9ffe3f82f24af42`.

Every result in this folder can be checked against the public ledger without them.

```sh
cd evidence/task-013 && shasum -a 256 -c --strict SHA256SUMS
```

**Checking on-chain (no keys needed):**
- **Transactions:** any hash can be checked on Horizon Testnet (`https://horizon-testnet.stellar.org/transactions/<hash>`), with an RPC `getTransaction`, or on a Testnet explorer.
- **Contract code:**
  ```sh
  stellar contract fetch --network testnet --id <CONTRACT_ID> -o code.wasm && shasum -a 256 code.wasm
  ```
- **Decoding a transaction offline** (envelope, result and meta from `getTransaction`):
  ```sh
  stellar xdr decode --type TransactionEnvelope|TransactionResult|TransactionMeta \
    --input single-base64 --output json
  ```
- **Hash recomputation:** the transaction hash is `sha256(sha256(passphrase) || 00000002 || transaction)`.

**Reproducing the runs.** `scripts/fresh/README.md` documents the full procedure with your own Testnet accounts:
- requirements and the safety model;
- `preflight.sh`, `deploy_c.sh`, `cases_c.sh`, `deploy_p.sh` and `cases_p.sh`;
- the expected outcomes per row.

The scripts refuse the lab's historical contract IDs, and they run only at a clean, tracked revision acknowledged by a local execution gate.

## 11. Limitations and disclosures

1. **Execution classification.** Both runs were executed by the founder, as operator, with fresh dedicated accounts, then independently verified. No independent third party has rerun the stacks. SDF has not accepted this deliverable, and Milestone 1 is not declared complete.
2. **Raw records kept privately.** The following are kept outside this repository:
   - RPC receipts, run manifests and checksum lists;
   - run logs, which contain absolute local paths and key-store alias names;
   - dry-run rehearsals, execution-wrapper logs and configuration snapshots;
   - the claim-signer build tree.

   Every transaction listed here is on the public ledger.
3. **Claim-signer binaries and secret scanning.** The compiled claim signer and its `stellar-strkey` dependency contain that library's 238-character base32 table, which matches a naive Stellar-seed pattern. The binary build tree was therefore scanned with a text-only scan plus a checksum test: no checksum-valid secret seed exists in any byte of the 644 private files. The build tree is not promoted.
4. **Stack P outer shell exit code.**
   - The founder ran Stack P through an execution wrapper kept outside the repository. Its revision was independently reviewed before use (SHA-256 `e6e8b36d0558818edbb2ff3815cd9809834f9256b5245dbf61d18d3e4b77cee9`).
   - The wrapper's own report recorded `PASS`, deployment exit 0 and cases exit 0. The exit status printed by the founder's outer shell afterwards was **not recovered**, and is not asserted.
5. **Offline-only branches.**
   - Q3: the `sendTransaction` refusal and ambiguous-response branches.
   - Q4: the role-present `has_role` cleanup parsing.

   Neither occurred live.
6. **Previously installed WASMs.** 13 of 14 instances reused code already on Testnet, with no upload transaction in these runs (§3).
7. **Time limits.**
   - **Credential expiry:** the 30-day credentials expire around 2027-01-15 (Stack C: C1 and C8) and on 2027-01-17 at about 02:24 UTC (Stack P). After that, eligibility re-checks refuse by design; the recorded ledger results are unaffected.
   - **Testnet resets:** a future reset, with no 2027 dates announced at the time of writing, would erase both stacks. The tables in this folder, and the privately kept receipts, remain the durable record.
   - **TTL:** no TTL extension was performed for these contracts, so later reads may need archived entries restored.
8. **Milestone 2.** P2 and P3 show the reference's per-wallet freeze and per-identity revocation. They do not demonstrate the planned token-scoped, participant-level suspension.
9. **Build reproducibility.** Reproducible deployment of the approved bytes is shown. Byte-for-byte reproducible builds are not claimed beyond what `scripts/fresh/README.md` states.
