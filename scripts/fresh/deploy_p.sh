#!/usr/bin/env bash
# Fresh deployment of the full OpenZeppelin reference stack for P1-P3 (one participant,
# two wallets), from WASMs verified against scripts/fresh/wasm.sha256: claim topics and
# issuers, claim issuer (OZ example + owner-only set_claim_revoked), two identities,
# identity registry, identity verifier, compliance, token and the guarded evidence probe.
# Never reads evidence/oz-stack/ids.env and never writes to evidence/.
#
#   scripts/fresh/deploy_p.sh --config FILE                 # Testnet (requires the P execution gate)
#   TZ_DRY_RUN=1 scripts/fresh/deploy_p.sh --config FILE
#
# Roles: token/registry admin = TZ_ALIAS_ADMIN; manager ("operator") = TZ_ALIAS_OPERATOR;
# claim-issuer owner = TZ_ALIAS_ISSUER_TRUSTED; claim-signing key = TZ_ALIAS_CLAIM_SIGNER
# (dedicated). Historically the lab used one key for several roles; fresh runs require
# separate identities. The semantics of P1-P3 are unchanged.
source "$(dirname "$0")/lib.sh"

CONFIG=""
while (($#)); do
  case $1 in --config) CONFIG=${2:?}; shift 2 ;; *) die "unknown argument" ;; esac
done
[[ -n $CONFIG ]] || die "usage: deploy_p.sh --config FILE"

common_preflight "$CONFIG"
require_distinct_roles TZ_ALIAS_ADMIN TZ_ALIAS_OPERATOR TZ_ALIAS_ISSUER_TRUSTED TZ_ALIAS_HOLDER_A TZ_ALIAS_HOLDER_B \
  TZ_ALIAS_HOLDER_OTHER TZ_ALIAS_CLAIM_SIGNER
require_exec_gate P   # before creating anything
new_run_dir p

ADMIN=$(addr "$TZ_ALIAS_ADMIN") || exit 1
OP=$(addr "$TZ_ALIAS_OPERATOR") || exit 1
OWNER=$(addr "$TZ_ALIAS_ISSUER_TRUSTED") || exit 1
A=$(addr "$TZ_ALIAS_HOLDER_A") || exit 1
B=$(addr "$TZ_ALIAS_HOLDER_B") || exit 1
OTHER=$(addr "$TZ_ALIAS_HOLDER_OTHER") || exit 1
# Claim-signing public key as 32-byte hex, decoded from the PUBLIC G-address (no secret involved).
SIGNER_PUB=$(gaddr_hex "$(addr "$TZ_ALIAS_CLAIM_SIGNER")") || exit 1

W=evidence/oz-stack
deploy_wasm CTI claim-topics-and-issuers "$TZ_ALIAS_ADMIN" $W/rwa_claim_topics_and_issuers_example.wasm --admin "$ADMIN" --manager "$OP"
deploy_wasm ISSUER claim-issuer "$TZ_ALIAS_ISSUER_TRUSTED" $W/oz_claim_issuer_revocable.wasm --owner "$OWNER"
deploy_wasm ID_A identity-holder-a "$TZ_ALIAS_HOLDER_A" $W/rwa_identity_example.wasm --owner "$A"
deploy_wasm ID_OTHER identity-holder-other "$TZ_ALIAS_HOLDER_OTHER" $W/rwa_identity_example.wasm --owner "$OTHER"
deploy_wasm IRS identity-registry "$TZ_ALIAS_ADMIN" $W/rwa_identity_registry_example.wasm --admin "$ADMIN" --manager "$OP"
deploy_wasm VER identity-verifier "$TZ_ALIAS_ADMIN" $W/rwa_identity_verifier_example.wasm --admin "$ADMIN" --manager "$OP" \
  --identity_registry_storage "$IRS" --claim_topics_and_issuers "$CTI"
deploy_wasm PCOMP compliance "$TZ_ALIAS_ADMIN" evidence/oz-rwa-compliance.wasm --admin "$ADMIN" --manager "$OP"
deploy_wasm PTOKEN oz-rwa-token "$TZ_ALIAS_ADMIN" evidence/oz-rwa-token.wasm --name "TZ55 Fresh Participant" --symbol TZFP \
  --admin "$ADMIN" --manager "$OP" --compliance "$PCOMP" --identity_verifier "$VER"
deploy_wasm PPROBE probe-guarded "$TZ_ALIAS_ADMIN" scripts/fresh/artifacts/rwa-probe-guarded.wasm --controller "$OP" --token "$PTOKEN"

PROFILE='[{"map":[{"key":{"symbol":"country"},"val":{"vec":[{"symbol":"Individual"},{"vec":[{"symbol":"Residence"},{"u32":76}]}]}},{"key":{"symbol":"metadata"},"val":"void"}]}]'
must_succeed "claim topic 1" "$TZ_ALIAS_OPERATOR" "$CTI" add_claim_topic --claim_topic 1 --operator "$OP"
must_succeed "trusted issuer for topic 1" "$TZ_ALIAS_OPERATOR" "$CTI" add_trusted_issuer --trusted_issuer "$ISSUER" --claim_topics '[1]' --operator "$OP"
must_succeed "allow claim-signing key" "$TZ_ALIAS_ISSUER_TRUSTED" "$ISSUER" allow_key --public_key "$SIGNER_PUB" --registry "$CTI" --claim_topic 1
must_succeed "wallet A -> identity A" "$TZ_ALIAS_OPERATOR" "$IRS" add_identity --account "$A" --identity "$ID_A" --initial_profiles "$PROFILE" --operator "$OP"
must_succeed "wallet B -> SAME identity A" "$TZ_ALIAS_OPERATOR" "$IRS" add_identity --account "$B" --identity "$ID_A" --initial_profiles "$PROFILE" --operator "$OP"
must_succeed "other holder -> identity other" "$TZ_ALIAS_OPERATOR" "$IRS" add_identity --account "$OTHER" --identity "$ID_OTHER" --initial_profiles "$PROFILE" --operator "$OP"
must_succeed "bind token to registry" "$TZ_ALIAS_OPERATOR" "$IRS" bind_token --token "$PTOKEN" --operator "$OP"
must_succeed "bind token to compliance" "$TZ_ALIAS_OPERATOR" "$PCOMP" bind_token --token "$PTOKEN" --operator "$OP"

write_manifest p <<EOF2
probe_kind=rwa-probe-guarded (hardened; the historical evidence used rwa-probe)
probe_controller=$OP
admin=$ADMIN
operator=$OP
claim_issuer_owner=$OWNER
wallet_a=$A
wallet_b=$B
other_holder=$OTHER
claim_signer_public_key_hex=$SIGNER_PUB
EOF2
note "P1-P3 stack deployed. Next: scripts/fresh/cases_p.sh --config $CONFIG --run $RUN_DIR"
