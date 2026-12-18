#!/usr/bin/env bash
# Fresh deployment of the C1-C9 stack: TZID reference, compliance, TZID adapter
# (IdentityVerifier), the unmodified OpenZeppelin RWA token (7aa47cd) and the guarded
# evidence probe, from WASMs verified against scripts/fresh/wasm.sha256.
#
#   scripts/fresh/deploy_c.sh --config FILE                 # Testnet (requires the C execution gate)
#   TZ_DRY_RUN=1 scripts/fresh/deploy_c.sh --config FILE    # plan only, nothing sent
#
# The probe gets NO token role here; cases_c.sh grants it for the evidence window only.
# Output: runs/<UTC>-<sha>-c-stack-p<pid>/{run.log,manifest.env,deployed.tsv,deployment.env,
#         setup-receipts.tsv,receipts/,SHA256SUMS}. manifest.env is written last (status=complete).
source "$(dirname "$0")/lib.sh"

CONFIG=""
while (($#)); do
  case $1 in --config) CONFIG=${2:?}; shift 2 ;; *) die "unknown argument" ;; esac
done
[[ -n $CONFIG ]] || die "usage: deploy_c.sh --config FILE"

common_preflight "$CONFIG"
require_distinct_roles TZ_ALIAS_ADMIN TZ_ALIAS_OPERATOR TZ_ALIAS_ISSUER_TRUSTED TZ_ALIAS_ISSUER_UNTRUSTED TZ_ALIAS_HOLDER_A TZ_ALIAS_HOLDER_OTHER
require_exec_gate C   # before creating anything
new_run_dir c

ADMIN=$(addr "$TZ_ALIAS_ADMIN") || exit 1
OP=$(addr "$TZ_ALIAS_OPERATOR") || exit 1
TRUST=$(addr "$TZ_ALIAS_ISSUER_TRUSTED") || exit 1
SCOPE=rwa_l42

deploy_wasm TZID tzid-reference "$TZ_ALIAS_ADMIN" evidence/tzid.wasm
deploy_wasm COMPLIANCE compliance "$TZ_ALIAS_ADMIN" evidence/oz-rwa-compliance.wasm --admin "$ADMIN" --manager "$OP"
deploy_wasm ADAPTER tzid-adapter "$TZ_ALIAS_ADMIN" evidence/tzid-rwa-verifier.wasm \
  --config "{\"admin\":\"$ADMIN\",\"tzid\":\"$TZID\",\"trusted_issuers\":[\"$TRUST\"],\"scope\":\"$SCOPE\"}"
deploy_wasm TOKEN oz-rwa-token "$TZ_ALIAS_ADMIN" evidence/oz-rwa-token.wasm \
  --name "TZ55 Fresh Lot 42" --symbol TZF42 --admin "$ADMIN" --manager "$OP" \
  --compliance "$COMPLIANCE" --identity_verifier "$ADAPTER"
deploy_wasm PROBE probe-guarded "$TZ_ALIAS_ADMIN" scripts/fresh/artifacts/rwa-probe-guarded.wasm \
  --controller "$OP" --token "$TOKEN"

must_succeed "bind token to compliance" "$TZ_ALIAS_OPERATOR" "$COMPLIANCE" bind_token --token "$TOKEN" --operator "$OP"

write_manifest c <<EOF2
probe_kind=rwa-probe-guarded (hardened; the historical evidence used rwa-probe)
probe_controller=$OP
admin=$ADMIN
operator=$OP
issuer_trusted=$TRUST
scope=$SCOPE
EOF2
note "C1-C9 stack deployed. Next: scripts/fresh/cases_c.sh --config $CONFIG --run $RUN_DIR"
