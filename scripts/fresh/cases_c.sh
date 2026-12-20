#!/usr/bin/env bash
# C1-C9 against a fresh C1-C9 deployment (deploy_c.sh). Same cases and semantics as the
# historical scripts/oz_tzid_cases.sh. Every row states its expected outcome and is
# asserted against the authoritative result (see lib.sh, "transaction outcomes"):
#   - probe rows: ledger-confirmed probe transaction whose return value is the token's
#     mint decision (0 accepted, 302 frozen, 304 identity verification failed);
#   - impersonation controls: submitted and confirmed FAILED on the ledger with an auth error;
#   - simulation rows: labelled simulation-only observations with the expected contract error;
#   - read rows: final balances, frozen flag and total supply.
# The run fails on the first unexpected observation or if any required row is missing.
#
#   scripts/fresh/cases_c.sh --config FILE --run runs/<c-stack run dir>
#
# Output: <run>/cases-c/{run.log,cases.tsv,summary.env,receipts/,SHA256SUMS}
source "$(dirname "$0")/lib.sh"

CONFIG="" RUN=""
while (($#)); do
  case $1 in
    --config) CONFIG=${2:?}; shift 2 ;;
    --run) RUN=${2:?}; shift 2 ;;
    *) die "unknown argument" ;;
  esac
done
[[ -n $CONFIG && -n $RUN ]] || die "usage: cases_c.sh --config FILE --run RUN_DIR"

common_preflight "$CONFIG"
require_distinct_roles TZ_ALIAS_ADMIN TZ_ALIAS_OPERATOR TZ_ALIAS_ISSUER_TRUSTED TZ_ALIAS_ISSUER_UNTRUSTED TZ_ALIAS_HOLDER_A TZ_ALIAS_HOLDER_OTHER
DEPLOY_DIR=$(validate_run_dir "$RUN" c) || exit 1
load_deployment "$DEPLOY_DIR" c
require_exec_gate C   # before creating anything
RUN_DIR=$DEPLOY_DIR
new_sub_dir cases-c
RUN_DIR="$DEPLOY_DIR/cases-c" RUN_LOG="$DEPLOY_DIR/cases-c/run.log"; : >"$RUN_LOG"
start_cases c 32

ADMIN=$(addr "$TZ_ALIAS_ADMIN") || exit 1
OP=$(addr "$TZ_ALIAS_OPERATOR") || exit 1
TRUST=$(addr "$TZ_ALIAS_ISSUER_TRUSTED") || exit 1
UNTRUST=$(addr "$TZ_ALIAS_ISSUER_UNTRUSTED") || exit 1
A=$(addr "$TZ_ALIAS_HOLDER_A") || exit 1
OTHER=$(addr "$TZ_ALIAS_HOLDER_OTHER") || exit 1
now() { tz_date -u +%s; }
in_days() { echo $(( $(now) + $1 * 86400 )); }

probe() { # <case> <step> <to> <amount> <expected token decision>
  ledger_tx "$1 $2" "$TZ_ALIAS_OPERATOR" "$PROBE" attempt_mint --to "$3" --amount "$4"
  expect "$1" "$2" ledger LEDGER_SUCCESS "ret:$5"
}
step() { # <case> <step> <source alias> <contract> <fn args...> ; must succeed on the ledger
  local c=$1 s=$2 src=$3 id=$4; shift 4
  ledger_tx "$c $s" "$src" "$id" "$@"
  expect "$c" "$s" ledger LEDGER_SUCCESS -
}
sim() { # <case> <step> <expected contract error> <source alias> <contract> <fn args...> ; simulation only
  local c=$1 s=$2 e=$3 src=$4 id=$5; shift 5
  sim_only "$c $s" "$src" "$id" "$@"
  expect "$c" "$s" simulation SIM_REJECTED "contract:$e"
}
forge() { # <case> <step> <impersonated address> <forger alias> <contract> <fn args with raw G-addresses...>
  # Must fail ON THE LEDGER with an authorization failure attributed, from the decoded
  # diagnostic events of the target contract, to exactly the impersonated address (RR-04).
  local c=$1 s=$2 victim=$3 src=$4 id=$5; shift 5
  ledger_tx "$c $s" "$src" "$id" "$@"
  expect "$c" "$s" ledger LEDGER_REJECTED "trapped:auth:$victim"
}
readv() { # <case> <step> <expected value> <contract> <fn args...>
  local c=$1 s=$2 e=$3 id=$4; shift 4
  read_state "$c $s" "$TZ_ALIAS_OPERATOR" "$id" "$@"
  expect "$c" "$s" read READ_OK "ret:$e"
}

probe_role_grant "$TZ_ALIAS_ADMIN" "$ADMIN" "$TOKEN" "$PROBE"
# C1 trusted issuer, right scope, right wallet -> accepted
step C1 "issue rwa_l42 to holder A (+30d)" "$TZ_ALIAS_ISSUER_TRUSTED" "$TZID" issue --issuer "$TZ_ALIAS_ISSUER_TRUSTED" --wallet "$A" --scope rwa_l42 --expiry "$(in_days 30)"
probe C1 "mint 100 to holder A" "$A" 100 0
# C2 no claim -> refused
probe C2 "mint 50 to other holder without credential" "$OTHER" 50 304
# C3 untrusted issuer -> refused
step C3 "untrusted issuer issues rwa_l42 to other holder" "$TZ_ALIAS_ISSUER_UNTRUSTED" "$TZID" issue --issuer "$TZ_ALIAS_ISSUER_UNTRUSTED" --wallet "$OTHER" --scope rwa_l42 --expiry "$(in_days 30)"
probe C3 "mint 50 with untrusted-issuer credential" "$OTHER" 50 304
# C4 trusted issuer, wrong scope -> refused
step C4 "trusted issuer issues wrong scope rwa_l99" "$TZ_ALIAS_ISSUER_TRUSTED" "$TZID" issue --issuer "$TZ_ALIAS_ISSUER_TRUSTED" --wallet "$OTHER" --scope rwa_l99 --expiry "$(in_days 30)"
probe C4 "mint 50 with wrong scope" "$OTHER" 50 304
# C5 valid short-lived claim -> accepted (mint + holder transfer)
EXP=$(( $(now) + 240 ))
step C5 "issue rwa_l42 to other holder (expires in 240 s)" "$TZ_ALIAS_ISSUER_TRUSTED" "$TZID" issue --issuer "$TZ_ALIAS_ISSUER_TRUSTED" --wallet "$OTHER" --scope rwa_l42 --expiry "$EXP"
probe C5 "mint 50 to other holder" "$OTHER" 50 0
step C5 "transfer 10 holder A -> other holder" "$TZ_ALIAS_HOLDER_A" "$TOKEN" transfer --from "$TZ_ALIAS_HOLDER_A" --to "$OTHER" --amount 10
# C6 per-wallet freeze and unfreeze in the token
step C6 "freeze other holder (address_frozen true)" "$TZ_ALIAS_OPERATOR" "$TOKEN" set_address_frozen --user_address "$OTHER" --freeze true --operator "$OP"
probe C6 "mint 1 to frozen holder" "$OTHER" 1 302
sim C6 "transfer 1 to frozen holder" 302 "$TZ_ALIAS_HOLDER_A" "$TOKEN" transfer --from "$TZ_ALIAS_HOLDER_A" --to "$OTHER" --amount 1
sim C6 "holder unfreezes itself with own role" 2000 "$TZ_ALIAS_HOLDER_OTHER" "$TOKEN" set_address_frozen --user_address "$OTHER" --freeze false --operator "$TZ_ALIAS_HOLDER_OTHER"
forge C6 "holder unfreezes itself impersonating the operator" "$OP" "$TZ_ALIAS_HOLDER_OTHER" "$TOKEN" set_address_frozen --user_address "$OTHER" --freeze false --operator "$OP"
step C6 "unfreeze other holder (address_frozen false)" "$TZ_ALIAS_OPERATOR" "$TOKEN" set_address_frozen --user_address "$OTHER" --freeze false --operator "$OP"
probe C6 "mint 1 to unfrozen holder" "$OTHER" 1 0
# C7 expiry evaluated live at the source
if [[ $TZ_DRY_RUN != 1 ]]; then
  wait_s=$(( EXP - $(now) + 15 ))
  if (( wait_s > 0 )); then note "C7 waiting ${wait_s}s for expiry"; cenv "$SLEEP_BIN" "$wait_s"; fi
fi
probe C7 "mint 1 after expiry" "$OTHER" 1 304
sim C7 "transfer 1 after expiry" 304 "$TZ_ALIAS_HOLDER_A" "$TOKEN" transfer --from "$TZ_ALIAS_HOLDER_A" --to "$OTHER" --amount 1
# C8 issuer revocation at the source
step C8 "re-issue rwa_l42 to other holder (+30d)" "$TZ_ALIAS_ISSUER_TRUSTED" "$TZID" issue --issuer "$TZ_ALIAS_ISSUER_TRUSTED" --wallet "$OTHER" --scope rwa_l42 --expiry "$(in_days 30)"
probe C8 "mint 1 with re-issued credential" "$OTHER" 1 0
step C8 "trusted issuer revokes the credential" "$TZ_ALIAS_ISSUER_TRUSTED" "$TZID" revoke --issuer "$TZ_ALIAS_ISSUER_TRUSTED" --wallet "$OTHER" --scope rwa_l42
probe C8 "mint 1 after revocation" "$OTHER" 1 304
# C9 trusted-issuer list belongs to the adapter admin, not to the holder
forge C9 "holder adds the untrusted issuer to the list" "$ADMIN" "$TZ_ALIAS_HOLDER_OTHER" "$ADAPTER" set_trusted_issuers --trusted_issuers "[\"$TRUST\",\"$UNTRUST\"]"
probe C9 "mint 1 after the attempt" "$OTHER" 1 304

probe_role_revoke
# Final state: balances intact and consistent (A 100-10; other 50+10+1+1).
readv final "balance holder A" 90 "$TOKEN" balance --account "$A"
readv final "balance other holder" 62 "$TOKEN" balance --account "$OTHER"
readv final "other holder not frozen" false "$TOKEN" is_frozen --user_address "$OTHER"
readv final "total supply" 152 "$TOKEN" total_supply
if [[ $TZ_DRY_RUN == 1 ]]; then finish_cases DRYRUN; else finish_cases PASS; fi
