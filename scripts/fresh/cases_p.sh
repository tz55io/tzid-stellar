#!/usr/bin/env bash
# P1-P3 against a fresh P stack (deploy_p.sh). Same cases as the historical
# scripts/oz_participant_case.sh, with every row asserted (see cases_c.sh).
#
# Claim signing (review finding H-01). There is no configurable signer path:
#   1. after the execution gate (clean tree at the acknowledged commit, signer source and
#      Cargo.lock tracked), tools/claim-signer is built with the pinned toolchain and
#      --locked into this run's private directory;
#   2. its SHA-256 is recorded in summary.env and re-verified immediately before each use;
#   3. it runs with an empty environment, receives the dedicated claim identity's secret
#      on stdin from the keystore (`stellar keys secret <alias>`), and refuses any key
#      other than the claim identity's public key (--expect-public-key).
#
#   scripts/fresh/cases_p.sh --config FILE --run runs/<p-stack run dir>
#
# Output: <run>/cases-p/{run.log,cases.tsv,summary.env,receipts/,signer-build/,SHA256SUMS}
source "$(dirname "$0")/lib.sh"

CONFIG="" RUN=""
while (($#)); do
  case $1 in
    --config) CONFIG=${2:?}; shift 2 ;;
    --run) RUN=${2:?}; shift 2 ;;
    *) die "unknown argument" ;;
  esac
done
[[ -n $CONFIG && -n $RUN ]] || die "usage: cases_p.sh --config FILE --run RUN_DIR"

common_preflight "$CONFIG"
require_distinct_roles TZ_ALIAS_ADMIN TZ_ALIAS_OPERATOR TZ_ALIAS_ISSUER_TRUSTED TZ_ALIAS_HOLDER_A TZ_ALIAS_HOLDER_B \
  TZ_ALIAS_HOLDER_OTHER TZ_ALIAS_CLAIM_SIGNER
DEPLOY_DIR=$(validate_run_dir "$RUN" p) || exit 1
load_deployment "$DEPLOY_DIR" p
require_exec_gate P   # before creating anything
RUN_DIR=$DEPLOY_DIR
new_sub_dir cases-p
RUN_DIR="$DEPLOY_DIR/cases-p" RUN_LOG="$DEPLOY_DIR/cases-p/run.log"; : >"$RUN_LOG"
start_cases p 26

ADMIN=$(addr "$TZ_ALIAS_ADMIN") || exit 1
OP=$(addr "$TZ_ALIAS_OPERATOR") || exit 1
A=$(addr "$TZ_ALIAS_HOLDER_A") || exit 1
B=$(addr "$TZ_ALIAS_HOLDER_B") || exit 1
OTHER=$(addr "$TZ_ALIAS_HOLDER_OTHER") || exit 1
SIGNER_PUB=$(gaddr_hex "$(addr "$TZ_ALIAS_CLAIM_SIGNER")") || exit 1
[[ $(manifest_get "$DEPLOY_DIR/manifest.env" claim_signer_public_key_hex) == "$SIGNER_PUB" || $TZ_DRY_RUN == 1 ]] \
  || die "the claim-signing identity differs from the one allowed at deployment"

# ---------------------------------------------------------------- verified claim signer
SIGNER_BIN="" SIGNER_SHA=""
build_claim_signer() {
  [[ $TZ_DRY_RUN == 1 ]] && return 0
  local cargo rustc want have_rustc have_cargo d dir=$TZ_ROOT/tools/claim-signer out=$RUN_DIR/signer-build
  cargo=$(resolve_tool cargo) || exit 1
  rustc=$(resolve_tool rustc) || exit 1
  want=$(lock_value rustc_claim_signer)
  [[ $want =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid rustc_claim_signer in versions.lock"
  # RR-01: no Cargo configuration may influence the build: none in the signer directory or
  # any ancestor (Cargo's hierarchical lookup), and none in an explicit CARGO_HOME.
  d=$dir
  while :; do
    [[ -e $d/.cargo/config || -e $d/.cargo/config.toml ]] && die "Cargo configuration at $d/.cargo would influence the claim-signer build: refusing"
    [[ $d == / ]] && break
    d=$(dirname "$d")
  done
  if [[ -n ${CARGO_HOME:-} ]] && [[ -e $CARGO_HOME/config || -e $CARGO_HOME/config.toml ]]; then
    die "Cargo configuration in CARGO_HOME would influence the claim-signer build: refusing"
  fi
  # Version check and build run from the SAME trusted directory, with the pinned toolchain
  # selected explicitly (RUSTUP_TOOLCHAIN overrides any default or caller-directory selection).
  signer_env() {
    (cd "$dir" && env -i HOME="$HOME" PATH="${cargo%/*}:/usr/bin:/bin" LANG=C RUSTUP_TOOLCHAIN="$want" \
       ${RUSTUP_HOME:+RUSTUP_HOME="$RUSTUP_HOME"} ${CARGO_HOME:+CARGO_HOME="$CARGO_HOME"} "$@")
  }
  have_rustc=$(signer_env "$rustc" --version) || die "cannot run rustc for the claim signer"
  have_cargo=$(signer_env "$cargo" --version) || die "cannot run cargo for the claim signer"
  [[ $have_rustc == "rustc $want "* ]] || die "claim signer requires rustc $want (found: ${have_rustc:-none})"
  [[ $have_cargo == "cargo $want "* ]] || die "claim signer requires cargo $want (found: ${have_cargo:-none})"
  mkdir -m 700 "$out" || die "cannot create $out"
  logged "build claim signer (toolchain $want, --locked, from $dir)" signer_env "$cargo" build --release --locked --target-dir "$out"
  [[ $LOGGED_RC == 0 ]] || die "claim signer build failed"
  SIGNER_BIN=$out/release/claim-signer
  [[ -f $SIGNER_BIN && ! -L $SIGNER_BIN && -x $SIGNER_BIN ]] || die "claim signer binary missing after build"
  SIGNER_SHA=$(sha256_of "$SIGNER_BIN")
  CASES_EXTRA="${CASES_EXTRA}claim_signer_sha256=$SIGNER_SHA
claim_signer_toolchain=$want
claim_signer_rustc=$have_rustc
claim_signer_cargo=$have_cargo
"
  note "claim signer built with $have_cargo / $have_rustc: sha256 $SIGNER_SHA"
}
verify_claim_signer() {
  [[ -f $SIGNER_BIN && ! -L $SIGNER_BIN ]] || die "claim signer binary missing or replaced by a link"
  [[ -z $(find "$SIGNER_BIN" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) 2>/dev/null) ]] || die "claim signer binary is group/world-writable"
  [[ $(sha256_of "$SIGNER_BIN") == "$SIGNER_SHA" ]] || die "claim signer binary changed since it was built: refusing to pass it a secret"
}

# sign_claim <identity contract> -> sets DATA and SIG. Secret: keystore -> pipe -> verified signer stdin.
sign_claim() {
  if [[ $TZ_DRY_RUN == 1 ]]; then DATA=DRYRUN SIG=DRYRUN; return 0; fi
  verify_claim_signer
  valid_alias "$TZ_ALIAS_CLAIM_SIGNER" || die "invalid claim signer alias"
  local out
  out=$(cenv "$STELLAR_BIN" keys secret "$TZ_ALIAS_CLAIM_SIGNER" 2>/dev/null \
        | env -i PATH=/usr/bin:/bin LANG=C "$SIGNER_BIN" --claim-issuer "$ISSUER" --identity "$1" \
            --claim-topic 1 --valid-for-days 30 --network testnet --expect-public-key "$SIGNER_PUB" 2>/dev/null) \
    || die "claim signing failed"
  DATA=$(printf '%s\n' "$out" | awk '/^--data/{print $2}')
  SIG=$(printf '%s\n' "$out" | awk '/^--signature/{print $2}')
  [[ $DATA =~ ^[0-9a-f]{32}$ && $SIG =~ ^[0-9a-f]{192}$ ]] || die "claim signer returned unexpected output"
  [[ ${SIG:0:64} == "$SIGNER_PUB" ]] || die "claim signature is not from the allowed claim-signing key"
}

probe() { # <case> <step> <to> <amount> <expected token decision>
  ledger_tx "$1 $2" "$TZ_ALIAS_OPERATOR" "$PPROBE" attempt_mint --to "$3" --amount "$4"
  expect "$1" "$2" ledger LEDGER_SUCCESS "ret:$5"
}
step() { # <case> <step> <source alias> <contract> <fn args...>
  local c=$1 s=$2 src=$3 id=$4; shift 4
  ledger_tx "$c $s" "$src" "$id" "$@"
  expect "$c" "$s" ledger LEDGER_SUCCESS -
}
sim() { # <case> <step> <expected contract error> <source alias> <contract> <fn args...>
  local c=$1 s=$2 e=$3 src=$4 id=$5; shift 5
  sim_only "$c $s" "$src" "$id" "$@"
  expect "$c" "$s" simulation SIM_REJECTED "contract:$e"
}
readv() { # <case> <step> <expected value> <contract> <fn args...>
  local c=$1 s=$2 e=$3 id=$4; shift 4
  read_state "$c $s" "$TZ_ALIAS_OPERATOR" "$id" "$@"
  expect "$c" "$s" read READ_OK "ret:$e"
}

build_claim_signer
probe_role_grant "$TZ_ALIAS_ADMIN" "$ADMIN" "$PTOKEN" "$PPROBE"
# Claims: each holder stores an issuer-signed claim in its own identity contract.
sign_claim "$ID_A"; DATA_A=$DATA
step setup "holder A stores claim in identity A" "$TZ_ALIAS_HOLDER_A" "$ID_A" add_claim --topic 1 --scheme 101 --issuer "$ISSUER" --signature "$SIG" --data "$DATA" --uri "urn:tzid-fresh:holder-a"
sign_claim "$ID_OTHER"
step setup "other holder stores claim in identity other" "$TZ_ALIAS_HOLDER_OTHER" "$ID_OTHER" add_claim --topic 1 --scheme 101 --issuer "$ISSUER" --signature "$SIG" --data "$DATA" --uri "urn:tzid-fresh:holder-other"

# P1 baseline
probe P1 "mint 100 to wallet A" "$A" 100 0
probe P1 "mint 100 to wallet B" "$B" 100 0
probe P1 "mint 100 to other holder" "$OTHER" 100 0
# P2 token-level freeze of wallet A only (the reference freezes per wallet)
step P2 "freeze wallet A (address_frozen true)" "$TZ_ALIAS_OPERATOR" "$PTOKEN" set_address_frozen --user_address "$A" --freeze true --operator "$OP"
probe P2 "mint 1 to frozen wallet A" "$A" 1 302
probe P2 "mint 1 to wallet B of the SAME participant (accepted: per-wallet freeze)" "$B" 1 0
step P2 "transfer 5 other holder -> wallet B (accepted: per-wallet freeze)" "$TZ_ALIAS_HOLDER_OTHER" "$PTOKEN" transfer --from "$TZ_ALIAS_HOLDER_OTHER" --to "$B" --amount 5
step P2 "transfer 1 wallet B -> other holder" "$TZ_ALIAS_HOLDER_B" "$PTOKEN" transfer --from "$TZ_ALIAS_HOLDER_B" --to "$OTHER" --amount 1
step P2 "unfreeze wallet A (address_frozen false)" "$TZ_ALIAS_OPERATOR" "$PTOKEN" set_address_frozen --user_address "$A" --freeze false --operator "$OP"
# P3 issuer-level revocation of the participant's claim
step P3 "issuer revokes identity A claim (revoked true)" "$TZ_ALIAS_ISSUER_TRUSTED" "$ISSUER" set_claim_revoked --identity "$ID_A" --claim_topic 1 --claim_data "$DATA_A" --revoked true
probe P3 "mint 1 to wallet A" "$A" 1 304
probe P3 "mint 1 to wallet B" "$B" 1 304
probe P3 "mint 1 to other holder (other participant)" "$OTHER" 1 0
sim P3 "transfer 1 wallet B -> other holder with revoked claim" 304 "$TZ_ALIAS_HOLDER_B" "$PTOKEN" transfer --from "$TZ_ALIAS_HOLDER_B" --to "$OTHER" --amount 1
step P3 "issuer restores identity A claim (revoked false)" "$TZ_ALIAS_ISSUER_TRUSTED" "$ISSUER" set_claim_revoked --identity "$ID_A" --claim_topic 1 --claim_data "$DATA_A" --revoked false
probe P3 "mint 1 to wallet A after restore" "$A" 1 0
probe P3 "mint 1 to wallet B after restore" "$B" 1 0

probe_role_revoke
# Final state (A 100+1; B 100+1+5-1+1; other 100-5+1+1).
readv final "balance wallet A" 101 "$PTOKEN" balance --account "$A"
readv final "balance wallet B" 106 "$PTOKEN" balance --account "$B"
readv final "balance other holder" 97 "$PTOKEN" balance --account "$OTHER"
readv final "total supply" 304 "$PTOKEN" total_supply
if [[ $TZ_DRY_RUN == 1 ]]; then finish_cases DRYRUN; else finish_cases PASS; fi
