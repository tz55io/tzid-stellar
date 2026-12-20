#!/usr/bin/env bash
# Read-only checks before a fresh deployment. Sends no transactions and creates nothing.
#
#   scripts/fresh/preflight.sh --config FILE
#
# Checks: environment policy, config, Stellar CLI version, historical denylist digest,
# allowlisted RPC reporting the Testnet passphrase, identity aliases resolvable and
# pairwise distinct, WASM hashes, claim-signer toolchain, and the execution-gate status
# for each stack (an operator acknowledgment, not proof of independent approval).
source "$(dirname "$0")/lib.sh"

CONFIG=""
while (($#)); do
  case $1 in --config) CONFIG=${2:?}; shift 2 ;; *) die "unknown argument" ;; esac
done
[[ -n $CONFIG ]] || die "usage: preflight.sh --config FILE"

common_preflight "$CONFIG"
seen=" "
for k in TZ_ALIAS_ADMIN TZ_ALIAS_OPERATOR TZ_ALIAS_ISSUER_TRUSTED TZ_ALIAS_ISSUER_UNTRUSTED \
         TZ_ALIAS_HOLDER_A TZ_ALIAS_HOLDER_B TZ_ALIAS_HOLDER_OTHER TZ_ALIAS_CLAIM_SIGNER; do
  require_keys "$k"
  a=$(addr "${!k}") || exit 1
  note "identity: $k=${!k} $a"
  [[ $seen == *" $a "* ]] && die "$k shares an address with another role: each role needs its own dedicated Testnet identity"
  seen="$seen$a "
done
while read -r hash path; do
  [[ -z $hash || $hash == \#* ]] && continue
  verify_wasm "$path" >/dev/null || exit 1
  note "wasm ok: $path"
done <"$TZ_FRESH/wasm.sha256"
if rustc_v=$(cd "$TZ_ROOT/tools/claim-signer" && rustc --version 2>/dev/null); then
  [[ $rustc_v == "rustc $(lock_value rustc_claim_signer) "* ]] && note "claim signer toolchain: $rustc_v" \
    || note "claim signer toolchain MISMATCH: $rustc_v (P1-P3 will refuse to build the signer)"
else
  note "claim signer toolchain not found (needed for P1-P3)"
fi
head=$(gitc rev-parse --verify HEAD) || die "git rev-parse failed"
clean=yes
st=$(gitc status --porcelain=v1 --untracked-files=all) || die "git status failed"
[[ -z $st ]] || clean=no
for s in C P; do
  v="TZ_EXEC_GATE_${s}_COMMIT"
  if [[ ${!v:-} == "$head" && $clean == yes ]]; then note "gate $s: acknowledged for HEAD $head (tree clean)"
  else note "gate $s: Testnet writes BLOCKED (acknowledged commit: ${!v:-none}; HEAD $head; clean tree: $clean)"; fi
done
note "independent approval (SEC-0) is recorded outside this repository and is not verified by these scripts"
note "preflight passed (read-only)"
