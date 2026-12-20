#!/usr/bin/env bash
# Opt-in creation and funding of DEDICATED, DISPOSABLE Testnet identities for a fresh run.
#
#   scripts/fresh/keys.sh --config FILE --create [--fund]
#
# Nothing happens without --create and an interactive typed confirmation. Keys are created
# only for configured aliases that the keystore listing does not contain (never overwritten:
# --overwrite, --seed and --as-secret are refused by the CLI wrapper). A keystore listing
# failure aborts instead of being treated as "missing". Funding uses the Testnet friendbot via
# the CLI. Only public addresses are printed. Deployment and case scripts never create or fund keys.
source "$(dirname "$0")/lib.sh"

CONFIG="" CREATE=0 FUND=0
while (($#)); do
  case $1 in
    --config) CONFIG=${2:?}; shift 2 ;;
    --create) CREATE=1; shift ;;
    --fund) FUND=1; shift ;;
    *) die "unknown argument" ;;
  esac
done
[[ -n $CONFIG ]] || die "usage: keys.sh --config FILE --create [--fund]"
[[ $CREATE == 1 ]] || die "refusing: key creation requires the explicit --create flag"
[[ $TZ_DRY_RUN == 1 ]] && die "keys.sh has no dry-run mode"

common_preflight "$CONFIG"
ALIASES=()
for k in TZ_ALIAS_ADMIN TZ_ALIAS_OPERATOR TZ_ALIAS_ISSUER_TRUSTED TZ_ALIAS_ISSUER_UNTRUSTED \
         TZ_ALIAS_HOLDER_A TZ_ALIAS_HOLDER_B TZ_ALIAS_HOLDER_OTHER TZ_ALIAS_CLAIM_SIGNER; do
  require_keys "$k"
  for a in ${ALIASES[@]+"${ALIASES[@]}"}; do [[ $a == "${!k}" ]] && die "alias ${!k} is used by two roles: every role needs its own identity"; done
  ALIASES+=("${!k}")
done

LISTING=$(cenv "$STELLAR_BIN" keys ls 2>/dev/null) || die "cannot list the Stellar CLI keystore: refusing (an unreadable keystore is not the same as missing keys)"
MISSING=()
for a in "${ALIASES[@]}"; do
  printf '%s\n' "$LISTING" | grep -qxF -- "$a" || MISSING+=("$a")
done
printf 'Testnet only. Will create %d identities: %s\n' "${#MISSING[@]}" "${MISSING[*]:-none}" >&2
[[ $FUND == 1 ]] && printf 'Will request friendbot funding on Testnet for all %d configured identities.\n' "${#ALIASES[@]}" >&2
[[ -t 0 ]] || die "refusing: confirmation must be typed interactively"
read -r -p 'Type CREATE-TESTNET-KEYS to continue: ' answer
[[ $answer == CREATE-TESTNET-KEYS ]] || die "not confirmed; nothing created"

for a in ${MISSING[@]+"${MISSING[@]}"}; do
  scli keys generate "$a" >/dev/null 2>&1 || die "could not create alias $a"
  printf 'created %s %s\n' "$a" "$(addr "$a")"
done
if [[ $FUND == 1 ]]; then
  for a in "${ALIASES[@]}"; do
    scli keys fund "$a" >/dev/null 2>&1 || die "funding failed for $a"
    printf 'funded %s %s\n' "$a" "$(addr "$a")"
  done
fi
