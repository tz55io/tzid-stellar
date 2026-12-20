#!/usr/bin/env bash
# Offline tests for scripts/attest/attest.sh. No network, no real keystore, no real Keychain, no real keys.
#
#   bash scripts/attest/tests/run.sh
#
# - Runs a temporary copy of scripts/attest, tools/attest-signer (with its installed
#   node_modules linked, not copied) and scripts/fresh in a disposable Git repository.
#   scripts/fresh comes from this tree if present, otherwise from the SEC-0-approved commit
#   a8e0b2d (unchanged). Temporary commits are made only inside that fixture.
# - tests/mock.mjs stands in for stellar, curl (RPC) and security (Keychain). It models the
#   Attest v2 policy and produces real XDR; `stellar xdr decode` goes to the real CLI 28.1.0.
# - The test BLS key is derived at run time and belongs to no deployment.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../../.." && pwd -P)"
FRESH_REF=a8e0b2daedcad62026f5826721e9bdfd084ad95e
T=$(mktemp -d "${TMPDIR:-/tmp}/tzid-attest-tests.XXXXXX"); T=$(cd -P "$T" && pwd -P)
trap '[[ -n ${KEEP:-} ]] || rm -rf "$T"' EXIT
PASS=0 FAIL=0
pass() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1"; [[ -n ${2:-} ]] && printf '      %s\n' "$2"; return 0; }
check() { local n=$1; shift; if "$@"; then pass "$n"; else fail "$n" "$(tail -3 "$T/out" | tr '\n' ' ')"; fi; }

NODE=$(command -v node) REAL_STELLAR=$(command -v stellar) || { echo "node and stellar 28.1.0 are required"; exit 1; }
[[ $("$NODE" --version) == v24.10.0 ]] || { echo "Node v24.10.0 is required"; exit 1; }
[[ -e $SRC/tools/attest-signer/node_modules/@stellar/stellar-sdk ]] || { echo "tools/attest-signer: run the frozen install first"; exit 1; }

# ---------------------------------------------------------------- fixture repository
R=$T/repo
mkdir -p "$R/tools" "$R/scripts" "$T/bin" "$T/home/stub"
cp -R "$SRC/scripts/attest" "$R/scripts/attest"
(cd "$SRC/tools" && tar -cf - --exclude node_modules attest-signer) | (cd "$R/tools" && tar -xf -)
ln -s "$SRC/tools/attest-signer/node_modules" "$R/tools/attest-signer/node_modules"
if [[ -f $SRC/scripts/fresh/lib.sh ]]; then cp -R "$SRC/scripts/fresh" "$R/scripts/fresh"
else git -C "$SRC" archive "$FRESH_REF" scripts/fresh | tar -xf - -C "$R"; fi
printf '/runs/\n' >"$R/.gitignore"
WASM_SHA=$(printf 'stub attest v2 wasm' | shasum -a 256 | cut -c1-64)
setpin() { sed -i '' -e "s|^$1=.*|$1=$2|" "$R/scripts/attest/pins.env"; }
setpin ATTEST_WASM_SHA256 "$WASM_SHA"
G() { git -C "$R" -c user.name=fixture -c user.email=fixture@example.invalid "$@"; }
G init -q && printf 'tools/attest-signer/node_modules\n' >>"$R/.git/info/exclude"
commit() { G add -A && G commit -qm "${1:-fixture}"; }
commit

for who in stellar curl security; do
  printf '#!/bin/bash\nexec %q %q %s %q %q "$@"\n' "$NODE" "$R/scripts/attest/tests/mock.mjs" "$who" "$R/tools/attest-signer" "$REAL_STELLAR" >"$T/bin/$who"
  chmod 755 "$T/bin/$who"
done
ln -s "$NODE" "$T/bin/node"

H=$T/home
ctl() { local c=${1:-}; [[ -n $c ]] || c='{}'; printf '%s\n' "$c" >"$H/stub/control.json"; }
ctl
# Test BLS secret, derived at run time (top byte forced below the group order).
TEST_SK=$(printf 'tzid-attest-offline-test-key' | shasum -a 256 | cut -c3-64 | sed 's/^/01/')
OTHER_SK=$(printf 'tzid-attest-offline-other-key' | shasum -a 256 | cut -c3-64 | sed 's/^/01/')
keychain() { printf '{"tzid-attest-bls/t-attester": "%s"}\n' "$1" >"$H/stub/keychain.json"; }
keychain "$TEST_SK"
TEST_PUB=$(printf '%s' "$TEST_SK" | "$NODE" "$R/tools/attest-signer/bin/attest-signer.mjs" pubkey | "$NODE" -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).bls_pubkey_hex))')

CFG=$T/attest.env
config() { # [attester alias] [gate]
  cat >"$CFG" <<EOF
TZ_RPC_URL=https://soroban-testnet.stellar.org
TZ_NETWORK_PASSPHRASE=Test SDF Network ; September 2015
TZ_ALIAS_ATTESTER=${1:-t-attester}
TZ_ALIAS_SUBMITTER=t-submitter
TZ_ATTEST_KEYCHAIN_SERVICE=tzid-attest-bls
TZ_EXEC_GATE_A_COMMIT=${2-$(G rev-parse HEAD)}
EOF
  chmod 600 "$CFG"
}
config

X() { env -i HOME="$H" PATH="$T/bin:/usr/bin:/bin" TMPDIR="$T" LANG=C "$@" bash "$R/scripts/attest/attest.sh" --config "$CFG" "${ARGS[@]}" >"$T/out" 2>&1; }
run() { ARGS=("$@"); : >"$H/stub/log"; X; }
runenv() { local e=$1; shift; ARGS=("$@"); : >"$H/stub/log"; X "$e"; }
sent() { grep -c '^rpc sendTransaction' "$H/stub/log" || true; }
last_run() { ls -1dt "$R"/runs/*-attest-"$1"-* 2>/dev/null | head -1; }
ok_run() { [[ $? == 0 ]] && grep -qx "result=$1" "$(last_run "$2")/summary.env"; }
refused() { # <rc> <message fragment>: failed, with the message, and nothing submitted
  [[ $1 != 0 ]] && grep -qF -- "$2" "$T/out" && [[ $(sent) == 0 ]]
}
state() { "$NODE" -e "const s=require('$H/stub/state.json'); console.log(JSON.stringify($1))"; }
ADDR() { HOME="$H" "$T/bin/stellar" keys address "$1"; }
ATT=$(ADDR t-attester)

# ---------------------------------------------------------------- BLS key ceremony (TASK-024)
# Registration binding: the attester and the ceremony key must be pinned (reviewed commit) first.
run register-bls-key --simulate-only; rc=$?
check "register-bls-key: refused while the attester and key are not pinned" refused $rc "pin ATTESTER_ADDRESS is empty"
setpin ATTESTER_ADDRESS "$ATT"; setpin ATTESTER_BLS_PUBKEY "$TEST_PUB"
run register-bls-key --simulate-only; rc=$?
check "register-bls-key: uncommitted pins are refused even for a simulation" refused $rc "pins or reviewed inputs differ from HEAD"
commit "attester pins"; config
keychain "$OTHER_SK"; run register-bls-key; rc=$?; keychain "$TEST_SK"
check "register-bls-key: a Keychain key other than the pinned ceremony key is refused before submission" refused $rc "does not derive the pinned ATTESTER_BLS_PUBKEY"
config t-other; run register-bls-key; rc=$?; config
check "register-bls-key: an attester alias other than the pinned attester is refused before submission" refused $rc "not the pinned attester"
run register-bls-key --simulate-only; rc=$?
check "register-bls-key --simulate-only: bound to the committed pins, nothing submitted" \
  bash -c "[[ $rc == 0 && $(sent) == 0 ]] && grep -qx result=SIMULATED '$(last_run register-bls-key)/summary.env' && grep -qx 'pins_sha256=$(shasum -a 256 "$R/scripts/attest/pins.env" | cut -c1-64)' '$(last_run register-bls-key)/summary.env'"
run register-bls-key; rc=$?
check "register-bls-key: confirmed, registered key = Keychain key, read back" \
  bash -c "[[ $rc == 0 ]] && grep -qx result=PASS '$(last_run register-bls-key)/summary.env' && grep -qx 'bls_pubkey=$TEST_PUB' '$(last_run register-bls-key)/summary.env'"
check "register-bls-key: on-chain state holds exactly that key" [ "$(state "s.bls['$ATT'].key")" == "\"$TEST_PUB\"" ]
run register-bls-key; rc=$?
check "register-bls-key again: refused before submission (the key is immutable)" refused $rc "expected Error(Contract, #26)"

# ---------------------------------------------------------------- gate
config t-attester ""; run register-schema; rc=$?
check "gate: empty TZ_EXEC_GATE_A_COMMIT blocks writes, nothing sent" refused $rc "TZ_EXEC_GATE_A_COMMIT is not set"
config t-attester "$(printf 'f%.0s' {1..40})"; run register-schema; rc=$?
check "gate: a commit other than HEAD blocks writes" refused $rc "is not the acknowledged commit"
config; touch "$R/scripts/attest/untracked"; run register-schema; rc=$?; rm -f "$R/scripts/attest/untracked"
check "gate: an untracked file blocks writes" refused $rc "working tree has staged, unstaged or untracked changes"
runenv TZ_DRY_RUN=1 register-schema; rc=$?
check "TZ_DRY_RUN is refused (use --simulate-only)" refused $rc "TZ_DRY_RUN is not supported"
runenv TZ_EXEC_GATE_A_COMMIT=x register-schema; rc=$?
check "configuration never comes from the environment" refused $rc "environment variable TZ_EXEC_GATE_A_COMMIT is set"
sed -i '' "s|^TZ_ALIAS_SUBMITTER=.*|TZ_ALIAS_SUBMITTER=$TEST_SK|" "$CFG"; run register-schema; rc=$?; config
check "config: a secret-shaped value is refused" refused $rc "secret-shaped value refused"

# ---------------------------------------------------------------- schema registration
config t-other; run register-schema --simulate-only; rc=$?; config
check "register-schema: an authority other than the pinned attester is refused" refused $rc "not the pinned attester"
run register-schema --simulate-only; rc=$?
check "register-schema --simulate-only: simulated, nothing submitted, no gate needed" \
  bash -c "[[ $rc == 0 && $(sent) == 0 ]] && grep -qx result=SIMULATED '$(last_run register-schema)/summary.env'"
run register-schema; rc=$?
SR=$(last_run register-schema)
SCHEMA=$(grep '^schema_uid=' "$SR/summary.env" | cut -d= -f2)
EXPECT=$("$NODE" "$R/tools/attest-signer/bin/attest-signer.mjs" schema-uid --definition-file "$R/scripts/attest/schema-definition.txt" --authority "$ATT" --revocable true | grep schema_uid_hex | cut -d'"' -f4)
check "register-schema: confirmed; returned UID = offline schema-uid; revocable; profile drafted" \
  bash -c "[[ $rc == 0 && -n '$SCHEMA' && '$SCHEMA' == '$EXPECT' && -f '$SR/profile.json' ]] && grep -qx result=PASS '$SR/summary.env'"
check "register-schema: stored schema is revocable, without resolver, with the exact definition" \
  [ "$(state "s.schemas['$SCHEMA'].revocable === true && s.schemas['$SCHEMA'].resolver === null && s.schemas['$SCHEMA'].definition === require('fs').readFileSync('$R/scripts/attest/schema-definition.txt','utf8')")" == true ]

# ---------------------------------------------------------------- issuance before the pins exist
SUBJ=$(ADDR t-holder)
EXP=$(( $(date +%s) + 30 * 86400 ))
POSITIVE='{\"eligible\":true}'   # JSON-escaped canonical positive value
approved() { printf '{"format":"tzid-attest-issuance/approved-v1","subject":"%s","value":"%s","expiration_time":"%s"}\n' "${1:-$SUBJ}" "${2:-$POSITIVE}" "${3:-$EXP}" >"$T/approved.json"; }
approved
run issue --input "$T/approved.json"; rc=$?
check "issue: refused while the schema pins are empty" refused $rc "pin SCHEMA_UID is empty"

# Reviewed change after the ceremony: pins and profile (committed in the fixture).
cp "$SR/profile.json" "$R/scripts/attest/profile.json"
setpin SCHEMA_UID "$SCHEMA"
setpin PROFILE_SHA256 "$(shasum -a 256 "$R/scripts/attest/profile.json" | cut -c1-64)"
commit pins; config

# ---------------------------------------------------------------- issuance
run issue --input "$T/approved.json" --simulate-only; rc=$?
check "issue --simulate-only: signed and simulated, nothing submitted, nonce unchanged" \
  bash -c "[[ $rc == 0 && $(sent) == 0 && '$(state "s.nonces['$ATT'] ?? 0")' == 0 ]] && grep -qx result=SIMULATED '$(last_run issue)/summary.env'"
run issue --input "$T/approved.json"; rc=$?
IR=$(last_run issue)
UID_=$(grep '^attestation_uid=' "$IR/summary.env" | cut -d= -f2)
check "issue: confirmed SUCCESS, exactly one submission" bash -c "[[ $rc == 0 && $(sent) == 1 ]] && grep -qx result=PASS '$IR/summary.env'"
check "issue: ATTEST/CREATE event from the confirmed receipt verified against the signed request" \
  grep -q '"result": "VERIFIED"' "$IR/event-verification.json"
check "issue: stored attestation = approved inputs; nonce consumed" \
  [ "$(state "s.attestations['$UID_'].subject === '$SUBJ' && s.attestations['$UID_'].value === '{\"eligible\":true}' && s.attestations['$UID_'].revoked === false && s.nonces['$ATT'] === 1")" == true ]
check "issue: run record complete and checksummed" \
  bash -c "cd '$IR' && for f in approved-input.json request.json canonical.json signed.json uid.json events.b64 event-verification.json attestation.json summary.env run.log; do [[ -f \$f ]] || exit 1; done && shasum -a 256 -c --strict --quiet SHA256SUMS"
check "issue: the BLS secret appears in no output, log, run file or mock argument log" \
  bash -c "! grep -rqi -e '$TEST_SK' '$R/runs' '$T/out' '$H/stub/log'"

ctl '{"u64_as_string": true}'; run issue --input "$T/approved.json"; rc=$?; ctl
check "issue: a u64 read printed as a JSON string is accepted (live format tolerance)" bash -c "[[ $rc == 0 ]] && grep -qx result=PASS '$(last_run issue)/summary.env'"

# ---------------------------------------------------------------- trust-boundary refusals before submission
keychain "$OTHER_SK"; run issue --input "$T/approved.json"; rc=$?; keychain "$TEST_SK"
check "(3) Keychain key is not the pinned/on-chain key: refused before submission" refused $rc "signer sign refused"
ctl '{"wrong_onchain_key": true}'; run issue --input "$T/approved.json"; rc=$?; ctl
check "(3) on-chain registered key differs from the pin: refused before signing" refused $rc "is not the pinned key"
config t-other; run issue --input "$T/approved.json"; rc=$?; config
check "(2) attester alias is not the pinned attester: refused" refused $rc "not the pinned attester"
printf ' ' >>"$R/scripts/attest/profile.json"; commit "inconsistent profile"; run issue --input "$T/approved.json" --simulate-only; rc=$?; G reset -q --hard HEAD~1
check "(1) profile differs from the pinned PROFILE_SHA256: refused" refused $rc "does not match the pinned PROFILE_SHA256"
ctl '{"wrong_wasm": true}'; run issue --input "$T/approved.json"; rc=$?; ctl
check "live contract code is not the pinned WASM: refused before any step" refused $rc "is not the pinned WASM"
printf '{"format":"tzid-attest-issuance/approved-v1","subject":"%s","value":"x","expiration_time":"%s","nonce":"0"}\n' "$SUBJ" "$EXP" >"$T/bad.json"
run issue --input "$T/bad.json"; rc=$?
check "(4) approved input with an extra field is refused" refused $rc "approved input: expected exactly"
approved "$SUBJ" 'not-positive'; run issue --input "$T/approved.json"; rc=$?
check "(4) a value outside the reviewed profile is refused by the signer" refused $rc "signer message refused"
approved "$SUBJ" "" "$(( $(date +%s) + 60 ))"; run issue --input "$T/approved.json"; rc=$?
check "(4) an expiration inside the signer's 3600 s margin is refused" refused $rc "signer message refused"
approved "$ATT"; run issue --input "$T/approved.json"; rc=$?
check "subject equal to the attester is refused" refused $rc "signer message refused"
approved

# ---------------------------------------------------------------- failures after submission are recorded as FAIL
for f in no_events duplicate_create_event events_elsewhere tamper_readback; do
  ctl "{\"$f\": true}"; run issue --input "$T/approved.json"; rc=$?; ctl
  check "after confirmation, $f: run fails (result=FAIL), never PASS" \
    bash -c "[[ $rc != 0 && $(sent) == 1 ]] && grep -qx result=FAIL '$(last_run issue)/summary.env'"
done
ctl '{"fail_on_ledger": 19}'; run issue --input "$T/approved.json"; rc=$?; ctl
check "ledger rejection (InvalidNonce): LEDGER_REJECTED, result=FAIL" bash -c "[[ $rc != 0 ]] && grep -q 'LEDGER_REJECTED' '$T/out' && grep -qx result=FAIL '$(last_run issue)/summary.env'"

# ---------------------------------------------------------------- direct revocation (D5)
SIMRUN=$(ls -1d "$R"/runs/*-attest-issue-*-sim | head -1)
run revoke --issuance "$SIMRUN"; rc=$?
check "revoke: a simulation run is not an issuance" refused $rc "must be a confirmed (non-simulation) attest issue run"
run revoke --issuance "$IR" --simulate-only; rc=$?
check "revoke --simulate-only: nothing submitted, attestation still active" \
  bash -c "[[ $rc == 0 && $(sent) == 0 && '$(state "s.attestations['$UID_'].revoked")' == false ]]"
run revoke --issuance "$IR"; rc=$?
RR=$(last_run revoke)
check "revoke: confirmed; ATTEST/REVOKE event verified; stored attestation revoked" \
  bash -c "[[ $rc == 0 ]] && grep -qx result=PASS '$RR/summary.env' && grep -q '\"result\": \"VERIFIED\"' '$RR/event-verification.json' && [[ '$(state "s.attestations['$UID_'].revoked")' == true ]]"
run revoke --issuance "$IR"; rc=$?
check "revoke again: refused before submission (already revoked)" refused $rc "is not an active attestation of the pinned attester"

# ---------------------------------------------------------------- integrity
check "no policy violation recorded by the mock (every envelope signed by its source)" bash -c "[[ ! -s '$H/stub/violations' ]]"
check "the fixture's tracked files were never modified by a run" bash -c "[[ -z \$(git -C '$R' status --porcelain --untracked-files=no) ]]"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL == 0 ]]
