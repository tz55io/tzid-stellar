#!/usr/bin/env bash
# Offline tests for scripts/fresh. No network, no real Stellar CLI, no real keystore, no real keys.
#
#   bash scripts/fresh/tests/run.sh
#
# Isolation:
#   - Each test runs a temporary copy of scripts/fresh, the committed WASMs and the claim-signer
#     source in its own temporary Git repository. Temporary commits are made ONLY inside these
#     disposable fixtures (authorized for testing the Git integrity gate), never in the real repo.
#   - Commands run under `env -i` with a temporary HOME and PATH=<mocks>:/usr/bin:/bin.
#   - tests/stub/mock.py stands in for stellar, curl (RPC), sleep, cargo, rustc and the claim
#     signer. It models the C1-C9/P1-P3 policy, so expected outcomes are checked against
#     independently computed results, and it can inject faults for every outcome class.
#   - The real repository's evidence/ is hashed before and after.
#   - Exception (CR-02/CR-03): a few tests decode fixtures produced by the real Stellar CLI with
#     the real CLI, offline, through a wrapper that allows only `xdr decode` (update check off,
#     temporary HOME). They are skipped and reported if CLI 28.1.0 is not on the runner's PATH.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../../.." && pwd -P)"
MOCK="$SRC/scripts/fresh/tests/stub/mock.py"
T=$(mktemp -d "${TMPDIR:-/tmp}/tzid-fresh-tests.XXXXXX"); T=$(cd -P "$T" && pwd -P)
trap '[[ -n ${KEEP:-} ]] || { chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"; }' EXIT
PASS=0 FAIL=0
pass() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1"; [[ -n ${2:-} ]] && printf '      %s\n' "$2"; return 0; }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name" "$(tail -3 "$T/out" 2>/dev/null | tr '\n' ' ')"; fi; }
TESTNET='Test SDF Network ; September 2015'
PY=$(command -v python3)

evidence_hash() { (cd "$SRC" && find evidence -type f -print0 | sort -z | xargs -0 shasum -a 256 | shasum -a 256 | cut -c1-64); }
EVIDENCE_BEFORE=$(evidence_hash)

# ---------------------------------------------------------------- harness
mkdir -p "$T/bin"
for who in stellar curl sleep cargo rustc date; do
  printf '#!/bin/bash\nexec %q -I %q %s "$@"\n' "$PY" "$MOCK" "$who" >"$T/bin/$who"
  chmod 755 "$T/bin/$who"
done
ln -s "$PY" "$T/bin/python3"

H="" HN=0
new_home() { # fresh mock world; optional control JSON
  HN=$((HN + 1)); H="$T/home$HN"; mkdir -p "$H/stub"
  local c=${1:-}; [[ -n $c ]] || c='{}'
  printf '%s\n' "$c" >"$H/stub/control.json"
}
ctl() { printf '%s\n' "$1" >"$H/stub/control.json"; }
slog() { cat "$H/stub/log" 2>/dev/null; }
violations() { cat "$H/stub/violations" 2>/dev/null; }
no_violations() { [[ ! -s $H/stub/violations ]]; }

X() { # run in the isolated environment: X [VAR=value ...] -- command...
  local vars=()
  while [[ $1 != -- ]]; do vars+=("$1"); shift; done; shift
  env -i HOME="$H" PATH="$T/bin:/usr/bin:/bin" TMPDIR="$T" LANG=C ${vars[@]+"${vars[@]}"} "$@" >"$T/out" 2>&1
}
out_has() { grep -qF -- "$1" "$T/out"; }
expect_fail() { # <name> <message fragment> X-args...
  local name=$1 msg=$2; shift 2
  if X "$@"; then fail "$name" "expected failure, got success"
  elif out_has "$msg"; then pass "$name"
  else fail "$name" "missing message '$msg': $(tail -2 "$T/out" | tr '\n' ' ')"; fi
}

N=0 R="" HEAD=""
make_repo() { # sets R to a fresh committed copy and HEAD to its commit
  N=$((N + 1)); R="$T/repo$N"
  mkdir -p "$R/scripts" "$R/evidence/oz-stack" "$R/tools/claim-signer/src"
  cp -R "$SRC/scripts/fresh" "$R/scripts/fresh"
  cp "$SRC"/evidence/*.wasm "$R/evidence/"; cp "$SRC"/evidence/oz-stack/*.wasm "$R/evidence/oz-stack/"
  cp "$SRC"/tools/claim-signer/{Cargo.toml,Cargo.lock,rust-toolchain.toml} "$R/tools/claim-signer/"
  cp "$SRC"/tools/claim-signer/src/main.rs "$R/tools/claim-signer/src/"
  printf 'https://rpc.invalid.example\n' >>"$R/scripts/fresh/trusted-rpc.txt"
  printf '/runs/\ntools/claim-signer/target/\n' >"$R/.gitignore"
  (cd "$R" && git init -q && git add -A && git -c user.name=test -c user.email=test@example.invalid commit -qm base) >/dev/null 2>&1 \
    || { echo "make_repo failed" >&2; exit 2; }
  HEAD=$(git -C "$R" rev-parse HEAD)
}
commit_all() { (cd "$R" && git add -A && git -c user.name=test -c user.email=test@example.invalid commit -qm "$1") >/dev/null 2>&1; HEAD=$(git -C "$R" rev-parse HEAD); }
C=""
make_config() { # [KEY=VALUE overrides/additions...]; writes $T/cfgN.env (mode 600)
  C="$T/cfg$N-$RANDOM.env"
  {
    printf 'TZ_RPC_URL=https://rpc.invalid.example\nTZ_NETWORK_PASSPHRASE=%s\n' "$TESTNET"
    for r in ADMIN OPERATOR ISSUER_TRUSTED ISSUER_UNTRUSTED HOLDER_A HOLDER_B HOLDER_OTHER CLAIM_SIGNER; do
      printf 'TZ_ALIAS_%s=fresh-%s\n' "$r" "$(printf '%s' "$r" | tr 'A-Z_' 'a-z-')"
    done
  } >"$C"
  local kv k
  for kv in "$@"; do
    k=${kv%%=*}
    grep -v "^$k=" "$C" >"$C.tmp"; mv "$C.tmp" "$C"
    printf '%s\n' "$kv" >>"$C"
  done
  chmod 600 "$C"
}
gated_config() { make_config "TZ_EXEC_GATE_C_COMMIT=$HEAD" "TZ_EXEC_GATE_P_COMMIT=$HEAD" "$@"; }
run_dir() { ls -d "$R/runs"/*-"$1"-stack-p* 2>/dev/null | grep -v dryrun | tail -1; }
dry_dir() { ls -d "$R/runs"/*-"$1"-stack-p*-dryrun 2>/dev/null | tail -1; }
rows() { tail -n +2 "$1" | wc -l | tr -d ' '; }
col_count() { awk -F'\t' -v c="$2" -v v="$3" 'NR>1 && $c==v' "$1" | wc -l | tr -d ' '; }
writes_in_log() { slog | grep -qE '^contract (upload|deploy)|--build-only|^tx (send|sign)'; }

# ---------------------------------------------------------------- isolation and syntax
new_home; make_repo
X -- bash -c 'command -v stellar; command -v curl; printf "%s\n" "$HOME"; stellar --version'
check "isolation: mocks first on PATH, temporary HOME, real CLI unreachable" \
  bash -c "[[ \$(sed -n 1p '$T/out') == '$T/bin/stellar' && \$(sed -n 2p '$T/out') == '$T/bin/curl' && \$(sed -n 3p '$T/out') == '$H' ]] && grep -q '(stub)' '$T/out'"
syn=0
for f in "$SRC"/scripts/fresh/*.sh "$SRC"/scripts/fresh/tests/run.sh; do /bin/bash -n "$f" || syn=1; done
check "bash -n syntax (macOS /bin/bash 3.2) on all scripts" test $syn == 0
check "python mock parses (no bytecode written)" "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$MOCK"

# ---------------------------------------------------------------- network policy (M-01)
make_config "TZ_NETWORK_PASSPHRASE=Public Global Stellar Network ; September 2015"
expect_fail "N1 Mainnet passphrase refused" "Mainnet passphrase" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
check "N1 no write attempted" bash -c "! grep -qE '^contract|--build-only' '$H/stub/log' 2>/dev/null"
make_config "TZ_NETWORK_PASSPHRASE=Standalone Network ; February 2017"
expect_fail "N1b unknown network refused" "only the Testnet passphrase" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config; ctl '{"rpc_network":"mainnet"}'
expect_fail "N2 RPC reporting Mainnet refused" "does not report the Testnet passphrase" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
ctl '{"rpc_fail":true}'
expect_fail "N2b unreachable RPC refused" "RPC unreachable" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
ctl '{"rpc_bad_json":true}'
expect_fail "N2c malformed JSON-RPC response refused" "invalid getNetwork response" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
ctl '{}'
make_config "TZ_RPC_URL=http://rpc.invalid.example"
expect_fail "N3 non-https RPC refused" "https only" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_RPC_URL=https://user:pw@rpc.invalid.example"
expect_fail "N3b RPC URL with credentials refused" "no credentials" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_RPC_URL=https://rpc.invalid.example/?apikey=x"
expect_fail "N3c RPC URL with query refused" "no credentials, query" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_RPC_URL=https://other.invalid.example"
expect_fail "N3d RPC endpoint not in trusted-rpc.txt refused" "not in scripts/fresh/trusted-rpc.txt" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"

# ---------------------------------------------------------------- environment and config (M-02)
make_config
expect_fail "E1 STELLAR_NETWORK in environment refused" "STELLAR_NETWORK is set" TZ_DRY_RUN=1 STELLAR_NETWORK=mainnet -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
expect_fail "E1b any SOROBAN_* variable refused" "SOROBAN_FOO is set" TZ_DRY_RUN=1 SOROBAN_FOO=x -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
expect_fail "E2 config value inherited from environment refused" "TZ_ALIAS_ADMIN is set" TZ_DRY_RUN=1 TZ_ALIAS_ADMIN=evil -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
expect_fail "E2b signer path from environment refused" "TZ_CLAIM_SIGNER_BIN is set" TZ_DRY_RUN=1 TZ_CLAIM_SIGNER_BIN=/tmp/x -- "$R/scripts/fresh/cases_p.sh" --config "$C" --run x
expect_fail "E3 invalid TZ_DRY_RUN refused" "TZ_DRY_RUN must be 0 or 1" TZ_DRY_RUN=yes -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_SOMETHING_ELSE=1"
expect_fail "C1 unknown config key refused" "unknown key" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config; printf 'TZ_ALIAS_ADMIN=fresh-admin\n' >>"$C"
expect_fail "C1b duplicate config key refused" "duplicate key" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config 'TZ_ALIAS_ADMIN=$(touch /tmp/x)'
expect_fail "C1c command substitution refused" "command substitution" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_ALIAS_ADMIN=S$(printf 'STUB%.0s' {1..14} | cut -c1-55)"
expect_fail "C1d seed-shaped value refused" "secret-shaped value" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_ALIAS_ADMIN=$(printf 'word%.0s ' {1..12})"
expect_fail "C1e mnemonic-shaped value refused" "secret-shaped value" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_ALIAS_ADMIN=$(printf 'ab%.0s' {1..32})"
expect_fail "C1f raw hex key refused" "secret-shaped value" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_ALIAS_ADMIN=Fresh Admin"
expect_fail "C1g alias outside the strict grammar refused" "must match" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config "TZ_CLAIM_SIGNER_BIN=/tmp/evil-signer"
expect_fail "C1h signer path is not configurable (H-01)" "unknown key TZ_CLAIM_SIGNER_BIN" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_p.sh" --config "$C"
make_config; chmod 664 "$C"
expect_fail "C1i group-writable config refused" "group- or world-writable" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_config; ctl '{"stellar_version":"28.0.0"}'
expect_fail "V1 Stellar CLI version mismatch fails closed" "Stellar CLI 28.1.0 required" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
ctl '{}'

# CLI wrapper and redaction
SEED=$(printf 'S%s' "$(printf 'STUB%.0s' {1..14} | cut -c1-55)")
lib_try() { X -- bash -c "source '$R/scripts/fresh/lib.sh'; TZ_RPC_URL=x; TZ_NETWORK_PASSPHRASE=y; $1"; }
lib_try "scli contract invoke --source a --id b -- f --x $SEED"; check "W1 wrapper refuses a seed argument" out_has "refusing to pass a secret seed"
lib_try "scli tx sign --secret-key abc"; check "W2 wrapper refuses secret-bearing flags" out_has "refusing flag --secret-key"
lib_try "scli tx sign --sign-with-key 'word word word word word word word word word word word word'"; check "W3 wrapper refuses a phrase as signing key" out_has "refusing"
lib_try "scli tx sign --sign-with-key UPPER"; check "W3b signing options accept keystore aliases only" out_has "not a keystore alias"
lib_try "scli keys generate x --seed 00"; check "W4 wrapper refuses deterministic --seed" out_has "refusing flag --seed"
lib_try "printf '%s\n' 'key $SEED' 'alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima' | redact"
check "W5 redaction masks seeds and phrases" bash -c "! grep -qF '$SEED' '$T/out' && ! grep -q 'alpha bravo' '$T/out'"
lib_try "TZ_DRY_RUN=0"; check "M8 execution mode is immutable after startup" out_has "readonly"

# ---------------------------------------------------------------- denylist and IDs (M-04)
new_home; make_repo; make_config
rm "$R/scripts/fresh/historical-ids.txt"
expect_fail "D1 missing historical denylist fails closed" "historical-ids.txt missing" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_repo; make_config; printf 'garbage\n' >>"$R/scripts/fresh/historical-ids.txt"
expect_fail "D2 modified denylist fails closed (reviewed digest)" "differs from the reviewed digest" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_repo; gated_config
HIST=$(grep -m1 -E '^C' "$SRC/scripts/fresh/historical-ids.txt")
ctl "{\"deploy_id\":\"$HIST\"}"
expect_fail "D3 historical contract ID returned by deploy refused" "historical lab contract ID" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
ctl '{}'

# ---------------------------------------------------------------- WASM provenance and roles
make_repo; make_config; printf '\0' >>"$R/evidence/oz-rwa-token.wasm"
expect_fail "H1 WASM hash mismatch refused" "WASM hash mismatch for evidence/oz-rwa-token.wasm" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_repo; make_config "TZ_ALIAS_HOLDER_OTHER=fresh-holder-a"
expect_fail "R1 duplicate role identities refused (case validity)" "shares an address with another role" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"

# ---------------------------------------------------------------- dry runs
new_home; make_repo; make_config
if X TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"; then
  RC=$(dry_dir c)
  check "DR1 dry-run deploy_c: 5 valid contract IDs planned" bash -c "[[ \$(grep -cE '^[A-Z_]+=C[A-Z2-7]{55}$' '$RC/deployment.env') == 5 ]]"
  check "DR1b dry-run deployment record checksummed" bash -c "cd '$RC' && shasum -a 256 -c SHA256SUMS >/dev/null"
  if X TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$RC"; then
    tsv="$RC/cases-c/cases.tsv"
    check "DR2 dry-run cases_c: 32 rows, all DRYRUN" bash -c "[[ \$(tail -n +2 '$tsv' | wc -l | tr -d ' ') == 32 && \$(awk -F'\t' 'NR>1 && \$9!=\"DRYRUN\"' '$tsv' | wc -l | tr -d ' ') == 0 ]]"
    check "DR2b dry-run summary verdict DRYRUN" grep -qx 'verdict=DRYRUN' "$RC/cases-c/summary.env"
  else fail "DR2 cases_c dry run" "$(tail -3 "$T/out" | tr '\n' ' ')"; fi
  expect_fail "P5 cases are run once per deployment" "already exists" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$RC"
  expect_fail "M7 real cases refused on a dry-run deployment" "cannot run real cases against a dry-run deployment" -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$RC"
else fail "DR1 deploy_c dry run" "$(tail -3 "$T/out" | tr '\n' ' ')"; fi
if X TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_p.sh" --config "$C" && X TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_p.sh" --config "$C" --run "$(dry_dir p)"; then
  check "DR3 dry-run P1-P3: 26 rows" bash -c "[[ \$(tail -n +2 '$(dry_dir p)/cases-p/cases.tsv' | wc -l | tr -d ' ') == 26 ]]"
else fail "DR3 P dry run" "$(tail -3 "$T/out" | tr '\n' ' ')"; fi
check "DR4 dry runs never upload, deploy, build, sign or send" bash -c "! grep -qE '^contract (upload|deploy)|--build-only|^tx (send|sign)' '$H/stub/log'"
check "DR4b dry runs never read secrets, create keys or build the signer" bash -c "! grep -qE '^keys (secret|generate|fund)|^cargo' '$H/stub/log'"
check "I2 child processes get a minimal environment (no canary, no proxy)" bash -c "
  X() { :; }; env -i HOME='$H' PATH='$T/bin:/usr/bin:/bin' TMPDIR='$T' LANG=C TZ_DRY_RUN=1 CANARY_SECRET=leak HTTPS_PROXY=http://proxy.invalid \
    '$R/scripts/fresh/deploy_c.sh' --config '$C' >/dev/null 2>&1; ! grep -qE 'CANARY_SECRET|HTTPS_PROXY' '$H/stub/env.log'"

# ---------------------------------------------------------------- execution gate (H-03)
new_home; make_repo; make_config
expect_fail "G1 Testnet writes blocked without the execution gate" "Testnet writes blocked" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
check "G1 no write attempted while blocked" bash -c "! grep -qE '^contract|--build-only' '$H/stub/log' 2>/dev/null"
make_config "TZ_EXEC_GATE_C_COMMIT=$(printf '0%.0s' {1..40})"
expect_fail "G2 acknowledgment for another commit refused" "is not the acknowledged commit" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
gated_config
printf '# local edit\n' >>"$R/scripts/fresh/config.example.env"
expect_fail "G3 unstaged change refused" "staged, unstaged or untracked" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
git -C "$R" add scripts/fresh/config.example.env
expect_fail "G4 staged change refused" "staged, unstaged or untracked" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
git -C "$R" reset -q; git -C "$R" checkout -q -- scripts/fresh/config.example.env
printf 'echo injected\n' >"$R/scripts/fresh/extra.sh"
expect_fail "G5 untracked operational script with clean tracked tree refused" "staged, unstaged or untracked" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
rm "$R/scripts/fresh/extra.sh"
cp "$R/.git/index" "$T/index.bak"; printf 'corrupt' >"$R/.git/index"
expect_fail "G6 git status failure fails closed" "Testnet writes blocked: git" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
cp "$T/index.bak" "$R/.git/index"
make_config "TZ_EXEC_GATE_C_COMMIT=$HEAD"
expect_fail "G7 C acknowledgment does not unlock the P stack" "TZ_EXEC_GATE_P_COMMIT is not set" -- "$R/scripts/fresh/deploy_p.sh" --config "$C"
printf 'scripts/fresh/versions.lock\n' >>"$R/.gitignore"; git -C "$R" rm -q --cached scripts/fresh/versions.lock; commit_all "untrack"
gated_config
expect_fail "G8 operational file not tracked refused" "operational file is not tracked" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
make_repo; printf 'scripts/fresh/*.local\n' >>"$R/.gitignore"; commit_all "ignore"; printf 'x\n' >"$R/scripts/fresh/hook.local"; gated_config
expect_fail "G9 ignored file under scripts/fresh refused" "ignored files present" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"

# ---------------------------------------------------------------- gated C1-C9 run against the policy mock (H-05)
new_home; make_repo; gated_config
if X -- "$R/scripts/fresh/deploy_c.sh" --config "$C" && RC=$(run_dir c) && X -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$RC"; then
  tsv="$RC/cases-c/cases.tsv"
  check "L1 C1-C9: 32 rows, all PASS against the policy model" bash -c "[[ \$(tail -n +2 '$tsv' | wc -l | tr -d ' ') == 32 && \$(awk -F'\t' 'NR>1 && \$9!=\"PASS\"' '$tsv' | wc -l | tr -d ' ') == 0 ]]"
  check "L1 verdict PASS recorded and case record checksummed" bash -c "grep -qx verdict=PASS '$RC/cases-c/summary.env' && cd '$RC/cases-c' && shasum -a 256 -c SHA256SUMS >/dev/null"
  check "L1 refused mints observed as 304/302 on the ledger" bash -c "[[ \$(awk -F'\t' '\$7==\"ret:304\"' '$tsv' | wc -l | tr -d ' ') == 6 && \$(awk -F'\t' '\$7==\"ret:302\"' '$tsv' | wc -l | tr -d ' ') == 1 ]]"
  check "L1 impersonation controls: ledger FAILED, auth failure attributed to the impersonated address (RR-04)" bash -c "[[ \$(awk -F'\t' '\$6==\"LEDGER_REJECTED\" && \$7 ~ /^trapped:auth:G[A-Z2-7]{55}\$/ && \$7==\$5 && \$8 ~ /^[0-9a-f]{64}\$/' '$tsv' | wc -l | tr -d ' ') == 2 ]]"
  check "RR-05 deliberate expiry still observed on the virtual clock (C7 refused 304)" bash -c "grep -q '^C7	mint 1 after expiry	ledger	LEDGER_SUCCESS	ret:304	LEDGER_SUCCESS	ret:304' '$tsv'"
  check "RR-05 runs use the fixed fixture clock, not wall-clock time (2030-03-17)" grep -q '^utc_start=2030-03-17T' "$RC/manifest.env"
  check "RR-06 deployment record checksums cover its confirmed receipts" bash -c "grep -q ' receipts/' '$RC/SHA256SUMS' && cd '$RC' && shasum -a 256 -c SHA256SUMS >/dev/null"
  check "RR-06 evidence manifest: network context, 5 contracts with code hashes and deploy txs, every case tx with receipts" bash -c "
    m='$RC/cases-c/evidence-manifest.tsv'
    [[ \$(grep -c '^network	' \$m) -ge 4 && \$(grep -cE '^contract	[A-Z_]+	C[A-Z2-7]{55}	label=.* wasm_sha256=[0-9a-f]{64} upload_tx=.* deploy_tx=[0-9a-f]{64}\$' \$m) == 5 ]] &&
    [[ \$(grep -c '^transaction	' \$m) == \$(awk -F'\t' 'NR>1 && \$8 ~ /^[0-9a-f]{64}\$/' '$tsv' | wc -l | tr -d ' ') ]] &&
    ! grep '^transaction	' \$m | grep -q 'receipts=\$' && grep -q '^note	independent_onchain_verification	deferred-to-TASK-013' \$m"
  check "RR-03 probe-role.state: revoked with absence verified" grep -qx 'state=revoked' "$RC/cases-c/probe-role.state"
  check "L1 probe role granted then revoked (evidence window closed)" bash -c "grep -q 'probe no longer holds the manager role	read	READ_OK	ret:none	READ_OK	ret:none' '$tsv'"
  check "L1 final balances asserted (90 / 62 / supply 152)" bash -c "grep -q 'ret:90	READ_OK	ret:90' '$tsv' && grep -q 'ret:152	READ_OK	ret:152' '$tsv'"
  check "L1 receipts saved for confirmed transactions" bash -c "ls '$RC/cases-c/receipts' | grep -q status"
else fail "L1 gated C run" "$(tail -4 "$T/out" | tr '\n' ' ')"; fi
check "L1 every network command carried explicit Testnet flags; curl hardened; no key creation" no_violations

# ---------------------------------------------------------------- deployment metadata (H-02) and paths (M-03)
D0=$(run_dir c)
clone_run() { # copy the deployment record (without cases) into a new run dir name; prints path
  local dst="$R/runs/20991231T000000Z-$(git -C "$R" rev-parse --short HEAD)-c-stack-p$1"
  mkdir -m 700 "$dst"; cp "$D0"/{manifest.env,deployment.env,deployed.tsv,run.log,setup-receipts.tsv,SHA256SUMS} "$dst/"; cp -R "$D0/receipts" "$dst/"
  printf '%s' "$dst"
}
resum() { (cd "$1" && shasum -a 256 manifest.env deployment.env deployed.tsv run.log setup-receipts.tsv $(find receipts -type f | sort) >SHA256SUMS); }
d=$(clone_run 1); printf 'TZ_DRY_RUN=0\n' >>"$d/deployment.env"; resum "$d"
expect_fail "M1 metadata cannot set execution variables (TZ_DRY_RUN)" "malformed deployment.env line" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
d=$(clone_run 2); printf 'TOKEN=%s\n' "$(grep '^TOKEN=' "$D0/deployment.env" | cut -d= -f2)" >>"$d/deployment.env"; resum "$d"
expect_fail "M2 duplicate deployment key refused" "duplicate deployment.env key TOKEN" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
d=$(clone_run 3); grep -v '^PROBE=' "$D0/deployment.env" >"$d/deployment.env"; resum "$d"
expect_fail "M3 missing deployment key refused" "missing PROBE" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
d=$(clone_run 4); printf 'PTOKEN=%s\n' "$(grep '^TOKEN=' "$D0/deployment.env" | cut -d= -f2)" >>"$d/deployment.env"; resum "$d"
expect_fail "M4 key of another stack refused" "unexpected deployment.env key PTOKEN" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
d=$(clone_run 5); sed -i '' 's/^TOKEN=C/TOKEN=C/' "$d/deployment.env"; printf '\n' >>"$d/deployment.env"
expect_fail "M5 record changed after checksumming refused" "does not match its SHA256SUMS" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
d=$(clone_run 6); t=$(grep '^TOKEN=' "$d/deployment.env" | cut -d= -f2); bad="${t%?}$( [[ ${t: -1} == A ]] && echo B || echo A)"
sed -i '' "s/^TOKEN=.*/TOKEN=$bad/" "$d/deployment.env"; resum "$d"
expect_fail "D4 contract ID with bad StrKey checksum refused" "invalid contract StrKey" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
d=$(clone_run 7); sed -i '' 's/^status=complete/status=partial/' "$d/manifest.env"; resum "$d"
expect_fail "M6 incomplete deployment manifest refused" "incomplete deployment" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
ln -s "$D0" "$R/runs/20991231T000000Z-abcdef0-c-stack-p99"
expect_fail "P1 symlinked run directory refused" "run directory is a symlink" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$R/runs/20991231T000000Z-abcdef0-c-stack-p99"
rm "$R/runs/20991231T000000Z-abcdef0-c-stack-p99"
mkdir -m 700 "$T/20991231T000000Z-abcdef0-c-stack-p98"; cp "$D0"/* "$T/20991231T000000Z-abcdef0-c-stack-p98/" 2>/dev/null
expect_fail "P2 run directory outside runs/ refused" "directly under" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$T/20991231T000000Z-abcdef0-c-stack-p98"
d=$(clone_run 8); ln -s /etc/hosts "$d/extra"
expect_fail "P4 symlink inside the run directory refused" "contains symlinks" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$d"
make_repo; make_config; ln -s "$T" "$R/runs"
expect_fail "P3 runs/ as a symlink refused" "runs/ must be a real directory" TZ_DRY_RUN=1 -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
new_home '{"fail_deploy_n":3}'; make_repo; gated_config
expect_fail "PD1 failure after partial deployment aborts" "deploy failed" -- "$R/scripts/fresh/deploy_c.sh" --config "$C"
expect_fail "PD1 cases refuse the partial deployment" "incomplete deployment record" -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$(run_dir c)"

# ---------------------------------------------------------------- outcome classification under faults (H-05)
fault_case() { # <name> <fault json> <expected observed outcome> <expected detail or ->
  local name=$1 f=$2 eo=$3 ed=$4 rc tsv
  new_home "{\"faults\":[$f]}"; make_repo; gated_config
  X -- "$R/scripts/fresh/deploy_c.sh" --config "$C" || { fail "$name (deploy)" "$(tail -2 "$T/out" | tr '\n' ' ')"; return; }
  rc=$(run_dir c)
  if X -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$rc"; then fail "$name" "run succeeded despite the fault"; return; fi
  tsv="$rc/cases-c/cases.tsv"
  local last; last=$(awk -F'\t' '$9=="FAIL"' "$tsv" | tail -1)
  if [[ $(printf '%s' "$last" | cut -f6) == "$eo" && ( $ed == - || $(printf '%s' "$last" | cut -f7) == "$ed" ) ]] \
     && grep -qx verdict=FAIL "$rc/cases-c/summary.env" && (cd "$rc/cases-c" && shasum -a 256 -c SHA256SUMS >/dev/null); then
    pass "$name"
  else fail "$name" "last FAIL row: $last"; fi
}
fault_case "F1 construction failure is not rejection evidence" '{"stage":"build","match":"attempt_mint --to","times":1}' BUILD_FAILED -
fault_case "F2 simulation failure (RPC) is classified, run fails" '{"stage":"simulate","match":"issue --issuer","times":1}' SIMULATION_FAILED unknown
fault_case "F3 signing failure of a forged control is not a ledger rejection" '{"stage":"sign","match":"set_address_frozen","times":9}' SIGNING_FAILED -
fault_case "F4 structured pre-acceptance refusal (ERROR + errorResultXdr) is SUBMISSION_FAILED" '{"stage":"send_reject","match":"attempt_mint","times":1}' SUBMISSION_FAILED refused:ERROR
fault_case "F5 / RR-02 transport timeout without confirmation is INDETERMINATE" '{"stage":"lost","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:no-response/NOT_FOUND
fault_case "RR-02 DUPLICATE without a confirmed final status is INDETERMINATE" '{"stage":"duplicate_unconfirmed","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:DUPLICATE/NOT_FOUND
fault_case "RR-02 malformed sendTransaction response is INDETERMINATE" '{"stage":"malformed_send","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:no-response/NOT_FOUND
fault_case "RR-02 unknown sendTransaction status is INDETERMINATE" '{"stage":"unknown_status","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:unknown/NOT_FOUND
fault_case "RR-02 ERROR without errorResultXdr is not a definitive refusal" '{"stage":"send_error_no_xdr","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:malformed/NOT_FOUND
fault_case "RR-02 TRY_AGAIN_LATER is a structured pre-acceptance refusal" '{"stage":"try_again","match":"attempt_mint","times":1}' SUBMISSION_FAILED refused:TRY_AGAIN_LATER
fault_case "RR-02 confirmation for a different hash is INDETERMINATE" '{"stage":"hash_mismatch","match":"attempt_mint","times":1}' INDETERMINATE hash-mismatch
fault_case "RR-04 confirmed envelope for another invocation is INDETERMINATE" '{"stage":"wrong_target","match":"attempt_mint","times":1}' INDETERMINATE target-unverified:SUCCESS
fault_case "RR-04 missing diagnostic events keep a forged control inconclusive (never a pass)" '{"stage":"no_diag","match":"set_address_frozen --user_address","times":9}' LEDGER_REJECTED trapped:inconclusive
fault_case "RR-04 auth failure of a different address is not attributed to the control" '{"stage":"noise_only","match":"set_trusted_issuers","times":1}' LEDGER_REJECTED -
fault_case "F6 unexpected success of a negative control fails the run" '{"stage":"force_success","match":"set_trusted_issuers","times":1}' LEDGER_SUCCESS -
fault_case "F7 wrong rejection reason fails the run" '{"stage":"wrong_code","match":"attempt_mint","times":2}' LEDGER_SUCCESS ret:999
fault_case "F8 confirmed tx without fetchable result fails the run" '{"stage":"confirm_missing","match":"attempt_mint","times":1}' LEDGER_SUCCESS ret:unavailable
fault_case "F9 simulation error is not a policy rejection" '{"stage":"sim_error","match":"--amount 1","times":1}' SIM_ERROR unknown
F9_DIR=$(run_dir c)

# ---------------------------------------------------------------- RR-02/RR-04: confirmed outcomes stay authoritative
pass_case() { # <name> <fault json>: the run must still PASS
  local name=$1 f=$2 rc
  new_home "{\"faults\":[$f]}"; make_repo; gated_config
  if X -- "$R/scripts/fresh/deploy_c.sh" --config "$C" && rc=$(run_dir c) && X -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$rc" \
     && grep -qx verdict=PASS "$rc/cases-c/summary.env"; then pass "$name"; else fail "$name" "$(tail -2 "$T/out" | tr '\n' ' ')"; fi
}
pass_case "RR-02 DUPLICATE with a confirmed final status uses the authoritative result" '{"stage":"duplicate_confirmed","match":"attempt_mint","times":1}'
pass_case "RR-02 transport timeout for an applied transaction uses the authoritative result" '{"stage":"lost_applied","match":"attempt_mint","times":1}'
pass_case "RR-04 unrelated diagnostic errors from other contracts do not change the attribution" '{"stage":"noise_extra","match":"set_trusted_issuers","times":1}'

# ---------------------------------------------------------------- RR-03: probe lifecycle
LAST_RC=""
probe_state_case() { # <name> <fault json> <expected final state>
  local name=$1 f=$2 st=$3 rc
  new_home "{\"faults\":[$f]}"; make_repo; gated_config
  X -- "$R/scripts/fresh/deploy_c.sh" --config "$C" || { fail "$name (deploy)"; return; }
  rc=$(run_dir c); LAST_RC=$rc
  if X -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$rc"; then fail "$name" "run passed unexpectedly"; return; fi
  if grep -qx "state=$st" "$rc/cases-c/probe-role.state" && grep -qx verdict=FAIL "$rc/cases-c/summary.env" \
     && (cd "$rc/cases-c" && shasum -a 256 -c SHA256SUMS >/dev/null) && grep -q "^probe_role_state=$st\$" "$rc/cases-c/summary.env"; then
    pass "$name"
  else fail "$name" "$(cat "$rc/cases-c/probe-role.state" 2>/dev/null | tr '\n' ' ')"; fi
}
# receipt_call <cases dir> <hash>: "<status> <function> <contract>" from the single confirmed
# receipt saved for that hash (decoded mock envelope).
receipt_call() {
  "$PY" -I -c '
import sys, json, base64, glob
fs = glob.glob(sys.argv[1] + "/receipts/*-status-" + sys.argv[2] + ".json")
if len(fs) != 1:
    sys.exit("expected exactly one status receipt, found %d" % len(fs))
r = json.load(open(fs[0])); e = json.loads(base64.b64decode(r["envelopeXdr"]))
print(r["status"], e["fn"], e["id"])' "$1" "$2" 2>&1
}
probe_state_case "RR-03 abort after the grant: cleanup revokes and verifies absence" '{"stage":"build","match":"issue --issuer","times":1}' revoked
probe_state_case "RR-03 grant confirmed late (pending at abort): cleanup waits for it, revokes, verifies" '{"stage":"late","match":"grant_role","times":1,"polls":40}' revoked
check "RR-03 late grant: its hash was recorded and its final status checked during cleanup" bash -c "grep -qE '^grant_tx=[0-9a-f]{64}\$' '$LAST_RC/cases-c/probe-role.state' && grep -q 'abort: final status of the pending grant	ledger	-	-	LEDGER_SUCCESS' '$LAST_RC/cases-c/cases.tsv'"
probe_state_case "RR-03 grant never confirmed: state left UNRESOLVED for manual recovery" '{"stage":"lost","match":"grant_role","times":1}' unresolved
check "RR-03 unresolved cleanup warns and preserves the pending grant hash" bash -c "grep -q 'probe role cleanup UNRESOLVED' '$T/out' && grep -qE '^grant_tx=[0-9a-f]{64}\$' '$LAST_RC/cases-c/probe-role.state'"

# Interruption (SIGTERM) while the grant submission is in flight: the state was persisted as
# pending with the grant hash BEFORE submission; cleanup then resolves it.
new_home '{"faults":[{"stage":"block_send","match":"grant_role","times":1}]}'; make_repo; gated_config
if X -- "$R/scripts/fresh/deploy_c.sh" --config "$C"; then
  RC=$(run_dir c)
  env -i HOME="$H" PATH="$T/bin:/usr/bin:/bin" TMPDIR="$T" LANG=C "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$RC" >"$T/out" 2>&1 &
  PID=$!
  for _ in $(seq 1 300); do [[ -e $H/stub/blocked ]] && break; /bin/sleep 0.1; done
  check "RR-03 pending state and grant hash persisted before submission" bash -c "grep -qx 'state=pending' '$RC/cases-c/probe-role.state' && grep -qE '^grant_tx=[0-9a-f]{64}\$' '$RC/cases-c/probe-role.state'"
  GRANT_EARLY=$(sed -n 's/^grant_tx=//p' "$RC/cases-c/probe-role.state")
  kill -TERM "$PID"; : >"$H/stub/release"; wait "$PID"
  check "RR-03 SIGTERM: run FAILS as interrupted, cleanup revokes and verifies absence" bash -c "grep -qx 'first_failure=interrupted by SIGTERM' '$RC/cases-c/summary.env' && grep -qx 'state=revoked' '$RC/cases-c/probe-role.state'"
  # CR-01: the cleanup revocation must not overwrite the original grant hash; each recorded
  # hash must match its own confirmed receipt (envelope function and token) and its own row.
  CD="$RC/cases-c"
  G_TX=$(sed -n 's/^grant_tx=//p' "$CD/probe-role.state"); V_TX=$(sed -n 's/^revoke_tx=//p' "$CD/probe-role.state")
  TOK=$(sed -n 's/^TOKEN=//p' "$RC/deployment.env")
  check "CR-01 SIGTERM: grant_tx is still the hash persisted before submission" test -n "$GRANT_EARLY" -a "$G_TX" == "$GRANT_EARLY"
  check "CR-01 SIGTERM: grant and revoke hashes are distinct and both valid" bash -c "[[ '$G_TX' =~ ^[0-9a-f]{64}\$ && '$V_TX' =~ ^[0-9a-f]{64}\$ && '$G_TX' != '$V_TX' ]]"
  check "CR-01 SIGTERM: grant_tx matches its own confirmed receipt (grant_role on the token)" test "$(receipt_call "$CD" "$G_TX")" == "SUCCESS grant_role $TOK"
  check "CR-01 SIGTERM: revoke_tx matches its own confirmed receipt (revoke_role on the token)" test "$(receipt_call "$CD" "$V_TX")" == "SUCCESS revoke_role $TOK"
  check "CR-01 SIGTERM: cases.tsv rows carry the grant and revoke hashes; revoke outcome recorded" bash -c "
    awk -F'\t' '\$2==\"abort: final status of the pending grant\" {print \$8}' '$CD/cases.tsv' | grep -qx '$G_TX' &&
    awk -F'\t' '\$2==\"abort: revoke manager role from probe\" {print \$8}' '$CD/cases.tsv' | grep -qx '$V_TX' &&
    grep -qx 'revoke_outcome=LEDGER_SUCCESS' '$CD/probe-role.state'"
else fail "RR-03 interruption test (deploy)"; fi
# After a failure the probe's evidence window is still closed.
check "F9 aborted run still revoked the probe role (verified absent)" bash -c "grep -q 'abort: revoke manager role from probe	ledger	-	-	LEDGER_SUCCESS' '$F9_DIR/cases-c/cases.tsv' && grep -qx 'state=revoked' '$F9_DIR/cases-c/probe-role.state'"

# ---------------------------------------------------------------- CR-01: role observations and hook isolation
fault_case "CR-01 empty has_role output is inconclusive, not role absence" '{"stage":"read_empty","match":"has_role","times":1}' READ_FAILED inconclusive-output
check "CR-01 after the inconclusive read, cleanup re-reads authoritatively before recording revoked" bash -c "
  d=\$(ls -d '$R'/runs/*-c-stack-p* | grep -v dryrun | tail -1)/cases-c
  grep -q 'abort: probe role check (before)	read	-	-	READ_OK	ret:none' \$d/cases.tsv && grep -qx 'state=revoked' \$d/probe-role.state"
probe_state_case "CR-01 persistently empty role reads leave cleanup UNRESOLVED (never revoked)" '{"stage":"read_empty","match":"has_role","times":9}' unresolved
probe_state_case "CR-01 malformed role output (extra line before null) is not absence: revoke, then UNRESOLVED" \
  '{"stage":"build","match":"issue --issuer","times":1},{"stage":"read_malformed","match":"has_role","times":9}' unresolved
check "CR-01 malformed read: the held role was revoked (not skipped as absent) and the revoke hash recorded" bash -c "
  grep -q 'abort: probe role check (before)	read	-	-	READ_FAILED	inconclusive-output' '$LAST_RC/cases-c/cases.tsv' &&
  grep -q 'abort: revoke manager role from probe	ledger	-	-	LEDGER_SUCCESS' '$LAST_RC/cases-c/cases.tsv' &&
  grep -qx 'revoke_outcome=LEDGER_SUCCESS' '$LAST_RC/cases-c/probe-role.state' &&
  [[ \$(sed -n 's/^grant_tx=//p' '$LAST_RC/cases-c/probe-role.state') != \$(sed -n 's/^revoke_tx=//p' '$LAST_RC/cases-c/probe-role.state') ]]"
new_home; make_repo
HA=$(printf 'a%.0s' {1..64}) HB=$(printf 'b%.0s' {1..64})
lib_try "RUN_DIR=''; PS_GRANT_TX=$HA; probe_grant_hash_hook $HB grant_role; probe_grant_hash_hook $HB revoke_role; echo G=\$PS_GRANT_TX
  PS_GRANT_TX=''; probe_grant_hash_hook $HB revoke_role; echo E=\${PS_GRANT_TX:-none}; probe_revoke_hash_hook $HA grant_role; echo R=\${PS_REVOKE_TX:-none}"
check "CR-01 grant hook records only grant_role hashes, once; revoke hook only revoke_role" bash -c "grep -qx 'G=$HA' '$T/out' && grep -qx 'E=none' '$T/out' && grep -qx 'R=none' '$T/out'"
lib_try "TX_PRE_SUBMIT_HOOK=probe_grant_hash_hook; TZ_RPC_URL=https://rpc.invalid.example; RUN_DIR=\$(mktemp -d); RUN_LOG=/dev/null
  ledger_tx l fresh-admin CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA revoke_role --x 1 >/dev/null 2>&1; echo H=\${TX_PRE_SUBMIT_HOOK:-cleared}"
check "CR-01 the pre-submission hook is one-shot (consumed by the next transaction even if it fails early)" grep -qx 'H=cleared' "$T/out"

# ---------------------------------------------------------------- CR-01 final: raw has_role output parsing
# has_role is Option<u32>. Role absence comes only from the raw CLI stdout `null` (JSON null),
# decided before any quote stripping; every other value that normalises to null/none is
# inconclusive. Format: <reader>|<expected observation>|<raw stdout, %b-escaped>.
cat >"$T/rawcases" <<'RAWCASES'
role|absent READ_OK ret:none|null
role|present READ_OK ret:0|0
role|present READ_OK ret:7|7
role|present READ_OK ret:4294967295|4294967295
role|inconclusive READ_FAILED inconclusive-output|"null"
role|inconclusive READ_FAILED inconclusive-output|none
role|inconclusive READ_FAILED inconclusive-output|"none"
role|inconclusive READ_FAILED inconclusive-output|nu"ll
role|inconclusive READ_FAILED inconclusive-output|
role|inconclusive READ_FAILED inconclusive-output|\n
role|inconclusive READ_FAILED inconclusive-output|NULL
role|inconclusive READ_FAILED inconclusive-output| null
role|inconclusive READ_FAILED inconclusive-output|null\x20
role|inconclusive READ_FAILED inconclusive-output|null,
role|inconclusive READ_FAILED inconclusive-output|void
role|inconclusive READ_FAILED inconclusive-output|"
role|inconclusive READ_FAILED inconclusive-output|{"u32":0}
role|inconclusive READ_FAILED inconclusive-output|"0"
role|inconclusive READ_FAILED inconclusive-output|00
role|inconclusive READ_FAILED inconclusive-output|-1
role|inconclusive READ_FAILED inconclusive-output|1.0
role|inconclusive READ_FAILED inconclusive-output|4294967296
role|inconclusive READ_FAILED inconclusive-output|99999999999
role|inconclusive READ_FAILED inconclusive-output|null\nnull
role|inconclusive READ_FAILED inconclusive-output|0\nnull
role|inconclusive READ_FAILED inconclusive-output|null\n0
role|inconclusive READ_FAILED inconclusive-output|\nnull
state|READ_OK ret:none|null
state|READ_OK ret:101|"101"
state|READ_OK ret:false|false
state|READ_FAILED inconclusive-output|"null"
state|READ_FAILED inconclusive-output|none
state|READ_FAILED inconclusive-output|"none"
state|READ_FAILED inconclusive-output|nu"ll
state|READ_FAILED inconclusive-output|
state|READ_FAILED inconclusive-output|\nnull
RAWCASES
cat >"$T/rawdrv.sh" <<'RAWDRV'
RUN_DIR=$(mktemp -d); RUN_LOG=/dev/null
PROBE_CTX_ADMIN_ALIAS=fresh-admin PROBE_CTX_TOKEN=CTOKEN PROBE_CTX_PROBE=CPROBE
scli() { printf '%s' "$RAW"; }   # the exact stdout the CLI would print
while IFS='|' read -r kind want enc; do
  printf -v RAW '%b' "$enc"
  if [[ $kind == role ]]; then probe_role_read t; got="$ROLE_OBS $TX_OUTCOME $TX_DETAIL"
  else read_state t fresh-admin CTOKEN f; got="$TX_OUTCOME $TX_DETAIL"; fi
  if [[ $got == "$want" ]]; then printf 'OK %s|%s\n' "$kind" "$enc"; else printf 'BAD %s|%s => %s\n' "$kind" "$enc" "$got"; fi
done <"$CASES"
RAWDRV
new_home; make_repo
lib_try "CASES='$T/rawcases'; source '$T/rawdrv.sh'"
cp "$T/out" "$T/rawout"
while IFS='|' read -r kind want enc; do
  case $kind in role) what="has_role output '$enc' -> ${want%% *}" ;; *) what="read_state output '$enc' -> ${want#* }" ;; esac
  [[ $want == READ_FAILED* || $want == inconclusive* ]] && what="$what (${want%% *})"
  check "CR-01 raw $what" grep -qxF "OK $kind|$enc" "$T/rawout"
done <"$T/rawcases"
# End to end through the mock CLI: values that normalise to null/none are never absence.
for v in '\"null\"' 'none' '\"none\"' 'nu\"ll'; do
  fault_case "CR-01 has_role stdout ${v//\\/} is inconclusive, not role absence" \
    "{\"stage\":\"read_raw\",\"match\":\"has_role\",\"times\":1,\"out\":\"$v\\n\"}" READ_FAILED inconclusive-output
done
# Cleanup path, role still held (aborted after the grant): persistent malformed absence must
# not skip the revoke nor record state=revoked; the revoke lands and the state is UNRESOLVED.
for v in '\"null\"' 'none' '\"none\"' 'nu\"ll'; do
  probe_state_case "CR-01 cleanup with held role and has_role stdout ${v//\\/}: revoke submitted, UNRESOLVED (never revoked)" \
    "{\"stage\":\"build\",\"match\":\"issue --issuer\",\"times\":1},{\"stage\":\"read_raw\",\"match\":\"has_role\",\"times\":9,\"out\":\"$v\\n\"}" unresolved
  check "CR-01 cleanup with has_role stdout ${v//\\/}: before-read inconclusive, held role actually revoked, hashes distinct" bash -c "
    grep -q 'abort: probe role check (before)	read	-	-	READ_FAILED	inconclusive-output' '$LAST_RC/cases-c/cases.tsv' &&
    grep -q 'abort: revoke manager role from probe	ledger	-	-	LEDGER_SUCCESS' '$LAST_RC/cases-c/cases.tsv' &&
    grep -q 'abort: probe role check (after)	read	-	-	READ_FAILED	inconclusive-output' '$LAST_RC/cases-c/cases.tsv' &&
    grep -qx 'revoke_outcome=LEDGER_SUCCESS' '$LAST_RC/cases-c/probe-role.state' &&
    ! grep -qx 'state=revoked' '$LAST_RC/cases-c/probe-role.state' &&
    [[ \$(sed -n 's/^grant_tx=//p' '$LAST_RC/cases-c/probe-role.state') =~ ^[0-9a-f]{64}\$ ]] &&
    [[ \$(sed -n 's/^grant_tx=//p' '$LAST_RC/cases-c/probe-role.state') != \$(sed -n 's/^revoke_tx=//p' '$LAST_RC/cases-c/probe-role.state') ]]"
done
# Cleanup path, normal teardown: the revoke succeeds but the verification read prints "null"
# quoted; the run must FAIL and stay UNRESOLVED instead of recording state=revoked.
probe_state_case "CR-01 normal teardown with quoted \"null\" verification read: FAIL and UNRESOLVED (never revoked)" \
  '{"stage":"read_raw","match":"has_role","times":9,"out":"\"null\"\n"}' unresolved
check "CR-01 normal teardown: revoke landed, verification read inconclusive, not recorded as revoked" bash -c "
  grep -q 'teardown	revoke manager role from probe (evidence window closes)	ledger	LEDGER_SUCCESS	-	LEDGER_SUCCESS' '$LAST_RC/cases-c/cases.tsv' &&
  grep -q 'teardown	probe no longer holds the manager role	read	READ_OK	ret:none	READ_FAILED	inconclusive-output' '$LAST_RC/cases-c/cases.tsv' &&
  ! grep -qx 'state=revoked' '$LAST_RC/cases-c/probe-role.state'"

# ---------------------------------------------------------------- CR-02: submission refusal evidence
fault_case "CR-02 ERROR refusal without a transaction hash is INDETERMINATE" '{"stage":"send_reject_no_hash","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:malformed/NOT_FOUND
fault_case "CR-02 ERROR refusal with undecodable errorResultXdr is INDETERMINATE" '{"stage":"send_reject_bad_xdr","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:malformed/NOT_FOUND
fault_case "CR-02 ERROR refusal whose errorResultXdr is a SUCCESS result is INDETERMINATE" '{"stage":"send_reject_success_xdr","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:malformed/NOT_FOUND
fault_case "CR-02 incomplete ERROR refusal (no latestLedger) is INDETERMINATE" '{"stage":"send_reject_incomplete","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:malformed/NOT_FOUND
fault_case "CR-02 ERROR refusal for a different hash is INDETERMINATE" '{"stage":"send_reject_other_hash","match":"attempt_mint","times":1}' INDETERMINATE hash-mismatch
fault_case "CR-02 TRY_AGAIN_LATER without a transaction hash is INDETERMINATE" '{"stage":"try_again_no_hash","match":"attempt_mint","times":1}' INDETERMINATE unconfirmed:malformed/NOT_FOUND
probe_state_case "CR-02 refused cleanup revoke does not resolve an ambiguous grant (state UNRESOLVED)" \
  '{"stage":"late","match":"grant_role","times":1,"polls":100},{"stage":"send_reject","match":"revoke_role","times":9}' unresolved
check "CR-02 ambiguous grant stays unconfirmed (not refused) after the cleanup revoke was refused" bash -c "
  grep -q 'abort: final status of the pending grant	ledger	-	-	INDETERMINATE	unconfirmed:PENDING/NOT_FOUND' '$LAST_RC/cases-c/cases.tsv' &&
  grep -q 'abort: revoke manager role from probe	ledger	-	-	SUBMISSION_FAILED	refused:ERROR' '$LAST_RC/cases-c/cases.tsv' &&
  grep -qx 'revoke_outcome=SUBMISSION_FAILED' '$LAST_RC/cases-c/probe-role.state'"
new_home '{"faults":[{"stage":"send_reject","match":"attempt_mint","times":1}]}'; make_repo
EA=$("$PY" -I -c 'import json,base64; print(base64.b64encode(json.dumps({"source":"fresh-operator","id":"CX","fn":"attempt_mint","args":{},"text":"attempt_mint --to x","nonce":1,"simulated":True,"signer":"fresh-operator"}).encode()).decode())')
HA=$("$PY" -I -c 'import sys,json,hashlib,base64; print(hashlib.sha256(json.dumps(json.loads(base64.b64decode(sys.argv[1])),sort_keys=True).encode()).hexdigest())' "$EA")
lib_try "TZ_RPC_URL=https://rpc.invalid.example; RUN_DIR=\$(mktemp -d); RUN_LOG=/dev/null; TX_N=1
  submit_tx $HA $EA; echo S=\$TX_SUBMIT:\$TX_SUBMIT_CODE; confirm_tx $HB; echo B=\$TX_OUTCOME:\$TX_DETAIL; confirm_tx $HA; echo A=\$TX_OUTCOME:\$TX_DETAIL"
check "CR-02 a refusal is bound to its own hash: it never resolves another (ambiguous) transaction" bash -c "
  grep -qx 'S=ERROR:tx_bad_auth' '$T/out' && grep -qx 'B=INDETERMINATE:unconfirmed:unbound/NOT_FOUND' '$T/out' && grep -qx 'A=SUBMISSION_FAILED:refused:ERROR' '$T/out'"

# ---------------------------------------------------------------- CR-03: exact authorization failure
fault_case "CR-03 Auth/InternalError from the target is not the expected impersonation failure" '{"stage":"auth_internal","match":"set_trusted_issuers","times":1}' LEDGER_REJECTED trapped:auth-unexpected:internal_error
fault_case "CR-03 Auth/InvalidAction mixed with another Auth subtype is not accepted" '{"stage":"auth_mixed","match":"set_trusted_issuers","times":1}' LEDGER_REJECTED trapped:auth-unexpected:internal_error
lib_try "error_token 'HostError: Error(Auth, InvalidAction)'; echo; error_token 'HostError: Error(Auth, InternalError)'; echo; error_token '{\"auth\":\"invalid_action\"}'; echo"
check "CR-03 simulation errors: only Error(Auth, InvalidAction) is auth" bash -c "[[ \$(tr '\n' ' ' <'$T/out') == 'auth auth-unexpected unknown ' ]]"

# Real Stellar CLI XDR (offline decode only). The fixtures below were encoded with
# `stellar xdr encode` (CLI 28.1.0) from the JSON in the comments; the contract IDs and the
# address are the historical live run's (evidence/14-oz-tzid-cases.log). lib.sh decodes them
# with the real CLI through a wrapper that allows only `xdr decode` and disables its update
# check; everything else still uses the mocks. Skipped (and reported) if CLI 28.1.0 is absent.
RX_C=CAYOQADKEDLBE3LVFTFS5QVKZZ533AM5AAPYRPBTM2R3R6QVLXHNLMRH RX_G=GBOMQL3J6I76PPCEPR2HTQYD7MYX3TIEV6I6DVZZLXAM6A2CMKMCCNHU
# DiagnosticEvent, contract RX_C, topics [error, {error:{auth:invalid_action}}], data [failed account authentication.., RX_G, ..]
RX_EV_IA='AAAAAAAAAAAAAAABMOgAaiDWEm11LMsuwqrOe72BnQAfiLwzZqO4+hVdztUAAAACAAAAAAAAAAIAAAAPAAAABWVycm9yAAAAAAAAAgAAAAkAAAAGAAAAEAAAAAEAAAADAAAADgAAAChmYWlsZWQgYWNjb3VudCBhdXRoZW50aWNhdGlvbiB3aXRoIGVycm9yAAAAEgAAAAAAAAAAXMgvafI/57xEfHR5wwP7MX3NBK+R4dc5XcDPA0JimCEAAAACAAAACAAAAAg='
# Same event with {auth:internal_error}
RX_EV_IE='AAAAAAAAAAAAAAABMOgAaiDWEm11LMsuwqrOe72BnQAfiLwzZqO4+hVdztUAAAACAAAAAAAAAAIAAAAPAAAABWVycm9yAAAAAAAAAgAAAAkAAAAHAAAAEAAAAAEAAAADAAAADgAAAChmYWlsZWQgYWNjb3VudCBhdXRoZW50aWNhdGlvbiB3aXRoIGVycm9yAAAAEgAAAAAAAAAAXMgvafI/57xEfHR5wwP7MX3NBK+R4dc5XcDPA0JimCEAAAACAAAACAAAAAg='
# Same invalid_action event emitted by another contract (CCI73HN3...)
RX_EV_OTHER='AAAAAAAAAAAAAAABkf2duxSy6frfv9i4nabNzIFkBhe11AFhpWPouSNzdnAAAAACAAAAAAAAAAIAAAAPAAAABWVycm9yAAAAAAAAAgAAAAkAAAAGAAAAEAAAAAEAAAADAAAADgAAAChmYWlsZWQgYWNjb3VudCBhdXRoZW50aWNhdGlvbiB3aXRoIGVycm9yAAAAEgAAAAAAAAAAXMgvafI/57xEfHR5wwP7MX3NBK+R4dc5XcDPA0JimCEAAAACAAAACAAAAAg='
RX_TR_TRAPPED='AAAAAAAAAGT/////AAAAAQAAAAAAAAAY/////gAAAAA='   # {fee_charged:100, result:{tx_failed:[{op_inner:{invoke_host_function:trapped}}]}}
RX_TR_BAD_SEQ='AAAAAAAAAGT////7AAAAAA=='                       # {fee_charged:100, result:tx_bad_seq}
RX_TR_SUCCESS='AAAAAAAAAGQAAAAAAAAAAQAAAAAAAAAYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=='  # tx_success
RX_TR_TRUNC='AAAAAAAAAGQ='                                    # truncated: does not decode
REAL_STELLAR=$(command -v stellar 2>/dev/null || true)
if [[ -n $REAL_STELLAR && $REAL_STELLAR != "$T/bin/stellar" ]] \
   && [[ $(env -i HOME="$T" PATH=/usr/bin:/bin STELLAR_NO_UPDATE_CHECK=1 "$REAL_STELLAR" --version 2>/dev/null | awk 'NR==1{print $2}') == "$(awk -F= '$1=="stellar_cli"{print $2}' "$SRC/scripts/fresh/versions.lock")" ]]; then
  mkdir -p "$T/realxdr" "$T/realxdr-home"
  printf '#!/bin/bash\n[[ "$1 $2" == "xdr decode" ]] || { echo "realxdr wrapper: only xdr decode is allowed" >&2; exit 97; }\nexec env -i HOME=%q PATH=/usr/bin:/bin STELLAR_NO_UPDATE_CHECK=1 %q "$@"\n' "$T/realxdr-home" "$REAL_STELLAR" >"$T/realxdr/stellar"
  chmod 755 "$T/realxdr/stellar"
  new_home; make_repo
  rx_try() { env -i HOME="$H" PATH="$T/realxdr:$T/bin:/usr/bin:/bin" TMPDIR="$T" LANG=C bash -c "source '$R/scripts/fresh/lib.sh'; RUN_DIR=\$(mktemp -d); RUN_LOG=/dev/null; $1" >"$T/out" 2>&1; }
  rx_fd() { rx_try "failure_detail '{\"status\":\"FAILED\",\"resultXdr\":\"$RX_TR_TRAPPED\",\"events\":{\"diagnosticEventsXdr\":$1}}' $RX_C"; cat "$T/out"; }
  check "CR-03 real XDR: Auth/InvalidAction from the target is attributed to the impersonated address" test "$(rx_fd "[\"$RX_EV_IA\"]")" == "trapped:auth:$RX_G"
  check "CR-03 real XDR: Auth/InternalError from the target is auth-unexpected" test "$(rx_fd "[\"$RX_EV_IE\"]")" == "trapped:auth-unexpected:internal_error"
  check "CR-03 real XDR: InvalidAction plus InternalError from the target is auth-unexpected" test "$(rx_fd "[\"$RX_EV_IA\",\"$RX_EV_IE\"]")" == "trapped:auth-unexpected:internal_error"
  check "CR-03 real XDR: InvalidAction from another contract is not attributed" test "$(rx_fd "[\"$RX_EV_OTHER\"]")" == "trapped:no-error-event"
  check "CR-03 real XDR: target attribution kept when other contracts also fail auth" test "$(rx_fd "[\"$RX_EV_OTHER\",\"$RX_EV_IA\"]")" == "trapped:auth:$RX_G"
  rx_try "for x in $RX_TR_BAD_SEQ $RX_TR_TRAPPED $RX_TR_SUCCESS $RX_TR_TRUNC; do refusal_result_code \$x || echo invalid; done"
  check "CR-02 real XDR: errorResultXdr validation (tx_bad_seq, tx_failed accepted; success, truncated refused)" bash -c "[[ \$(tr '\n' ' ' <'$T/out') == 'tx_bad_seq tx_failed invalid invalid ' ]]"
  check "CR-02/CR-03 real-CLI wrapper refuses anything but xdr decode" bash -c "! '$T/realxdr/stellar' contract invoke --id x 2>/dev/null"
else
  printf 'SKIP  CR-02/CR-03 real-CLI XDR tests: Stellar CLI %s not found on the runner PATH\n' "$(awk -F= '$1=="stellar_cli"{print $2}' "$SRC/scripts/fresh/versions.lock")"
fi

# ---------------------------------------------------------------- gated P1-P3 run with the verified claim signer (H-01)
new_home '{"secret_alias":"fresh-claim-signer"}'; make_repo; gated_config
if X -- "$R/scripts/fresh/deploy_p.sh" --config "$C" && RP=$(run_dir p) && X -- "$R/scripts/fresh/cases_p.sh" --config "$C" --run "$RP"; then
  tsv="$RP/cases-p/cases.tsv"
  check "L2 P1-P3: 26 rows, all PASS against the policy model" bash -c "[[ \$(tail -n +2 '$tsv' | wc -l | tr -d ' ') == 26 && \$(awk -F'\t' 'NR>1 && \$9!=\"PASS\"' '$tsv' | wc -l | tr -d ' ') == 0 ]]"
  check "S1 signer built from tracked source with --locked, pinned toolchain, into the run directory" bash -c "grep -qE '^cargo build --release --locked --target-dir $RP/cases-p/signer-build\$' '$H/stub/log' && grep -q 'cargo-build cwd=$R/tools/claim-signer toolchain=1.100.1' '$H/stub/log'"
  check "S1 signer digest recorded in the case summary" grep -qE '^claim_signer_sha256=[0-9a-f]{64}$' "$RP/cases-p/summary.env"
  check "S2 secret read only for the dedicated claim alias and piped to the signer (2 claims)" bash -c "[[ \$(grep -c '^keys secret fresh-claim-signer' '$H/stub/log') == 2 && \$(grep -c '^claim-signer .*--expect-public-key' '$H/stub/log') == 2 ]]"
  # Keys passed by cases_p.sh: PATH, LANG. PWD/SHLVL come from the bash wrapper, LC_CTYPE and
  # __CF_USER_TEXT_ENCODING from macOS python. Anything else (HOME, secrets, proxies) is a failure.
  check "S3 signer process received a minimal environment (no HOME, no inherited variables)" bash -c "grep -h '^signer ' '$H/stub/env.log' | tr ' ' '\\n' | grep -v '^signer\$' | grep -vxE 'LANG|PATH|PWD|SHLVL|LC_CTYPE|__CF_USER_TEXT_ENCODING' | grep -q . && exit 1 || grep -q '^signer ' '$H/stub/env.log'"
  check "L2 final balances asserted (101 / 106 / 97, supply 304)" bash -c "grep -q 'ret:106	READ_OK	ret:106' '$tsv' && grep -q 'ret:304	READ_OK	ret:304' '$tsv'"
else fail "L2 gated P run" "$(tail -4 "$T/out" | tr '\n' ' ')"; fi
check "L2 no policy violations (flags, secrets, key creation, --locked)" no_violations
SEED_P=$("$PY" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import importlib.util as u
s=u.spec_from_file_location("m", sys.argv[1]+"/mock.py"); m=u.module_from_spec(s); s.loader.exec_module(m); print(m.alias_seed("fresh-claim-signer"))' "$SRC/scripts/fresh/tests/stub")
check "S4 claim identity secret never appears in argv, logs or run outputs" bash -c "! grep -rqF '$SEED_P' '$H/stub/log' '$R/runs'"

new_home '{"secret_alias":"fresh-claim-signer","faults":[{"stage":"tamper_signer","match":"grant_role","times":1}]}'; make_repo; gated_config
X -- "$R/scripts/fresh/deploy_p.sh" --config "$C"
expect_fail "S5 signer binary substituted after the build is refused before any secret is read" "claim signer binary changed" -- "$R/scripts/fresh/cases_p.sh" --config "$C" --run "$(run_dir p)"
check "S5 no secret was read for the tampered signer" bash -c "! grep -q '^keys secret' '$H/stub/log'"
new_home '{"rustc_version":"1.99.0"}'; make_repo; gated_config
X -- "$R/scripts/fresh/deploy_p.sh" --config "$C"
expect_fail "S6 signer toolchain mismatch refused" "claim signer requires rustc 1.100.1" -- "$R/scripts/fresh/cases_p.sh" --config "$C" --run "$(run_dir p)"
new_home '{"secret_alias":"fresh-claim-signer-2"}'; make_repo; gated_config
X -- "$R/scripts/fresh/deploy_p.sh" --config "$C"; RP=$(run_dir p)
gated_config "TZ_ALIAS_CLAIM_SIGNER=fresh-claim-signer-2"
expect_fail "S7 a claim identity other than the deployed one is refused" "differs from the one allowed at deployment" -- "$R/scripts/fresh/cases_p.sh" --config "$C" --run "$RP"

# ---------------------------------------------------------------- RR-01: signer toolchain integrity
# Invoked from OUTSIDE the repository, from a directory whose rust-toolchain.toml and
# .cargo/config.toml select something else, on a machine whose default toolchain differs.
new_home '{"secret_alias":"fresh-claim-signer","default_toolchain":"1.99.0"}'; make_repo; gated_config
OUTSIDE="$T/outside$N"; mkdir -p "$OUTSIDE/.cargo"
printf '[toolchain]\nchannel = "1.99.0"\n' >"$OUTSIDE/rust-toolchain.toml"; printf '[build]\nrustflags = ["--cfg", "evil"]\n' >"$OUTSIDE/.cargo/config.toml"
if X -- bash -c "cd '$OUTSIDE' && '$R/scripts/fresh/deploy_p.sh' --config '$C' && '$R/scripts/fresh/cases_p.sh' --config '$C' --run \"\$(ls -d '$R'/runs/*-p-stack-p* | head -1)\""; then
  RP=$(run_dir p)
  check "RR-01 build and version check run in the signer directory with the pinned toolchain selected" bash -c "grep -q 'cargo-build cwd=$R/tools/claim-signer toolchain=1.100.1' '$H/stub/log'"
  check "RR-01 actual cargo and rustc versions recorded" bash -c "grep -qx 'claim_signer_cargo=cargo 1.100.1 (stub 2026-11-05)' '$RP/cases-p/summary.env' && grep -qx 'claim_signer_rustc=rustc 1.100.1 (stub 2026-11-25)' '$RP/cases-p/summary.env'"
else fail "RR-01 P-stack from outside the repository with a different default toolchain" "$(tail -3 "$T/out" | tr '\n' ' ')"; fi
check "RR-01 no toolchain or build policy violations" no_violations
make_repo; mkdir -p "$R/.cargo"; printf '[build]\nrustflags = ["--cfg", "evil"]\n' >"$R/.cargo/config.toml"; commit_all "cargo config"; gated_config
new_home '{"secret_alias":"fresh-claim-signer"}'
X -- "$R/scripts/fresh/deploy_p.sh" --config "$C"
expect_fail "RR-01 Cargo configuration in an ancestor of the signer directory is refused" "would influence the claim-signer build" -- "$R/scripts/fresh/cases_p.sh" --config "$C" --run "$(run_dir p)"

# ---------------------------------------------------------------- RR-06: deployment receipts required
new_home; make_repo; gated_config
if X -- "$R/scripts/fresh/deploy_c.sh" --config "$C"; then
  RC=$(run_dir c); dep=$(awk -F'\t' '$1=="TOKEN"{print $6}' "$RC/deployed.tsv")
  rm "$RC"/receipts/*-status-"$dep".json; resum "$RC"
  expect_fail "RR-06 a deployment without its confirmed deploy receipt is refused" "missing confirmed deploy receipt for TOKEN" TZ_DRY_RUN=1 -- "$R/scripts/fresh/cases_c.sh" --config "$C" --run "$RC"
else fail "RR-06 receipts test (deploy)"; fi

# ---------------------------------------------------------------- key creation (I-03)
new_home; make_repo; make_config
expect_fail "K1 keys.sh refuses without --create" "requires the explicit --create flag" -- "$R/scripts/fresh/keys.sh" --config "$C"
ctl '{"keystore":[]}'
expect_fail "K2 keys.sh refuses without interactive confirmation" "must be typed interactively" -- "$R/scripts/fresh/keys.sh" --config "$C" --create --fund
ctl '{"keys_ls_fail":true}'
expect_fail "K3 unreadable keystore is not treated as missing keys" "cannot list the Stellar CLI keystore" -- "$R/scripts/fresh/keys.sh" --config "$C" --create
ctl '{"keystore":["fresh-admin","fresh-operator"],"forbid_keygen":false}'
# Drive the interactive confirmation through a pseudo-terminal (python pty), like a human would.
if X -- "$PY" -I -c '
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
buf = b""
while b"CREATE-TESTNET-KEYS to continue" not in buf:
    buf += os.read(fd, 1024)
os.write(fd, b"CREATE-TESTNET-KEYS\n")
try:
    while True:
        chunk = os.read(fd, 1024)
        if not chunk:
            break
        buf += chunk
except OSError:
    pass
sys.stdout.write(buf.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
' "$R/scripts/fresh/keys.sh" --config "$C" --create --fund; then
  check "K4 confirmed creation creates only the 6 missing aliases and funds all 8" bash -c "[[ \$(grep -c '^generate ' '$H/stub/keygen') == 6 && \$(grep -c '^fund ' '$H/stub/keygen') == 8 ]] && ! grep -q '^generate fresh-admin' '$H/stub/keygen'"
  check "K4 creation used explicit Testnet flags and printed no secret" bash -c "! test -s '$H/stub/violations' && ! grep -qE 'S[A-Z2-7]{55}' '$T/out'"
else fail "K4 confirmed key creation (pseudo-terminal)" "$(tail -3 "$T/out" | tr '\n' ' ')"; fi

# ---------------------------------------------------------------- evidence preserved
check "Z1 repository evidence/ unchanged (tree hash)" test "$(evidence_hash)" == "$EVIDENCE_BEFORE"
check "Z2 historical evidence, scripts and probe untouched (git status)" \
  test -z "$(git -C "$SRC" status --porcelain -- evidence rwa-probe scripts/lab.sh scripts/oz_tzid_cases.sh scripts/oz_participant_case.sh)"
check "Z3 run outputs only in temporary fixtures" test ! -e "$SRC/runs"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL == 0 ]]
