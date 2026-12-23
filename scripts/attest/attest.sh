#!/usr/bin/env bash
# TASK-025 gated steps for Attest Protocol v2 on Stellar Testnet (live contract, TASK-016).
#
#   attest.sh --config <file> register-bls-key                    (TASK-024 ceremony, once per attester)
#   attest.sh --config <file> register-schema                     (once; revocable, no resolver)
#   attest.sh --config <file> issue --input <approved.json> [--simulate-only]
#   attest.sh --config <file> revoke --issuance <runs/...-attest-issue-...> [--simulate-only]
#
# Reuses scripts/fresh/lib.sh unchanged: Testnet-only network policy and RPC allowlist, the
# CLI wrapper (no secrets in arguments, keystore aliases only, redacted logs), and the
# transaction pipeline build-only -> simulate -> sign -> hash -> sendTransaction ->
# getTransaction, classified from the ledger's own result (ledger_tx / confirm_tx).
# The BLS secret goes from the macOS Keychain to tools/attest-signer through a pipe only.
#
# Writes need the attest execution gate TZ_EXEC_GATE_A_COMMIT == HEAD, a clean tree and the
# operational files tracked. --simulate-only needs no gate: it submits nothing.
#
# Trust boundary (tools/attest-signer README, M-01): before relying on the signer's output,
# `issue` independently checks (1) the schema profile against the reviewed pin, (2) the
# attester against the pinned dedicated account, (3) the BLS key registered on-chain against
# the pin and the Keychain key, (4) the operator-approved inputs, carried from the input file,
# never re-read from a signed document, (5) the transaction hash, (6) the SUCCESS status from
# getTransaction, and (7) the provenance of the events, taken from that confirmed response.
set -euo pipefail
HERE="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=../fresh/lib.sh
source "$HERE/../fresh/lib.sh"

readonly TZ_ATTEST="$TZ_ROOT/scripts/attest"
readonly SIGNER="$TZ_ROOT/tools/attest-signer/bin/attest-signer.mjs"
readonly ATTEST_CONFIG_KEYS="TZ_RPC_URL TZ_NETWORK_PASSPHRASE TZ_ALIAS_ATTESTER TZ_ALIAS_SUBMITTER \
TZ_ATTEST_KEYCHAIN_SERVICE TZ_EXEC_GATE_A_COMMIT"
readonly PIN_KEYS="ATTEST_CONTRACT ATTEST_WASM_SHA256 ATTESTER_ADDRESS ATTESTER_BLS_PUBKEY SCHEMA_UID PROFILE_SHA256"
readonly SCHEMA_REVOCABLE=true
readonly DEADLINE_WINDOW=600          # seconds; the signer accepts at most 900
# Attest v2 error codes (pinned source c0c4529b, errors.rs).
readonly E_SCHEMA_NOT_FOUND=3 E_ATTESTATION_NOT_FOUND=5 E_BLS_NOT_REGISTERED=26

NODE_BIN=$(resolve_tool node) || exit 1
readonly NODE_BIN
[[ $TZ_DRY_RUN == 0 ]] || die "TZ_DRY_RUN is not supported here; use --simulate-only (submits nothing)"

signer() { cenv "$NODE_BIN" "$SIGNER" "$@"; }

# ---------------------------------------------------------------- configuration and pins
# Same rules as lib.sh load_config (parsed, never executed; unknown, duplicate,
# command-substitution and secret-shaped values refused), with this tool's keys.
load_attest_config() {
  local file=$1 line key val n=0 seen=" "
  [[ -f $file && ! -L $file ]] || die "config file not found or not a regular file: $file"
  [[ -z $(find "$file" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) 2>/dev/null) ]] || die "config file is group- or world-writable: $file"
  for key in $ATTEST_CONFIG_KEYS; do unset "$key"; done
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1))
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^([A-Z0-9_]+)=(.*)$ ]] || die "config line $n: expected KEY=VALUE"
    key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
    [[ " $ATTEST_CONFIG_KEYS " == *" $key "* ]] || die "config line $n: unknown key $key"
    [[ $seen == *" $key "* ]] && die "config line $n: duplicate key $key"
    seen="$seen$key "
    val=${val%\"} val=${val#\"}
    [[ $val == *'$('* || $val == *'`'* ]] && die "config line $n: command substitution is not allowed"
    is_secret_shaped "$val" && die "config line $n: secret-shaped value refused (secrets must never be stored in the config)"
    case $key in
      TZ_ALIAS_*) valid_alias "$val" || die "config line $n: $key must match $TZ_ALIAS_RE" ;;
      TZ_ATTEST_KEYCHAIN_SERVICE) [[ $val =~ ^[a-z0-9][a-z0-9.-]{0,62}$ ]] || die "config line $n: $key must match ^[a-z0-9][a-z0-9.-]{0,62}\$" ;;
      TZ_EXEC_GATE_A_COMMIT) [[ -z $val || $val =~ ^[0-9a-f]{40}$ ]] || die "config line $n: $key must be empty or a full 40-hex commit" ;;
    esac
    printf -v "$key" '%s' "$val"
  done <"$file"
  for key in $ATTEST_CONFIG_KEYS; do readonly "$key"; done
  require_keys TZ_RPC_URL TZ_NETWORK_PASSPHRASE TZ_ALIAS_ATTESTER TZ_ALIAS_SUBMITTER TZ_ATTEST_KEYCHAIN_SERVICE
}

# Reviewed public pins (scripts/attest/pins.env). Each later value is added by a reviewed
# change after the ceremony step that produces it; an empty pin blocks the steps needing it.
load_pins() {
  local f=$TZ_ATTEST/pins.env line key val seen=" "
  [[ -f $f && ! -L $f ]] || die "scripts/attest/pins.env missing"
  for key in $PIN_KEYS; do unset "$key"; done
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^([A-Z0-9_]+)=([A-Za-z0-9]*)$ ]] || die "pins.env: malformed line"
    key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
    [[ " $PIN_KEYS " == *" $key "* ]] || die "pins.env: unknown key $key"
    [[ $seen == *" $key "* ]] && die "pins.env: duplicate key $key"
    seen="$seen$key "
    case $key in
      ATTEST_CONTRACT) strkeys_valid C "$val" || die "pins.env: invalid $key" ;;
      ATTEST_WASM_SHA256|SCHEMA_UID|PROFILE_SHA256) [[ -z $val || $val =~ ^[0-9a-f]{64}$ ]] || die "pins.env: invalid $key" ;;
      ATTESTER_ADDRESS) [[ -z $val ]] || strkeys_valid G "$val" || die "pins.env: invalid $key" ;;
      # Length checked separately: POSIX regex repetition counts stop at 255 (bash 3.2).
      ATTESTER_BLS_PUBKEY) [[ -z $val || ( ${#val} == 384 && $val =~ ^[0-9a-f]+$ ) ]] || die "pins.env: invalid $key" ;;
    esac
    printf -v "$key" '%s' "$val"
  done <"$f"
  for key in $PIN_KEYS; do [[ $seen == *" $key "* ]] || die "pins.env: missing key $key"; readonly "$key"; done
  [[ -n $ATTEST_CONTRACT && -n $ATTEST_WASM_SHA256 ]] || die "pins.env: contract and WASM hash are required"
}

require_pins() { local k; for k in "$@"; do [[ -n ${!k} ]] || die "pin $k is empty: complete the ceremony step that produces it and add it to scripts/attest/pins.env as a reviewed change"; done; }

# The pins and reviewed inputs must be exactly those of HEAD in every mode, so a simulation and
# the later gated execution of the same commit are bound to the same values.
require_committed_inputs() {
  local f files="scripts/attest/pins.env scripts/attest/schema-definition.txt"
  [[ -e $TZ_ATTEST/profile.json ]] && files="$files scripts/attest/profile.json"
  for f in $files; do
    gitc ls-files --error-unmatch -- "$f" >/dev/null 2>&1 || die "$f is not tracked: pins and reviewed inputs come only from a commit"
  done
  # shellcheck disable=SC2086
  gitc diff --quiet HEAD -- $files || die "pins or reviewed inputs differ from HEAD: commit the reviewed change first"
  summary pins_sha256 "$(sha256_of "$TZ_ATTEST/pins.env")"
}

# ---------------------------------------------------------------- execution gate
attest_operational_files() {
  printf '%s\n' scripts/attest/attest.sh scripts/attest/pins.env scripts/attest/schema-definition.txt \
    scripts/fresh/lib.sh scripts/fresh/versions.lock scripts/fresh/trusted-rpc.txt scripts/fresh/historical-ids.txt \
    tools/attest-signer/bin/attest-signer.mjs tools/attest-signer/package.json tools/attest-signer/pnpm-lock.yaml
  [[ -n $PROFILE_SHA256 ]] && echo scripts/attest/profile.json
  return 0
}

# Operator acknowledgment that HEAD is the reviewed commit for Attest writes. Not proof of
# review (recorded outside this repository). Fails closed on any Git error.
EXEC_GATE_COMMIT=none
require_attest_gate() {
  local head st ig files
  [[ ${TZ_EXEC_GATE_A_COMMIT:-} =~ ^[0-9a-f]{40}$ ]] || die "Testnet writes blocked: TZ_EXEC_GATE_A_COMMIT is not set (set it only after the independent approval of this exact commit for Attest issuance is recorded)"
  head=$(gitc rev-parse --verify 'HEAD^{commit}') || die "Testnet writes blocked: git rev-parse failed"
  [[ $head == "$TZ_EXEC_GATE_A_COMMIT" ]] || die "Testnet writes blocked: HEAD $head is not the acknowledged commit $TZ_EXEC_GATE_A_COMMIT"
  st=$(gitc status --porcelain=v1 --untracked-files=all --ignore-submodules=none) || die "Testnet writes blocked: git status failed"
  [[ -z $st ]] || die "Testnet writes blocked: working tree has staged, unstaged or untracked changes"
  files=$(attest_operational_files)
  # shellcheck disable=SC2086
  gitc ls-files --error-unmatch -- $files >/dev/null 2>&1 || die "Testnet writes blocked: an operational file is not tracked"
  ig=$(gitc status --porcelain=v1 --ignored=matching --untracked-files=all -- scripts/attest scripts/fresh tools/attest-signer) \
    || die "Testnet writes blocked: git status (ignored files) failed"
  ig=$(printf '%s\n' "$ig" | grep -vE '^!! tools/attest-signer/node_modules/?$' | grep -v '^$' || true)
  [[ -z $ig ]] || die "Testnet writes blocked: ignored files present under scripts/attest, scripts/fresh or tools/attest-signer"
  EXEC_GATE_COMMIT=$head
  note "gate: Attest writes acknowledged by the operator at $head (independent approval is recorded outside this repository)"
}

# ---------------------------------------------------------------- run directory
readonly ATTEST_RUN_RE='^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,40}-attest-(register-bls-key|register-schema|issue|revoke)-p[0-9]+(-sim)?$'
new_attest_run_dir() { # <action> <sim 0|1>
  local id short
  ensure_runs_root
  short=$(gitc rev-parse --short HEAD) || die "git rev-parse failed"
  id="$(tz_date -u +%Y%m%dT%H%M%SZ)-$short-attest-$1-p$$"
  [[ $2 == 1 ]] && id="$id-sim"
  [[ $id =~ $ATTEST_RUN_RE ]] || die "internal: bad run name $id"
  mkdir -m 700 "$TZ_RUNS_ROOT/$id" || die "run directory already exists: $TZ_RUNS_ROOT/$id"
  RUN_DIR="$TZ_RUNS_ROOT/$id" RUN_LOG="$TZ_RUNS_ROOT/$id/run.log"
  : >"$RUN_LOG"
  UTC_START=$(tz_date -u +%FT%TZ)
  note "run directory: $RUN_DIR"
}

SUMMARY_LINES=()
summary() { SUMMARY_LINES+=("$1=$2"); }
RESULT=FAIL
on_attest_exit() {
  local rc=$?
  [[ -n $RUN_DIR && -d $RUN_DIR ]] || return $rc
  {
    printf 'schema=tzid-attest-run/1\naction=%s\nresult=%s\nrepo_commit=%s\nexec_gate_commit=%s\nrpc_url=%s\nledger_at_start=%s\nutc_start=%s\nutc_end=%s\n' \
      "$ACTION" "$RESULT" "$(gitc rev-parse HEAD 2>/dev/null || echo unknown)" "$EXEC_GATE_COMMIT" "$TZ_RPC_URL" \
      "${LEDGER_AT_START:-}" "$UTC_START" "$(tz_date -u +%FT%TZ)"
    printf '%s\n' ${SUMMARY_LINES[@]+"${SUMMARY_LINES[@]}"}
  } >"$RUN_DIR/summary.env"
  note "result: $RESULT ($RUN_DIR)"
  # Written last, so nothing in the run record changes after it.
  (cd "$RUN_DIR" && find . -type f ! -name SHA256SUMS ! -name '.*' | sed 's|^\./||' | LC_ALL=C sort \
     | while IFS= read -r f; do shasum -a 256 "$f"; done) >"$RUN_DIR/SHA256SUMS" 2>/dev/null || true
  return $rc
}

# ---------------------------------------------------------------- reads and checks
# read_json <label> <source alias> <fn args...>: READ_OK required; the raw CLI JSON in READ_JSON.
READ_JSON=""
read_json() {
  local label=$1 src=$2; shift 2
  read_state "$label" "$src" "$ATTEST_CONTRACT" "$@"
  [[ $TX_OUTCOME == READ_OK ]] || die "read failed: $label ($TX_OUTCOME $TX_DETAIL)"
  READ_JSON=$SIM_OUT_RAW
  printf '%s' "$READ_JSON" | jqc -e . >/dev/null 2>&1 || die "read $label: output is not JSON"
}

# absent <label> <source alias> <expected contract error> <fn args...>: the simulation must be
# refused with exactly that contract error (an entry that does not exist yet).
absent() {
  local label=$1 src=$2 code=$3; shift 3
  sim_only "$label" "$src" "$ATTEST_CONTRACT" "$@"
  [[ $TX_OUTCOME == SIM_REJECTED && $TX_DETAIL == "contract:$code" ]] \
    || die "$label: expected Error(Contract, #$code) (not present), observed $TX_OUTCOME $TX_DETAIL"
}

u64_of() { jqc -er 'if type == "number" and . >= 0 and . == floor then tostring
                     elif type == "string" and test("^(0|[1-9][0-9]{0,19})$") then . else error("not u64") end'; }

# The live contract's code must be the pinned WASM (TASK-016: rechecked before writes).
check_contract_code() {
  local f="$RUN_DIR/attest-onchain.wasm" have
  logged "fetch contract code" scli contract fetch --id "$ATTEST_CONTRACT" --out-file "$f"
  [[ $LOGGED_RC == 0 && -f $f && ! -L $f ]] || die "cannot fetch the Attest contract code"
  have=$(sha256_of "$f"); rm -f "$f"
  [[ $have == "$ATTEST_WASM_SHA256" ]] || die "Attest contract code $have is not the pinned WASM $ATTEST_WASM_SHA256"
  summary attest_wasm_sha256 "$have"
}

# Contract events of the confirmed transaction, from the saved getTransaction receipt (7).
receipt_path() { printf '%s/receipts/%03d-status-%s.json' "$RUN_DIR" "$TX_N" "$TX_HASH"; }
extract_events() { # <out file>
  local r; r=$(receipt_path)
  [[ -f $r ]] || die "no confirmed receipt for $TX_HASH"
  jqc -e --arg h "$TX_HASH" '.txHash == $h and .status == "SUCCESS"' "$r" >/dev/null || die "receipt is not the SUCCESS record of $TX_HASH"
  jqc -er '.events.contractEventsXdr | if type == "array" then [.[] | if type == "array" then .[] else . end] else error("no contractEventsXdr") end
           | if length > 0 then .[] else error("no contract events") end' "$r" >"$1" 2>/dev/null \
    || die "the confirmed transaction carries no contract events in events.contractEventsXdr"
}

require_success() { # <label> <expected detail or ->
  [[ $TX_OUTCOME == LEDGER_SUCCESS && $TX_HASH =~ ^[0-9a-f]{64}$ ]] || die "$1: $TX_OUTCOME $TX_DETAIL (tx $TX_HASH)"
  [[ $2 == - || $TX_DETAIL == "$2" ]] || die "$1: unexpected return $TX_DETAIL (expected $2)"
  summary "${1// /_}_tx" "$TX_HASH"
}

# Keychain -> signer, through a pipe only. The secret never enters a variable, an argument,
# the environment or a log. Item: service TZ_ATTEST_KEYCHAIN_SERVICE, account = attester alias.
keychain_to_signer() {
  local sec; sec=$(resolve_tool security) || exit 1
  cenv "$sec" find-generic-password -s "$TZ_ATTEST_KEYCHAIN_SERVICE" -a "$TZ_ALIAS_ATTESTER" -w 2>/dev/null | signer "$@"
}

ATTESTER="" SUBMITTER=""
resolve_roles() {
  ATTESTER=$(addr "$TZ_ALIAS_ATTESTER") || exit 1
  SUBMITTER=$(addr "$TZ_ALIAS_SUBMITTER") || exit 1
  [[ $ATTESTER != "$SUBMITTER" ]] || die "the attester and the submitter must be different dedicated identities"
  summary attester "$ATTESTER"
  summary submitter "$SUBMITTER"
}

pinned_attester() { # (2)
  require_pins ATTESTER_ADDRESS
  [[ $ATTESTER == "$ATTESTER_ADDRESS" ]] || die "attester alias resolves to $ATTESTER, not the pinned attester $ATTESTER_ADDRESS"
}

onchain_key() { # (3) the key registered on-chain must be the pinned key
  require_pins ATTESTER_BLS_PUBKEY
  read_json "get_bls_key" "$TZ_ALIAS_SUBMITTER" get_bls_key --attester "$ATTESTER"
  printf '%s' "$READ_JSON" | jqc -e --arg k "$ATTESTER_BLS_PUBKEY" '.key == $k' >/dev/null \
    || die "the BLS key registered on-chain for the attester is not the pinned key"
}

trusted_profile() { # (1)
  require_pins ATTESTER_ADDRESS SCHEMA_UID PROFILE_SHA256
  local p=$TZ_ATTEST/profile.json
  [[ -f $p && ! -L $p ]] || die "scripts/attest/profile.json missing"
  [[ $(sha256_of "$p") == "$PROFILE_SHA256" ]] || die "scripts/attest/profile.json does not match the pinned PROFILE_SHA256"
  jqc -e --arg s "$SCHEMA_UID" '.schema_uid == $s' "$p" >/dev/null || die "profile.json is not for the pinned schema"
  read_json "get_schema" "$TZ_ALIAS_SUBMITTER" get_schema --schema_uid "$SCHEMA_UID"
  printf '%s' "$READ_JSON" | jqc -e --arg a "$ATTESTER_ADDRESS" --rawfile d "$TZ_ATTEST/schema-definition.txt" \
    '.authority == $a and .definition == $d and .resolver == null and .revocable == true' >/dev/null \
    || die "the registered schema is not the pinned, revocable Instawards schema of the attester"
}

# ---------------------------------------------------------------- actions
# The registration is immutable, so the intended attester and the ceremony-derived key must
# be pinned by a reviewed commit BEFORE it, and both the simulation and the execution are
# bound to those committed pins: the alias must resolve to the pinned attester and the
# Keychain secret must derive exactly the pinned key (signer pubkey --expect-pubkey).
act_register_bls_key() {
  local pub
  pinned_attester
  require_pins ATTESTER_BLS_PUBKEY
  pub=$ATTESTER_BLS_PUBKEY
  absent "get_bls_key (must not exist: the key is immutable)" "$TZ_ALIAS_SUBMITTER" "$E_BLS_NOT_REGISTERED" get_bls_key --attester "$ATTESTER"
  keychain_to_signer pubkey --expect-pubkey "$pub" >"$RUN_DIR/pubkey.json" \
    || die "the Keychain key does not derive the pinned ATTESTER_BLS_PUBKEY (or cannot be read)"
  jqc -e --arg k "$pub" '.bls_pubkey_hex == $k and .matches_expected == "true"' "$RUN_DIR/pubkey.json" >/dev/null || die "invalid pubkey document"
  summary bls_pubkey "$pub"
  [[ $SIM_ONLY == 1 ]] && { sim_only "simulate register_bls_key" "$TZ_ALIAS_ATTESTER" "$ATTEST_CONTRACT" register_bls_key --attester "$ATTESTER" --public_key "$pub"
    [[ $TX_OUTCOME == SIM_ACCEPTED ]] || die "simulation refused: $TX_OUTCOME $TX_DETAIL"; summary simulation "$TX_OUTCOME"; return 0; }
  ledger_tx "register_bls_key" "$TZ_ALIAS_ATTESTER" "$ATTEST_CONTRACT" register_bls_key --attester "$ATTESTER" --public_key "$pub"
  require_success "register_bls_key" "ret:void"
  read_json "get_bls_key" "$TZ_ALIAS_SUBMITTER" get_bls_key --attester "$ATTESTER"
  printf '%s' "$READ_JSON" | jqc -e --arg k "$pub" '.key == $k' >/dev/null || die "read-back: registered key differs"
}

act_register_schema() {
  local def=$TZ_ATTEST/schema-definition.txt uid ret
  pinned_attester                                   # the schema authority is the pinned attester
  signer schema-uid --definition-file "$def" --authority "$ATTESTER" --revocable "$SCHEMA_REVOCABLE" >"$RUN_DIR/schema-uid.json" \
    || die "schema-uid failed"
  uid=$(jqc -er '.schema_uid_hex' "$RUN_DIR/schema-uid.json")
  summary schema_uid "$uid"
  absent "get_schema (must not exist)" "$TZ_ALIAS_SUBMITTER" "$E_SCHEMA_NOT_FOUND" get_schema --schema_uid "$uid"
  local d; d=$(cat "$def")
  if [[ $SIM_ONLY == 1 ]]; then
    sim_only "simulate register" "$TZ_ALIAS_ATTESTER" "$ATTEST_CONTRACT" register --caller "$ATTESTER" --schema_definition "$d" --revocable "$SCHEMA_REVOCABLE"
    [[ $TX_OUTCOME == SIM_ACCEPTED && $TX_DETAIL == "ret:$uid" ]] || die "simulation: $TX_OUTCOME $TX_DETAIL (expected ret:$uid)"
    summary simulation "$TX_OUTCOME"; return 0
  fi
  ledger_tx "register schema" "$TZ_ALIAS_ATTESTER" "$ATTEST_CONTRACT" register --caller "$ATTESTER" --schema_definition "$d" --revocable "$SCHEMA_REVOCABLE"
  ret=$(printf '{"bytes":"%s"}' "$uid")
  require_success "register schema" "ret:$ret"
  read_json "get_schema" "$TZ_ALIAS_SUBMITTER" get_schema --schema_uid "$uid"
  printf '%s' "$READ_JSON" | jqc -e --arg a "$ATTESTER" --arg d "$d" '.authority == $a and .definition == $d and .resolver == null and .revocable == true' >/dev/null \
    || die "read-back: registered schema differs"
  jqc -n --arg s "$uid" '{format:"tzid-attest-signer/schema-profile-v1", schema_uid:$s, label:"TZ55 Instawards eligibility",
       max_value_bytes:"64", allowed_values:["{\"eligible\":true}"]}' >"$RUN_DIR/profile.json"
  summary profile_sha256 "$(sha256_of "$RUN_DIR/profile.json")"
  note "pin next (reviewed change): SCHEMA_UID=$uid, scripts/attest/profile.json from this run, PROFILE_SHA256"
}

# Operator-approved issuance inputs (4): {format, subject, value, expiration_time}, all strings.
APPROVED_FORMAT=tzid-attest-issuance/approved-v1
act_issue() {
  local in=$1 now nonce deadline uid h
  [[ -f $in && ! -L $in ]] || die "--input must be a regular file"
  cp "$in" "$RUN_DIR/approved-input.json"
  jqc -e --arg f "$APPROVED_FORMAT" '(keys == ["expiration_time","format","subject","value"]) and .format == $f
      and ([.[] | type] | all(. == "string")) and (.subject | test("^G[A-Z2-7]{55}$")) and (.expiration_time | test("^[1-9][0-9]{0,19}$"))' \
      "$RUN_DIR/approved-input.json" >/dev/null || die "approved input: expected exactly {format, subject, value, expiration_time} as strings"
  strkeys_valid G "$(jqc -r .subject "$RUN_DIR/approved-input.json")" || die "approved input: invalid subject"
  pinned_attester                                                           # (2)
  trusted_profile                                                           # (1)
  onchain_key                                                               # (3)
  read_json "get_attester_nonce" "$TZ_ALIAS_SUBMITTER" get_attester_nonce --attester "$ATTESTER"
  nonce=$(printf '%s' "$READ_JSON" | u64_of) || die "get_attester_nonce: not a u64"
  now=$(tz_date -u +%s); deadline=$((now + DEADLINE_WINDOW))
  jqc -n --slurpfile a "$RUN_DIR/approved-input.json" --arg c "$ATTEST_CONTRACT" --arg s "$SCHEMA_UID" --arg at "$ATTESTER" \
      --arg n "$nonce" --arg dl "$deadline" \
      '{format:"tzid-attest-signer/request-v1", network:"testnet", contract_id:$c, schema_uid:$s, subject:$a[0].subject,
        attester:$at, value:$a[0].value, nonce:$n, deadline:$dl, expiration_time:$a[0].expiration_time}' >"$RUN_DIR/request.json"
  signer message --network testnet --request "$RUN_DIR/request.json" --schema-profile "$TZ_ATTEST/profile.json" --nonce "$nonce" \
    >"$RUN_DIR/canonical.json" || die "signer message refused the request"
  keychain_to_signer sign --request "$RUN_DIR/canonical.json" --schema-profile "$TZ_ATTEST/profile.json" --nonce "$nonce" \
    --expect-pubkey "$ATTESTER_BLS_PUBKEY" >"$RUN_DIR/signed.json" || die "signer sign refused (Keychain key is not the pinned key, or the request is invalid)"
  signer uid --request "$RUN_DIR/signed.json" >"$RUN_DIR/uid.json" || die "signer uid failed"
  uid=$(jqc -er '.attestation_uid_hex' "$RUN_DIR/uid.json")
  # (4) the signed document carries exactly the approved inputs and the values read above.
  jqc -e --slurpfile r "$RUN_DIR/request.json" --arg k "$ATTESTER_BLS_PUBKEY" \
    '. as $s | ["contract_id","schema_uid","subject","attester","value","nonce","deadline","expiration_time"] | all($s[.] == $r[0][.])
     and $s.bls_pubkey_hex == $k' "$RUN_DIR/signed.json" >/dev/null || die "signed document differs from the approved inputs"
  summary attestation_uid "$uid"; summary nonce "$nonce"; summary deadline "$deadline"
  local req
  req=$(jqc -c '{attester, deadline: (.deadline|tonumber), expiration_time: (.expiration_time|tonumber), nonce: (.nonce|tonumber),
                 schema_uid, signature: .signature_hex, subject, value}' "$RUN_DIR/signed.json")
  if [[ $SIM_ONLY == 1 ]]; then
    sim_only "simulate attest_by_delegation" "$TZ_ALIAS_SUBMITTER" "$ATTEST_CONTRACT" attest_by_delegation --submitter "$SUBMITTER" --request "$req"
    [[ $TX_OUTCOME == SIM_ACCEPTED ]] || die "simulation refused: $TX_OUTCOME $TX_DETAIL"
    summary simulation "$TX_OUTCOME"; return 0
  fi
  ledger_tx "attest_by_delegation" "$TZ_ALIAS_SUBMITTER" "$ATTEST_CONTRACT" attest_by_delegation --submitter "$SUBMITTER" --request "$req"
  require_success "attest_by_delegation" "ret:void"                          # (5) hash, (6) SUCCESS, target verified
  h=$TX_HASH
  extract_events "$RUN_DIR/events.b64"                                       # (7) from the confirmed response
  signer verify-event --request "$RUN_DIR/signed.json" --events "$RUN_DIR/events.b64" --tx-hash "$h" >"$RUN_DIR/event-verification.json" \
    || die "ATTEST/CREATE event does not verify"
  read_json "get_attestation" "$TZ_ALIAS_SUBMITTER" get_attestation --attestation_uid "$uid"
  printf '%s' "$READ_JSON" >"$RUN_DIR/attestation.json"
  jqc -e --slurpfile a "$RUN_DIR/approved-input.json" --arg u "$uid" --arg s "$SCHEMA_UID" --arg at "$ATTESTER" --arg n "$nonce" '
      (.uid == $u) and (.schema_uid == $s) and (.attester == $at) and (.subject == $a[0].subject) and (.value == $a[0].value)
      and ((.nonce | tostring) == $n) and ((.expiration_time | tostring) == $a[0].expiration_time) and (.revoked == false)' \
      "$RUN_DIR/attestation.json" >/dev/null || die "read-back: the stored attestation differs from the approved inputs"
}

act_revoke() {
  local src=$1 d uid
  d=$(cd -P "$src" 2>/dev/null && pwd -P) || die "issuance run not found"
  [[ ${d%/*} == "$TZ_RUNS_ROOT" && ${d##*/} =~ $ATTEST_RUN_RE && ${d##*/} == *-attest-issue-* && ${d##*/} != *-sim ]] \
    || die "--issuance must be a confirmed (non-simulation) attest issue run directly under runs/"
  owned_private_dir "$d" && [[ -z $(find "$d" -type l) ]] || die "issuance run must be private, owned by you, without symlinks"
  (cd "$d" && shasum -a 256 -c --strict --quiet SHA256SUMS) >/dev/null 2>&1 || die "issuance run fails its SHA256SUMS"
  grep -qx 'result=PASS' "$d/summary.env" || die "issuance run did not pass"
  cp "$d/signed.json" "$RUN_DIR/issuance-signed.json"
  uid=$(jqc -er '.attestation_uid_hex' "$d/uid.json")
  signer uid --request "$RUN_DIR/issuance-signed.json" --expect "$uid" >/dev/null || die "issuance UID does not recompute"
  pinned_attester
  jqc -e --arg at "$ATTESTER" --arg c "$ATTEST_CONTRACT" '.attester == $at and .contract_id == $c' "$RUN_DIR/issuance-signed.json" >/dev/null \
    || die "the issuance was not made by the pinned attester on the pinned contract"
  summary attestation_uid "$uid"; summary issuance_run "${d##*/}"
  read_json "get_attestation (before)" "$TZ_ALIAS_SUBMITTER" get_attestation --attestation_uid "$uid"
  printf '%s' "$READ_JSON" | jqc -e --arg at "$ATTESTER" '.attester == $at and .revoked == false' >/dev/null \
    || die "the attestation is not an active attestation of the pinned attester"
  if [[ $SIM_ONLY == 1 ]]; then
    sim_only "simulate revoke" "$TZ_ALIAS_ATTESTER" "$ATTEST_CONTRACT" revoke --revoker "$ATTESTER" --attestation_uid "$uid"
    [[ $TX_OUTCOME == SIM_ACCEPTED ]] || die "simulation refused: $TX_OUTCOME $TX_DETAIL"
    summary simulation "$TX_OUTCOME"; return 0
  fi
  ledger_tx "revoke" "$TZ_ALIAS_ATTESTER" "$ATTEST_CONTRACT" revoke --revoker "$ATTESTER" --attestation_uid "$uid"
  require_success "revoke" "ret:void"
  extract_events "$RUN_DIR/events.b64"
  signer verify-revoke-event --request "$RUN_DIR/issuance-signed.json" --events "$RUN_DIR/events.b64" --tx-hash "$TX_HASH" \
    >"$RUN_DIR/event-verification.json" || die "ATTEST/REVOKE event does not verify"
  read_json "get_attestation (after)" "$TZ_ALIAS_SUBMITTER" get_attestation --attestation_uid "$uid"
  printf '%s' "$READ_JSON" | jqc -e --arg u "$uid" '.uid == $u and .revoked == true and (.revocation_time != null)' >/dev/null \
    || die "read-back: the attestation is not revoked"
}

# ---------------------------------------------------------------- main
CONFIG="" ACTION="" INPUT="" ISSUANCE="" SIM_ONLY=0
usage() { sed -n '2,7p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[[ $# -ge 3 && $1 == --config ]] || usage
CONFIG=$2 ACTION=$3; shift 3
while [[ $# -gt 0 ]]; do
  case $1 in
    --input) [[ $ACTION == issue && -z $INPUT && $# -ge 2 ]] || usage; INPUT=$2; shift 2 ;;
    --issuance) [[ $ACTION == revoke && -z $ISSUANCE && $# -ge 2 ]] || usage; ISSUANCE=$2; shift 2 ;;
    --simulate-only) [[ $SIM_ONLY == 0 ]] || usage; SIM_ONLY=1; shift ;;
    *) usage ;;
  esac
done
case $ACTION in
  register-bls-key|register-schema) ;;
  issue) [[ -n $INPUT ]] || usage ;;
  revoke) [[ -n $ISSUANCE ]] || usage ;;
  *) usage ;;
esac
readonly CONFIG ACTION INPUT ISSUANCE SIM_ONLY

load_attest_config "$CONFIG"
load_pins
check_versions
load_denylist
check_contract_id "$ATTEST_CONTRACT"
signer --help >/dev/null || die "tools/attest-signer does not run (Node v24.10.0 and a frozen install are required)"
[[ $SIM_ONLY == 1 ]] || require_attest_gate
guard_network
new_attest_run_dir "$ACTION" "$SIM_ONLY"
trap on_attest_exit EXIT
require_committed_inputs
summary network_protocol "$RPC_PROTOCOL"
resolve_roles
check_contract_code
case $ACTION in
  register-bls-key) act_register_bls_key ;;
  register-schema) act_register_schema ;;
  issue) act_issue "$INPUT" ;;
  revoke) act_revoke "$ISSUANCE" ;;
esac
RESULT=PASS
[[ $SIM_ONLY == 1 ]] && RESULT=SIMULATED
exit 0
