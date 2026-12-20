#!/usr/bin/env bash
# Shared helpers for the fresh-deployment scripts. Source it; do not execute it.
#
# Safety model (details in scripts/fresh/README.md; review remediation 2026-12-14):
#   - Testnet only. Exact Testnet passphrase; RPC endpoint from the tracked allowlist
#     trusted-rpc.txt; full JSON-RPC response validation. An RPC's self-reported
#     passphrase does not authenticate evidence; the manifest records the endpoint and
#     ledger so the evidence can be rechecked against an independent RPC or explorer.
#   - Execution mode (TZ_DRY_RUN) and network settings are fixed at startup (readonly).
#     No other TZ_* variable is read from the environment; configuration comes only
#     from the parsed config file, deployment metadata only from strict allowlists.
#   - Child processes (stellar, curl, git, the claim signer) run with a minimal
#     environment (env -i). STELLAR_*/SOROBAN_* variables abort the run; proxy and CA
#     variables are not passed on.
#   - Secrets never appear in arguments, logs or outputs. Identities are keystore
#     aliases with a strict grammar; secret-, seed- and mnemonic-shaped values and
#     secret-bearing flags are refused; all CLI output is redacted before logging.
#   - Writes require the local execution gate (TZ_EXEC_GATE_<stack>_COMMIT == HEAD, fully
#     clean tree, operational files tracked). The gate is an operator acknowledgment; it
#     is NOT proof of independent approval, which is recorded outside this repository.
#   - Every transaction outcome is classified from the authoritative transaction status
#     (getTransaction) and fetched result/meta/events. A CLI failure is never evidence.
#   - Runs write only below <repo>/runs (physical path, no symlinks, mode 700), with
#     checksummed manifests. Nothing writes to evidence/.
set -euo pipefail
set +x
umask 077

die() { printf 'ERROR: %s\n' "$*" >&2; [[ ${RUN_LOG:-/dev/null} != /dev/null ]] && printf 'ERROR: %s\n' "$*" >>"$RUN_LOG"; exit 1; }
note() { printf '%s\n' "$*" >&2; [[ ${RUN_LOG:-/dev/null} != /dev/null ]] && printf '%s\n' "$*" | redact >>"$RUN_LOG"; return 0; }

# ---------------------------------------------------------------- constants and startup
readonly TZ_TESTNET_PASSPHRASE='Test SDF Network ; September 2015'
readonly TZ_MAINNET_PASSPHRASE='Public Global Stellar Network ; September 2015'
# SHA-256 of the reviewed historical-ids.txt (13 IDs). Any change must be reviewed.
readonly TZ_DENYLIST_SHA256='f7f1bebe4faa7259bb531db40a6276f754d852f579033b9f9c5cef721cea19d8'
readonly TZ_DENYLIST_COUNT=13
readonly TZ_ALIAS_RE='^[a-z0-9][a-z0-9-]{0,62}$'
TZ_ROOT="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly TZ_ROOT
readonly TZ_FRESH="$TZ_ROOT/scripts/fresh"
readonly TZ_RUNS_ROOT="$TZ_ROOT/runs"

readonly TZ_CONFIG_KEYS="TZ_RPC_URL TZ_NETWORK_PASSPHRASE TZ_ALIAS_ADMIN TZ_ALIAS_OPERATOR \
TZ_ALIAS_ISSUER_TRUSTED TZ_ALIAS_ISSUER_UNTRUSTED TZ_ALIAS_HOLDER_A TZ_ALIAS_HOLDER_B TZ_ALIAS_HOLDER_OTHER \
TZ_ALIAS_CLAIM_SIGNER TZ_EXEC_GATE_C_COMMIT TZ_EXEC_GATE_P_COMMIT"

# Execution mode: from the environment only, validated, then immutable.
case ${TZ_DRY_RUN:-0} in 0|1) ;; *) die "TZ_DRY_RUN must be 0 or 1";; esac
TZ_DRY_RUN=${TZ_DRY_RUN:-0}
readonly TZ_DRY_RUN

# Environment policy (fail closed). Only TZ_DRY_RUN may come from the environment.
guard_env() {
  local v
  for v in $(compgen -e); do
    case $v in
      TZ_DRY_RUN) ;;
      TZ_*) die "environment variable $v is set; configuration is read only from the config file" ;;
      STELLAR_*|SOROBAN_*) die "environment variable $v is set; unset it (network and keys come only from the config and keystore)" ;;
      http_proxy|https_proxy|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|all_proxy|NO_PROXY|no_proxy|SSL_CERT_FILE|SSL_CERT_DIR|CURL_CA_BUNDLE|CURL_HOME)
        note "environment: $v is set and is NOT passed to child processes" ;;
    esac
  done
}
guard_env

# Tools: resolved once from the caller's PATH to absolute paths; children get PATH=/usr/bin:/bin.
resolve_tool() { local p; p=$(command -v "$1" 2>/dev/null) || die "required tool not found: $1"; [[ $p == /* ]] || die "tool $1 is not an executable file"; printf '%s' "$p"; }
STELLAR_BIN=$(resolve_tool stellar) || exit 1
CURL_BIN=$(resolve_tool curl) || exit 1
JQ_BIN=$(resolve_tool jq) || exit 1
GIT_BIN=$(resolve_tool git) || exit 1
PY_BIN=$(resolve_tool python3) || exit 1
SLEEP_BIN=$(resolve_tool sleep) || exit 1
DATE_BIN=$(resolve_tool date) || exit 1
readonly STELLAR_BIN CURL_BIN JQ_BIN GIT_BIN PY_BIN SLEEP_BIN DATE_BIN

# Minimal child environment. HOME (and XDG_CONFIG_HOME if set) locate the CLI keystore.
cenv() { env -i HOME="$HOME" ${XDG_CONFIG_HOME:+XDG_CONFIG_HOME="$XDG_CONFIG_HOME"} PATH=/usr/bin:/bin LANG=C LC_ALL=C "$@"; }
gitc() { cenv "$GIT_BIN" -C "$TZ_ROOT" "$@"; }
tz_date() { cenv "$DATE_BIN" "$@"; }   # UTC clock, also with a minimal environment
jqc() { cenv "$JQ_BIN" "$@"; }

RUN_DIR="" RUN_LOG=/dev/null

# ---------------------------------------------------------------- secrets and redaction
# A value is secret-shaped if it contains a Stellar seed, a run of 64+ hex characters
# (raw key material) or a 12+ word lowercase phrase (mnemonic).
is_secret_shaped() {
  local v=$1
  [[ $v =~ S[A-Z2-7]{55} ]] && return 0
  [[ $v =~ [0-9a-fA-F]{64} ]] && return 0
  [[ $v =~ ^[[:space:]]*([a-z]+[[:space:]]+){11,}[a-z]+[[:space:]]*$ ]] && return 0
  return 1
}

# Uniform redaction for everything a child process prints before it reaches a log.
redact() {
  sed -E -e 's/S[A-Z2-7]{55}/[REDACTED-SECRET]/g' \
         -e 's/(^|[^a-z])([a-z]+ ){11,}[a-z]+/\1[REDACTED-PHRASE]/g' \
    | { grep -viE '(secret key|seed phrase|mnemonic|private key)' || true; }
}

valid_alias() { [[ $1 =~ $TZ_ALIAS_RE ]]; }

# ---------------------------------------------------------------- configuration
# Parse KEY=VALUE lines without executing the file. Unknown or duplicate keys, command
# substitution, secret-shaped values and out-of-grammar values are rejected. Every key
# is cleared first, so nothing is inherited; all keys are readonly afterwards.
load_config() {
  local file=$1 line key val n=0 seen=" "
  [[ -f $file && ! -L $file ]] || die "config file not found or not a regular file: $file"
  [[ -z $(find "$file" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) 2>/dev/null) ]] || die "config file is group- or world-writable: $file"
  for key in $TZ_CONFIG_KEYS; do unset "$key"; done
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1))
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^([A-Z0-9_]+)=(.*)$ ]] || die "config line $n: expected KEY=VALUE"
    key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
    [[ " $TZ_CONFIG_KEYS " == *" $key "* ]] || die "config line $n: unknown key $key"
    [[ $seen == *" $key "* ]] && die "config line $n: duplicate key $key"
    seen="$seen$key "
    val=${val%\"} val=${val#\"}
    [[ $val == *'$('* || $val == *'`'* ]] && die "config line $n: command substitution is not allowed"
    is_secret_shaped "$val" && die "config line $n: secret-shaped value refused (secrets must never be stored in the config)"
    case $key in
      TZ_ALIAS_*) valid_alias "$val" || die "config line $n: $key must match $TZ_ALIAS_RE" ;;
      TZ_EXEC_GATE_*) [[ -z $val || $val =~ ^[0-9a-f]{40}$ ]] || die "config line $n: $key must be empty or a full 40-hex commit" ;;
      TZ_NETWORK_PASSPHRASE) ;;
      TZ_RPC_URL) ;;
    esac
    printf -v "$key" '%s' "$val"
  done <"$file"
  for key in $TZ_CONFIG_KEYS; do readonly "$key"; done
}

require_keys() { local k; for k in "$@"; do [[ -n ${!k:-} ]] || die "missing config key $k"; done; }

# ---------------------------------------------------------------- network policy (M-01)
# Endpoint grammar: https, lowercase host, optional port and path; no credentials,
# query, fragment or whitespace. The endpoint must also be listed in trusted-rpc.txt.
check_rpc_endpoint() {
  local url=$1 line ok=0
  [[ $url =~ ^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] \
    || die "TZ_RPC_URL rejected: https only, no credentials, query or fragment"
  [[ -f $TZ_FRESH/trusted-rpc.txt && ! -L $TZ_FRESH/trusted-rpc.txt ]] || die "trusted-rpc.txt missing"
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line == "$url" ]] && ok=1
  done <"$TZ_FRESH/trusted-rpc.txt"
  [[ $ok == 1 ]] || die "TZ_RPC_URL is not in scripts/fresh/trusted-rpc.txt (documented trusted Testnet endpoints)"
}

# rpc <method> [params-json]: JSON-RPC call; prints the validated .result object.
rpc() {
  local method=$1 params=${2:-} body
  if [[ -n $params ]]; then body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$params}"
  else body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\"}"; fi
  local out
  out=$(cenv "$CURL_BIN" -q -sS --fail --proto =https --proto-redir =https --max-redirs 0 --noproxy '*' \
          --tlsv1.2 --max-time 20 -H 'Content-Type: application/json' -d "$body" "$TZ_RPC_URL" 2>/dev/null) || return 1
  printf '%s' "$out" | jqc -ce 'select(.jsonrpc == "2.0" and .id == 1 and (has("error") | not)
                                  and (.result | type) == "object") | .result' 2>/dev/null || return 1
}

RPC_PROTOCOL="" LEDGER_AT_START=""
guard_network() {
  require_keys TZ_RPC_URL TZ_NETWORK_PASSPHRASE
  [[ $TZ_NETWORK_PASSPHRASE != "$TZ_MAINNET_PASSPHRASE" ]] || die "Mainnet passphrase configured: refusing"
  [[ $TZ_NETWORK_PASSPHRASE == "$TZ_TESTNET_PASSPHRASE" ]] || die "only the Testnet passphrase is accepted"
  check_rpc_endpoint "$TZ_RPC_URL"
  local res latest
  res=$(rpc getNetwork) || die "RPC unreachable or invalid getNetwork response: $TZ_RPC_URL"
  printf '%s' "$res" | jqc -e --arg p "$TZ_TESTNET_PASSPHRASE" \
    '.passphrase == $p and (.protocolVersion | type) == "number"' >/dev/null 2>&1 \
    || die "RPC does not report the Testnet passphrase: refusing"
  RPC_PROTOCOL=$(printf '%s' "$res" | jqc -r '.protocolVersion')
  latest=$(rpc getLatestLedger) || die "RPC getLatestLedger failed"
  LEDGER_AT_START=$(printf '%s' "$latest" | jqc -er '.sequence | select(type == "number")') || die "RPC returned no ledger sequence"
  note "network: Testnet passphrase reported by allowlisted RPC $TZ_RPC_URL (protocol $RPC_PROTOCOL, ledger $LEDGER_AT_START)"
}

# ---------------------------------------------------------------- tools and provenance
lock_value() { awk -F= -v k="$1" '$1==k{print $2}' "$TZ_FRESH/versions.lock"; }

check_versions() {
  local want have
  want=$(lock_value stellar_cli)
  have=$(cenv "$STELLAR_BIN" --version 2>/dev/null | awk 'NR==1{print $2}') || true
  [[ -n $want && $have == "$want" ]] || die "Stellar CLI $want required (found '${have:-none}'); see scripts/fresh/README.md"
  note "tools: stellar $have"
}

sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }

# verify_wasm <repo-relative path>: SHA-256 must match scripts/fresh/wasm.sha256
verify_wasm() {
  local rel=$1 want have
  want=$(awk -v p="$rel" '$2==p{print $1}' "$TZ_FRESH/wasm.sha256")
  [[ $want =~ ^[0-9a-f]{64}$ ]] || die "no manifest entry for $rel"
  [[ -f $TZ_ROOT/$rel && ! -L $TZ_ROOT/$rel ]] || die "WASM missing or not a regular file: $rel"
  have=$(sha256_of "$TZ_ROOT/$rel")
  [[ $have == "$want" ]] || die "WASM hash mismatch for $rel (expected $want, got $have)"
  printf '%s' "$have"
}

# strkeys_valid <G|C> <value>...: full StrKey decoding with version byte and CRC16 checksum.
strkeys_valid() {
  cenv "$PY_BIN" -I -c '
import sys, base64
kind = sys.argv[1]; ver = {"G": 6 << 3, "C": 2 << 3}[kind]
def crc16(d):
    c = 0
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c
for v in sys.argv[2:]:
    try:
        assert len(v) == 56 and v[0] == kind
        raw = base64.b32decode(v)
        assert len(raw) == 35 and raw[0] == ver
        assert crc16(raw[:33]) == int.from_bytes(raw[33:], "little")
    except Exception:
        sys.exit(1)
' "$@"
}

# Public G-address -> 32-byte hex public key (no secret involved).
gaddr_hex() { cenv "$PY_BIN" -I -c 'import base64,sys; print(base64.b32decode(sys.argv[1])[1:33].hex())' "$1"; }

# ---------------------------------------------------------------- historical denylist (M-04)
HIST_IDS="" HIST_LOADED=0
load_denylist() {
  local f=$TZ_FRESH/historical-ids.txt have ids n
  [[ -f $f && ! -L $f && -r $f ]] || die "historical-ids.txt missing or unreadable: refusing"
  have=$(sha256_of "$f") || die "cannot hash historical-ids.txt"
  [[ $have == "$TZ_DENYLIST_SHA256" ]] || die "historical-ids.txt digest differs from the reviewed digest: refusing"
  ids=$(grep -vE '^[[:space:]]*(#|$)' "$f") || die "historical-ids.txt has no entries"
  n=$(printf '%s\n' "$ids" | wc -l | tr -d ' ')
  [[ $n == "$TZ_DENYLIST_COUNT" ]] || die "historical-ids.txt has $n entries, expected $TZ_DENYLIST_COUNT"
  # shellcheck disable=SC2086
  strkeys_valid C $ids || die "historical-ids.txt contains an invalid contract StrKey"
  HIST_IDS=" $(printf '%s ' $ids)"
  HIST_LOADED=1
}

# Every contract ID used by a run is validated and checked against the loaded denylist.
check_contract_id() {
  local id=$1
  [[ $HIST_LOADED == 1 ]] || die "internal: historical denylist not loaded"
  strkeys_valid C "$id" || die "invalid contract StrKey: $id"
  [[ $HIST_IDS == *" $id "* ]] && die "historical lab contract ID supplied ($id): fresh runs must not reuse it"
  return 0
}

# ---------------------------------------------------------------- execution gate (H-03)
# Files that must be tracked and unmodified for any write. The WASMs come from wasm.sha256.
operational_files() {
  printf '%s\n' scripts/fresh/lib.sh scripts/fresh/preflight.sh scripts/fresh/keys.sh \
    scripts/fresh/deploy_c.sh scripts/fresh/cases_c.sh scripts/fresh/deploy_p.sh scripts/fresh/cases_p.sh \
    scripts/fresh/wasm.sha256 scripts/fresh/versions.lock scripts/fresh/historical-ids.txt \
    scripts/fresh/trusted-rpc.txt \
    tools/claim-signer/Cargo.toml tools/claim-signer/Cargo.lock tools/claim-signer/rust-toolchain.toml \
    tools/claim-signer/src/main.rs
  awk '!/^#/ && NF==2 {print $2}' "$TZ_FRESH/wasm.sha256"
}

# Local execution gate: an operator acknowledgment that HEAD is the commit whose
# independent approval for this stack is recorded in the private Project (SEC-0).
# It does not and cannot verify that approval. Fails closed on any Git error.
EXEC_GATE_COMMIT="dry-run"
require_exec_gate() {
  local stack=$1 var head st ig files
  [[ $TZ_DRY_RUN == 1 ]] && { note "gate: dry run, no writes"; return 0; }
  var="TZ_EXEC_GATE_${stack}_COMMIT"
  [[ ${!var:-} =~ ^[0-9a-f]{40}$ ]] || die "Testnet writes blocked: $var is not set (set it only after the independent approval of this exact commit for the $stack stack is recorded)"
  head=$(gitc rev-parse --verify 'HEAD^{commit}') || die "Testnet writes blocked: git rev-parse failed"
  [[ $head =~ ^[0-9a-f]{40}$ ]] || die "Testnet writes blocked: invalid HEAD"
  [[ $head == "${!var}" ]] || die "Testnet writes blocked: HEAD $head is not the acknowledged commit ${!var}"
  st=$(gitc status --porcelain=v1 --untracked-files=all --ignore-submodules=none) || die "Testnet writes blocked: git status failed"
  [[ -z $st ]] || die "Testnet writes blocked: working tree has staged, unstaged or untracked changes"
  files=$(operational_files) || die "Testnet writes blocked: cannot list operational files"
  # shellcheck disable=SC2086
  gitc ls-files --error-unmatch -- $files >/dev/null 2>&1 || die "Testnet writes blocked: an operational file is not tracked"
  ig=$(gitc status --porcelain=v1 --ignored=matching --untracked-files=all -- scripts/fresh tools/claim-signer) \
    || die "Testnet writes blocked: git status (ignored files) failed"
  ig=$(printf '%s\n' "$ig" | grep -vE '^!! tools/claim-signer/target/' | grep -v '^$' || true)
  [[ -z $ig ]] || die "Testnet writes blocked: ignored files present under scripts/fresh or tools/claim-signer"
  EXEC_GATE_COMMIT=$head
  note "gate: $stack stack acknowledged by the operator at $head (independent approval is recorded outside this repository)"
}

# ---------------------------------------------------------------- run directories (M-03)
owned_private_dir() { # <dir>: real directory, owned by the current user, no group/other write
  [[ -d $1 && ! -L $1 ]] || return 1
  [[ -n $(find "$1" -maxdepth 0 -user "$(id -u)" ! -perm -0020 ! -perm -0002 2>/dev/null) ]]
}

ensure_runs_root() {
  if [[ -e $TZ_RUNS_ROOT || -L $TZ_RUNS_ROOT ]]; then
    owned_private_dir "$TZ_RUNS_ROOT" || die "runs/ must be a real directory owned by you and not group/world-writable"
  else
    mkdir -m 700 "$TZ_RUNS_ROOT" || die "cannot create runs/"
  fi
  [[ $(cd -P "$TZ_RUNS_ROOT" && pwd -P) == "$TZ_RUNS_ROOT" ]] || die "runs/ resolves outside the repository"
}

readonly TZ_RUN_NAME_RE='^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,40}-(c|p)-stack-p[0-9]+(-dryrun)?$'
UTC_START=""
new_run_dir() { # <stack c|p>
  local id short
  ensure_runs_root
  short=$(gitc rev-parse --short HEAD) || die "git rev-parse failed"
  id="$(tz_date -u +%Y%m%dT%H%M%SZ)-$short-$1-stack-p$$"
  [[ $TZ_DRY_RUN == 1 ]] && id="$id-dryrun"
  [[ $id =~ $TZ_RUN_NAME_RE ]] || die "internal: bad run name $id"
  mkdir -m 700 "$TZ_RUNS_ROOT/$id" || die "run directory already exists: $TZ_RUNS_ROOT/$id"
  RUN_DIR="$TZ_RUNS_ROOT/$id"
  RUN_LOG="$RUN_DIR/run.log"
  : >"$RUN_LOG"
  UTC_START=$(tz_date -u +%FT%TZ)
  note "run directory: $RUN_DIR"
}

# validate_run_dir <path> <stack>: a direct child of runs/, physical path, owned, private,
# correctly named for the stack, and with no symlinks inside. Prints the physical path.
validate_run_dir() {
  local p=$1 stack=$2 real name
  [[ -L $p ]] && die "run directory is a symlink: $p"
  real=$(cd -P "$p" 2>/dev/null && pwd -P) || die "run directory not found: $p"
  [[ ${real%/*} == "$TZ_RUNS_ROOT" ]] || die "run directory must be directly under $TZ_RUNS_ROOT"
  name=${real##*/}
  [[ $name =~ $TZ_RUN_NAME_RE ]] || die "not a fresh-deployment run directory: $name"
  [[ $name == *"-$stack-stack-"* ]] || die "run directory is not a $stack-stack deployment"
  owned_private_dir "$real" || die "run directory must be owned by you and private"
  [[ -z $(find "$real" -type l 2>/dev/null) ]] || die "run directory contains symlinks"
  printf '%s' "$real"
}

new_sub_dir() { # <name> inside RUN_DIR; exclusive creation
  [[ -e $RUN_DIR/$1 || -L $RUN_DIR/$1 ]] && die "output directory already exists: $RUN_DIR/$1 (cases are run once per deployment)"
  mkdir -m 700 "$RUN_DIR/$1" || die "cannot create $RUN_DIR/$1"
}

# Checksums (integrity of the run record; not authenticity: anyone with write access
# to the run directory could regenerate them, so promote evidence through TASK-013).
write_sums() { # <dir> <file>...
  local d=$1; shift
  (cd "$d" && shasum -a 256 "$@") >"$d/SHA256SUMS" || die "cannot write SHA256SUMS in $d"
}

# ---------------------------------------------------------------- CLI wrapper (M-02)
# Refuse secret-shaped arguments and secret-bearing flags; source/signing options must
# be keystore aliases; insert explicit network flags before "--".
assert_safe_args() {
  local a prev=""
  for a in "$@"; do
    [[ $a =~ S[A-Z2-7]{55} ]] && die "refusing to pass a secret seed as an argument"
    [[ $a =~ ^[[:space:]]*([a-z]+[[:space:]]+){11,}[a-z]+[[:space:]]*$ ]] && die "refusing to pass a phrase-shaped argument"
    case $a in
      --secret*|--seed*|--phrase*|--as-secret*|--overwrite*|--sign-with-lab*|--sign-with-ledger*|--sign-with-key=*|--source=*|--source-account=*)
        die "refusing flag ${a%%=*}" ;;
    esac
    case $prev in
      --source|--source-account|--sign-with-key) valid_alias "$a" || die "refusing $prev value: not a keystore alias" ;;
    esac
    prev=$a
  done
  return 0
}

scli() { # network subcommand with explicit Testnet flags
  assert_safe_args "$@"
  local args=() a seen=0
  for a in "$@"; do
    if [[ $a == -- && $seen == 0 ]]; then
      args+=(--rpc-url "$TZ_RPC_URL" --network-passphrase "$TZ_NETWORK_PASSPHRASE" --)
      seen=1
    else
      args+=("$a")
    fi
  done
  [[ $seen == 1 ]] || args+=(--rpc-url "$TZ_RPC_URL" --network-passphrase "$TZ_NETWORK_PASSPHRASE")
  cenv "$STELLAR_BIN" "${args[@]}"
}

addr() { # alias -> public address (local keystore read; no network)
  local a
  valid_alias "$1" || die "invalid alias"
  a=$(cenv "$STELLAR_BIN" keys address "$1" 2>/dev/null) || die "identity alias '$1' not found in the Stellar CLI keystore (create it with keys.sh)"
  [[ $a =~ ^G[A-Z2-7]{55}$ ]] && strkeys_valid G "$a" || die "alias '$1' did not resolve to a valid G... address"
  printf '%s' "$a"
}

# All listed role aliases must resolve to pairwise distinct addresses (case validity).
require_distinct_roles() {
  local k a seen=" "
  for k in "$@"; do
    require_keys "$k"
    a=$(addr "${!k}") || exit 1
    [[ $seen == *" $a "* ]] && die "role $k shares an address with another role: every role needs its own dedicated Testnet identity"
    seen="$seen$a "
  done
}

# Log a command and its redacted output. Stdout is returned; stderr goes only to the log.
logged() { # <label> <cmd...>; sets LOGGED_RC
  local label=$1; shift
  local errf="$RUN_DIR/.stderr.$$"
  printf '\n### %s\n$ %s\n' "$label" "$*" | redact >>"$RUN_LOG"
  LOGGED_RC=0
  LOGGED_OUT=$("$@" 2>"$errf") || LOGGED_RC=$?
  redact <"$errf" >>"$RUN_LOG"; rm -f "$errf"
  printf '%s\n' "$LOGGED_OUT" | redact >>"$RUN_LOG"
}

# ---------------------------------------------------------------- transaction outcomes (H-05, RR-02, RR-04)
# Outcomes:
#   BUILD_FAILED, SIMULATION_FAILED, SIGNING_FAILED: never submitted.
#   SUBMISSION_FAILED: ONLY a definitive, structured pre-acceptance refusal from the RPC's
#     sendTransaction for THIS submission (CR-02): the response names exactly this hash and
#     the latest ledger, and is TRY_AGAIN_LATER, or ERROR with an errorResultXdr that decodes
#     to a failed TransactionResult. A refusal is bound to the hash it was returned for and
#     never resolves any other transaction. Anything less is not a refusal.
#   LEDGER_SUCCESS / LEDGER_REJECTED: getTransaction returned SUCCESS / FAILED for this hash
#     (authoritative). The invoked contract and function are verified from the envelope.
#   INDETERMINATE: anything else (DUPLICATE without a confirmed final status, timeout,
#     transport failure, malformed or unknown response, hash or target mismatch).
#   SIM_ACCEPTED / SIM_REJECTED / SIM_ERROR: simulation-only observations (never ledger evidence).
#   READ_OK / READ_FAILED: state reads by simulation. DRYRUN: nothing executed.
# Details: ret:<value>; trapped[:auth:<addresses>|:auth-unexpected:<subtypes>|:auth-unattributed|
#   :contract:<code>|:no-error-event|:inconclusive]; refused:<status>; unconfirmed:<submit>/<last status>
#   (<submit> is "unbound" when the recorded submission belongs to another hash).
# Authorization failures (CR-03) are attributed only on the host's Auth/InvalidAction error
# ({"auth":"invalid_action"}) emitted by the target contract; any other Auth subtype from the
# target (InternalError, ...) is auth-unexpected, never a pass.
# Decoded structures (TransactionEnvelope, TransactionResult, DiagnosticEvent, return_value)
# follow the stellar-xdr JSON names verified offline with `stellar xdr encode/decode` (CLI
# 28.1.0). Where a field is absent or a structure does not decode, the result is inconclusive,
# never a pass. Live qualification of the RPC fields is a TASK-013 requirement.
readonly TZ_CONFIRM_POLLS=30
TX_OUTCOME="" TX_DETAIL="" TX_HASH="-" TX_N=0 TX_SUBMIT="" TX_SUBMIT_HASH="" TX_SUBMIT_CODE=""
# One-shot hook, consumed by the next ledger_tx (CR-01): called with <hash> <function>
# before submission. Never inherited by a later (e.g. cleanup) transaction.
TX_PRE_SUBMIT_HOOK=""

# Contract or auth error token from CLI stderr text (simulation-only rows). Only the exact
# Auth/InvalidAction error is "auth"; other Auth subtypes are "auth-unexpected" (CR-03).
error_token() {
  local t=$1 c
  c=$(printf '%s' "$t" | grep -oE 'Error\(Contract, #[0-9]+\)' | head -1 | grep -oE '[0-9]+' || true)
  if [[ -n $c ]]; then printf 'contract:%s' "$c"
  elif printf '%s' "$t" | grep -qE 'Error\(Auth, InvalidAction\)'; then printf 'auth'
  elif printf '%s' "$t" | grep -qE 'Error\(Auth'; then printf 'auth-unexpected'
  else printf 'unknown'; fi
}

save_receipt() { # <kind> <hash> <json>
  mkdir -p -m 700 "$RUN_DIR/receipts"
  printf '%s\n' "$3" >"$RUN_DIR/receipts/$(printf '%03d' "$TX_N")-$1-$2.json"
}

# xdr_json <type> <base64>: offline decode with the pinned CLI (no network flags).
xdr_json() { cenv "$STELLAR_BIN" xdr decode --type "$1" --input single-base64 --output json "$2" 2>/dev/null; }

# refusal_result_code <errorResultXdr b64>: prints the failure code if the value decodes
# (pinned CLI, offline) to a structurally valid FAILED TransactionResult: a fee_charged and
# either a transaction-level failure code or a non-empty tx_failed / fee-bump inner failure.
# Success results, unknown shapes and undecodable values fail (CR-02).
refusal_result_code() {
  local j
  [[ -n $1 && $1 =~ ^[A-Za-z0-9+/=]+$ ]] || return 1
  j=$(xdr_json TransactionResult "$1") || return 1
  printf '%s' "$j" | jqc -er '
    select(((.fee_charged | type) == "string" or (.fee_charged | type) == "number") and has("result"))
    | .result
    | if type == "string" then select(test("^tx_[a-z_]+$") and . != "tx_success" and . != "tx_fee_bump_inner_success")
      elif type == "object" and keys == ["tx_failed"] and (.tx_failed | type) == "array" and (.tx_failed | length) > 0 then "tx_failed"
      elif type == "object" and keys == ["tx_fee_bump_inner_failed"] then "tx_fee_bump_inner_failed"
      else empty end' 2>/dev/null
}

# submit_tx <hash> <signed envelope b64>: sendTransaction; sets TX_SUBMIT to PENDING,
# DUPLICATE, ERROR, TRY_AGAIN_LATER, no-response, hash-mismatch, malformed or unknown, bound
# to this hash in TX_SUBMIT_HASH. A refusal (ERROR, TRY_AGAIN_LATER) is accepted only from a
# complete response naming exactly this hash and the latest ledger; ERROR also needs a valid
# failed errorResultXdr. An incomplete or invalid refusal is "malformed": the transaction is
# then classified only by getTransaction, so INDETERMINATE unless a final status is found.
submit_tx() {
  local h=$1 xdr=$2 res st rh code
  TX_SUBMIT_HASH=$h TX_SUBMIT_CODE=""
  [[ $xdr =~ ^[A-Za-z0-9+/=]+$ ]] || { TX_SUBMIT=malformed; return 0; }
  if ! res=$(rpc sendTransaction "{\"transaction\":\"$xdr\"}"); then TX_SUBMIT=no-response; return 0; fi
  save_receipt send "$h" "$res"
  st=$(printf '%s' "$res" | jqc -r 'if (.status | type) == "string" then .status else "" end' 2>/dev/null) || st=""
  rh=$(printf '%s' "$res" | jqc -r 'if (.hash | type) == "string" then .hash else "" end' 2>/dev/null) || rh=""
  if [[ -n $rh && $rh != "$h" ]]; then TX_SUBMIT=hash-mismatch; return 0; fi
  case $st in
    PENDING|DUPLICATE) TX_SUBMIT=$st ;;   # never final: confirmed only by getTransaction
    ERROR|TRY_AGAIN_LATER)
      if ! printf '%s' "$res" | jqc -e --arg h "$h" '.hash == $h and (.latestLedger | type) == "number"' >/dev/null 2>&1; then
        TX_SUBMIT=malformed                 # missing hash or incomplete response
      elif [[ $st == TRY_AGAIN_LATER ]]; then
        TX_SUBMIT=TRY_AGAIN_LATER
      elif code=$(refusal_result_code "$(printf '%s' "$res" | jqc -r 'if (.errorResultXdr | type) == "string" then .errorResultXdr else "" end' 2>/dev/null)") \
           && [[ -n $code ]]; then
        TX_SUBMIT=ERROR TX_SUBMIT_CODE=$code
      else
        TX_SUBMIT=malformed                 # missing, undecodable or non-failure errorResultXdr
      fi ;;
    "") TX_SUBMIT=malformed ;;
    *) TX_SUBMIT=unknown ;;
  esac
}

# Verifies that the confirmed envelope invokes <contract>.<function> in a single operation.
verify_target() { # <getTransaction result json> <contract> <function>
  local env_b64 json
  env_b64=$(printf '%s' "$1" | jqc -r 'if (.envelopeXdr | type) == "string" then .envelopeXdr else "" end') || return 1
  [[ -n $env_b64 ]] && json=$(xdr_json TransactionEnvelope "$env_b64") || return 1
  printf '%s' "$json" | jqc -e --arg c "$2" --arg f "$3" '
    (.tx.tx.operations | length) == 1
    and .tx.tx.operations[0].body.invoke_host_function.host_function.invoke_contract.contract_address == $c
    and .tx.tx.operations[0].body.invoke_host_function.host_function.invoke_contract.function_name == $f' >/dev/null 2>&1
}

# Structured attribution of a FAILED transaction from its decoded result and diagnostic
# events. Auth failures are counted only for events emitted by the TARGET contract with
# topics [error, {error:{auth:"invalid_action"}}] (the host's Auth/InvalidAction, CR-03); the
# failing addresses come from the event data. An auth error of any other subtype from the
# target makes the result auth-unexpected; InvalidAction without an address is
# auth-unattributed. Neither can match an expected trapped:auth:<address>.
# Prints a detail token.
failure_detail() { # <getTransaction result json> <target contract>
  local res=$1 target=$2 rx rj d ev n=0 auth="" code="" de bad=0 other="" ia=0
  rx=$(printf '%s' "$res" | jqc -r 'if (.resultXdr | type) == "string" then .resultXdr else "" end')
  if [[ -n $rx ]] && rj=$(xdr_json TransactionResult "$rx") \
     && printf '%s' "$rj" | jqc -e '.result.tx_failed[0].op_inner.invoke_host_function == "trapped"' >/dev/null 2>&1; then
    d=trapped
  else
    printf 'failed:inconclusive'; return 0
  fi
  ev=$(printf '%s' "$res" | jqc -c '(.events.diagnosticEventsXdr // .diagnosticEventsXdr) | if type == "array" then .[] else empty end' 2>/dev/null | tr -d '"') || ev=""
  [[ -n $ev ]] || { printf '%s:inconclusive' "$d"; return 0; }
  while IFS= read -r de; do
    [[ -z $de ]] && continue
    n=$((n + 1))
    local j; j=$(xdr_json DiagnosticEvent "$de") || { bad=1; continue; }
    printf '%s\n' "$j" >>"$RUN_DIR/.diag.$$"
  done <<<"$ev"
  if [[ $bad == 1 || ! -s $RUN_DIR/.diag.$$ ]]; then rm -f "$RUN_DIR/.diag.$$"; printf '%s:inconclusive' "$d"; return 0; fi
  # Auth error subtypes from the target other than invalid_action (malformed ones included).
  other=$(jqc -rs --arg t "$target" '[.[] | select(.event.contract_id == $t)
          | select(.event.body.v0.topics[0] == {"symbol":"error"})
          | (.event.body.v0.topics[1].error // {}) | select(type == "object" and has("auth")) | .auth
          | select(. != "invalid_action") | if type == "string" then . else "malformed" end] | unique | join(",")' \
          "$RUN_DIR/.diag.$$" 2>/dev/null) || other="unreadable"
  ia=$(jqc -rs --arg t "$target" '[.[] | select(.event.contract_id == $t)
          | select(.event.body.v0.topics[0] == {"symbol":"error"} and .event.body.v0.topics[1] == {"error":{"auth":"invalid_action"}})] | length' \
          "$RUN_DIR/.diag.$$" 2>/dev/null) || ia=0
  auth=$(jqc -rs --arg t "$target" '[.[] | select(.event.contract_id == $t)
          | select(.event.body.v0.topics[0] == {"symbol":"error"} and .event.body.v0.topics[1] == {"error":{"auth":"invalid_action"}})
          | (.event.body.v0.data.vec // []) | .[] | .address // empty] | unique | join(",")' "$RUN_DIR/.diag.$$" 2>/dev/null) || auth=""
  code=$(jqc -rs --arg t "$target" '[.[] | select(.event.contract_id == $t)
          | select(.event.body.v0.topics[0] == {"symbol":"error"}) | .event.body.v0.topics[1].error.contract // empty][0] // empty' \
          "$RUN_DIR/.diag.$$" 2>/dev/null) || code=""
  rm -f "$RUN_DIR/.diag.$$"
  if [[ -n $other ]]; then printf '%s:auth-unexpected:%s' "$d" "$other"
  elif [[ -n $auth ]]; then printf '%s:auth:%s' "$d" "$auth"
  elif [[ ${ia:-0} != 0 ]]; then printf '%s:auth-unattributed' "$d"
  elif [[ -n $code ]]; then printf '%s:contract:%s' "$d" "$code"
  else printf '%s:no-error-event' "$d"; fi
}

# confirm_tx <hash> [<target contract> <function>]: authoritative classification. TX_SUBMIT
# and TX_SUBMIT_HASH must be set (by submit_tx, or PENDING bound to the hash when the CLI
# submitted the transaction itself or when an earlier submission is re-checked). A recorded
# submission result is used ONLY for the hash it was returned for (CR-02); otherwise the
# transaction is classified from getTransaction alone.
confirm_tx() {
  local h=$1 target=${2:-} fn=${3:-} i res="" status="none" meta ret sub=$TX_SUBMIT
  [[ -n $TX_SUBMIT_HASH && $TX_SUBMIT_HASH == "$h" ]] || sub=unbound
  case $sub in
    ERROR|TRY_AGAIN_LATER) TX_OUTCOME=SUBMISSION_FAILED TX_DETAIL="refused:$sub"; return 0 ;;
    hash-mismatch) TX_OUTCOME=INDETERMINATE TX_DETAIL=hash-mismatch; return 0 ;;
  esac
  for ((i = 0; i < TZ_CONFIRM_POLLS; i++)); do
    if res=$(rpc getTransaction "{\"hash\":\"$h\"}"); then
      status=$(printf '%s' "$res" | jqc -r 'if (.status | type) == "string" then .status else "malformed" end' 2>/dev/null) || status=malformed
      if printf '%s' "$res" | jqc -e --arg h "$h" '(.txHash // $h) != $h' >/dev/null 2>&1; then
        TX_OUTCOME=INDETERMINATE TX_DETAIL=hash-mismatch; return 0
      fi
      [[ $status == SUCCESS || $status == FAILED ]] && break
    else
      status=no-response
    fi
    cenv "$SLEEP_BIN" 2
  done
  case $status in
    SUCCESS|FAILED)
      save_receipt status "$h" "$res"
      if [[ -n $target ]] && ! verify_target "$res" "$target" "$fn"; then
        TX_OUTCOME=INDETERMINATE TX_DETAIL="target-unverified:$status"; return 0
      fi ;;
  esac
  case $status in
    SUCCESS)
      TX_OUTCOME=LEDGER_SUCCESS
      meta=$(printf '%s' "$res" | jqc -r 'if (.resultMetaXdr | type) == "string" then .resultMetaXdr else "" end')
      if [[ -n $meta ]] && ret=$(xdr_json TransactionMeta "$meta" | jqc -r '[.. | objects | select(has("return_value")) | .return_value][0]
              | if . == null then "unavailable" elif . == "void" then "void"
                elif type == "object" and has("u32") then (.u32 | tostring)
                elif type == "object" and has("bool") then (.bool | tostring)
                else tojson end' 2>/dev/null) && [[ -n $ret ]]; then
        TX_DETAIL="ret:$ret"
      else
        TX_DETAIL="ret:unavailable"
      fi ;;
    FAILED)
      TX_OUTCOME=LEDGER_REJECTED
      TX_DETAIL=$(failure_detail "$res" "$target") ;;
    *)
      TX_OUTCOME=INDETERMINATE TX_DETAIL="unconfirmed:$sub/$status" ;;
  esac
}

# ledger_tx <label> <source alias> <contract> <fn args...>: build-only -> simulate ->
# sign (envelope only, by the source) -> hash -> sendTransaction -> confirm. Never dies on a
# transaction failure; the caller asserts the outcome. TX_PRE_SUBMIT_HOOK, if set, is
# consumed here (one-shot, CR-01) and called with <hash> <function> before submission (used
# to persist pending state). It is cleared even if this call never reaches submission.
ledger_tx() {
  local label=$1 src=$2 id=$3; shift 3
  local fn=$1 hook=$TX_PRE_SUBMIT_HOOK
  TX_PRE_SUBMIT_HOOK=""
  TX_OUTCOME="" TX_DETAIL="-" TX_HASH="-" TX_SUBMIT="" TX_SUBMIT_HASH="" TX_SUBMIT_CODE="" TX_N=$((TX_N + 1))
  printf '\n### %s [build-only -> simulate -> sign(%s) -> sendTransaction -> confirm]\n' "$label" "$src" | redact >>"$RUN_LOG"
  if [[ $TZ_DRY_RUN == 1 ]]; then
    assert_safe_args --source "$src" "$@"
    printf '$ stellar contract invoke --source %s --id %s -- %s\n' "$src" "$id" "$*" | redact >>"$RUN_LOG"
    TX_OUTCOME=DRYRUN; return 0
  fi
  local xdr sim signed h
  logged "build" scli contract invoke --source "$src" --id "$id" --build-only -- "$@"; xdr=$LOGGED_OUT
  if [[ $LOGGED_RC != 0 || -z $xdr ]]; then TX_OUTCOME=BUILD_FAILED; return 0; fi
  logged "simulate" scli_stdin "$xdr" tx simulate --source-account "$src"; sim=$LOGGED_OUT
  if [[ $LOGGED_RC != 0 || -z $sim ]]; then TX_OUTCOME=SIMULATION_FAILED; TX_DETAIL=$(error_token "$(tail -20 "$RUN_LOG")"); return 0; fi
  logged "sign" scli_stdin "$sim" tx sign --sign-with-key "$src"; signed=$(printf '%s' "$LOGGED_OUT" | tr -d '[:space:]')
  if [[ $LOGGED_RC != 0 || -z $signed ]]; then TX_OUTCOME=SIGNING_FAILED; return 0; fi
  logged "hash" scli_stdin "$signed" tx hash; h=$(printf '%s' "$LOGGED_OUT" | tr -d '[:space:]')
  if [[ $LOGGED_RC != 0 || ! $h =~ ^[0-9a-f]{64}$ ]]; then TX_OUTCOME=SIGNING_FAILED; TX_DETAIL=no-hash; return 0; fi
  TX_HASH=$h
  printf 'tx hash: %s\n' "$h" >>"$RUN_LOG"
  [[ -n $hook ]] && "$hook" "$h" "$fn"
  submit_tx "$h" "$signed"
  printf 'submit: %s%s\n' "$TX_SUBMIT" "${TX_SUBMIT_CODE:+ ($TX_SUBMIT_CODE)}" >>"$RUN_LOG"
  confirm_tx "$h" "$id" "$fn"
  printf 'outcome: %s %s\n' "$TX_OUTCOME" "$TX_DETAIL" >>"$RUN_LOG"
}

scli_stdin() { local input=$1; shift; printf '%s' "$input" | scli "$@"; }

# sim_only <label> <source alias> <contract> <fn args...>: labelled simulation observation.
sim_only() {
  local label=$1 src=$2 id=$3; shift 3
  TX_OUTCOME="" TX_DETAIL="-" TX_HASH="-" SIM_OUT_RAW="" SIM_OUT_LINES=0
  printf '\n### %s [simulation only, never reaches the ledger]\n' "$label" | redact >>"$RUN_LOG"
  if [[ $TZ_DRY_RUN == 1 ]]; then assert_safe_args --source "$src" "$@"; TX_OUTCOME=DRYRUN; return 0; fi
  local errf="$RUN_DIR/.stderr.$$" out rc=0
  out=$(scli contract invoke --source "$src" --id "$id" --send=no -- "$@" 2>"$errf") || rc=$?
  local err; err=$(redact <"$errf"); rm -f "$errf"
  printf '%s\n%s\n' "$err" "$out" | redact >>"$RUN_LOG"
  SIM_OUT_LINES=$(printf '%s\n' "$out" | grep -c '[^[:space:]]' || true)
  SIM_OUT_RAW=$out   # exact CLI stdout (trailing newlines only removed); never normalised
  if [[ $rc == 0 ]]; then TX_OUTCOME=SIM_ACCEPTED; TX_DETAIL="ret:$(printf '%s' "$out" | tail -n1 | tr -d '"')"
  else
    TX_DETAIL=$(error_token "$err")
    if [[ $TX_DETAIL == unknown ]]; then TX_OUTCOME=SIM_ERROR; else TX_OUTCOME=SIM_REJECTED; fi
  fi
}

# read_state <label> <source alias> <contract> <fn args...>: read by simulation. The CLI must
# print exactly one non-empty value line. Only the raw JSON `null` (exactly those four bytes,
# before any quote stripping) reads as the internal value "none". Empty or multi-line output,
# and any other value that would normalise to `null` or `none` (`"null"`, `none`, `"none"`,
# `nu"ll`, ...), is inconclusive (READ_FAILED inconclusive-output), never "none" (CR-01).
SIM_OUT_LINES=0 SIM_OUT_RAW=""
read_state() {
  sim_only "$@"
  case $TX_OUTCOME in
    SIM_ACCEPTED)
      if [[ $SIM_OUT_LINES != 1 || -z $SIM_OUT_RAW || $SIM_OUT_RAW == *$'\n'* || $TX_DETAIL == ret: ]]; then
        TX_OUTCOME=READ_FAILED TX_DETAIL=inconclusive-output
      elif [[ $SIM_OUT_RAW == null ]]; then
        TX_OUTCOME=READ_OK TX_DETAIL=ret:none
      elif [[ $TX_DETAIL == ret:null || $TX_DETAIL == ret:none ]]; then
        TX_OUTCOME=READ_FAILED TX_DETAIL=inconclusive-output
      else
        TX_OUTCOME=READ_OK
      fi ;;
    DRYRUN) ;;
    *) TX_OUTCOME=READ_FAILED ;;
  esac
  return 0
}

# ---------------------------------------------------------------- case recording
# cases.tsv: case step mode expected_outcome expected_detail observed_outcome observed_detail tx_hash verdict
CASES_TSV="" ROWS=0 FAILED_ROW=""
init_cases() {
  CASES_TSV="$RUN_DIR/cases.tsv"
  printf 'case\tstep\tmode\texpected_outcome\texpected_detail\tobserved_outcome\tobserved_detail\ttx_hash\tverdict\n' >"$CASES_TSV"
}

# expect <case> <step> <mode> <expected outcome> <expected detail or "-" for any>
expect() {
  local c=$1 s=$2 mode=$3 eo=$4 ed=$5 verdict
  if [[ $TX_OUTCOME == DRYRUN ]]; then verdict=DRYRUN
  elif [[ $TX_OUTCOME == "$eo" && ( $ed == - || $TX_DETAIL == "$ed" ) ]]; then verdict=PASS
  else verdict=FAIL; fi
  if [[ $verdict == PASS && $mode == ledger && ! $TX_HASH =~ ^[0-9a-f]{64}$ ]]; then verdict=FAIL; fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$s" "$mode" "$eo" "$ed" "$TX_OUTCOME" "$TX_DETAIL" "$TX_HASH" "$verdict" >>"$CASES_TSV"
  ROWS=$((ROWS + 1))
  if [[ $verdict == FAIL ]]; then
    FAILED_ROW="$c / $s: expected $eo $ed, observed $TX_OUTCOME $TX_DETAIL"
    note "FAIL: $FAILED_ROW"
    finish_cases FAIL
  fi
  return 0
}

# Deployment steps must succeed on the ledger or the deployment aborts.
must_succeed() { # <label> <source alias> <contract> <fn args...>
  ledger_tx "$@"
  [[ $TX_OUTCOME == LEDGER_SUCCESS || $TX_OUTCOME == DRYRUN ]] || die "setup step failed: $1 ($TX_OUTCOME $TX_DETAIL)"
  [[ $TX_OUTCOME == DRYRUN ]] || printf 'setup\t%s\t%s\n' "$1" "$TX_HASH" >>"$RUN_DIR/setup-receipts.tsv"
}

# ---------------------------------------------------------------- deployment metadata (H-02)
# deployment.env: exactly the stack's keys, once each, valid non-historical contract
# StrKeys, all distinct, matching deployed.tsv; manifest.env complete and consistent;
# SHA256SUMS over the deployment record verified. Values go only to allowlisted names.
stack_keys() { case $1 in c) echo "TZID COMPLIANCE ADAPTER TOKEN PROBE";; p) echo "CTI ISSUER ID_A ID_OTHER IRS VER PCOMP PTOKEN PPROBE";; *) die "unknown stack";; esac; }
readonly TZ_DEPLOY_FILES="manifest.env deployment.env deployed.tsv run.log setup-receipts.tsv"

# manifest_get <file> <key>: value of a key that must appear exactly once.
manifest_get() {
  local n v
  n=$(grep -c "^$2=" "$1" || true)
  [[ $n == 1 ]] || die "manifest key $2 missing or duplicated"
  v=$(grep "^$2=" "$1"); printf '%s' "${v#*=}"
}

MANIFEST_SUMS_SHA256=""
load_deployment() { # <validated run dir> <stack>
  local d=$1 stack=$2 keys line key val seen=" " ids=" " f listed
  for f in SHA256SUMS $TZ_DEPLOY_FILES; do [[ -f $d/$f && ! -L $d/$f ]] || die "incomplete deployment record: $f missing"; done
  listed=$(awk '{print $2}' "$d/SHA256SUMS" | sort | tr '\n' ' ')
  local expected_list rec=""
  [[ -d $d/receipts ]] && rec=$(cd "$d" && find receipts -type f | sort)
  expected_list=$( { printf '%s\n' $TZ_DEPLOY_FILES; if [[ -n $rec ]]; then printf '%s\n' "$rec"; fi; } | sort | tr '\n' ' ')
  [[ $listed == "$expected_list" ]] || die "SHA256SUMS does not cover exactly the deployment record and its receipts"
  (cd "$d" && shasum -a 256 -c SHA256SUMS >/dev/null 2>&1) || die "deployment record does not match its SHA256SUMS"
  MANIFEST_SUMS_SHA256=$(sha256_of "$d/SHA256SUMS")
  grep -qvE '^[a-z0-9_]+=[^[:cntrl:]]*$' "$d/manifest.env" && die "malformed manifest.env"
  [[ $(manifest_get "$d/manifest.env" schema) == tzid-fresh-run/2 ]] || die "unsupported manifest schema"
  [[ $(manifest_get "$d/manifest.env" stack) == "$stack" ]] || die "manifest stack mismatch"
  [[ $(manifest_get "$d/manifest.env" status) == complete ]] || die "incomplete deployment (manifest status)"
  [[ $(manifest_get "$d/manifest.env" network_passphrase) == "$TZ_TESTNET_PASSPHRASE" ]] || die "manifest network mismatch"
  local mdry; mdry=$(manifest_get "$d/manifest.env" dry_run)
  [[ $mdry == 0 || $mdry == 1 ]] || die "manifest dry_run invalid"
  if [[ $TZ_DRY_RUN == 0 ]]; then
    [[ $mdry == 0 ]] || die "cannot run real cases against a dry-run deployment"
    [[ $(manifest_get "$d/manifest.env" repo_commit) == "$(gitc rev-parse --verify HEAD)" ]] || die "deployment was made from another commit"
    [[ $(manifest_get "$d/manifest.env" rpc_url) == "$TZ_RPC_URL" ]] || die "deployment used another RPC endpoint"
  fi
  keys=" $(stack_keys "$stack") "
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^([A-Z_]+)=(C[A-Z2-7]{55})$ ]] || die "malformed deployment.env line"
    key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
    [[ $keys == *" $key "* ]] || die "unexpected deployment.env key $key"
    [[ $seen == *" $key "* ]] && die "duplicate deployment.env key $key"
    [[ $ids == *" $val "* ]] && die "duplicate contract ID in deployment.env"
    check_contract_id "$val"
    awk -F'\t' -v k="$key" -v id="$val" '$1==k && $2==id {f=1} END{exit !f}' "$d/deployed.tsv" \
      || die "deployment.env $key is not recorded in deployed.tsv"
    seen="$seen$key " ids="$ids$val "
    printf -v "$key" '%s' "$val"
    readonly "$key"
  done <"$d/deployment.env"
  for key in $keys; do [[ $seen == *" $key "* ]] || die "deployment.env is missing $key"; done
  # RR-06: every recorded deployment transaction has its confirmed receipt in the record.
  if [[ $mdry == 0 ]]; then
    local k id lbl wh up dep
    while IFS=$'\t' read -r k id lbl wh up dep; do
      [[ $dep =~ ^[0-9a-f]{64}$ ]] && ls "$d"/receipts/*-status-"$dep".json >/dev/null 2>&1 || die "missing confirmed deploy receipt for $k"
      [[ $up == already-installed ]] || { [[ $up =~ ^[0-9a-f]{64}$ ]] && ls "$d"/receipts/*-status-"$up".json >/dev/null 2>&1; } \
        || die "missing confirmed upload receipt for $k"
    done <"$d/deployed.tsv"
  fi
}

# ---------------------------------------------------------------- deployment helpers
dryrun_id() { # deterministic valid placeholder contract StrKey for dry runs
  cenv "$PY_BIN" -I -c '
import sys, base64, hashlib
def crc16(d):
    c = 0
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c
p = bytes([2 << 3]) + hashlib.sha256(b"dryrun:" + sys.argv[1].encode()).digest()
print(base64.b32encode(p + crc16(p).to_bytes(2, "little")).decode())' "$1"
}

signing_hash() { grep -oE '(Signing transaction: |Transaction hash is |/tx/)[0-9a-f]{64}' | tail -1 | grep -oE '[0-9a-f]{64}' || true; }

# deploy_wasm <KEY> <label> <source alias> <repo-relative wasm> [constructor args...]
# Verifies the file hash, uploads, checks the returned hash, deploys by hash, confirms
# both transactions on the ledger, validates the new contract ID and records receipts.
deploy_wasm() {
  local key=$1 label=$2 src=$3 rel=$4; shift 4
  local hash up_tx="-" dep_tx id
  hash=$(verify_wasm "$rel") || exit 1
  if [[ $TZ_DRY_RUN == 1 ]]; then
    assert_safe_args --source "$src" "$@"
    printf '\n### upload+deploy %s (%s sha256 %s) [dry run]\n' "$label" "$rel" "$hash" >>"$RUN_LOG"
    id=$(dryrun_id "$label") || exit 1; up_tx=DRYRUN dep_tx=DRYRUN
  else
    logged "upload $label ($rel sha256 $hash)" scli contract upload --source "$src" --wasm "$TZ_ROOT/$rel"
    [[ $LOGGED_RC == 0 && $(printf '%s\n' "$LOGGED_OUT" | tail -n1) == "$hash" ]] || die "upload failed or returned another hash for $rel"
    up_tx=$(awk '/^### upload '"$label"' /{f=1} f' "$RUN_LOG" | signing_hash)
    if [[ -n $up_tx ]]; then
      TX_SUBMIT=PENDING TX_SUBMIT_HASH=$up_tx; confirm_tx "$up_tx"
      [[ $TX_OUTCOME == LEDGER_SUCCESS ]] || die "upload of $label not confirmed ($TX_OUTCOME)"
    else
      up_tx=already-installed   # the CLI found the code on the network and sent no transaction
    fi
    if (($#)); then logged "deploy $label" scli contract deploy --source "$src" --wasm-hash "$hash" -- "$@"
    else logged "deploy $label" scli contract deploy --source "$src" --wasm-hash "$hash"; fi
    [[ $LOGGED_RC == 0 ]] || die "deploy failed for $label"
    id=$(printf '%s\n' "$LOGGED_OUT" | tail -n1)
    dep_tx=$(awk '/^### deploy '"$label"'$/{f=1} f' "$RUN_LOG" | signing_hash)
    [[ $dep_tx =~ ^[0-9a-f]{64}$ ]] || die "deploy of $label produced no transaction hash"
    TX_SUBMIT=PENDING TX_SUBMIT_HASH=$dep_tx; confirm_tx "$dep_tx"
    [[ $TX_OUTCOME == LEDGER_SUCCESS ]] || die "deploy of $label not confirmed ($TX_OUTCOME)"
  fi
  [[ $id =~ ^C[A-Z2-7]{55}$ ]] || die "deploy of $label returned no contract ID"
  check_contract_id "$id"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$key" "$id" "$label" "$hash" "$up_tx" "$dep_tx" >>"$RUN_DIR/deployed.tsv"
  printf '%s=%s\n' "$key" "$id" >>"$RUN_DIR/deployment.env"
  printf -v "$key" '%s' "$id"
}

write_manifest() { # stack-specific public lines on stdin; written last, then SHA256SUMS
  {
    echo "schema=tzid-fresh-run/2"
    echo "stack=$1"
    echo "status=complete"
    echo "repo_commit=$(gitc rev-parse --verify HEAD)"
    echo "exec_gate_commit=$EXEC_GATE_COMMIT"
    echo "independent_approval=recorded-outside-repository-not-verified-by-script"
    echo "network_passphrase=$TZ_NETWORK_PASSPHRASE"
    echo "rpc_url=$TZ_RPC_URL"
    echo "rpc_protocol_version=$RPC_PROTOCOL"
    echo "ledger_at_start=$LEDGER_AT_START"
    echo "stellar_cli=$(lock_value stellar_cli)"
    echo "dry_run=$TZ_DRY_RUN"
    echo "utc_start=$UTC_START"
    echo "utc_end=$(tz_date -u +%FT%TZ)"
    cat
  } >"$RUN_DIR/manifest.env"
  [[ -f $RUN_DIR/setup-receipts.tsv ]] || : >"$RUN_DIR/setup-receipts.tsv"
  local rec=""
  [[ -d $RUN_DIR/receipts ]] && rec=$(cd "$RUN_DIR" && find receipts -type f | sort | tr '\n' ' ')
  # shellcheck disable=SC2086
  write_sums "$RUN_DIR" $TZ_DEPLOY_FILES $rec
  RUN_LOG=/dev/null   # the record is sealed; later messages go to the terminal only
}

# ---------------------------------------------------------------- case runs
CASES_STACK="" CASES_EXPECTED_ROWS=0 CASES_EXTRA="" DEPLOY_DIR=""

# RR-06: one manifest tying the evidence together: network context, deployed contract IDs,
# code hashes and deployment transactions (from the checksummed deployment record), and
# every case transaction with its outcome and receipt files. Independent on-chain
# re-verification of these receipts is TASK-013.
write_evidence_manifest() {
  local d=${DEPLOY_DIR:-} k id lbl wh up dep c st mode eo ed oo od tx v r
  {
    printf 'kind\tkey\tvalue\tdetail\n'
    printf 'network\tpassphrase\t%s\t-\n' "$TZ_NETWORK_PASSPHRASE"
    printf 'network\trpc_url\t%s\t-\n' "$TZ_RPC_URL"
    printf 'network\tledger_at_cases_start\t%s\t-\n' "$LEDGER_AT_START"
    if [[ -n $d && -f $d/manifest.env ]]; then
      printf 'network\trpc_protocol_version\t%s\t-\n' "$(grep '^rpc_protocol_version=' "$d/manifest.env" | cut -d= -f2-)"
      printf 'network\tledger_at_deployment_start\t%s\t-\n' "$(grep '^ledger_at_start=' "$d/manifest.env" | cut -d= -f2-)"
      printf 'deployment\tsha256sums\t%s\t%s\n' "$MANIFEST_SUMS_SHA256" "$(grep '^repo_commit=' "$d/manifest.env" | cut -d= -f2-)"
      while IFS=$'\t' read -r k id lbl wh up dep; do
        printf 'contract\t%s\t%s\tlabel=%s wasm_sha256=%s upload_tx=%s deploy_tx=%s\n' "$k" "$id" "$lbl" "$wh" "$up" "$dep"
      done <"$d/deployed.tsv"
    fi
    tail -n +2 "$RUN_DIR/cases.tsv" | while IFS=$'\t' read -r c st mode eo ed oo od tx v; do
      [[ $tx =~ ^[0-9a-f]{64}$ ]] || continue
      r=$(cd "$RUN_DIR" && ls receipts/*-"$tx".json 2>/dev/null | tr '\n' ',' || true)
      printf 'transaction\t%s\t%s\t%s %s %s receipts=%s\n' "$c / $st" "$tx" "$oo" "$od" "$v" "${r%,}"
    done
    printf 'note\tindependent_onchain_verification\tdeferred-to-TASK-013\t-\n'
  } >"$RUN_DIR/evidence-manifest.tsv"
}
# finish_cases <PASS|FAIL|DRYRUN>: summary, checksums over the case record, exit status.
finish_cases() {
  local verdict=$1 f
  trap - EXIT
  teardown_hook || true
  if [[ $verdict != FAIL ]]; then
    if [[ $ROWS != "$CASES_EXPECTED_ROWS" ]]; then verdict=FAIL; FAILED_ROW="missing required evidence: $ROWS of $CASES_EXPECTED_ROWS rows"; fi
  fi
  {
    echo "schema=tzid-fresh-cases/2"
    echo "stack=$CASES_STACK"
    echo "verdict=$verdict"
    echo "rows=$ROWS"
    echo "expected_rows=$CASES_EXPECTED_ROWS"
    echo "first_failure=${FAILED_ROW:-none}"
    echo "repo_commit=$(gitc rev-parse --verify HEAD)"
    echo "exec_gate_commit=$EXEC_GATE_COMMIT"
    echo "deployment_sha256sums=$MANIFEST_SUMS_SHA256"
    echo "rpc_url=$TZ_RPC_URL"
    echo "ledger_at_start=$LEDGER_AT_START"
    echo "dry_run=$TZ_DRY_RUN"
    echo "probe_role_state=${PS_STATE:-none}"
    echo "independent_onchain_verification=deferred-to-TASK-013"
    echo "utc_end=$(tz_date -u +%FT%TZ)"
    printf '%s' "$CASES_EXTRA"
  } >"$RUN_DIR/summary.env"
  write_evidence_manifest
  f="run.log cases.tsv summary.env evidence-manifest.tsv"
  [[ -f $RUN_DIR/probe-role.state ]] && f="$f probe-role.state"
  [[ -d $RUN_DIR/receipts ]] && f="$f $(cd "$RUN_DIR" && find receipts -type f | sort | tr '\n' ' ')"
  printf 'cases %s: verdict %s (%s rows)\n' "$CASES_STACK" "$verdict" "$ROWS" >>"$RUN_LOG"
  # shellcheck disable=SC2086
  write_sums "$RUN_DIR" $f
  RUN_LOG=/dev/null
  note "cases $CASES_STACK: verdict $verdict ($ROWS rows) -> $RUN_DIR"
  [[ $verdict == FAIL ]] && exit 1
  exit 0
}
# ---------------------------------------------------------------- probe evidence window (H-04, RR-03)
# The guarded probe holds the token manager role only during the evidence window.
# Lifecycle state is persisted in <cases dir>/probe-role.state BEFORE the grant is submitted
# (pending), the grant hash is recorded as soon as it is known, and cleanup is armed for any
# exit or ordinary interruption (INT/TERM/HUP). Cleanup waits for a pending grant's final
# status, revokes if the role is present and verifies the role's absence. If that cannot be
# established, the state is left "unresolved" for manual recovery (scripts/fresh/README.md).
# Abrupt termination (SIGKILL, power loss) runs no cleanup and prints nothing: check the
# state file.
# CR-01: the grant and the revocation are tracked independently. grant_tx is the original
# grant's hash, recorded once by a grant-only hook and never overwritten; revoke_tx and
# revoke_outcome are the most recent revocation attempt. Cleanup transactions never run with
# the grant hook. Only an explicit `null` from has_role counts as role absence.
PROBE_ROLE_GRANTED=0 PROBE_CTX_ADMIN_ALIAS="" PROBE_CTX_ADMIN="" PROBE_CTX_TOKEN="" PROBE_CTX_PROBE=""
PS_STATE="" PS_GRANT_TX="" PS_REVOKE_TX="" PS_REVOKE_OUTCOME="" PS_NOTE=""

write_probe_state() {
  [[ -n $RUN_DIR && -d $RUN_DIR ]] || return 0
  {
    echo "state=$PS_STATE"
    echo "token=$PROBE_CTX_TOKEN"
    echo "probe=$PROBE_CTX_PROBE"
    echo "admin=$PROBE_CTX_ADMIN"
    echo "grant_tx=${PS_GRANT_TX:-none}"
    echo "revoke_tx=${PS_REVOKE_TX:-none}"
    echo "revoke_outcome=${PS_REVOKE_OUTCOME:-none}"
    echo "note=${PS_NOTE:-}"
    echo "utc=$(tz_date -u +%FT%TZ)"
  } >"$RUN_DIR/probe-role.state.tmp" && mv -f "$RUN_DIR/probe-role.state.tmp" "$RUN_DIR/probe-role.state"
}
# <hash> <function>: grant_role only; the first recorded grant hash is never replaced.
probe_grant_hash_hook() {
  [[ ${2:-} == grant_role && $1 =~ ^[0-9a-f]{64}$ ]] || { note "internal: grant hook ignored for ${2:-?}"; return 0; }
  if [[ -n $PS_GRANT_TX && $PS_GRANT_TX != "$1" ]]; then note "internal: grant hash already recorded; not overwritten"; return 0; fi
  PS_GRANT_TX=$1 PS_NOTE="grant hash known; submitting"
  write_probe_state
}
# <hash> <function>: revoke_role only.
probe_revoke_hash_hook() {
  [[ ${2:-} == revoke_role && $1 =~ ^[0-9a-f]{64}$ ]] || { note "internal: revoke hook ignored for ${2:-?}"; return 0; }
  PS_REVOKE_TX=$1 PS_REVOKE_OUTCOME=submitting PS_NOTE="revoke hash known; submitting"
  write_probe_state
}

# probe_role_read <label>: has_role (pinned interface: Option<u32>) by simulation. ROLE_OBS is
# decided from the raw CLI stdout, never from the normalised TX_DETAIL: absent only for the
# JSON null (stdout exactly `null`), present only for a bare JSON u32 (0..4294967295, no
# quotes, no leading zeros), inconclusive for anything else, including empty, multi-line,
# quoted or otherwise malformed output and failed reads (the row then reads READ_FAILED).
ROLE_OBS=""
probe_role_read() {
  read_state "$1" "$PROBE_CTX_ADMIN_ALIAS" "$PROBE_CTX_TOKEN" has_role --account "$PROBE_CTX_PROBE" --role manager
  case $TX_OUTCOME in
    DRYRUN) ROLE_OBS=dryrun ;;
    READ_OK)
      if [[ $SIM_OUT_RAW == null && $TX_DETAIL == ret:none ]]; then ROLE_OBS=absent
      elif [[ $SIM_OUT_RAW =~ ^(0|[1-9][0-9]{0,9})$ ]] && (( 10#$SIM_OUT_RAW <= 4294967295 )) \
           && [[ $TX_DETAIL == "ret:$SIM_OUT_RAW" ]]; then ROLE_OBS=present
      else ROLE_OBS=inconclusive TX_OUTCOME=READ_FAILED TX_DETAIL=inconclusive-output; fi ;;
    *) ROLE_OBS=inconclusive ;;
  esac
}

probe_role_grant() { # <admin alias> <admin address> <token> <probe>
  PROBE_CTX_ADMIN_ALIAS=$1 PROBE_CTX_ADMIN=$2 PROBE_CTX_TOKEN=$3 PROBE_CTX_PROBE=$4
  if [[ $TZ_DRY_RUN == 0 ]]; then
    PS_STATE=pending PS_NOTE="cleanup armed; grant not yet submitted"
    PROBE_ROLE_GRANTED=1   # cleanup armed before submission
    write_probe_state
    TX_PRE_SUBMIT_HOOK=probe_grant_hash_hook
  fi
  ledger_tx "setup: grant manager role to probe" "$1" "$3" grant_role --account "$4" --role manager --caller "$2"
  TX_PRE_SUBMIT_HOOK=""
  if [[ $TZ_DRY_RUN == 0 ]]; then
    case $TX_OUTCOME in
      LEDGER_SUCCESS) PS_STATE=granted PS_NOTE="grant confirmed" ;;
      BUILD_FAILED|SIMULATION_FAILED|SIGNING_FAILED|SUBMISSION_FAILED|LEDGER_REJECTED) PS_STATE=not-granted PS_NOTE="grant not applied ($TX_OUTCOME)" ;;
      *) PS_STATE=pending PS_NOTE="grant outcome $TX_OUTCOME $TX_DETAIL" ;;
    esac
    write_probe_state
  fi
  expect setup "grant manager role to probe (evidence window opens)" ledger LEDGER_SUCCESS -
}

probe_role_revoke() {
  [[ $TZ_DRY_RUN == 0 ]] && TX_PRE_SUBMIT_HOOK=probe_revoke_hash_hook
  ledger_tx "teardown: revoke manager role from probe" "$PROBE_CTX_ADMIN_ALIAS" "$PROBE_CTX_TOKEN" \
    revoke_role --account "$PROBE_CTX_PROBE" --role manager --caller "$PROBE_CTX_ADMIN"
  if [[ $TZ_DRY_RUN == 0 ]]; then
    PS_REVOKE_OUTCOME=$TX_OUTCOME
    if [[ $TX_HASH =~ ^[0-9a-f]{64}$ ]]; then PS_REVOKE_TX=$TX_HASH; else PS_REVOKE_TX=""; fi
    write_probe_state
  fi
  expect teardown "revoke manager role from probe (evidence window closes)" ledger LEDGER_SUCCESS -
  probe_role_read "teardown: probe role check"
  expect teardown "probe no longer holds the manager role" read READ_OK ret:none
  if [[ $TZ_DRY_RUN == 0 ]]; then
    # Unreachable unless absence was observed (expect stops the run first); kept as a guard.
    [[ $ROLE_OBS == absent ]] || die "internal: probe role absence not established ($ROLE_OBS)"
    PROBE_ROLE_GRANTED=0 PS_STATE=revoked PS_NOTE="revoked; absence verified"
    write_probe_state
  fi
}

record_teardown() { # <step> <mode> ; records the current TX_* as an informational row
  printf 'teardown\t%s\t%s\t-\t-\t%s\t%s\t%s\tRECORDED\n' "$1" "$2" "$TX_OUTCOME" "$TX_DETAIL" "$TX_HASH" >>"$CASES_TSV"
}

# Abort or interruption cleanup (recorded, not asserted; the run is FAIL anyway).
teardown_hook() {
  [[ $PROBE_ROLE_GRANTED == 1 && $TZ_DRY_RUN == 0 ]] || return 0
  PROBE_ROLE_GRANTED=0
  TX_PRE_SUBMIT_HOOK=""   # CR-01: an interrupted grant's hook never applies to cleanup
  trap '' INT TERM HUP   # let the cleanup finish
  # 1. A pending grant with a known hash: wait (bounded) for its final status. Its submission
  #    result is unknown here, so it is re-checked from getTransaction only.
  if [[ $PS_STATE == pending ]]; then
    if [[ $PS_GRANT_TX =~ ^[0-9a-f]{64}$ ]]; then
      TX_N=$((TX_N + 1)) TX_SUBMIT=PENDING TX_SUBMIT_HASH=$PS_GRANT_TX TX_HASH=$PS_GRANT_TX
      confirm_tx "$PS_GRANT_TX" "$PROBE_CTX_TOKEN" grant_role
      record_teardown "abort: final status of the pending grant" ledger
      case $TX_OUTCOME in LEDGER_SUCCESS) PS_STATE=granted ;; LEDGER_REJECTED) PS_STATE=not-granted ;; esac
    else
      PS_STATE=not-granted PS_NOTE="grant never submitted"
    fi
    write_probe_state
  fi
  # 2. Check the role; revoke unless absence is established; check again.
  probe_role_read "abort: probe role check"
  record_teardown "abort: probe role check (before)" read
  if [[ $ROLE_OBS != absent ]]; then
    TX_PRE_SUBMIT_HOOK=probe_revoke_hash_hook
    ledger_tx "abort teardown: revoke manager role from probe" "$PROBE_CTX_ADMIN_ALIAS" "$PROBE_CTX_TOKEN" \
      revoke_role --account "$PROBE_CTX_PROBE" --role manager --caller "$PROBE_CTX_ADMIN"
    record_teardown "abort: revoke manager role from probe" ledger
    PS_REVOKE_OUTCOME=$TX_OUTCOME
    if [[ $TX_HASH =~ ^[0-9a-f]{64}$ ]]; then PS_REVOKE_TX=$TX_HASH; else PS_REVOKE_TX=""; fi
    write_probe_state
    probe_role_read "abort: probe role check"
    record_teardown "abort: probe role check (after)" read
  fi
  # 3. Resolved only if absence is authoritatively observed AND no grant can still apply.
  if [[ $ROLE_OBS == absent && $PS_STATE != pending ]]; then
    [[ $PS_STATE == granted ]] && PS_STATE=revoked
    PS_NOTE="role absence verified after abort"
  elif [[ $ROLE_OBS == absent ]]; then
    PS_STATE=unresolved PS_NOTE="role absent now, but grant $PS_GRANT_TX has no final status and may still apply"
  else
    PS_STATE=unresolved PS_NOTE="role $ROLE_OBS after the revoke attempt (absence not established)"
  fi
  write_probe_state
  [[ $PS_STATE == unresolved ]] && note "WARNING: probe role cleanup UNRESOLVED ($PS_NOTE); see $RUN_DIR/probe-role.state and the recovery procedure in scripts/fresh/README.md"
  return 0
}

# Cases: any unexpected exit (die, error) or ordinary interruption still produces a FAIL
# summary and runs the probe cleanup.
CASES_STARTED=0
on_cases_exit() {
  local rc=$?
  [[ $CASES_STARTED == 1 ]] || return 0
  FAILED_ROW=${FAILED_ROW:-"aborted (exit status $rc)"}
  finish_cases FAIL
}
on_cases_signal() { FAILED_ROW="interrupted by SIG$1"; exit 130; }
start_cases() { # <stack> <expected rows>
  CASES_STACK=$1 CASES_EXPECTED_ROWS=$2
  init_cases
  CASES_STARTED=1
  trap on_cases_exit EXIT
  trap 'on_cases_signal INT' INT
  trap 'on_cases_signal TERM' TERM
  trap 'on_cases_signal HUP' HUP
}

common_preflight() { # <config> ; run before anything else
  load_config "$1"
  require_keys TZ_RPC_URL TZ_NETWORK_PASSPHRASE
  check_versions
  load_denylist
  guard_network   # read-only RPC queries; also in dry-run mode
  [[ $TZ_DRY_RUN == 1 ]] && note "dry run: nothing will be sent"
  return 0
}
