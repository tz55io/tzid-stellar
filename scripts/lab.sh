#!/usr/bin/env bash
# Helpers for the Stellar Testnet eligibility lab. Source it: `source scripts/lab.sh`.
# Lab identities live in the Stellar CLI config; this script never prints seeds.
set -uo pipefail

export NET=testnet
export TZID=CDG5TMZJL74BDUJX24HRFAUMGITYH3SRSTT6F7T4UQ72LK4SGRMLALPH
# OpenZeppelin SEP-57 reference (commit 7aa47cd) wired to TZID through an adapter.
export OZ_COMPLIANCE=CDYKJRDETHSV3BINVUTK3N2ONK3BK6RMRISP6RWGDI4YC3RPPHTBBAXY
export OZ_ADAPTER=CCI73HN3CSZOT6W7X7MLRHNGZXGICZAGC625IALBUVR6ROJDON3HAE2U
export OZ_PROBE=CANORVXQK4M2PTGCLUUI7LJQJ2L3QS6LBUYHFF44XJK3Q6DUA3GJD6VD
export OZ_TOKEN=CAYOQADKEDLBE3LVFTFS5QVKZZ533AM5AAPYRPBTM2R3R6QVLXHNLMRH
export LOG=${LOG:-evidence/lab.log}

addr() { stellar keys address "$1"; }
redact() { grep -viE 'secret|seed|mnemonic|S[A-Z2-7]{55}'; }

hdr() { printf '\n### %s\n$ %s\n' "$1" "$2" >>"$LOG"; }

# Simulation then confirmed submission of the same invocation.
sim_send() { # <label> <source> <contract> <fn and args...>
  local label=$1 src=$2 id=$3; shift 3
  hdr "$label [simulação]" "stellar contract invoke --network $NET --source $src --id $id --send=no -- $*"
  stellar contract invoke --network $NET --source "$src" --id "$id" --send=no -- "$@" 2>&1 | redact >>"$LOG"
  hdr "$label [enviada]" "stellar contract invoke --network $NET --source $src --id $id --send=yes -- $*"
  stellar contract invoke --network $NET --source "$src" --id "$id" --send=yes -- "$@" 2>&1 | redact >>"$LOG"
}

# Submission only (state-changing setup steps; the CLI simulates first anyway).
send() { # <label> <source> <contract> <fn and args...>
  local label=$1 src=$2 id=$3; shift 3
  hdr "$label" "stellar contract invoke --network $NET --source $src --id $id --send=yes -- $*"
  stellar contract invoke --network $NET --source "$src" --id "$id" --send=yes -- "$@" 2>&1 | redact >>"$LOG"
}

# Simulation only (controls expected to be rejected before reaching the ledger).
sim() { # <label> <source> <contract> <fn and args...>
  local label=$1 src=$2 id=$3; shift 3
  hdr "$label [simulação]" "stellar contract invoke --network $NET --source $src --id $id --send=no -- $*"
  stellar contract invoke --network $NET --source "$src" --id "$id" --send=no -- "$@" 2>&1 | redact >>"$LOG"
}

# Impersonation control. IMPORTANT: when an Address argument is given as a CLI
# alias, the CLI signs that address's auth entry with the local key. To test a
# forgery, pass the victim as a raw G-address, let simulation record the auth
# entry, sign ONLY the envelope with the forger, and submit, so the network
# (not the CLI) must reject it.
forge() { # <label> <forger_alias> <contract> <fn and args with raw G-addresses...>
  local label=$1 src=$2 id=$3; shift 3
  hdr "$label [build → simulate → sign(envelope: $src) → send]" "stellar contract invoke --network $NET --source $src --id $id --build-only -- $* | stellar tx simulate | stellar tx sign --sign-with-key $src | stellar tx send"
  local xdr
  xdr=$(stellar contract invoke --network $NET --source "$src" --id "$id" --build-only -- "$@" 2>>"$LOG") || return
  xdr=$(echo "$xdr" | stellar tx simulate --network $NET --source-account "$src" 2>>"$LOG") || return
  xdr=$(echo "$xdr" | stellar tx sign --network $NET --sign-with-key "$src" 2>>"$LOG") || return
  echo "tx hash: $(echo "$xdr" | stellar tx hash --network $NET 2>&1)" >>"$LOG"
  echo "$xdr" | stellar tx send --network $NET 2>&1 | redact | cut -c1-2000 >>"$LOG"
}
