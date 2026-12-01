#!/usr/bin/env bash
# Decisive case for "per-participant suspension" against the OpenZeppelin
# reference: one participant (one Identity contract) with two wallets.
#   (a) token-level freeze of wallet A: does wallet B still receive?
#   (b) issuer-level revocation of the participant's claim (library
#       set_claim_revoked): are both wallets blocked, and is it reversible?
# Uses the unmodified OZ token, identity, identity-registry, identity-verifier,
# claim-topics-and-issuers and compliance examples; the claim issuer is the OZ
# example plus an owner-only `set_claim_revoked` (oz-claim-issuer-revocable).
cd "$(dirname "$0")/.." || exit 1
source scripts/lab.sh
export LOG=evidence/15-oz-participant.log
: >"$LOG"
OZW=${OZ_REPO:?set OZ_REPO to a checkout of OpenZeppelin/stellar-contracts at commit 7aa47cd, built for wasm32v1-none}/target
W=evidence/oz-stack
mkdir -p "$W"
for n in claim_topics_and_issuers identity identity_registry identity_verifier; do
  cp "$OZW/wasm32v1-none/release/rwa_${n}_example.wasm" "$W/"
done
cp oz-claim-issuer-revocable/target/wasm32v1-none/release/oz_claim_issuer_revocable.wasm "$W/"
shasum -a 256 "$W"/*.wasm evidence/oz-rwa-token.wasm evidence/oz-rwa-compliance.wasm >>"$LOG"

# New lab keys: Rafael's second wallet and the claim-signing key (never printed).
stellar keys address lab-rafael-b >/dev/null 2>&1 || stellar keys generate lab-rafael-b --network $NET --fund >/dev/null 2>&1
stellar keys address lab-oz-signer >/dev/null 2>&1 || stellar keys generate lab-oz-signer >/dev/null 2>&1
b32hex() { python3 -I -c 'import base64,sys; print(base64.b32decode(sys.stdin.read().strip())[1:33].hex())'; }
SIGNER_PUB=$(addr lab-oz-signer | b32hex)

OP=$(addr lab-operador); RA=$(addr lab-rafael); RB=$(addr lab-rafael-b); BR=$(addr lab-bruno)
echo "wallet A (lab-rafael)=$RA wallet B (lab-rafael-b)=$RB bruno=$BR signer_pub=$SIGNER_PUB" >>"$LOG"

dep() { local name=$1 src=$2; shift 2
  printf '\n### deploy %s\n$ stellar contract deploy --network testnet --source %s %s\n' "$name" "$src" "$*" >>"$LOG"
  stellar contract deploy --network $NET --source "$src" "$@" 2>&1 | redact | tee -a "$LOG" | tail -1; }
probe() { send "$1" lab-operador "$OZ_PROBE" attempt_mint --token "$PTOKEN" --to "$2" --amount "$3"; }

SIGN_CLAIM=${OZW%/target}/examples/rwa/sign-claim/target/release/rwa-sign-claim
[[ -x $SIGN_CLAIM ]] || { echo "ERRO: $SIGN_CLAIM não existe" | tee -a "$LOG"; exit 1; }

if [[ -f $W/ids.env ]]; then
  # Stack already deployed and wired by run 1 (see 15a-...-INVALIDO.log); reuse it.
  source $W/ids.env
  echo "reaproveitando pilha publicada na rodada 1:" >>"$LOG"; cat $W/ids.env >>"$LOG"
else
CTI=$(dep claim-topics-and-issuers lab-operador --wasm $W/rwa_claim_topics_and_issuers_example.wasm -- --admin $OP --manager $OP)
ISSUER=$(dep claim-issuer lab-operador --wasm $W/oz_claim_issuer_revocable.wasm -- --owner $OP)
ID_RAFAEL=$(dep identity-rafael lab-rafael --wasm $W/rwa_identity_example.wasm -- --owner $RA)
ID_BRUNO=$(dep identity-bruno lab-bruno --wasm $W/rwa_identity_example.wasm -- --owner $BR)
IRS=$(dep identity-registry lab-operador --wasm $W/rwa_identity_registry_example.wasm -- --admin $OP --manager $OP)
VER=$(dep identity-verifier lab-operador --wasm $W/rwa_identity_verifier_example.wasm -- --admin $OP --manager $OP --identity_registry_storage $IRS --claim_topics_and_issuers $CTI)
PCOMP=$(dep compliance lab-operador --wasm evidence/oz-rwa-compliance.wasm -- --admin $OP --manager $OP)
PTOKEN=$(dep oz-rwa-token lab-operador --wasm evidence/oz-rwa-token.wasm -- --name "TZ55 Lab Participante" --symbol TZLP --admin $OP --manager $OP --compliance $PCOMP --identity_verifier $VER)
printf '\nCTI=%s\nISSUER=%s\nID_RAFAEL=%s\nID_BRUNO=%s\nIRS=%s\nVER=%s\nPCOMP=%s\nPTOKEN=%s\n' $CTI $ISSUER $ID_RAFAEL $ID_BRUNO $IRS $VER $PCOMP $PTOKEN | tee -a "$LOG"

send "setup: tópico 1" lab-operador $CTI add_claim_topic --claim_topic 1 --operator $OP
send "setup: emissor confiável para o tópico 1" lab-operador $CTI add_trusted_issuer --trusted_issuer $ISSUER --claim_topics '[1]' --operator $OP
send "setup: chave de assinatura autorizada" lab-operador $ISSUER allow_key --public_key $SIGNER_PUB --registry $CTI --claim_topic 1
fi

sign() { # <identity> -> sets DATA and SIG (sign-claim from the OZ repo; secret never logged)
  local out
  out=$("$SIGN_CLAIM" --secret-key "$(stellar keys show lab-oz-signer | b32hex)" --claim-issuer "$ISSUER" --identity "$1" --claim-topic 1 --valid-for-days 30)
  DATA=$(echo "$out" | awk '/^--data/{print $2}'); SIG=$(echo "$out" | awk '/^--signature/{print $2}')
  [[ -n $DATA && -n $SIG ]] || { echo "ERRO: assinatura vazia" | tee -a "$LOG"; exit 1; }
}
sign $ID_RAFAEL; DATA_RAFAEL=$DATA
echo "claim data (Rafael)=$DATA_RAFAEL" >>"$LOG"
send "setup: Rafael grava a credencial na própria identidade" lab-rafael $ID_RAFAEL add_claim --topic 1 --scheme 101 --issuer $ISSUER --signature $SIG --data $DATA --uri "urn:tz55lab:rafael-kyc"
sign $ID_BRUNO
send "setup: Bruno grava a credencial na própria identidade" lab-bruno $ID_BRUNO add_claim --topic 1 --scheme 101 --issuer $ISSUER --signature $SIG --data $DATA --uri "urn:tz55lab:bruno-kyc"

if ! grep -q 'reaproveitando' "$LOG"; then
PROFILE='[{"map":[{"key":{"symbol":"country"},"val":{"vec":[{"symbol":"Individual"},{"vec":[{"symbol":"Residence"},{"u32":76}]}]}},{"key":{"symbol":"metadata"},"val":"void"}]}]'
send "setup: carteira A -> identidade Rafael" lab-operador $IRS add_identity --account $RA --identity $ID_RAFAEL --initial_profiles "$PROFILE" --operator $OP
send "setup: carteira B -> MESMA identidade Rafael" lab-operador $IRS add_identity --account $RB --identity $ID_RAFAEL --initial_profiles "$PROFILE" --operator $OP
send "setup: Bruno -> identidade Bruno" lab-operador $IRS add_identity --account $BR --identity $ID_BRUNO --initial_profiles "$PROFILE" --operator $OP
send "setup: vincula token ao registro" lab-operador $IRS bind_token --token $PTOKEN --operator $OP
send "setup: vincula token ao compliance" lab-operador $PCOMP bind_token --token $PTOKEN --operator $OP
send "setup: sonda recebe papel manager" lab-operador $PTOKEN grant_role --account $OZ_PROBE --role manager --caller $OP
fi
for w in $RA $RB $BR; do echo "stored_identity $w = $(stellar contract invoke --network $NET --source lab-operador --id $IRS --send=no -- stored_identity --account $w 2>&1)" >>"$LOG"; done

# P1 baseline
probe "P1 mint 100 para carteira A (esperado 0)" $RA 100
probe "P1 mint 100 para carteira B (esperado 0)" $RB 100
probe "P1 mint 100 para Bruno (esperado 0)" $BR 100

# P2 token-level freeze of wallet A only
send "P2 congela carteira A (address_frozen true)" lab-operador $PTOKEN set_address_frozen --user_address $RA --freeze true --operator $OP
probe "P2 mint para carteira A congelada (esperado 302)" $RA 1
probe "P2 mint para carteira B do MESMO participante (decisivo)" $RB 1
send "P2 transferência Bruno -> carteira B (decisivo)" lab-bruno $PTOKEN transfer --from lab-bruno --to $RB --amount 5
send "P2 transferência carteira B -> Bruno (B também envia?)" lab-rafael-b $PTOKEN transfer --from lab-rafael-b --to $BR --amount 1
send "P2 descongela carteira A (address_frozen false)" lab-operador $PTOKEN set_address_frozen --user_address $RA --freeze false --operator $OP

# P3 issuer-level revocation of the participant's claim (reference library)
send "P3 emissor revoga a credencial da identidade Rafael (revoked true)" lab-operador $ISSUER set_claim_revoked --identity $ID_RAFAEL --claim_topic 1 --claim_data $DATA_RAFAEL --revoked true
probe "P3 mint para carteira A (esperado 304)" $RA 1
probe "P3 mint para carteira B (esperado 304)" $RB 1
probe "P3 mint para Bruno (esperado 0, outro participante)" $BR 1
sim "P3 transferência carteira B -> Bruno com credencial revogada" lab-rafael-b $PTOKEN transfer --from lab-rafael-b --to $BR --amount 1
send "P3 emissor reativa a credencial (revoked false)" lab-operador $ISSUER set_claim_revoked --identity $ID_RAFAEL --claim_topic 1 --claim_data $DATA_RAFAEL --revoked false
probe "P3 mint para carteira A após reativação (esperado 0)" $RA 1
probe "P3 mint para carteira B após reativação (esperado 0)" $RB 1

echo "--- estado final" >>"$LOG"
for w in $RA $RB $BR; do
  echo "balance $w = $(stellar contract invoke --network $NET --source lab-operador --id $PTOKEN --send=no -- balance --account $w 2>&1) frozen=$(stellar contract invoke --network $NET --source lab-operador --id $PTOKEN --send=no -- is_frozen --user_address $w 2>&1)" >>"$LOG"
done
echo "fim $(date -u +%FT%TZ)" >>"$LOG"
