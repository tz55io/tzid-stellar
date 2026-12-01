#!/usr/bin/env bash
# Cases against the unmodified OpenZeppelin SEP-57 token wired to TZID.
# Every token decision lands on the ledger: accepted mints/transfers as normal
# transactions, refused mints through the probe's `attempt` event.
cd "$(dirname "$0")/.." || exit 1
source scripts/lab.sh
export LOG=evidence/14-oz-tzid-cases.log
: >"$LOG"

OP=$(addr lab-operador)
TRUST=$(addr lab-emissor-confiavel)
RAFAEL=$(addr lab-rafael)
BRUNO=$(addr lab-bruno)
now() { date -u +%s; }
in_days() { echo $(( $(now) + $1 * 86400 )); }

probe() { send "$1" lab-operador "$OZ_PROBE" attempt_mint --token "$OZ_TOKEN" --to "$2" --amount "$3"; }
issue() { # <label> <issuer_alias> <wallet> <scope> <expiry>
  send "$1" "$2" "$TZID" issue --issuer "$2" --wallet "$3" --scope "$4" --expiry "$5"
}
freeze() { send "$1" lab-operador "$OZ_TOKEN" set_address_frozen --user_address "$2" --freeze "$3" --operator "$OP"; }

echo "# OZ SEP-57 token + TZID adapter — $(date -u +%FT%TZ)" >>"$LOG"
echo "token=$OZ_TOKEN adapter=$OZ_ADAPTER probe=$OZ_PROBE tzid=$TZID compliance=$OZ_COMPLIANCE" >>"$LOG"

# C1 trusted issuer, right scope, right wallet -> accepted
issue "C1 setup: emissor confiável emite rwa_l42 para Rafael (+30d)" lab-emissor-confiavel "$RAFAEL" rwa_l42 "$(in_days 30)"
probe "C1 mint 100 para Rafael (esperado 0)" "$RAFAEL" 100

# C2 no claim -> refused (304)
probe "C2 mint para Bruno sem credencial (esperado 304)" "$BRUNO" 50

# C3 claim from an untrusted issuer -> refused (304)
issue "C3 setup: emissor NÃO confiável emite rwa_l42 para Bruno" lab-emissor-falso "$BRUNO" rwa_l42 "$(in_days 30)"
probe "C3 mint para Bruno com credencial de emissor não confiável (esperado 304)" "$BRUNO" 50

# C4 trusted issuer, wrong scope -> refused (304)
issue "C4 setup: emissor confiável emite escopo rwa_l99 para Bruno" lab-emissor-confiavel "$BRUNO" rwa_l99 "$(in_days 30)"
probe "C4 mint para Bruno com escopo errado (esperado 304)" "$BRUNO" 50

# C5 valid short-lived claim -> accepted (mint + holder transfer)
BRUNO_EXP=$(( $(now) + 240 ))
echo "C5 expiry=$BRUNO_EXP" >>"$LOG"
issue "C5 setup: emissor confiável emite rwa_l42 para Bruno (expira em 240 s)" lab-emissor-confiavel "$BRUNO" rwa_l42 "$BRUNO_EXP"
probe "C5 mint 50 para Bruno (esperado 0)" "$BRUNO" 50
send "C5 transferência Rafael -> Bruno 10 (esperado sucesso)" lab-rafael "$OZ_TOKEN" transfer --from lab-rafael --to "$BRUNO" --amount 10

# C6 per-wallet freeze and unfreeze in the token, both with events
freeze "C6 suspende Bruno (evento address_frozen true)" "$BRUNO" true
probe "C6 mint para Bruno suspenso (esperado 302)" "$BRUNO" 1
sim "C6 transferência Rafael -> Bruno suspenso (esperado erro #302)" lab-rafael "$OZ_TOKEN" transfer --from lab-rafael --to "$BRUNO" --amount 1
sim "C6 Bruno tenta se reativar com o próprio papel (esperado erro de papel)" lab-bruno "$OZ_TOKEN" set_address_frozen --user_address "$BRUNO" --freeze false --operator lab-bruno
forge "C6 Bruno tenta se reativar se passando pelo operador (esperado falha de auth no ledger)" lab-bruno "$OZ_TOKEN" set_address_frozen --user_address "$BRUNO" --freeze false --operator "$OP"
freeze "C6 reativa Bruno (evento address_frozen false)" "$BRUNO" false
probe "C6 mint 1 para Bruno reativado (esperado 0)" "$BRUNO" 1

# C7 expiry evaluated live at the source, no action on the token
wait_s=$(( BRUNO_EXP - $(now) + 15 ))
if (( wait_s > 0 )); then echo "C7 aguardando ${wait_s}s até a expiração" >>"$LOG"; sleep "$wait_s"; fi
probe "C7 mint para Bruno após expiração (esperado 304)" "$BRUNO" 1
sim "C7 transferência Rafael -> Bruno após expiração (esperado erro #304)" lab-rafael "$OZ_TOKEN" transfer --from lab-rafael --to "$BRUNO" --amount 1

# C8 issuer revocation at the source, no action on the token
issue "C8 setup: emissor confiável reemite rwa_l42 para Bruno (+30d)" lab-emissor-confiavel "$BRUNO" rwa_l42 "$(in_days 30)"
probe "C8 mint 1 para Bruno com credencial reemitida (esperado 0)" "$BRUNO" 1
send "C8 emissor confiável revoga a credencial de Bruno" lab-emissor-confiavel "$TZID" revoke --issuer lab-emissor-confiavel --wallet "$BRUNO" --scope rwa_l42
probe "C8 mint para Bruno após revogação (esperado 304)" "$BRUNO" 1

# C9 trusted-issuer list belongs to the adapter admin, not to the holder
forge "C9 Bruno tenta incluir o emissor falso na lista (esperado falha de auth no ledger)" lab-bruno "$OZ_ADAPTER" set_trusted_issuers --trusted_issuers "[\"$TRUST\",\"$(addr lab-emissor-falso)\"]"
probe "C9 mint para Bruno após a tentativa (esperado 304)" "$BRUNO" 1

echo "--- estado final" >>"$LOG"
for w in "$RAFAEL" "$BRUNO"; do
  echo "balance $w = $(stellar contract invoke --network $NET --source lab-operador --id "$OZ_TOKEN" --send=no -- balance --account "$w" 2>&1)" >>"$LOG"
  echo "is_frozen $w = $(stellar contract invoke --network $NET --source lab-operador --id "$OZ_TOKEN" --send=no -- is_frozen --user_address "$w" 2>&1)" >>"$LOG"
done
echo "fim $(date -u +%FT%TZ)" >>"$LOG"
