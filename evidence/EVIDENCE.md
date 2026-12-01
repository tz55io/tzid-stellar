# Evidência em Testnet: TZID e a referência SEP-57 da OpenZeppelin

Rede: `Test SDF Network ; September 2015`. RPC: `https://soroban-testnet.stellar.org`.
Execuções em 29 e 30 de novembro de 2026 (UTC). Todas as identidades são fictícias e não há dados pessoais.

## Identidades de laboratório

Criadas com `stellar keys generate <alias> --network testnet --fund`. As seeds ficam apenas na configuração local da Stellar CLI; nenhuma está neste repositório.

| Alias | Papel | Endereço |
|---|---|---|
| `lab-rafael` | titular (carteira A) | `GDICKM3JY7QOORFL4YDWFG7OZ66IJBNLWXWTNDEFZSWNS777Y2IE3L2D` |
| `lab-rafael-b` | segunda carteira do mesmo titular (carteira B) | `GDDHKP7Z3LNKUC5Z75OOMK3CI7TMCXPFSSEFC6NNXBYYEODPY6OMHDW2` |
| `lab-bruno` | outro titular | `GDFKE2Q7OTPQHNXLVL3B6FVRMIRHCMXUG74WPWLSBH4STEFTYSERPEEN` |
| `lab-emissor-confiavel` | emissor confiável | `GB75NQ4HLDLZFPQVVQ3ZSR72TUT566HZXXRMCZ2MRXT5LCJMLTQXSDXT` |
| `lab-emissor-falso` | emissor não confiável | `GBNHUWQQUJY4NEJVDVPIGR3WNROHB4RW6X3MNUWLSVCB4OJY4LNSSG5F` |
| `lab-operador` | publica os contratos e opera o token | `GBOMQL3J6I76PPCEPR2HTQYD7MYX3TIEV6I6DVZZLXAM6A2CMKMCCNHU` |

## Ferramentas

| Item | Valor |
|---|---|
| Build do TZID de referência (`tzid.wasm`) | `cargo build --target wasm32v1-none --release` com rustc 1.98.0 |
| Build do adaptador, da sonda e do emissor do baseline | `stellar contract build` com rustc 1.100.1. O soroban-sdk 28 recusa `cargo build` direto. |
| Stellar CLI | 28.1.0 (stellar-xdr 28.0.0) |
| soroban-sdk | 23.0.3 no TZID de referência; 28.0.0 no adaptador, na sonda e no emissor do baseline |

## TZID de referência

Publicado em 29 de novembro de 2026 por `lab-operador`.

| Item | Valor |
|---|---|
| Contrato | `CDG5TMZJL74BDUJX24HRFAUMGITYH3SRSTT6F7T4UQ72LK4SGRMLALPH` |
| SHA-256 do WASM (`tzid.wasm`) | `4d1099dece2cc25af019f58700527af722e2f456d7dcb76dffafc2ea6779348c` |
| Upload do WASM | `e2a1b42827294afb36146e2ec62133b6ef29aa7258a356b8dbdb8e6020009d32` |
| Instância | `4f7faeb669994b1742336f87dabf8df02ccf92b07cf29341c9a044f2241dd9fc` |

O log dessa publicação não está neste repositório; as duas transações podem ser conferidas na rede pelo hash.

O `tzid.wasm` traz embutido o caminho do registro do cargo da máquina que o compilou, então o hash só se repete em uma máquina com o mesmo caminho. Para conferir o binário, compare-o com o contrato publicado:

```sh
stellar contract fetch --network testnet --id CDG5TMZJL74BDUJX24HRFAUMGITYH3SRSTT6F7T4UQ72LK4SGRMLALPH -o tzid-onchain.wasm
shasum -a 256 tzid-onchain.wasm evidence/tzid.wasm
```

Uma declaração no TZID é a chave `(emissor, carteira, escopo)` com prazo e marca de revogação. `issue` e `revoke` exigem a autorização do emissor. `is_eligible` compara o prazo com o timestamp do ledger e lê a revogação em tempo real.

O teste unitário passa (`10-tzid-cargo-test.txt`). Para compilar, o `Cargo.lock` fixa `ed25519-dalek` em 2.2.0: a resolução padrão puxava a 3.0.0, incompatível com `soroban-env-host 23.0.1`. O código-fonte não foi alterado por isso.

## Teste contra a referência da OpenZeppelin (SEP-57)

Feito em 2026-11-30. Referência: `OpenZeppelin/stellar-contracts`, commit `7aa47cd15e022e5924c6be2c3d2615a671f6aa67` (v0.8.0, soroban-sdk 28.0.0), módulo `packages/tokens/src/rwa`.

### 1. Testes da própria referência

`cargo test -p stellar-tokens rwa` rodou **442 passed, 0 failed** (`12-oz-rwa-cargo-test.txt`, só o final da saída).

### 2. O que a referência já cobre (leitura do código)

| Item | Na referência | Comprovado na Testnet (seção 4) |
|---|---|---|
| Suspensão **por carteira** no token | `set_address_frozen`, `batch_set_address_frozen`, congelamento parcial | C6 |
| Evento na suspensão e na reativação da carteira | `address_frozen(user, is_frozen)` nos dois sentidos | C6 |
| Suspensão **por participante** no token | **não**: o congelamento é guardado por carteira (`AddressFrozen(wallet)`) | P2 (seção 6) |
| Várias fontes de credencial por tópico | `claim_topics_and_issuers`: aceita se qualquer emissor confiável tiver credencial válida | não testado no modelo da OpenZeppelin |
| Expiração e revogação | `claim_issuer`: `valid_until` nos dados da credencial, `is_claim_revoked`, invalidação por nonce | só via TZID (C7, C8) |
| Verificação plugável | trait `IdentityVerifier` ("claim-based, merkle tree, zero-knowledge, etc.") | adaptador TZID (C1–C9) |

### 3. O que a referência não cobre

O verificador padrão só entende a credencial no formato da OpenZeppelin:
- a credencial assinada fica no contrato `Identity` do titular;
- o emissor é um contrato com `is_claim_valid(identity, topic, scheme, signature, data)`;
- o vínculo da carteira à identidade fica no `IdentityRegistryStorage`.

Não há adaptador para TZID, Attest Protocol ou VC/DID. Uma busca no módulo `rwa`, nos exemplos e na documentação por "attest", "adapter", "tzid", "verifiable credential" e "did:" só achou o uso genérico da palavra "attest" e um exemplo de dados de país.

### 4. Cenário na Testnet: token da OpenZeppelin sem alteração + adaptador TZID

O token é o exemplo `examples/rwa/token`, compilado sem nenhuma alteração. Sua única configuração é o `identity_verifier`, que aponta para `tzid-rwa-verifier`. Esse adaptador implementa a trait `IdentityVerifier` da OpenZeppelin e chama `TZID.is_eligible` no momento de cada verificação. O emissor confiável e o escopo são definidos pelo admin do adaptador, nunca pelo titular.

Uma recusa reverte a transação. Por isso cada decisão de mint passa pela `rwa-probe`, que tem o papel `manager` no token e chama `mint` com `try_invoke_contract`. A sonda publica o evento `attempt(result)`: 0 significa aceito; 302 é `AddressFrozen`; 304 é `IdentityVerificationFailed`. A transação da sonda entra no ledger, e o mint recusado é revertido pelo host. Os saldos finais confirmam isso.

| Contrato | Endereço | SHA-256 do WASM |
|---|---|---|
| Token da OpenZeppelin (`rwa-token-example`) | `CAYOQADKEDLBE3LVFTFS5QVKZZ533AM5AAPYRPBTM2R3R6QVLXHNLMRH` | `37ee14ec…1652` |
| Compliance da OpenZeppelin (sem módulos) | `CDYKJRDETHSV3BINVUTK3N2ONK3BK6RMRISP6RWGDI4YC3RPPHTBBAXY` | `09b39402…fcd4` |
| Adaptador TZID → `IdentityVerifier` | `CCI73HN3CSZOT6W7X7MLRHNGZXGICZAGC625IALBUVR6ROJDON3HAE2U` | `1c466c11…5f92` |
| Sonda | `CANORVXQK4M2PTGCLUUI7LJQJ2L3QS6LBUYHFF44XJK3Q6DUA3GJD6VD` | `52870a1c…656d` |
| TZID de referência | `CDG5TMZJL74BDUJX24HRFAUMGITYH3SRSTT6F7T4UQ72LK4SGRMLALPH` | `4d1099de…348c` |

| Caso | Esperado | Obtido no ledger | Transação | Resultado |
|---|---|---|---|---|
| C1 credencial válida do emissor confiável | aceito | `attempt 0`, evento `tzid_verified`, `mint 100` | `393c678c…17a5` | PASS |
| C2 sem credencial | recusa | `attempt 304` | `83941f23…e077` | PASS |
| C3 credencial de emissor não confiável | recusa | `attempt 304` | `9e65f2a7…d0ae` | PASS |
| C4 emissor confiável, escopo errado | recusa | `attempt 304` | `423e6e35…6cdf` | PASS |
| C5 credencial válida (mint + transferência do titular) | aceito | `attempt 0` (`2cb1a570…ab66`), `transfer 10` com as duas pontas verificadas | `08d0e55a…3d6f` | PASS |
| C6 suspensão | evento + recusa | `address_frozen true` (`245159c4…dcfe`), `attempt 302` | `6b97f919…9272` | PASS |
| C6 autorreativação com o próprio papel | recusa | simulação: `Error(Contract, #2000)` (sem papel) | — | PASS (só simulação) |
| C6 autorreativação se passando pelo operador | recusa no ledger | `auth invalid_action` | `ef9fd7be…1dd9` | PASS |
| C6 reativação pelo operador | evento + aceite | `address_frozen false` (`3e5266f2…6a6c`), `attempt 0` | `f1a094b6…aa1a` | PASS |
| C7 expiração, sem ação no token | recusa | `attempt 304` | `cb06e22d…9cb8` | PASS |
| C8 revogação pelo emissor, sem ação no token | aceite e depois recusa | `attempt 0` (`7e730d73…7049`), revoke (`8c72ce41…a71c`), `attempt 304` | `e9d1901b…c6bb` | PASS |
| C9 titular tenta incluir o emissor falso na lista | recusa no ledger | `auth invalid_action`, e depois `attempt 304` | `20435372…189a` / `0fabb9a9…11f7` | PASS |

Estado final: Rafael tem saldo 90 (100 − 10) e Bruno tem 62 (50 + 10 + 1 + 1). Nenhum dos dois está suspenso. Os mints recusados não alteraram saldo.

### 5. Conclusão para o argumento de novidade

- **A referência já cobre:** suspensão por carteira, com eventos de suspensão e reativação, e várias fontes de credencial por tópico dentro do modelo dela. Esses itens não sustentam novidade e devem aparecer no SOW como reuso da referência no commit fixado.
- **Correção (seção 6):** a versão anterior deste item dizia "suspensão por participante". O caso das duas carteiras mostrou que isso estava errado. No token, a suspensão é por carteira. Por participante, a referência só bloqueia revogando a credencial no emissor, o que atinge todos os tokens que confiam naquele emissor.
- **A referência não cobre:** ler credenciais de fontes externas (TZID; Attest Protocol a fazer) diretamente na origem, sem copiá-las para o contrato `Identity` do titular. C1–C9 mostram que isso funciona plugando um `IdentityVerifier` no token da OpenZeppelin sem alterar o token. Expiração e revogação valem imediatamente, sem nenhuma ação no token (C7, C8).
- **Ainda falta:** o adaptador do Attest Protocol e a combinação das duas fontes no mesmo token. O adaptador atual aceita uma lista de emissores dentro do TZID, não duas fontes diferentes.

Arquivos: `13-oz-tzid-deploy.log`, `14-oz-tzid-cases.log`, `oz-rwa-*.wasm`, `tzid-rwa-verifier.wasm`, `rwa-probe.wasm`, `../tzid-rwa-verifier/`, `../rwa-probe/` e `../scripts/oz_tzid_cases.sh`.

### 6. Caso decisivo: um participante com duas carteiras

A pergunta é se a referência suspende o participante ou só a carteira. No modelo da OpenZeppelin, o participante é o contrato `Identity`. O `IdentityRegistryStorage` permite várias carteiras apontando para a mesma identidade: "the identity represents the investor, the wallets are its keys". Por isso o teste usa a pilha padrão completa da OpenZeppelin, e não o adaptador TZID, que não tem o conceito de participante.

**Pilha publicada** (todos os exemplos são da OpenZeppelin no commit `7aa47cd`, sem alteração, salvo onde indicado):

| Contrato | Endereço |
|---|---|
| Token (`rwa-token-example`, mesmo WASM da seção 4) | `CCECALTW74PLXPRY4NST6NRDU72AZYKYLTDE5PMFFCDPZ6GEG3YQSN67` |
| Identity verifier (`rwa-identity-verifier-example`) | `CAYVYQK7JVVF6RLJAUES5Z7BKSI5KVAWMKHMX6UEXJSGTPIN4RUVBV2K` |
| Identity registry (`rwa-identity-registry-example`) | `CAD5ULEBCFWXIUQBDORHXJTG4LQLY6CQ3JBV4M7HGH5QJQUXNETDFOPU` |
| Claim topics and issuers | `CDQUE2GRXOOOBTFWE47ACU7R4OB3IVHT57WN3Y3FLJOKWVPU6BSNN5YF` |
| Claim issuer: exemplo + `set_claim_revoked` restrito ao dono (`oz-claim-issuer-revocable`) | `CCRZYMYU3MA5T5TSQCUPOOKJLFB2KIHIVZQZ2FC5C6CSJBW4YKVS66KN` |
| Identity Rafael (`rwa-identity-example`) | `CDAJZWXBHHRFKMZBYKYQTH6VVEUMVMQ4X6VR4UIDD5WVUEU5V6Y4V26W` |
| Identity Bruno | `CBZ7OUDEKT4ZEULA66O7EJBYYSQXPPETOVISKJEHRSBCKLNSLTH2ZKDR` |
| Compliance (sem módulos) | `CACK22OZQDENHTOUUJIZR4GSRIC3HJAZ3QP75EN32IKF65FKM6CUT7NB` |

**Sobre o emissor:** a única adição ao emissor é expor `set_claim_revoked`, que já existe na biblioteca (`claim_issuer::storage`), mas que o exemplo não expõe. As credenciais foram assinadas com a ferramenta `sign-claim` da própria OpenZeppelin, com uma chave nova de laboratório (`lab-oz-signer`), cuja seed não foi gravada.

**Vínculo conferido no ledger:**
- carteira A (`lab-rafael`, `GDICKM3J…3L2D`) e carteira B (`lab-rafael-b`, `GDDHKP7Z…HDW2`) → `stored_identity` = `CDAJZWXB…V26W`, a mesma identidade;
- Bruno → `CBZ7OUDE…ZKDR`.

| Caso | Pergunta | Obtido no ledger | Transação |
|---|---|---|---|
| P1 | as três carteiras recebem com credencial válida? | `attempt 0` em A, B e Bruno | `af90927b…5c6e`, `8f307531…d4f4`, `d9fbf692…29ad` |
| P2 | congelar A | `address_frozen true` | `1e3aee8b…6755` |
| P2 | A congelada recebe? | não: `attempt 302` | `61f5c416…b441` |
| **P2** | **B, do mesmo participante, recebe?** | **sim: `attempt 0`, mint de 1** | `918de3cf…55e6` |
| **P2** | **B recebe uma transferência comum (Bruno → B)?** | **sim: `transfer 5`** | `b894af40…b2b3` |
| P2 | B ainda envia (B → Bruno)? | sim: `transfer 1` | `b30b385e…a7318` |
| P2 | descongelar A | `address_frozen false` | `8736d2d1…7c66` |
| P3 | emissor revoga a credencial da identidade de Rafael | `claim_revoked … revoked: true` | `c25a0c41…9a26` |
| P3 | A e B recebem? | não: `attempt 304` nas duas (o emissor devolve 354 `NotAllowed`) | `08a53a54…7e1c`, `1d99c6e0…531e` |
| P3 | Bruno, outro participante, recebe? | sim: `attempt 0` | `2df1165f…06e2` |
| P3 | B envia com a credencial revogada? | não: simulação `Error(Contract, #304)` | — |
| P3 | emissor reativa a credencial | `claim_revoked … revoked: false` | `cc5e15f7…294b` |
| P3 | A e B voltam a receber? | sim: `attempt 0` nas duas | `42ab2d18…d5ab`, `baf0f073…dd53` |

Estado final: A tem 101, B tem 106 e Bruno tem 97 (100 − 5 + 1 + 1). Nenhuma carteira está congelada. As contas fecham com os casos aceitos.

**Resposta:**
- **No token, a suspensão da referência é por carteira, não por participante.** Com a carteira A congelada, a carteira B do mesmo participante continuou recebendo, tanto por mint quanto por transferência, e continuou enviando (P2). A suspensão por participante no nível do token não existe na referência e continua sendo trabalho a construir.
- **Por participante, a referência só bloqueia pela credencial (P3).** A revogação no emissor bloqueia todas as carteiras da identidade, é reversível e emite `claim_revoked` nos dois sentidos. Mas tem três diferenças em relação a uma suspensão no token:
  1. quem age é o **emissor da credencial**, não o operador do token;
  2. o bloqueio atinge **todos os tokens** que confiam naquele emissor para aquele tópico, não um token só;
  3. o exemplo não expõe a função; foi preciso acrescentá-la.
- **Formulação recomendada para o SOW:** "suspensão por participante com escopo de um token, acionada pelo operador do token e com evento na suspensão e na reativação". Não afirmar que a referência não tem nenhum bloqueio por participante.

**Primeira rodada inválida:** a primeira execução (`15a-oz-participant-run1-INVALIDO.log`) apontou para o caminho errado do binário `rwa-sign-claim`. Nenhuma credencial foi gravada e todos os mints deram 304. É um erro do harness: a rodada foi descartada e não conta como resultado. A segunda rodada (`15-oz-participant.log`) reaproveitou a pilha já publicada e conferida.

### 7. Prazo dos contratos (TTL)

Foram estendidos em 2.073.600 ledgers, o máximo aceito na Testnet, cerca de 120 dias a partir de 2026-11-30, até os ledgers 8.084.990–8.085.074:
- a instância e o código do TZID de referência;
- a instância e o código de todos os contratos das seções 4 e 6.

As entradas de dados persistentes (credenciais, saldos) não foram estendidas uma a uma. Na rede atual (protocolo 30), uma entrada arquivada é restaurada automaticamente quando uma transação a usa, mas um explorer pode não mostrá-la enquanto estiver arquivada.

O log dessa extensão não está neste repositório. O prazo de cada contrato pode ser conferido na rede.

Arquivos: `15-oz-participant.log`, `15a-oz-participant-run1-INVALIDO.log`, `oz-stack/` (WASMs e `ids.env`), `../oz-claim-issuer-revocable/` e `../scripts/oz_participant_case.sh`.

## Notas sobre o harness

1. **A CLI assina sozinha quando recebe um alias.** Se um argumento `Address` é passado como alias, a Stellar CLI 28.1.0 assina a autorização daquele endereço com a chave local. Um controle de falsificação feito assim não testa nada. Os controles deste laboratório passam a vítima como endereço `G...` cru e assinam só o envelope com o falsificador, na sequência `build-only → tx simulate → tx sign → tx send`, para que a recusa venha da rede.
2. **Simulação não comprova autorização.** A simulação registra a autorização em modo de gravação e não valida assinaturas. Um controle que precisa falhar por autorização tem de ser enviado à rede. Os casos marcados como `[simulação]` nos logs não contam como decisão no ledger.
3. **Os scripts são o registro do que foi executado, não um instalador.** Eles usam os contratos e as chaves do laboratório. Rodar de novo sobrescreve os logs desta pasta, e o `oz_participant_case.sh` também sobrescreve os WASMs de `oz-stack/`.
4. **O `oz_participant_case.sh` reaproveita a pilha de `oz-stack/ids.env`**, cujo administrador é o operador do laboratório. Com outras chaves, as chamadas de administração falham por autorização. Para publicar uma pilha própria é preciso remover esse arquivo e ter compilado o `oz-claim-issuer-revocable` com `stellar contract build`. Esse caminho não foi testado por terceiros.
