# Integracao WebPosto <-> GAS4YOU

Modulo inicial de integracao com a API de Terceiros da GAS4YOU (TxFuel), pronto
para ser colado dentro do projeto `WebPosto_API` (mesma stack: FastAPI async,
Pydantic v2, httpx).

## O que ja esta pronto

- `gasforyou_client.py` — gera a SENHA do dia (md5 de identificador+data+CNPJ,
  conferido contra o pre-request script da Postman Collection oficial) e
  implementa os 15 endpoints da API (lista abaixo), com failover entre os
  hosts de producao e tratamento dos codigos de retorno documentados
  (400/401/404/405/429/500/503).
- `postos_gasforyou.json` — CNPJ + identificador dos 9 postos que estavam nas
  planilhas que voce enviou (`CAD_IDENTIFICADORGASFORYOU.xlsx` e
  `CADASTRO_POSTOSGASFORU.xlsx`).
- `produtos_gasforyou.json` — mapeamento produto interno WebPosto -> codigo
  GAS4YOU (capturado da tela Integracoes > Gas4Us do Casa Caiada).
- `check_status.py` — roda o teste de conectividade para todos os 9 postos de
  uma vez e mostra quais respondem OK.

## Endpoints implementados (Postman Collection oficial "GAS4US")

| Metodo `GasForYouClient` | HTTP | Path | Pra que serve |
|---|---|---|---|
| `status` | GET | `/v1/terceiro/status` | Health check / validar credenciais |
| `agenda_posto` / `atualizar_agenda_posto` | GET / PUT | `/v1/terceiro/agendaPosto` | Consultar/alterar agenda de preco por dia da semana e horario |
| `credito` | GET | `/v1/terceiro/credito` | Consultar creditos |
| `faturamento_app` | GET | `/v1/terceiro/faturamentoApp` | Relatorio de abastecimentos com desconto (resume + data) |
| `fidelidade_cupom` / `fidelidade_cupom_validar_ou_registrar` | GET / POST | `/v1/terceiro/fidelidadeCupom` | Consultar, validar e registrar consumo de cupom de fidelidade |
| `fidelidade_extrato` | GET | `/v1/terceiro/fidelidadeExtrato` | Extrato de pontos/fidelidade |
| `fidelidade_parceiro` | GET | `/v1/terceiro/fidelidadeParceiro` | Consultar parceiros do programa |
| `financeiro_saldo` | GET | `/v1/terceiro/financeiroRelatorioSaldo` | Relatorio de saldo financeiro |
| `movimento` | GET | `/v1/terceiro/movimento` | Consulta ampla de operacoes/movimentos |
| `preco_aplicativo` | GET | `/v1/terceiro/precoAplicativo` | Preco exibido no app do cliente |
| `preco_bomba` / `atualizar_preco_bomba` | GET / PUT | `/v1/terceiro/precoBomba` | Consultar/atualizar preco de bomba |
| `tabelas` | GET | `/v1/terceiro/tabelas` | Tabelas de apoio (ex.: catalogo de combustivel) |
| `transferencia` | GET | `/v1/terceiro/transferencia` | Transferencias financeiras |
| `transferencia_credito` | GET | `/v1/terceiro/transferenciaCredito` | Transferencias de credito |
| `venda_consultar` / `venda_validar_ou_registrar` / `venda_cancelar` | GET / POST / DELETE | `/v1/terceiro/venda` | **O core da integracao**: validar/registrar uma venda com desconto no ato do abastecimento, consultar e cancelar |

O fluxo real de um abastecimento com desconto GAS4YOU no bico deve ser:

1. Cliente gera um `token` no app dele.
2. WebPosto chama `venda_validar_ou_registrar(..., token=token, acao="validar")`
   pra conferir se o token e valido (sem debitar nada ainda).
3. Confirmado o abastecimento, chama de novo com `acao="registrar"` passando
   `id_comb1`, `total_abast1` etc. — isso efetiva o desconto.
4. Se precisar desfazer, `venda_cancelar(..., id_operacao=...)`.

O mesmo padrao (`fidelidadeCupom` com `acao=validar|registrar`) existe pra
cupons de fidelidade, caso Grupo Lisboa use esse mecanismo em vez de/junto
com desconto direto na venda.

## Base URL — tres candidatos, falta confirmar qual esta ativo

A doc lista `gas4us1.txfuel.com.br` e `gas4us2.txfuel.com.br` como producao,
mas a Postman Collection oficial que voce exportou usa
`https://app.gas4us.com/ws/api` como `url_base` padrao. Deixei os tres no
cliente (`GASFORYOU_BASE_URLS`), tentados em ordem — rode `check_status.py`
pra ver qual responde de fato.

**Este arquivo `postos_gasforyou.json` contem segredos (o `identificador` de
cada posto). Nao deixe ele em repositorio publico — adicione ao
`.gitignore`.**

## "A" (id do aplicativo) — confirmado

Na tela **Integrações > Gas4Us** do WebPosto, em **2 postos já checados**
(Casa Caiada/424 e Doze Filial/426), o valor é o mesmo:

- **ID Aplicativo: 46**
- O identificador exibido em cada tela bate com o que já estava em
  `postos_gasforyou.json` (confirma que a planilha está correta).

Como bateu igual nos dois, `46` parece ser um valor único pra REDE LISBOA
inteira (não por posto). Já está em `GASFORYOU_APP_ID=46` no `.env.example`.

## Mapeamento de produtos — confirmado que é POR POSTO, não único

A mesma aba tem uma tabela traduzindo os produtos internos do WebPosto pro
catálogo de combustível GAS4YOU. **Não é igual em todo posto** — cada um
vende um mix diferente de combustível. Já está em `produtos_gasforyou.json`,
organizado por posto:

**Posto Casa Caiada (424):**

| Código interno | Descrição interna | Código GAS4YOU |
|---|---|---|
| 000002 | Gasolina Aditivada Grid | 2 — Gasolina Aditivada |
| 000003 | Etanol Comum | 9 — Etanol Comum |
| 000004 | Gasolina Comum | 1 — Gasolina Comum |
| 004118 | Etanol Aditivado Grid | 10 — Etanol Aditivado |

**Posto Doze Filial (426):**

| Código interno | Descrição interna | Código GAS4YOU |
|---|---|---|
| 000002 | Gasolina Aditivada Grid | 2 — Gasolina Aditivada |
| 000004 | Gasolina Comum | 1 — Gasolina Comum |
| 000191 | GNV | 11 — GNV |
| 000222 | Diesel B S10 Aditivado Grid | 7 — Diesel S10 Aditivado |
| 004118 | Etanol Aditivado Grid | 10 — Etanol Aditivado |

`carregar_produtos(id_posto_webposto)` no cliente já lê por posto. **Falta**
abrir essa aba nos outros 7 postos pra completar o catálogo de cada um antes
de reportar vendas de verdade (senão um combustível sem mapeamento vai
reportar errado ou falhar).

## Codigos confirmados

| Codigo | Nome no WebPosto | Nome no cadastro GAS4YOU | CNPJ |
|---|---|---|---|
| 424 | Posto Casa Caiada | Posto Casa Caiada | 04284939000186 |
| 426 | Posto Doze GNV (antigo Posto Real Recife) | Posto Real Recife | 52308604000284 |
| 427 | Posto Vip Rio Doce | Posto Vip Rio Doce | 03008754000186 |
| 462 | Posto Doze Matriz | Posto Doze | 52308604000101 |

O cadastro da GAS4YOU ainda usa o nome antigo "Posto Real Recife" pro 426, mas
no WebPosto ele hoje e o Posto Doze GNV — o 462 (Posto Doze Matriz) e outro
estabelecimento. Sao dois CNPJ/postos diferentes, cada um com seu proprio
identificador. Ja atualizei o nome em `postos_gasforyou.json`. O 427 (Vip Rio
Doce) bate com o CNPJ `03.008.754/0001-86` que ja esta em producao no
`WebPosto_API`, entao e o mesmo POSTO VIP de la.

## Como testar

```bash
pip install httpx
export GASFORYOU_APP_ID=<valor fornecido pela GAS4YOU>
python check_status.py
```

## Puxar todos os clientes da base GAS4YOU

Hoje o desconto do Grupo Lisboa é direto no abastecimento (fluxo `venda`, não
`fidelidadeCupom`) — confirmado.

Pra levantar todos os clientes que já abasteceram com desconto GAS4YOU, use
`listar_clientes.py`. Ele varre `faturamento_app` (que retorna `id_tx_pessoa`,
`pessoa`, `placa`, `dados_cartao` por operação) em todos os 9 postos, pagina
até acabar, e consolida 1 linha por cliente com a operação mais recente e os
postos onde ele abasteceu — gera `clientes_gasforyou.csv` +
`clientes_gasforyou_raw.json` (bruto, caso precise reprocessar sem bater na
API de novo).

```bash
pip install httpx
export GASFORYOU_APP_ID=46
python listar_clientes.py                     # todos os postos, historico todo
python listar_clientes.py --desde 2025-01-01   # só a partir dessa data
python listar_clientes.py --postos 424,426,427 # só os prioritários
```

**Não consigo rodar isso por aqui**: o ambiente onde eu gero esses arquivos
não tem saída de rede liberada para os domínios da GAS4YOU (bloqueado pela
política de rede da organização, testei e recebi 403 do proxy). Precisa
rodar num lugar com internet de verdade — seu PC, ou o servidor do
`WebPosto_API`. Isso é só código pronto pra rodar, sem nenhuma chamada real
feita ainda.

Depois de ter o CSV, aí sim dá pra decidir se essa base fica só no WebPosto
ou também alimenta o Logos.

## Proximos passos

1. Rodar `check_status.py` (com `GASFORYOU_APP_ID=46`) para confirmar que os
   9 CNPJ/identificador ainda sao validos e qual base URL responde.
2. Abrir a aba Integracoes > Gas4Us nos outros 8 postos (ou pelo menos em
   mais um) pra confirmar ID Aplicativo e mapeamento de produto.
3. Decidir o fluxo de negocio: desconto acontece via `venda` (desconto direto
   no abastecimento) ou via `fidelidadeCupom` (cupom que o cliente resgata)?
   Isso muda qual dos dois metodos vira rota no `WebPosto_API`.
4. Plugar `GasForYouClient` como um novo router dentro do `WebPosto_API`
   (ex.: `/integrations/gasforyou/status`, `/integrations/gasforyou/venda`),
   seguindo o mesmo padrao do cliente webPosto existente.
