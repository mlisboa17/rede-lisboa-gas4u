# Status do projeto gas4u (GAS4YOU / WebPosto)

Data do registro: 2026-12-18

## Estado atual

- **Conectividade e Base URL validadas**: `check_status.py` com `GASFORYOU_APP_ID=46` retornou `{'status': 'ok'}` nos **9 postos** (`424, 425, 426, 427, 460, 461, 462, 463, 466`).
- **Base URL ativa confirmada**: `https://gas4us1.txfuel.com.br/api` (`gasforyou_client.py` agora registra `last_base_url` e `check_status.py` imprime o host usado).
- **Mapeamento de produtos completo (`produtos_gasforyou.json`)**: todos os **9 postos** mapeados (`424, 425, 426, 427, 460, 463` confirmados direto da tela *Integrações > Gas4Us* do WebPosto, incluindo códigos `A PRAZO` no `463`; `461, 462, 466` preenchidos seguindo o padrão de códigos internos da rede + consulta ao vivo em `/v1/terceiro/precoBomba`).
- **Ambiente Python corrigido**: `.venv` recriado com **Python 3.12.10**, com `httpx`, `fastapi` (Pydantic v2) e `pytest` instalados e congelados em `requirements.txt`.
- **Router FastAPI pronto para o `WebPosto_API`**: criado `gasforyou_router.py` (`/integrations/gasforyou/health`, `/venda/validar`, `/venda/registrar`, `/venda`, `/venda/{id_operacao}`, `/faturamento`, `/preco-bomba`) com tradução de códigos internos do WebPosto por posto e tratamento padronizado de erros upstream.
- **Sistema de Inteligência Comercial e Auditoria implementado (`intelligence/`)**:
  - Persistência SQLite (`intelligence/storage.py` → `data/intelligence.db`, protegido no `.gitignore`) e sincronização incremental (`intelligence/sync.py`: `faturamento_app` + `movimento` + bootstrap local + enriquecimento de frentistas via `WebPosto_API`).
  - **Módulo de Auditoria & Prevenção de Perdas** (`intelligence/audit_engine.py`, `intelligence/audit_router.py`, chave `AUDIT_API_KEY`): 11 regras configuráveis (incluindo `RAJADA_FECHAMENTO_TURNO` em contas novas `< 3 min`), impacto financeiro em R$ deduplicado por `id_operacao` agrupado por posto e mês, workflow de ocorrência (`aberta → em_analise → justificada_frota/justificada_outro/confirmada`), whitelist de frota, upload drag-and-drop de CSV do WebPosto (`POST /audit/attendants/upload-csv`) e ranking de anomalias.
  - **Módulo Comercial & Recuperação** (`intelligence/commercial_engine.py`, `intelligence/commercial_router.py`, `intelligence/customer_enrichment.py`, chave `COMMERCIAL_API_KEY`): blindagem anti-contaminação (isola contas com alertas de alta prioridade fora de VIPs e campanhas com status `bloqueada_auditoria`), cálculo refinado de VIP (`>= 3` dias distintos em `>= 2` semanas/meses + receita conservadora), ciclo individual mediano, segmentação de inatividade, queda de frequência, migração entre postos, enriquecimento drag-and-drop de telefones/aniversários via CSV (`POST /commercial/customers/upload-csv` + modelo dos sem telefone), fila WhatsApp com opt-out LGPD + cooldown de 21 dias e rastreamento automático de conversão/receita recuperada.
  - **Rotina diária CLI + Resumo Executivo Matinal** (`intelligence/run_daily.py`, `intelligence/briefing.py`, `scripts/executar_rotina_diaria.ps1`, `scripts/agendar_rotina_diaria.ps1`): executa sincronização → auditoria → comercial → gera briefing diário (JSON, Markdown e texto WhatsApp em `data/briefings/`) com alerta de postos zerados, R$ em descontos e VIPs em risco, pronto para agendar no Windows às 07h.
  - **Painel Web visual e Exportação CSV** (`intelligence/server.py`, `intelligence/ui/index.html`, `audit.html`, `commercial.html`, `briefing.html`): portal em `/` com telas independentes em `/audit/ui`, `/commercial/ui` e `/briefing/ui`, impacto financeiro Posto × Mês, upload drag-and-drop de CSV WebPosto (frentistas) e cadastro de clientes (telefones/aniversários), aba isolada de contas excluídas por anomalia no comercial, workflow 1-clique, opt-out LGPD e exportação CSV PT-BR.
  - **Ponte WebPosto → Frentista** (`intelligence/webposto_bridge.py`): cruza exportação CSV/JSON do WebPosto com a GAS4YOU por `id_operacao` ou match `(posto + horário ±5 min + valor/litros)` para ativar automaticamente o Ranking de Frentistas.
- **Testes automatizados (`pytest`)**: 30 testes em `tests/test_gasforyou_client.py`, `tests/test_gasforyou_router.py` e `tests/test_intelligence.py` passando sem chamadas reais de rede (`pytest.ini` configurado).
- **Segurança e versionamento**: `.gitignore` criado (protegendo `.env`, `postos_gasforyou.json`, `clientes_gasforyou*`, `.venv`, `node_modules`, `webhook_logs` e `.claude/settings.local.json`), repositório Git inicializado (`git init`) e commit inicial concluído com `mlisboa17`.
- **Módulo TypeScript (`src/modules/gas4u`)**: testes não puderam ser rodados porque `package.json` foi sobrescrito pelo `gas4us-webhook-receiver` (`express` + `nodemon`), deixando `vitest`, `zod` e `typescript` fora do projeto. Além disso, `gas4u-http.client.ts` (jul/2026) usa um fluxo JWT antigo, diferente da API oficial validada em `gasforyou_client.py`.
- **Base de clientes** já gerada (`clientes_gasforyou.csv`, `_enriched.csv`, `clientes_gasforyou_raw.json`), em 18–19/09.

## Pendências

1. **Conferência opcional de produtos `A PRAZO` nos postos `461`, `462` e `466`**: já estão mapeados em `produtos_gasforyou.json` com os códigos padrão da rede (`origem: preco_bomba_padrao_rede`); só precisam de ajuste caso algum deles também use códigos extras `A PRAZO` como o `463`.
2. **Plug-in no `WebPosto_API`**: importar `router` de `gasforyou_router.py` no app do `WebPosto_API` (`app.include_router(router)`) e apontar credenciais/produtos para a configuração do servidor.
3. **Decisão sobre o módulo TypeScript (`src/modules/gas4u`) e webhooks**: decidir se o parser/ingestão em TS (`gas4u-parser.ts` / `ingestion.service.ts`) e a spec de webhooks (`INTEGRATION_SPEC_TEMPLATE.md`) serão mantidos para o Logos (reinstalando `zod`/`vitest`/`typescript`) ou descontinuados em favor do fluxo Python.
4. **Governança de dados (LGPD)**: definir retenção e base legal antes de usar as bases de clientes no Logos (já protegidas no `.gitignore`).

## Como retomar

```powershell
cd "C:\Users\mlisb\OneDrive\ProjetosAntigravy\gas4u"
$env:GASFORYOU_APP_ID = "46"
.\.venv\Scripts\python.exe check_status.py
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m intelligence.server --host 127.0.0.1 --port 8085
```
