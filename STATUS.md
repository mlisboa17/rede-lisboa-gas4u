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
  - **Rotina diária agendada no Windows + Resumo Executivo Matinal** (`intelligence/run_daily.py`, `intelligence/briefing.py`, `scripts/executar_rotina_diaria.ps1`, `scripts/agendar_rotina_diaria.ps1`): tarefa `RedeLisboa_Gas4You_RotinaDiaria` **ativa às 07:00** no Agendador de Tarefas do Windows (sincroniza últimos 2 dias → auditoria → comercial → gera briefing diário em `data/briefings/`).
  - **Plug-in pronto para o `WebPosto_API`** (`intelligence/plugin.py` → `mount_gas4u(app)`, documentado em `DEPLOY_WEBPOSTO_API.md`): monta `/integrations/gasforyou`, `/audit`, `/commercial`, `/briefing` e `/gas4u/ui` em 2 linhas sem sobrescrever a rota `/` do `WebPosto_API`.
  - **Painel Web visual, Filtros completos e Exportação CSV** (`intelligence/server.py`, `intelligence/ui/index.html`, `audit.html`, `commercial.html`, `briefing.html`): portal em `/` e `/gas4u/ui`, telas independentes em `/audit/ui`, `/commercial/ui` e `/briefing/ui`, com filtros globais e individuais em todos os setores (período com presets, posto, busca textual, severidade, prioridade de frentista, ordenação/exportação de impacto financeiro, telefone, LGPD, faixa de dias, receita mínima e escopo do Briefing Matinal).
  - **Ponte WebPosto → Frentista** (`intelligence/webposto_bridge.py`): cruza exportação CSV/JSON do WebPosto com a GAS4YOU por `id_operacao` ou match `(posto + horário ±5 min + valor/litros)` para ativar automaticamente o Ranking de Frentistas.
- **Testes automatizados (`pytest`)**: 32 testes em `tests/test_gasforyou_client.py`, `tests/test_gasforyou_router.py` e `tests/test_intelligence.py` passando sem chamadas reais de rede (`pytest.ini` configurado).
- **Organização & segurança**: scripts legados JS/TS (`src/modules/gas4u`, `webhook-receiver.js`, etc.) arquivados em `legacy/` (com `legacy/README.md`) deixando a raiz limpa no stack oficial Python; `.gitignore` protege `.env`, `postos_gasforyou.json`, `clientes_gasforyou*`, `data/` e bancos SQLite.

## Pendências

1. **Disparo real de WhatsApp + webhook `"SAIR"` (LGPD)**: escolher provedor (Evolution API, Z-API ou WhatsApp Cloud API) e revisar base legal LGPD antes de liberar envios automáticos.
2. **Conectar frentista do `WebPosto_API` / subir CSV do Posto `425`** na aba Ranking de `/audit/ui` para identificar automaticamente os operadores das rajadas de turno.
3. **Subir `mount_gas4u(app)` no servidor oficial do `WebPosto_API`** seguindo `DEPLOY_WEBPOSTO_API.md` (com `AUDIT_API_KEY` e `COMMERCIAL_API_KEY`).
4. **Conferência opcional de produtos `A PRAZO` nos postos `461`, `462` e `466`**: já mapeados em `produtos_gasforyou.json` no padrão da rede; ajustar apenas se algum deles tiver códigos extras `A PRAZO`.

## Como retomar

```powershell
cd "C:\Users\mlisb\OneDrive\ProjetosAntigravy\gas4u"
$env:GASFORYOU_APP_ID = "46"
.\.venv\Scripts\python.exe check_status.py
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m intelligence.server --host 127.0.0.1 --port 8085
```
