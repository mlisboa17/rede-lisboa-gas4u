# Guia de Plug-in e Produção no `WebPosto_API`

Este guia explica como conectar o pacote **GAS4YOU + Inteligência Comercial e Auditoria** dentro do servidor oficial do `WebPosto_API` (FastAPI + Python 3.12).

---

## 1. Pré-requisitos no servidor `WebPosto_API`

1. **Dependências Python** (já compatíveis com o `WebPosto_API`):
   - `httpx`, `fastapi`, `pydantic>=2`, `uvicorn` (veja `requirements.txt`).
2. **Arquivos sensíveis fora do Git** (copie com permissão restrita no servidor):
   - `postos_gasforyou.json` (CNPJ + `identificador` dos 9 postos — **nunca** commitar).
   - `produtos_gasforyou.json` (mapeamento dos 9 postos já versionado).
3. **Variáveis de ambiente obrigatórias em produção** (no `.env` / systemd / Docker / IIS):

```env
GASFORYOU_APP_ID=46

# Chaves fortes e DISTINTAS (isolamento de permissoes entre Auditoria e Comercial)
AUDIT_API_KEY=<gere-uma-chave-aleatoria-de-32+-chars>
COMMERCIAL_API_KEY=<gere-outra-chave-aleatoria-diferente>

# Caminho persistente do banco SQLite (fora de pastas temporarias)
INTELLIGENCE_DB_PATH=/var/lib/webposto/gas4u_intelligence.db
```

> **Dica para gerar chaves fortes no PowerShell:**
> `[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }))`

---

## 2. Montagem em 2 linhas no `WebPosto_API`

No arquivo principal do FastAPI do `WebPosto_API` (ex.: `main.py` ou `app.py`):

```python
from fastapi import FastAPI
from intelligence.plugin import mount_gas4u

app = FastAPI(title="WebPosto_API")

# Pluga /integrations/gasforyou/*, /audit/*, /commercial/*, /briefing/* e as telas em /gas4u/ui
mount_gas4u(app)
```

> `mount_gas4u(app)` **não** sobrescreve a rota `/` do `WebPosto_API` — o portal fica disponível em `/gas4u/ui`, mantendo intactas todas as rotas já existentes do `WebPosto_API`.

### Rotas expostas após o plug-in
| Prefixo | Autenticação | Finalidade |
|---|---|---|
| `/integrations/gasforyou/*` | Interna do `WebPosto_API` | Health, validar/registrar/consultar/cancelar venda, faturamento e preço de bomba |
| `/audit/*` e `/audit/ui` | Header `X-Audit-Key` (`AUDIT_API_KEY`) | Painel de auditoria, `RAJADA_FECHAMENTO_TURNO`, impacto R$, upload CSV, workflow e ranking de frentistas |
| `/commercial/*` e `/commercial/ui` | Header `X-Commercial-Key` (`COMMERCIAL_API_KEY`) | Painel comercial blindado, VIPs reais, fila WhatsApp, opt-out LGPD e upload CSV de telefones/aniversários |
| `/briefing/latest` e `/briefing/ui` | Header `X-Audit-Key` (`AUDIT_API_KEY`) | Resumo Executivo Matinal (saúde dos 9 postos, alertas do dia, R$ descontos e VIPs) |
| `/gas4u/ui` | Portal HTML (sem dados sensíveis) | Seletor visual dos 3 painéis |

---

## 3. Como enviar o frentista direto do `WebPosto_API`

Assim que o `WebPosto_API` registrar uma venda GAS4YOU ou sincronizar abastecimentos do banco do WebPosto, envie o vínculo para o endpoint de auditoria:

```http
POST /audit/attendants/enrich
X-Audit-Key: <AUDIT_API_KEY>
Content-Type: application/json

{
  "operacoes": [
    {
      "id_operacao": 3028335,
      "cpf_frentista": "333.444.555-66",
      "nome_frentista": "Joao Silva",
      "cpf_caixa": "111.222.333-44"
    }
  ]
}
```

Ou, alternativamente, suba o CSV de abastecimentos do WebPosto direto na aba **👷 Ranking de Frentistas & Upload CSV** em `/audit/ui`.

---

## 4. Rotina diária automatizada no servidor

- **Windows**: `.\scripts\agendar_rotina_diaria.ps1 -Horario "07:00"` (usa `scripts\executar_rotina_diaria.ps1`).
- **Linux (cron às 07:00)**:
  ```cron
  0 7 * * * cd /opt/webposto_api && GASFORYOU_APP_ID=46 /opt/webposto_api/.venv/bin/python -m intelligence.run_daily --sync-days 2 >> /var/log/gas4u_daily.log 2>&1
  ```

---

## 5. Checklist de segurança & LGPD antes de liberar acesso externo

- [ ] `AUDIT_API_KEY` e `COMMERCIAL_API_KEY` definidos com valores fortes e distintos.
- [ ] HTTPS ativo no proxy reverso (Nginx/Caddy/IIS) — nunca trafegar `X-Audit-Key` ou `X-Commercial-Key` em HTTP aberto na internet.
- [ ] Backup diário do arquivo `INTELLIGENCE_DB_PATH` (`intelligence.db`) com acesso restrito.
- [ ] Controle de oposição LGPD (`/commercial/privacy/{id}/opt-out`) revisado com o jurídico antes de iniciar envios em massa no WhatsApp.
