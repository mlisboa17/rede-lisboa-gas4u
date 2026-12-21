# Deploy na Hostinger VPS (EasyPanel / Coolify + Domínio com HTTPS)

Este guia coloca o sistema **Rede Lisboa — Auditoria IA (Gemini) & Comercial (GAS4YOU + WebPosto)** rodando **24/7 na Hostinger VPS**, com:

- ✅ **HTTPS automático (Let's Encrypt)** no seu domínio/subdomínio (ex.: `auditoria.seudominio.com.br`)
- ✅ **Banco SQLite persistente** em `/app/data/intelligence.db` (não perde dados ao atualizar o código!)
- ✅ **Backup online diário automático** do SQLite em `/app/data/backups/` (mantém últimos 14 dias)
- ✅ **Rotina diária das 07:00 (fuso `America/Recife`)** embutida no próprio container (sincroniza GAS4YOU + WebPosto + 17 regras de auditoria + Triagem IA Top 15 + Briefing Matinal)
- ✅ **Healthcheck automático** em `GET /health`
- ✅ **Segurança LGPD**: chaves independentes `AUDIT_API_KEY` e `COMMERCIAL_API_KEY`, e `postos_gasforyou.json` carregado por variável de ambiente segura (`POSTOS_GASFORYOU_JSON`) sem nunca subir para o GitHub.

---

## Passo 1 — Gerar suas chaves de segurança e o Base64 do `postos_gasforyou.json`

Antes de publicar na internet, abra o **PowerShell** na pasta do projeto (`C:\Users\mlisb\OneDrive\ProjetosAntigravy\gas4u`) e rode estes 3 comandos para gerar valores fortes e prontos para colar no EasyPanel/Coolify:

```powershell
# 1) Gerar AUDIT_API_KEY (guarde essa chave — voce vai digitar ela em "Chave API" no /audit/ui)
[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }))

# 2) Gerar COMMERCIAL_API_KEY (chave DIFERENTE para o time comercial em /commercial/ui)
[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }))

# 3) Converter postos_gasforyou.json em 1 linha Base64 (para colar em POSTOS_GASFORYOU_JSON)
[Convert]::ToBase64String([IO.File]::ReadAllBytes("postos_gasforyou.json"))
```

---

## Passo 2 — Subir o código para um repositório **PRIVADO** no GitHub

O arquivo `.gitignore` já protege automaticamente `.env`, `postos_gasforyou.json`, `data/` e `clientes_gasforyou*` — **nenhum segredo ou banco de clientes vai para o GitHub**.

1. Crie um repositório **Privado** no GitHub (ex.: `rede-lisboa-gas4u`).
2. Na pasta do projeto, confirme com `git status` que `.env`, `postos_gasforyou.json` e `data/` **não** aparecem listados, faça commit e `git push`.

---

## Passo 3 — Configurar o DNS do seu subdomínio

No painel de DNS do seu domínio (Hostinger DNS, Cloudflare, Registro.br etc.), crie um registro do tipo **A**:

| Tipo | Nome / Host | Aponta para (Valor) | TTL |
|---|---|---|---|
| **A** | `auditoria` *(gera `auditoria.seudominio.com.br`)* | `IP_DA_SUA_VPS_HOSTINGER` | Auto / 300 |

---

## Passo 4A — Deploy no **EasyPanel** (Hostinger)

1. Abra seu **EasyPanel** → clique em **Create Project** (ex.: `rede-lisboa`) → **+ Service** → escolha **App**.
2. Em **Source (GitHub)**:
   - Conecte seu repositório privado `rede-lisboa-gas4u`, branch `main`.
   - **Build Method**: selecione **Dockerfile** (`Dockerfile`).
3. Em **Environment** (Variáveis de Ambiente), cole as variáveis da seção **Passo 5** abaixo e clique em **Save**.
4. Em **Mounts / Storage** (Volume Persistente — **OBRIGATÓRIO**!):
   - Clique em **Add Volume Mount**:
     - **Name:** `gas4u-data`
     - **Mount Path:** `/app/data`
5. Em **Domains**:
   - Clique em **Add Domain** → informe `auditoria.seudominio.com.br`
   - **HTTPS:** ativado (`ON` — certificado Let's Encrypt automático)
   - **Port:** `8085`
6. Em **Advanced** (opcional, recomendado):
   - **Healthcheck Path:** `/health`
   - **Replicas:** `1` *(mantenha sempre 1 réplica por causa do SQLite WAL + agendador das 07:00)*
7. Clique em **Deploy**!

---

## Passo 4B — Deploy no **Coolify** (Hostinger)

1. Abra seu **Coolify** → **Projects** → **+ Add Resource** → **Private Repository (GitHub App / Deploy Key)**.
2. Selecione `rede-lisboa-gas4u`, branch `main`:
   - **Build Pack:** `Dockerfile`
   - **Ports Exposes:** `8085`
   - **Domains:** `https://auditoria.seudominio.com.br` *(o proxy Traefik/Caddy do Coolify emite o HTTPS automaticamente!)*
3. Em **Environment Variables**: cole todas as variáveis do **Passo 5** abaixo.
4. Em **Storages** (**OBRIGATÓRIO**!):
   - Clique em **+ Add** → **Volume Mount**:
     - **Name:** `gas4u-data`
     - **Destination Path:** `/app/data`
5. Em **Healthcheck**:
   - Ative Healthcheck → **Method:** `GET` | **Path:** `/health` | **Port:** `8085`.
6. Clique em **Deploy**!

---

## Passo 5 — Variáveis de Ambiente obrigatórias no EasyPanel / Coolify

Cole no painel de variáveis de ambiente (substituindo pelos seus valores reais):

```env
# === GAS4YOU ===
GASFORYOU_APP_ID=46
POSTOS_GASFORYOU_JSON=<cole_aqui_a_string_base64_gerada_no_passo_1>

# === SEGURANCA (OBRIGATORIO EM PRODUCAO!) ===
AUDIT_API_KEY=<cole_chave_forte_auditoria_passo_1>
COMMERCIAL_API_KEY=<cole_chave_forte_comercial_passo_1>

# === IA GOOGLE GEMINI ===
GEMINI_API_KEY=<sua_chave_AIza_do_google_ai_studio>
GEMINI_MODEL=gemini-3.5-flash-lite

# === WEBPOSTO API (adicione os tokens de todos os postos disponiveis) ===
WEBPOSTO_API_BASE_URL=https://web.qualityautomacao.com.br
WEBPOSTO_ABASTECIMENTOS_PATH=/INTEGRACAO/V1/ABASTECIMENTOS
WEBPOSTO_API_AUTH_MODE=both
webposto_apiintegracao_DOZEFILIAL=<token_426>
webposto_apiintegracao_POSTOVIP=<token_427>
webposto_apiintegracao_POSTOCASA=<token_424>
# Quando liberar os demais postos, basta adicionar aqui e reiniciar:
# webposto_apiintegracao_POSTO425=<token_425>
# webposto_apiintegracao_POSTO460=<token_460>
# webposto_apiintegracao_POSTO461=<token_461>
# webposto_apiintegracao_POSTO463=<token_463>

# === PERSISTENCIA E ROTINA DIARIA AUTOMATICA (07:00 America/Recife) ===
TZ=America/Recife
PORT=8085
INTELLIGENCE_DB_PATH=/app/data/intelligence.db
POSTOS_GASFORYOU_PATH=/app/data/postos_gasforyou.json
ENABLE_DAILY_SCHEDULER=true
DAILY_RUN_HOUR=7
DAILY_RUN_MINUTE=0
DAILY_SYNC_DAYS=2
DAILY_LOOKBACK_DAYS=30
DAILY_AI_TRIAGE_LIMIT=15
DAILY_AI_BRIEFING=true
BACKUP_RETAIN_DAYS=14
```

---

## Passo 6 — Migrar seu banco atual (`intelligence.db` com os 9 meses de histórico)

Para não começar do zero na Hostinger e já subir com todas as **26.571 operações**, casos consolidados e pareceres da IA:

1. No seu PC Windows (PowerShell), envie o arquivo local para a VPS Hostinger via `scp`:
   ```powershell
   scp "C:\Users\mlisb\OneDrive\ProjetosAntigravy\gas4u\data\intelligence.db" root@IP_DA_SUA_VPS:/tmp/intelligence.db
   ```
2. Conecte via SSH na VPS Hostinger (`ssh root@IP_DA_SUA_VPS`) e copie para dentro do container (substitua `<CONTAINER_ID>` pelo ID mostrado em `docker ps`):
   ```bash
   docker ps
   docker cp /tmp/intelligence.db <CONTAINER_ID>:/app/data/intelligence.db
   rm -f /tmp/intelligence.db
   docker restart <CONTAINER_ID>
   ```

---

## Passo 7 — Checklist pós-deploy (30 segundos)

1. Abra `https://auditoria.seudominio.com.br/health` → deve responder `{"status":"ok","service":"gas4u","db_ok":true}`.
2. Abra `https://auditoria.seudominio.com.br/audit/ui`:
   - Clique em **🔑 Chave API** e informe sua `AUDIT_API_KEY`.
   - Verifique as abas **🤖 Triagem IA (Casos)**, **🕸️ Rede do Frentista** e **💬 Chat Copiloto IA**.
3. Abra `https://auditoria.seudominio.com.br/commercial/ui`:
   - Clique em **🔑 Chave API** e informe sua `COMMERCIAL_API_KEY`.
4. Abra `https://auditoria.seudominio.com.br/briefing/ui` e clique em **🤖 Gerar Parecer IA agora**.
5. Confira nos logs do EasyPanel/Coolify a mensagem:
   `Agendador diario ativo: rodara todos os dias as 07:00 (sync=2d, lookback=30d, ai_triage=15, ai_briefing=True)`.
