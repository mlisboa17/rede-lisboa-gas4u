# 🔧 Setup de Testes de Webhook - GAS4US → LOGOS

## 1️⃣ Instalação (5 min)

```bash
cd C:\Users\mlisb\OneDrive\ProjetosAntigravy\gas4u

# Instalar dependências
npm install
```

## 2️⃣ Iniciar o Servidor Local

```bash
npm start
```

Você verá:
```
============================================================
🚀 Webhook Receiver rodando em: http://localhost:3000
============================================================

📝 Para testar localmente:
   curl http://localhost:3000/health

🌐 Para expor com ngrok:
   npx ngrok http 3000

📊 Para ver logs:
   http://localhost:3000/api/logs
============================================================
```

## 3️⃣ Expor para Internet com ngrok

Em outro terminal:
```bash
npx ngrok http 3000
```

Você verá algo como:
```
Forwarding   https://abc123def456.ngrok.io -> http://localhost:3000
```

**Copie essa URL!** (ex: `https://abc123def456.ngrok.io`)

## 4️⃣ Configurar Webhook no GAS4US

1. Acesse **GAS4US** → **App → Principal → Outros → Webhook configuração**

2. Preencha:
   - **Integração**: `LOGOS_WEBHOOK_TEST`
   - **Tabela**: `tx_pessoa` (ou a tabela que quiser testar)
   - **URL**: `https://abc123def456.ngrok.io/api/gas4us/webhook` (sua URL ngrok)
   - ✅ **Envia CREATE**
   - ✅ **Envia UPDATE**
   - ✅ **Envia DELETE**
   - ✅ **Ativo**

3. Clique em **CADASTRAR**

## 5️⃣ Testar

### Opção A: Fazer uma ação no GAS4US
1. Crie/edite uma **pessoa** no GAS4US
2. Volte ao terminal onde rodou `npm start`
3. Você verá o webhook recebido com todos os dados!

### Opção B: Testar via curl
```bash
curl -X POST http://localhost:3000/api/gas4us/webhook \
  -H "Content-Type: application/json" \
  -d '{
    "id": 123,
    "nome": "Teste",
    "cpf": "12345678900",
    "tabela": "tx_pessoa"
  }'
```

## 6️⃣ Visualizar Logs

### Via Terminal
Já aparecem no console quando você roda `npm start`

### Via Browser
Acesse: `http://localhost:3000/api/logs`

Verá todos os webhooks recebidos nos últimos tempos

### Ver um log específico
```bash
http://localhost:3000/api/logs/webhook_1725364200000.json
```

## 📋 O que Procurar nos Logs

### Headers Importantes
```javascript
{
  "authorization": "Bearer ...", // Tipo de autenticação
  "x-signature": "...",          // Assinatura do webhook
  "x-request-id": "...",         // ID único do request
  "user-agent": "...",           // Origem do request
  "content-type": "application/json"
}
```

### Estrutura do Payload
```javascript
{
  "evento": "CREATE|UPDATE|DELETE",
  "tabela": "tx_pessoa",
  "id": 123,
  "timestamp": "2024-09-03T10:00:00Z",
  "dados": { /* seus dados aqui */ }
}
```

## 🔍 Checklist de Informações a Coletar

Enquanto testa, documente:

- [ ] **Headers presentes**: Quais headers vêm no webhook?
- [ ] **Assinatura**: Tem `X-Signature` ou similar?
- [ ] **Estrutura do payload**: Como vêm os dados?
- [ ] **Timestamp**: Em qual formato?
- [ ] **Tabelas suportadas**: Quais tabelas disparam webhooks?
- [ ] **Eventos**: CREATE/UPDATE/DELETE funcionam todas?

## 📝 Arquivo de Log Salvo

Cada webhook é salvo em:
```
./webhook_logs/webhook_TIMESTAMP.json
```

Exemplo:
```
./webhook_logs/webhook_1725364200000.json
```

## 🆘 Troubleshooting

### ngrok não conecta
```bash
# Verifique se o servidor local está rodando
curl http://localhost:3000/health
```

### URL do ngrok expira
- ngrok free expira a cada 2 horas
- Execute novamente: `npx ngrok http 3000`
- Atualize a URL no webhook do GAS4US

### Webhook não dispara
1. Verifique se marcou as checkboxes (CREATE, UPDATE, DELETE)
2. Verifique se marcou "Ativo"
3. Verifique se o endpoint está respondendo (teste via curl)

---

## 🚀 Próximo: Documentar a Integração

Depois de testar, documente em `INTEGRATION_SPEC.md`:
```markdown
# Especificação de Integração GAS4US → LOGOS

## Headers do Webhook
- Autenticação: [tipo]
- Assinatura: [método]

## Payload
[estrutura exata]

## Tabelas Suportadas
- tx_pessoa
- tx_venda
- ...
```

---

**Pronto para começar?** Execute:
```bash
npm install && npm start
```
