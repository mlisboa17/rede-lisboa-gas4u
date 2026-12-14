# 📋 Especificação de Integração GAS4US → LOGOS

**Data**: 2026-09-03  
**Versão**: 1.0  
**Status**: ⏳ Em Progresso (Colete dados dos testes de webhook)

---

## 🔐 Autenticação

### Credenciais Necessárias
- [ ] CNPJ: ___________________
- [ ] ID do Aplicativo: ___________________
- [ ] Identificador: ___________________
- [ ] Senha/Token: ___________________

### Método de Autenticação
```
[ ] MD5(identificador + yyyy-mm-dd + cnpj)
[ ] Bearer Token
[ ] API Key
[ ] Outro: ___________________
```

### Headers Requeridos
```
Authorization: ___________________
X-Request-ID: ___________________
Content-Type: application/json
```

---

## 🪝 Webhooks

### Estrutura de Assinatura
```javascript
// Copie exatamente como recebido no webhook
{
  "header": "valor",
  "x-signature": "valor ou algoritmo"
}
```

### Método de Validação
- [ ] HMAC-SHA256
- [ ] HMAC-SHA1
- [ ] X-Signature header
- [ ] Outro: ___________________

**Exemplo**: 
```
Algoritmo: ___________________
Chave secreta: ___________________
```

### Tabelas que Disparam Webhooks
- [ ] tx_pessoa (Clientes)
  - [ ] CREATE
  - [ ] UPDATE
  - [ ] DELETE
- [ ] tx_venda (Vendas)
  - [ ] CREATE
  - [ ] UPDATE
  - [ ] DELETE
- [ ] tx_movimento (Movimentações)
  - [ ] CREATE
  - [ ] UPDATE
  - [ ] DELETE
- [ ] tx_fidelidade (Fidelidade/Cashback)
  - [ ] CREATE
  - [ ] UPDATE
  - [ ] DELETE
- [ ] tx_credito (Crédito)
  - [ ] CREATE
  - [ ] UPDATE
  - [ ] DELETE
- [ ] Outras: ___________________

### Exemplo de Payload Recebido

#### CREATE
```json
{
  "evento": "CREATE",
  "tabela": "tx_pessoa",
  "timestamp": "2024-09-03T10:00:00Z",
  "dados": {
    "id": "numero",
    "nome": "texto",
    "cpf": "texto",
    "email": "texto",
    "telefone": "texto"
  }
}
```

#### UPDATE
```json
{
  "evento": "UPDATE",
  "tabela": "tx_pessoa",
  "timestamp": "2024-09-03T10:00:00Z",
  "id": "numero",
  "dados": {
    "campo": "novo_valor"
  }
}
```

#### DELETE
```json
{
  "evento": "DELETE",
  "tabela": "tx_pessoa",
  "timestamp": "2024-09-03T10:00:00Z",
  "id": "numero"
}
```

### Retentativas
- [ ] Sim - Quantidade: _____ vezes
- [ ] Não
- [ ] Condições: ___________________

### Timeout
Tempo máximo para resposta: _____ segundos

---

## 📊 Rate Limits

### Limite por Endpoint

| Endpoint | Limite | Período |
|----------|--------|---------|
| GET /v1/terceiro/venda | _____ | _____ |
| POST /v1/terceiro/venda | _____ | _____ |
| GET /v1/terceiro/movimento | _____ | _____ |
| GET /v1/terceiro/fidelidadeExtrato | _____ | _____ |
| GET /v1/terceiro/fidelidadeCupom | _____ | _____ |
| GET /v1/terceiro/credito | _____ | _____ |
| Webhooks | _____ | _____ |

### Headers de Rate Limit
```
X-RateLimit-Limit: [valor]
X-RateLimit-Remaining: [valor]
X-RateLimit-Reset: [valor]
```

---

## 📡 APIs Disponíveis

### 1. Vendas
```
GET /v1/terceiro/venda
POST /v1/terceiro/venda
```
**Campos**: ___________________

### 2. Movimentações
```
GET /v1/terceiro/movimento
```
**Campos**: ___________________

### 3. Fidelidade
```
GET /v1/terceiro/fidelidadeExtrato
GET /v1/terceiro/fidelidadeCupom
```
**Campos**: ___________________

### 4. Financeiro
```
GET /v1/terceiro/credito
GET /v1/terceiro/financeiroRelatorioSaldo
GET /v1/terceiro/transferencia
```
**Campos**: ___________________

### 5. Preços
```
GET /v1/terceiro/precoBomba
PUT /v1/terceiro/precoBomba
GET /v1/terceiro/precoAplicativo
```
**Campos**: ___________________

### 6. Clientes (tx_pessoa)
```
GET /v1/terceiro/pessoa
POST /v1/terceiro/pessoa
PUT /v1/terceiro/pessoa/{id}
DELETE /v1/terceiro/pessoa/{id}
```
**Campos**: ___________________

---

## 🌐 Ambiente

### URLs
- **Sandbox**: ___________________
- **Produção**: ___________________

### Versão API
```
Versão: /v1
Deprecation: ___________________
```

### IPs Origem dos Webhooks
```
[ ] 1.2.3.4
[ ] 5.6.7.8
[ ] Intervalo CIDR: ___________________
[ ] Dinâmico/Variável
```

---

## ⚠️ Tratamento de Erros

### Códigos HTTP
```
200 OK
201 Created
400 Bad Request
401 Unauthorized
403 Forbidden
404 Not Found
429 Too Many Requests
500 Internal Server Error
503 Service Unavailable
```

### Formato de Erro
```json
{
  "erro": "mensagem",
  "codigo": "numero",
  "detalhes": {}
}
```

---

## 🔄 Fluxo de Sincronização Proposto

```
GAS4US
   ├─ Webhook (tempo real)
   │  └─ tx_pessoa, tx_venda, tx_movimento
   │
   ├─ API Polling (a cada X minutos)
   │  └─ GET /v1/terceiro/fidelidadeExtrato
   │  └─ GET /v1/terceiro/credito
   │
   └─ Batch (a cada X horas)
      └─ Sincronização completa

LOGOS
   ├─ CRM (clientes, histórico)
   ├─ Auditoria (divergências, fraudes)
   ├─ BI (dashboards, analytics)
   └─ Automações (WhatsApp, campanhas)
```

---

## ✅ Checklist de Testes

- [ ] Webhook CREATE funcionando
- [ ] Webhook UPDATE funcionando
- [ ] Webhook DELETE funcionando
- [ ] Assinatura validada
- [ ] Headers corretos identificados
- [ ] Rate limit testado
- [ ] Retentativas testadas
- [ ] Tratamento de erro documentado
- [ ] Environments (sandbox/prod) confirmados
- [ ] IPs de origem documentados

---

## 📝 Notas

```
[Escreva aqui observações importantes]




```

---

**Próximo Passo**: Após completar este formulário, enviar para o time de desenvolvimento do LOGOS para iniciar a implementação.
