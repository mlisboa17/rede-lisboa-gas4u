# Arquivos Legados (JS / TypeScript)

Estes arquivos foram movidos da raiz para `legacy/` para manter o projeto limpo em torno do stack oficial **Python** (`gasforyou_client.py`, `gasforyou_router.py` e `intelligence/`):

- `src/modules/gas4u/infrastructure/gas4u-http.client.ts`: cliente HTTP de uma fase anterior baseado em login JWT — **obsoleto** (a API oficial validada da GAS4YOU usa `CNPJ + SENHA MD5 do dia + A=46` em `gasforyou_client.py`).
- `src/modules/gas4u/adapters/gas4u-parser.ts` e `services/ingestion.service.ts`: preservados aqui apenas como referência caso o projeto **Logos** (Node/TypeScript) precise de um normalizador de vendas/telefone no futuro.
- `webhook-receiver.js` e demais scripts `.js`: ferramentas pontuais de teste de webhook da fase inicial.
