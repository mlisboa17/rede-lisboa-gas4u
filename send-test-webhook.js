const http = require('http');

const data = JSON.stringify({
  evento: "CREATE",
  tabela: "tx_pessoa",
  timestamp: new Date().toISOString(),
  dados: {
    id: 123,
    nome: "João Silva",
    cpf: "12345678900",
    email: "joao@email.com",
    telefone: "81987654321",
    placa: "ABC1234"
  }
});

const options = {
  hostname: 'localhost',
  port: 3000,
  path: '/api/gas4us/webhook',
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Content-Length': data.length
  }
};

const req = http.request(options, (res) => {
  console.log(`\n✅ Webhook enviado!`);
  console.log(`Status: ${res.statusCode}`);

  let body = '';
  res.on('data', (chunk) => {
    body += chunk;
  });

  res.on('end', () => {
    console.log(`Resposta: ${body}\n`);
  });
});

req.on('error', (error) => {
  console.error(`❌ Erro: ${error.message}`);
});

req.write(data);
req.end();

console.log('📤 Enviando webhook de teste...');
