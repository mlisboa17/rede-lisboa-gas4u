const https = require('https');
const crypto = require('crypto');

// ⚙️ CONFIGURAÇÃO - PREENCHA COM SEUS DADOS DO GAS4US
const CONFIG = {
  HOST: 'app.gas4us.com',
  PATH: '/lisboa-mais',
  CNPJ: '04284939000186', // Rede Casa Caiada
  IDENTIFICADOR: 'PREENCHA_AQUI', // ← Procure em GAS4US
  APP_ID: 'PREENCHA_AQUI', // ← Procure em GAS4US
};

// Gerar token MD5
function gerarToken() {
  const data = CONFIG.IDENTIFICADOR + new Date().toISOString().split('T')[0] + CONFIG.CNPJ;
  return crypto.createHash('md5').update(data).digest('hex');
}

// Fazer requisição HTTPS
function fazerRequisicao(path, metodo = 'GET') {
  return new Promise((resolve, reject) => {
    const token = gerarToken();
    const opcoes = {
      hostname: CONFIG.HOST,
      port: 443,
      path: path,
      method: metodo,
      headers: {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json',
        'User-Agent': 'LOGOS-Integration/1.0',
      },
    };

    console.log(`\n📡 Requisição ${metodo}: ${path}`);
    console.log(`🔐 Token: ${token}`);

    const req = https.request(opcoes, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        try {
          const json = JSON.parse(data);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: json,
          });
        } catch {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: data,
          });
        }
      });
    });

    req.on('error', reject);
    req.end();
  });
}

// Testar APIs
async function testarAPIs() {
  console.log('\n' + '='.repeat(80));
  console.log('🧪 TESTANDO APIs DO GAS4US');
  console.log('='.repeat(80));

  const apis = [
    { nome: 'Clientes', path: `${CONFIG.PATH}/v1/terceiro/pessoa` },
    { nome: 'Vendas', path: `${CONFIG.PATH}/v1/terceiro/venda` },
    { nome: 'Movimentações', path: `${CONFIG.PATH}/v1/terceiro/movimento` },
    { nome: 'Fidelidade Extrato', path: `${CONFIG.PATH}/v1/terceiro/fidelidadeExtrato` },
    { nome: 'Fidelidade Cupom', path: `${CONFIG.PATH}/v1/terceiro/fidelidadeCupom` },
    { nome: 'Crédito', path: `${CONFIG.PATH}/v1/terceiro/credito` },
    { nome: 'Preço Bomba', path: `${CONFIG.PATH}/v1/terceiro/precoBomba` },
    { nome: 'Relatório Saldo', path: `${CONFIG.PATH}/v1/terceiro/financeiroRelatorioSaldo` },
  ];

  for (const api of apis) {
    try {
      console.log(`\n${'─'.repeat(80)}`);
      console.log(`📊 ${api.nome}`);
      console.log(`${'─'.repeat(80)}`);

      const resultado = await fazerRequisicao(api.path);

      console.log(`✅ Status: ${resultado.status}`);
      console.log(`📦 Resposta:`);
      console.log(JSON.stringify(resultado.body, null, 2).substring(0, 500)); // Primeiros 500 caracteres

      if (resultado.status === 200 && Array.isArray(resultado.body)) {
        console.log(`\n✅ Total de registros: ${resultado.body.length}`);
        if (resultado.body.length > 0) {
          console.log(`\n📋 Exemplo do primeiro registro:`);
          console.log(JSON.stringify(resultado.body[0], null, 2));
        }
      }
    } catch (erro) {
      console.error(`❌ Erro ao chamar ${api.nome}:`, erro.message);
    }

    // Aguardar 1 segundo entre requisições para não sobrecarregar
    await new Promise((r) => setTimeout(r, 1000));
  }

  console.log('\n' + '='.repeat(80));
  console.log('✅ TESTES CONCLUÍDOS');
  console.log('='.repeat(80) + '\n');
}

// Executar
testarAPIs().catch(console.error);
