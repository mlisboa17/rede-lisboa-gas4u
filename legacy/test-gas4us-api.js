const https = require('https');
const crypto = require('crypto');

// Configuração
const config = {
  host: 'app.gas4us.com',
  cnpj: '04284939000186', // Rede Casa Caiada
};

console.log('\n' + '='.repeat(80));
console.log('🧪 TESTANDO CONECTIVIDADE COM GAS4US API');
console.log('='.repeat(80));
console.log(`Host: ${config.host}`);
console.log(`CNPJ: ${config.cnpj}`);
console.log('='.repeat(80) + '\n');

// Teste 1: Sem autenticação
function testarSemAutenticacao() {
  return new Promise((resolve) => {
    console.log('📝 Teste 1: Requisição SEM autenticação...\n');

    const options = {
      hostname: config.host,
      port: 443,
      path: '/lisboa-mais/v1/terceiro/pessoa',
      method: 'GET',
      headers: {
        'Content-Type': 'application/json',
      },
    };

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        console.log(`Status: ${res.statusCode}`);
        console.log(`Headers: ${JSON.stringify(res.headers, null, 2)}`);
        console.log(`Resposta (primeiros 500 chars): ${data.substring(0, 500)}\n`);
        resolve({ status: res.statusCode, data });
      });
    });

    req.on('error', (error) => {
      console.error(`❌ Erro: ${error.message}\n`);
      resolve({ error: error.message });
    });

    req.end();
  });
}

// Teste 2: Com diferentes formatos de token
function testarComTokens() {
  return new Promise((resolve) => {
    console.log('\n📝 Teste 2: Testando diferentes formatos de token...\n');

    const tokens = [
      {
        nome: 'MD5(CNPJ + data + CNPJ)',
        valor: crypto.createHash('md5').update(config.cnpj + new Date().toISOString().split('T')[0] + config.cnpj).digest('hex'),
      },
      {
        nome: 'MD5(CNPJ)',
        valor: crypto.createHash('md5').update(config.cnpj).digest('hex'),
      },
      {
        nome: 'CNPJ plain',
        valor: config.cnpj,
      },
    ];

    tokens.forEach((token) => {
      console.log(`Tentando com: ${token.nome}`);
      console.log(`Token: ${token.valor}`);

      const options = {
        hostname: config.host,
        port: 443,
        path: '/lisboa-mais/v1/terceiro/pessoa?limit=1',
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${token.valor}`,
          'Content-Type': 'application/json',
        },
      };

      const req = https.request(options, (res) => {
        console.log(`  ✓ Status: ${res.statusCode}`);
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => {
          if (res.statusCode === 200) {
            console.log(`  ✅ SUCESSO! Resposta: ${data.substring(0, 200)}`);
          } else {
            console.log(`  Response: ${data.substring(0, 100)}`);
          }
          console.log('');
        });
      });

      req.on('error', (error) => {
        console.error(`  ❌ Erro: ${error.message}`);
      });

      req.end();
    });

    resolve();
  });
}

// Teste 3: Verificar informações do host
function verificarHost() {
  return new Promise((resolve) => {
    console.log('\n📝 Teste 3: Verificando conectividade básica...\n');

    const options = {
      hostname: config.host,
      port: 443,
      path: '/',
      method: 'HEAD',
    };

    const req = https.request(options, (res) => {
      console.log(`✅ Servidor respondeu com status: ${res.statusCode}`);
      console.log(`Headers: ${JSON.stringify(res.headers, null, 2)}`);
      resolve();
    });

    req.on('error', (error) => {
      console.error(`❌ Erro de conexão: ${error.message}`);
      resolve();
    });

    req.end();
  });
}

// Executar testes
(async () => {
  await verificarHost();
  await testarSemAutenticacao();
  await testarComTokens();

  console.log('\n' + '='.repeat(80));
  console.log('✅ TESTES CONCLUÍDOS');
  console.log('='.repeat(80));
  console.log('\n📋 PRÓXIMOS PASSOS:');
  console.log('1. Procure no GAS4US as credenciais corretas');
  console.log('2. Procure em: App → Configurações, Documentação ou Suporte');
  console.log('3. Procure por campos: "API Key", "Token", "Identificador", "ID Aplicativo"');
  console.log('\n');
})();
