const fs = require('fs');
const path = require('path');

const logsDir = path.join(__dirname, 'webhook_logs');

function analyzeWebhooks() {
  if (!fs.existsSync(logsDir)) {
    console.log('❌ Nenhum webhook recebido ainda. Execute o servidor e dispare um evento.');
    return;
  }

  const files = fs.readdirSync(logsDir).sort().reverse();

  if (files.length === 0) {
    console.log('❌ Nenhum log encontrado em webhook_logs/');
    return;
  }

  console.log('\n' + '='.repeat(80));
  console.log('📊 ANÁLISE DE WEBHOOKS RECEBIDOS');
  console.log('='.repeat(80));
  console.log(`Total de webhooks: ${files.length}\n`);

  // Analisar o mais recente
  const latestFile = files[0];
  const latestPath = path.join(logsDir, latestFile);
  const latest = JSON.parse(fs.readFileSync(latestPath, 'utf8'));

  console.log('🔔 WEBHOOK MAIS RECENTE:');
  console.log(`📅 ${latest.timestamp}`);
  console.log(`📄 Arquivo: ${latestFile}`);

  console.log('\n📋 HEADERS DETECTADOS:');
  Object.entries(latest.headers).forEach(([key, value]) => {
    if (key.startsWith('x-') || key === 'authorization' || key === 'signature') {
      console.log(`  ✓ ${key}: ${value}`);
    }
  });

  console.log('\n📦 ESTRUTURA DO PAYLOAD:');
  const bodyKeys = Object.keys(latest.body);
  bodyKeys.forEach((key) => {
    const value = latest.body[key];
    const type = typeof value;
    console.log(`  • ${key}: ${type}`);
    if (type === 'object') {
      Object.keys(value).forEach((k) => {
        console.log(`      └─ ${k}: ${typeof value[k]}`);
      });
    }
  });

  console.log('\n🔐 SEGURANÇA:');
  if (latest.headers['x-signature'] || latest.headers['x-hmac']) {
    console.log('  ✓ Webhook possui assinatura (HMAC/X-Signature)');
  } else {
    console.log('  ⚠️  Webhook SEM assinatura detectada');
  }

  if (latest.headers['authorization']) {
    console.log('  ✓ Autorização presente');
  } else {
    console.log('  ⚠️  Sem header Authorization');
  }

  console.log('\n📊 RESUMO DETALHADO:');
  console.log(JSON.stringify(latest, null, 2));

  console.log('\n' + '='.repeat(80));
  console.log('💾 Salve essas informações em INTEGRATION_SPEC.md');
  console.log('='.repeat(80) + '\n');
}

// Executar
analyzeWebhooks();
