const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = 3000;

app.use(express.json());

// Log de todos os webhooks recebidos
const logsDir = path.join(__dirname, 'webhook_logs');
if (!fs.existsSync(logsDir)) {
  fs.mkdirSync(logsDir, { recursive: true });
}

// Endpoint para receber webhooks do GAS4US
app.post('/api/gas4us/webhook', (req, res) => {
  const timestamp = new Date().toISOString();
  const logEntry = {
    timestamp,
    method: req.method,
    path: req.path,
    headers: req.headers,
    body: req.body,
    query: req.query,
  };

  console.log('\n' + '='.repeat(60));
  console.log('🔔 WEBHOOK RECEBIDO');
  console.log('='.repeat(60));
  console.log(`⏰ ${timestamp}`);
  console.log('\n📋 HEADERS:');
  console.log(JSON.stringify(req.headers, null, 2));
  console.log('\n📦 PAYLOAD:');
  console.log(JSON.stringify(req.body, null, 2));
  console.log('='.repeat(60) + '\n');

  // Salvar em arquivo para referência
  const filename = `webhook_${Date.now()}.json`;
  fs.writeFileSync(path.join(logsDir, filename), JSON.stringify(logEntry, null, 2));
  console.log(`✅ Log salvo em: webhook_logs/${filename}`);

  // Responder com sucesso
  res.status(200).json({
    ok: true,
    message: 'Webhook recebido com sucesso',
    receivedAt: timestamp,
  });
});

// Endpoint para listar logs
app.get('/api/logs', (req, res) => {
  try {
    const files = fs.readdirSync(logsDir);
    const logs = files
      .sort()
      .reverse()
      .slice(0, 10)
      .map((file) => ({
        file,
        url: `/api/logs/${file}`,
      }));

    res.json({
      total: files.length,
      recent: logs,
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Endpoint para ver um log específico
app.get('/api/logs/:file', (req, res) => {
  try {
    const filepath = path.join(logsDir, req.params.file);
    if (!fs.existsSync(filepath)) {
      return res.status(404).json({ error: 'Log not found' });
    }
    const data = JSON.parse(fs.readFileSync(filepath, 'utf8'));
    res.json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Health check
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    message: 'Webhook receiver is running',
    timestamp: new Date().toISOString(),
  });
});

app.listen(PORT, () => {
  console.log(`\n${'='.repeat(60)}`);
  console.log(`🚀 Webhook Receiver rodando em: http://localhost:${PORT}`);
  console.log(`${'='.repeat(60)}`);
  console.log('\n📝 Para testar localmente:');
  console.log(`   curl http://localhost:${PORT}/health`);
  console.log('\n🌐 Para expor com ngrok:');
  console.log(`   npx ngrok http ${PORT}`);
  console.log('\n📊 Para ver logs:');
  console.log(`   http://localhost:${PORT}/api/logs`);
  console.log(`${'='.repeat(60)}\n`);
});
