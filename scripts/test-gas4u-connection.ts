import * as dotenv from 'dotenv';
import { Gas4uHttpClient } from '../src/modules/gas4u/infrastructure/gas4u-http.client';

// Carrega as variáveis do arquivo .env
dotenv.config();

async function run() {
  console.log('=== Iniciando Teste de Conexão com o Gas4u (Ecossistema TX Fuel) ===');

  const baseUrl = process.env.GAS4U_BASE_URL;
  const tenantSlug = process.env.GAS4U_TENANT_SLUG || 'lisboa-mais';
  const bearerToken = process.env.GAS4U_BEARER_TOKEN;
  const apiKey = process.env.GAS4U_API_KEY;
  const appToken = process.env.GAS4U_APP_TOKEN;
  const username = process.env.GAS4U_USERNAME;
  const password = process.env.GAS4U_PASSWORD;
  const loginPath = process.env.GAS4U_LOGIN_PATH;
  const salesPath = process.env.GAS4U_SALES_PATH;

  console.log('Configurações carregadas do .env:');
  console.log(`- GAS4U_BASE_URL:     ${baseUrl || 'NÃO DEFINIDA'}`);
  console.log(`- GAS4U_TENANT_SLUG:   ${tenantSlug}`);
  console.log(`- GAS4U_BEARER_TOKEN:  ${bearerToken ? `${bearerToken.substring(0, 15)}...[protegido]` : 'NÃO DEFINIDO'}`);
  console.log(`- GAS4U_API_KEY:       ${apiKey ? '***' : 'NÃO DEFINIDA'}`);
  console.log(`- GAS4U_APP_TOKEN:     ${appToken ? `${appToken.substring(0, 10)}...[protegido]` : 'NÃO DEFINIDO'}`);
  console.log(`- GAS4U_USERNAME:      ${username ? '***' : 'NÃO DEFINIDO'}`);
  console.log(`- GAS4U_PASSWORD:      ${password ? '***' : 'NÃO DEFINIDO'}`);
  console.log(`- GAS4U_LOGIN_PATH:    ${loginPath || '(Usando valor padrão /auth/login)'}`);
  console.log(`- GAS4U_SALES_PATH:    ${salesPath || '(Usando valor padrão /sales)'}`);

  if (!baseUrl) {
    console.error('\n[Erro] A variável GAS4U_BASE_URL não está configurada no seu arquivo .env.');
    process.exit(1);
  }

  // Instancia o cliente HTTP
  let client: Gas4uHttpClient;
  try {
    client = new Gas4uHttpClient({
      baseUrl,
      tenantSlug,
      bearerToken,
      apiKey,
      appToken,
      username,
      password,
      loginPath,
      salesPath,
    });
  } catch (error) {
    console.error('\n❌ Falha ao inicializar o Gas4uHttpClient:', (error as Error).message);
    process.exit(1);
  }

  // 1. Teste de Autenticação (Login ou Token Direto)
  console.log('\n[1/2] Testando Autenticação...');
  if (bearerToken && bearerToken.trim() !== '') {
    console.log('✔ Ignorando chamada de Login: GAS4U_BEARER_TOKEN fornecido diretamente.');
  } else {
    try {
      // Resolve path
      const resolvedLoginPath = (loginPath || '/auth/login')
        .replace('{slug}', tenantSlug)
        .replace('{tenant_slug}', tenantSlug);
      const authUrl = baseUrl.replace(/\/+$/, '') + '/' + resolvedLoginPath.replace(/^\/+/, '');
      
      console.log(`Efetuando chamada de login em: ${authUrl}...`);
      const token = await client.login();
      console.log('✔ Autenticação realizada com sucesso!');
      console.log(`✔ Token JWT obtido: ${token.substring(0, 15)}...`);
    } catch (error) {
      console.error('❌ Falha na autenticação JWT com o Gas4u.');
      if (error instanceof Error) {
        console.error(`Detalhe do Erro: ${error.message}`);
        if (error.message.includes('fetch failed') || error.message.includes('ENOTFOUND') || error.message.includes('ECONNREFUSED')) {
          console.log('\nDica: O erro parece ser de rede. Verifique se o endereço do GAS4U_BASE_URL está correto, acessível ou se há problemas de conexão.');
        }
      }
    }
  }

  // 2. Teste de Busca de Vendas (Relatório Bruto)
  console.log('\n[2/2] Testando Busca de Vendas Brutas (Período: 2026-07-01 a 2026-07-21)...');
  try {
    const startDate = '2026-07-01T00:00:00Z';
    const endDate = '2026-07-21T23:59:59Z';
    
    // Resolve path
    const resolvedSalesPath = (salesPath || '/sales')
      .replace('{slug}', tenantSlug)
      .replace('{tenant_slug}', tenantSlug);
    const targetSalesUrl = baseUrl.replace(/\/+$/, '') + '/' + resolvedSalesPath.replace(/^\/+/, '');
    
    console.log(`Buscando dados em: ${targetSalesUrl}...`);
    const rawSales = await client.fetchRawSales(startDate, endDate);
    
    console.log('✔ Resposta recebida do servidor Gas4u!');
    console.log('Estrutura dos dados retornados:');
    if (typeof rawSales === 'object' && rawSales !== null) {
      console.log(JSON.stringify(rawSales, null, 2).substring(0, 1000) + '\n... [Conteúdo do JSON truncado no log]');
    } else {
      console.log(String(rawSales).substring(0, 1000) + '\n... [Conteúdo do texto truncado no log]');
    }
  } catch (error) {
    console.error('❌ Falha ao buscar vendas do Gas4u.');
    if (error instanceof Error) {
      console.error(`Detalhe do Erro: ${error.message}`);
      if (error.message.includes('fetch failed') || error.message.includes('ENOTFOUND') || error.message.includes('ECONNREFUSED')) {
        console.log('\nDica: O erro parece ser de rede. Verifique se o endereço do GAS4U_BASE_URL está correto, acessível ou se há problemas de conexão.');
      }
    } else {
      console.error('Detalhe do Erro: Erro desconhecido');
    }
  }

  console.log('\n=== Teste de Conexão Finalizado ===');
}

run().catch((err) => {
  console.error('Erro fatal não tratado na execução do script:', err);
  process.exit(1);
});
