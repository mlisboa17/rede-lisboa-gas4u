export interface Gas4uHttpClientConfig {
  baseUrl: string;
  tenantSlug?: string;
  bearerToken?: string;
  apiKey?: string;
  appToken?: string;
  username?: string;
  password?: string;
  loginPath?: string;
  salesPath?: string;
}

export class Gas4uHttpClient {
  private baseUrl: string;
  private tenantSlug: string;
  private bearerToken?: string;
  private apiKey?: string;
  private appToken?: string;
  private username?: string;
  private password?: string;
  private loginPath: string;
  private salesPath: string;
  private token: string | null = null;

  constructor(config: Gas4uHttpClientConfig) {
    if (!config.baseUrl || config.baseUrl.trim() === '') {
      throw new Error('GAS4U_BASE_URL é obrigatória para instanciar o Gas4uHttpClient');
    }

    const trimmedUrl = config.baseUrl.trim();
    // Validação estrita de Host
    try {
      const parsedUrl = new URL(trimmedUrl);
      if (parsedUrl.hostname !== 'app.gas4us.com') {
        throw new Error(`URL Base inválida. O host deve ser estritamente 'app.gas4us.com' (recebido: '${parsedUrl.hostname}')`);
      }
    } catch (err) {
      throw new Error(`Erro ao validar GAS4U_BASE_URL: ${(err as Error).message}`);
    }

    this.baseUrl = trimmedUrl;
    this.tenantSlug = (config.tenantSlug || 'lisboa-mais').trim();
    this.bearerToken = config.bearerToken;
    this.apiKey = config.apiKey;
    this.appToken = config.appToken;
    this.username = config.username;
    this.password = config.password;
    this.loginPath = (config.loginPath || '/auth/login').trim();
    this.salesPath = (config.salesPath || '/sales').trim();
  }

  /**
   * Constrói e normaliza a URL completa combinando a URL base com o path de destino.
   * Suporta rotas parametrizadas substituindo {slug} ou {tenant_slug} pela slug ativa.
   * Evita barras duplicadas ou ausentes.
   */
  private buildUrl(path: string): string {
    const cleanBase = this.baseUrl.replace(/\/+$/, '');
    
    // Resolve parâmetros dinâmicos na URL (padrão TX Fuel)
    const resolvedPath = path
      .replace('{slug}', this.tenantSlug)
      .replace('{tenant_slug}', this.tenantSlug);

    const cleanPath = resolvedPath.replace(/^\/+/, '');
    return `${cleanBase}/${cleanPath}`;
  }

  /**
   * Retorna os headers padrões simulando um navegador moderno e adicionando autenticação.
   */
  private getHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Referer': `https://app.gas4us.com/${this.tenantSlug}/`,
      'Accept': 'application/json, text/plain, */*'
    };

    const activeToken = this.bearerToken || this.token;
    if (activeToken) {
      headers['Authorization'] = `Bearer ${activeToken}`;
    } else if (this.apiKey) {
      headers['X-API-Key'] = this.apiKey;
    }

    // Injeta headers adicionais de autenticação específicos do ecossistema TX Fuel
    if (this.appToken) {
      headers['App-Token'] = this.appToken;
      headers['X-App-Token'] = this.appToken;
    }

    return headers;
  }

  /**
   * Realiza login/autenticação no Gas4u obtendo o token JWT.
   * Se o Bearer Token estiver configurado diretamente, o login é ignorado.
   */
  public async login(): Promise<string> {
    if (this.bearerToken) {
      return this.bearerToken;
    }

    const url = this.buildUrl(this.loginPath);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000); // Timeout rígido de 10s

    try {
      const headers = this.getHeaders();
      headers['Content-Type'] = 'application/json';

      const response = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          username: this.username,
          password: this.password,
        }),
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        await this.handleHttpError(response, 'Login');
      }

      const data = (await response.json()) as { token?: string };
      if (!data || !data.token) {
        throw new Error('Token de autenticação não foi retornado na resposta do Gas4u');
      }

      this.token = data.token;
      return this.token;
    } catch (error) {
      clearTimeout(timeoutId);
      if (error instanceof Error) {
        if (error.name === 'AbortError') {
          throw new Error('Timeout de 10 segundos atingido durante o login no Gas4u');
        }
        throw error;
      }
      throw new Error('Erro desconhecido durante o login no Gas4u');
    }
  }

  /**
   * Busca os relatórios/dados brutos de vendas do Gas4u para um determinado período.
   */
  public async fetchRawSales(startDate: string, endDate: string): Promise<unknown> {
    // Tenta realizar login automático se as credenciais estiverem disponíveis e não houver token ativo
    if (!this.bearerToken && !this.token && this.username && this.password) {
      await this.login();
    }

    const queryParams = new URLSearchParams({
      start_date: startDate,
      end_date: endDate,
    }).toString();

    const url = `${this.buildUrl(this.salesPath)}?${queryParams}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000); // Timeout rígido de 10s

    try {
      const headers = this.getHeaders();

      const response = await fetch(url, {
        method: 'GET',
        headers,
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        await this.handleHttpError(response, 'Busca de Vendas');
      }

      const contentType = response.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        return await response.json();
      } else {
        return await response.text();
      }
    } catch (error) {
      clearTimeout(timeoutId);
      if (error instanceof Error) {
        if (error.name === 'AbortError') {
          throw new Error('Timeout de 10 segundos atingido durante a busca de vendas no Gas4u');
        }
        throw error;
      }
      throw new Error('Erro desconhecido ao buscar vendas no Gas4u');
    }
  }

  /**
   * Formata e limpa exceções de rede HTTP sem expor senhas/segredos.
   */
  private async handleHttpError(response: Response, action: string): Promise<never> {
    const status = response.status;
    let bodySnippet = '';
    try {
      bodySnippet = (await response.text()).slice(0, 200);
    } catch {
      // Ignorar erros na leitura do corpo da resposta
    }

    let message = `[Gas4u HttpClient] Falha no HTTP durante '${action}'. `;
    if (status === 401) {
      message += `Erro 401 (Não Autorizado): Verifique se as credenciais username/password, o GAS4U_BEARER_TOKEN, a GAS4U_API_KEY ou o GAS4U_APP_TOKEN estão corretas.`;
    } else if (status === 403) {
      message += `Erro 403 (Proibido): O acesso ao recurso foi negado pelo servidor.`;
    } else if (status === 429) {
      message += `Erro 429 (Limite de Requisições Excedido): Muitas requisições enviadas ao servidor. Rate limit ativo.`;
    } else {
      message += `Erro HTTP ${status}: ${response.statusText || 'Erro Inesperado'}. Resposta: ${bodySnippet}`;
    }

    throw new Error(message);
  }
}
