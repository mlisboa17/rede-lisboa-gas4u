export interface CanonicalSaleDTO {
  transaction_id: string; // Idempotency key (raw or fallback deterministic hash)
  tenant_id: string;
  vendedor_id: string;
  data_venda: string; // ISO 8601 string
  valor: number; // Sanitized numeric amount
  cliente_telefone: string; // Sanitized phone in E.164 pattern (+55XXXXXXXXXXX)
  cliente_nome: string | null;
  vendedor_nome: string | null;
}

export class IngestionValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IngestionValidationError';
    Object.setPrototypeOf(this, IngestionValidationError.prototype);
  }
}
