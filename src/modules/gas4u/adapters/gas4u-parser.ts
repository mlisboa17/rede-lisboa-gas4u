import { z } from 'zod';
import { createHash } from 'crypto';
import { CanonicalSaleDTO, IngestionValidationError } from '../types/gas4u.types';

// Zod validation schema for raw sales records (with preprocessing for float values and dates)
const RawSaleSchema = z.object({
  transaction_id: z.string().nullable().optional().or(z.literal('')),
  vendedor_id: z.string({ required_error: 'Vendedor ID é obrigatório' })
    .min(1, 'Vendedor ID não pode ser vazio'),
  data_venda: z.string({ required_error: 'Data de venda é obrigatória' })
    .refine(val => !isNaN(Date.parse(val)), { message: 'Data de venda inválida ou corrompida' }),
  valor: z.preprocess((val) => {
    if (typeof val === 'number') return val;
    if (typeof val === 'string') {
      const cleaned = val.replace(',', '.').trim();
      return parseFloat(cleaned);
    }
    return val;
  }, z.number({ required_error: 'Valor é obrigatório' })
      .finite('Valor deve ser um número válido')
      .positive('Valor deve ser positivo')),
  cliente_telefone: z.string({ required_error: 'Telefone do cliente é obrigatório' })
    .min(1, 'Telefone do cliente não pode ser vazio'),
  cliente_nome: z.string().nullable().optional(),
  vendedor_nome: z.string().nullable().optional()
});

/**
 * Normalizes input keys to camelCase/standard properties.
 * Maps Portuguese, English, and case-insensitive headers to standard format.
 */
function normalizeKeys(rawRecord: Record<string, unknown>): Record<string, unknown> {
  const normalized: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rawRecord)) {
    const normKey = key.toLowerCase().trim();
    if (normKey === 'id' || normKey === 'transaction_id' || normKey === 'id_transacao') {
      normalized['transaction_id'] = value;
    } else if (normKey === 'vendedor_id' || normKey === 'id_vendedor' || normKey === 'vendor_id') {
      normalized['vendedor_id'] = value;
    } else if (normKey === 'data_venda' || normKey === 'data' || normKey === 'sale_date') {
      normalized['data_venda'] = value;
    } else if (normKey === 'valor' || normKey === 'amount' || normKey === 'preco') {
      normalized['valor'] = value;
    } else if (normKey === 'cliente_telefone' || normKey === 'telefone' || normKey === 'phone' || normKey === 'telefone_cliente') {
      normalized['cliente_telefone'] = value;
    } else if (normKey === 'cliente_nome' || normKey === 'nome_cliente' || normKey === 'client_name' || normKey === 'nome') {
      normalized['cliente_nome'] = value;
    } else if (normKey === 'vendedor_nome' || normKey === 'nome_vendedor' || normKey === 'seller_name') {
      normalized['vendedor_nome'] = value;
    } else {
      // Preserve other fields
      normalized[key] = value;
    }
  }
  return normalized;
}

/**
 * Parses simple CSV content using a functional parser.
 * Supports comma and semicolon separation.
 */
function parseCsv(csvText: string): Record<string, string>[] {
  const lines = csvText.split(/\r?\n/).map(line => line.trim()).filter(line => line.length > 0);
  if (lines.length < 2) return [];

  const separator = lines[0].includes(';') ? ';' : ',';
  const headers = lines[0].split(separator).map(h => h.trim().replace(/^["']|["']$/g, ''));
  const records: Record<string, string>[] = [];

  for (let i = 1; i < lines.length; i++) {
    const values = lines[i].split(separator).map(v => v.trim().replace(/^["']|["']$/g, ''));
    const record: Record<string, string> = {};
    headers.forEach((header, idx) => {
      record[header] = values[idx] !== undefined ? values[idx] : '';
    });
    records.push(record);
  }
  return records;
}

/**
 * Format and convert customer phone numbers to E.164 format (+55XXXXXXXXXXX).
 */
export function sanitizePhone(phone: string, defaultDdd: string = '11'): string {
  // Remove all non-digits
  const digits = phone.replace(/\D/g, '');

  if (digits.length === 11 || digits.length === 10) {
    // DDD + local number
    return `+55${digits}`;
  }

  if (digits.length === 9 || digits.length === 8) {
    // No DDD. Use default DDD
    return `+55${defaultDdd}${digits}`;
  }

  if ((digits.length === 13 || digits.length === 12) && digits.startsWith('55')) {
    // Country code + DDD + local number
    return `+${digits}`;
  }

  // Handle formatted international phone numbers
  if (phone.startsWith('+')) {
    const cleaned = phone.replace(/[^\d+]/g, '');
    if (cleaned.startsWith('+55') && (cleaned.length === 14 || cleaned.length === 13)) {
      return cleaned;
    }
  }

  // Fallback heuristic: if starts with 55 but has odd length
  if (digits.startsWith('55') && digits.length > 11) {
    return `+${digits}`;
  }

  return `+55${defaultDdd}${digits}`.slice(0, 14);
}

/**
 * Deterministic generation of idempotency transaction_id fallback: hash(tenant_id + vendedor_id + data_venda + valor)
 */
export function generateIdempotencyKey(tenantId: string, vendedorId: string, dataVenda: string, valor: number): string {
  let normalizedDate = dataVenda;
  try {
    normalizedDate = new Date(dataVenda).toISOString();
  } catch {
    // Fall back to original string if not parseable
  }

  const inputString = `${tenantId.trim()}:${vendedorId.trim()}:${normalizedDate}:${valor.toFixed(2)}`;
  return createHash('sha256').update(inputString).digest('hex');
}

/**
 * Converts raw JSON payload or CSV lines to a validated and normalized array of CanonicalSaleDTOs.
 */
export function parseGas4uPayload(rawInput: unknown, tenantId: string): CanonicalSaleDTO[] {
  if (!tenantId || tenantId.trim() === '') {
    throw new IngestionValidationError('Tenant ID é obrigatório e não pode ser vazio');
  }

  let parsedArray: unknown[] = [];

  // Parse based on raw input type
  if (typeof rawInput === 'string') {
    const trimmed = rawInput.trim();
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      try {
        const parsedJson = JSON.parse(trimmed);
        parsedArray = Array.isArray(parsedJson) ? parsedJson : [parsedJson];
      } catch (err) {
        throw new IngestionValidationError(`Falha ao decodificar JSON: ${(err as Error).message}`);
      }
    } else {
      try {
        parsedArray = parseCsv(trimmed);
      } catch (err) {
        throw new IngestionValidationError(`Falha ao processar CSV: ${(err as Error).message}`);
      }
    }
  } else if (Array.isArray(rawInput)) {
    parsedArray = rawInput;
  } else if (rawInput !== null && typeof rawInput === 'object') {
    parsedArray = [rawInput];
  } else {
    throw new IngestionValidationError('Formato de payload de entrada inválido');
  }

  if (parsedArray.length === 0) {
    return [];
  }

  const result: CanonicalSaleDTO[] = [];

  for (let index = 0; index < parsedArray.length; index++) {
    const rawRecord = parsedArray[index];
    if (!rawRecord || typeof rawRecord !== 'object') {
      throw new IngestionValidationError(`Registro no índice ${index} é inválido ou nulo`);
    }

    const normalizedRecord = normalizeKeys(rawRecord as Record<string, unknown>);

    const validation = RawSaleSchema.safeParse(normalizedRecord);
    if (!validation.success) {
      // Map and join error issues into a friendly string
      const errors = validation.error.errors.map(err => {
        const fieldName = err.path.join('.');
        if (err.code === 'invalid_type' || err.code === 'custom') {
          return `campo '${fieldName}' está corrompido ou é inválido`;
        }
        return `campo '${fieldName}' (${err.message})`;
      }).join(', ');
      throw new IngestionValidationError(`Erro de validação no registro ${index + 1}: ${errors}`);
    }

    const {
      transaction_id,
      vendedor_id,
      data_venda,
      valor,
      cliente_telefone,
      cliente_nome,
      vendedor_nome
    } = validation.data;

    const isoDate = new Date(data_venda).toISOString();
    const sanitizedPhone = sanitizePhone(cliente_telefone);

    const finalTransactionId = transaction_id && transaction_id.trim() !== ''
      ? transaction_id.trim()
      : generateIdempotencyKey(tenantId, vendedor_id, isoDate, valor);

    result.push({
      transaction_id: finalTransactionId,
      tenant_id: tenantId.trim(),
      vendedor_id: vendedor_id.trim(),
      data_venda: isoDate,
      valor,
      cliente_telefone: sanitizedPhone,
      cliente_nome: cliente_nome ? cliente_nome.trim() : null,
      vendedor_nome: vendedor_nome ? vendedor_nome.trim() : null
    });
  }

  return result;
}
