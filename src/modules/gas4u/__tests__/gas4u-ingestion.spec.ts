import { describe, it, expect } from 'vitest';
import { parseGas4uPayload } from '../adapters/gas4u-parser';
import { IngestionService } from '../services/ingestion.service';
import { IngestionValidationError } from '../types/gas4u.types';

describe('Gas4u Ingestion Module', () => {
  const service = new IngestionService();
  const mockTenantId = 'tenant-123';

  describe('JSON API Parsing & Normalization', () => {
    it('should successfully parse a valid JSON array payload', async () => {
      const payload = [
        {
          transaction_id: 'tx-100',
          vendedor_id: 'vendedor-456',
          data_venda: '2026-07-20T10:00:00Z',
          valor: 150.50,
          cliente_telefone: '(11) 98765-4321',
          cliente_nome: 'João Silva',
          vendedor_nome: 'Carlos Vendedor'
        }
      ];

      const result = await service.ingest(payload, mockTenantId);

      expect(result).toHaveLength(1);
      expect(result[0]).toEqual({
        transaction_id: 'tx-100',
        tenant_id: mockTenantId,
        vendedor_id: 'vendedor-456',
        data_venda: '2026-07-20T10:00:00.000Z',
        valor: 150.50,
        cliente_telefone: '+5511987654321',
        cliente_nome: 'João Silva',
        vendedor_nome: 'Carlos Vendedor'
      });
    });

    it('should successfully parse a single JSON object', async () => {
      const payload = {
        transaction_id: 'tx-200',
        vendedor_id: 'vendedor-789',
        data_venda: '2026-07-21T15:30:00.000Z',
        valor: '89,90',
        cliente_telefone: '11987654321',
        cliente_nome: 'Maria Souza'
      };

      const result = await service.ingest(payload, mockTenantId);

      expect(result).toHaveLength(1);
      expect(result[0].valor).toBe(89.90);
      expect(result[0].cliente_telefone).toBe('+5511987654321');
    });

    it('should successfully parse a JSON string', async () => {
      const payloadString = JSON.stringify([
        {
          transaction_id: 'tx-300',
          vendedor_id: 'vendedor-abc',
          data_venda: '2026-07-22T08:00:00Z',
          valor: 200,
          cliente_telefone: '11911112222'
        }
      ]);

      const result = await service.ingest(payloadString, mockTenantId);
      expect(result).toHaveLength(1);
      expect(result[0].transaction_id).toBe('tx-300');
    });
  });

  describe('CSV Parsing & Normalization', () => {
    it('should successfully parse a valid CSV string with comma delimiter', async () => {
      const csvPayload = `transaction_id,vendedor_id,data_venda,valor,cliente_telefone,cliente_nome
tx-csv-1,v-10,2026-07-20T12:00:00Z,45.00,(21) 98888-7777,Marcos Costa`;

      const result = await service.ingest(csvPayload, mockTenantId);

      expect(result).toHaveLength(1);
      expect(result[0]).toEqual({
        transaction_id: 'tx-csv-1',
        tenant_id: mockTenantId,
        vendedor_id: 'v-10',
        data_venda: '2026-07-20T12:00:00.000Z',
        valor: 45.00,
        cliente_telefone: '+5521988887777',
        cliente_nome: 'Marcos Costa',
        vendedor_nome: null
      });
    });

    it('should successfully parse a CSV string with semicolon delimiter and alternative headers', async () => {
      const csvPayload = `id_transacao;id_vendedor;data;preco;telefone;nome
tx-csv-2;v-20;2026-07-21T18:00:00Z;120,40;11922223333;Ana Lima`;

      const result = await service.ingest(csvPayload, mockTenantId);

      expect(result).toHaveLength(1);
      expect(result[0]).toEqual({
        transaction_id: 'tx-csv-2',
        tenant_id: mockTenantId,
        vendedor_id: 'v-20',
        data_venda: '2026-07-21T18:00:00.000Z',
        valor: 120.40,
        cliente_telefone: '+5511922223333',
        cliente_nome: 'Ana Lima',
        vendedor_nome: null
      });
    });
  });

  describe('Phone Number Sanitization', () => {
    it('should correctly format a phone number with DDD and special characters to E.164', async () => {
      const payload = {
        transaction_id: 'tx-phone-1',
        vendedor_id: 'v-1',
        data_venda: '2026-07-20T10:00:00Z',
        valor: 100,
        cliente_telefone: '+55 (11) 99999-8888'
      };
      const result = await service.ingest(payload, mockTenantId);
      expect(result[0].cliente_telefone).toBe('+5511999998888');
    });

    it('should format a phone number already containing country code but no + prefix', async () => {
      const payload = {
        transaction_id: 'tx-phone-2',
        vendedor_id: 'v-1',
        data_venda: '2026-07-20T10:00:00Z',
        valor: 100,
        cliente_telefone: '5511999998888'
      };
      const result = await service.ingest(payload, mockTenantId);
      expect(result[0].cliente_telefone).toBe('+5511999998888');
    });

    it('should format a phone number missing DDD using the default fallback DDD (11)', async () => {
      const payload = {
        transaction_id: 'tx-phone-3',
        vendedor_id: 'v-1',
        data_venda: '2026-07-20T10:00:00Z',
        valor: 100,
        cliente_telefone: '98888-7777' // 9 digits
      };
      const result = await service.ingest(payload, mockTenantId);
      expect(result[0].cliente_telefone).toBe('+5511988887777');
    });

    it('should format an 8-digit landline number missing DDD using fallback DDD (11)', async () => {
      const payload = {
        transaction_id: 'tx-phone-4',
        vendedor_id: 'v-1',
        data_venda: '2026-07-20T10:00:00Z',
        valor: 100,
        cliente_telefone: '3456-7890' // 8 digits
      };
      const result = await service.ingest(payload, mockTenantId);
      expect(result[0].cliente_telefone).toBe('+551134567890');
    });
  });

  describe('Deterministic Idempotency Key (Fallback)', () => {
    it('should generate a deterministic SHA-256 transaction_id if raw transaction_id is missing', async () => {
      const payload = {
        vendedor_id: 'v-999',
        data_venda: '2026-07-20T10:00:00Z',
        valor: 450.50,
        cliente_telefone: '11977778888'
      };

      const result1 = await service.ingest(payload, mockTenantId);
      const result2 = await service.ingest(payload, mockTenantId);

      // Verify the generated ID is a 64-char hex string (SHA-256)
      expect(result1[0].transaction_id).toMatch(/^[a-f0-9]{64}$/);
      // Verify both ingestions yield the identical transaction_id (deterministic)
      expect(result1[0].transaction_id).toBe(result2[0].transaction_id);
    });

    it('should generate different IDs for different amounts or sellers', async () => {
      const basePayload = {
        data_venda: '2026-07-20T10:00:00Z',
        cliente_telefone: '11977778888'
      };

      const payload1 = { ...basePayload, vendedor_id: 'v-1', valor: 100 };
      const payload2 = { ...basePayload, vendedor_id: 'v-2', valor: 100 };
      const payload3 = { ...basePayload, vendedor_id: 'v-1', valor: 200 };

      const [r1, r2, r3] = await Promise.all([
        service.ingest(payload1, mockTenantId),
        service.ingest(payload2, mockTenantId),
        service.ingest(payload3, mockTenantId)
      ]);

      expect(r1[0].transaction_id).not.toBe(r2[0].transaction_id);
      expect(r1[0].transaction_id).not.toBe(r3[0].transaction_id);
    });
  });

  describe('Error Handling & Validations', () => {
    it('should throw IngestionValidationError when tenant_id is empty', async () => {
      const payload = {
        transaction_id: 'tx-err',
        vendedor_id: 'v-1',
        data_venda: '2026-07-20T10:00:00Z',
        valor: 100,
        cliente_telefone: '11999998888'
      };

      await expect(service.ingest(payload, '')).rejects.toThrow(IngestionValidationError);
      await expect(service.ingest(payload, '   ')).rejects.toThrow('Tenant ID é obrigatório');
    });

    it('should throw IngestionValidationError when a required field (valor) is corrupted or missing', async () => {
      const payload = {
        transaction_id: 'tx-err',
        vendedor_id: 'v-1',
        data_venda: '2026-07-20T10:00:00Z',
        // valor is missing
        cliente_telefone: '11999998888'
      };

      await expect(service.ingest(payload, mockTenantId)).rejects.toThrow(IngestionValidationError);
      await expect(service.ingest(payload, mockTenantId)).rejects.toThrow("campo 'valor' está corrompido ou é inválido");

      const corruptedPayload = {
        ...payload,
        valor: -50.00 // Negative value
      };
      await expect(service.ingest(corruptedPayload, mockTenantId)).rejects.toThrow(IngestionValidationError);
      await expect(service.ingest(corruptedPayload, mockTenantId)).rejects.toThrow("Valor deve ser positivo");
    });

    it('should throw IngestionValidationError when data_venda is corrupted or invalid', async () => {
      const payload = {
        transaction_id: 'tx-err',
        vendedor_id: 'v-1',
        data_venda: 'invalid-date-string',
        valor: 100,
        cliente_telefone: '11999998888'
      };

      await expect(service.ingest(payload, mockTenantId)).rejects.toThrow(IngestionValidationError);
      await expect(service.ingest(payload, mockTenantId)).rejects.toThrow("campo 'data_venda' está corrompido ou é inválido");
    });

    it('should throw IngestionValidationError when vendedor_id is missing or empty', async () => {
      const payload = {
        transaction_id: 'tx-err',
        data_venda: '2026-07-20T10:00:00Z',
        valor: 100,
        cliente_telefone: '11999998888'
      };

      await expect(service.ingest(payload, mockTenantId)).rejects.toThrow(IngestionValidationError);
    });
  });
});
