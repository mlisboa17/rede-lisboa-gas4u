import { parseGas4uPayload } from '../adapters/gas4u-parser';
import { CanonicalSaleDTO } from '../types/gas4u.types';

export class IngestionService {
  /**
   * Ingests, parses, and normalizes raw payload into CanonicalSaleDTO objects.
   * Handles E.164 phone sanitization and transaction idempotency keys.
   *
   * @param rawInput Raw JSON (array/object), JSON string, or CSV string
   * @param tenantId The identifier for the tenant context
   * @returns Array of normalized CanonicalSaleDTOs
   */
  public async ingest(rawInput: unknown, tenantId: string): Promise<CanonicalSaleDTO[]> {
    return parseGas4uPayload(rawInput, tenantId);
  }
}
