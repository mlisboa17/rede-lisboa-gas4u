r"""
Enriquecimento de cadastro de clientes (telefone E.164, CPF e data de nascimento)
para o Modulo Comercial & Recuperacao.

Permite cruzar planilhas CSV exportadas do WebPosto, portal GAS4YOU ou CRM com a
tabela `customers` do banco SQLite usando 3 chaves em ordem de prioridade:
1. `id_tx_pessoa` exato
2. `cpf` normalizado (11 digitos)
3. `nome` normalizado (sem acento/maiusculo), SOMENTE quando unico na base
   (evita contaminacao entre homonimos)

Uso via CLI:
    .\.venv\Scripts\python.exe -m intelligence.customer_enrichment --csv clientes_novos.csv --rerun-commercial
"""

from __future__ import annotations

import argparse
import json
import unicodedata
from collections import Counter
from datetime import date, datetime
from pathlib import Path
from typing import Any, Optional

from intelligence.commercial_engine import CommercialEngine
from intelligence.config import DEFAULT_DB_PATH, clean_digits, normalize_phone_br
from intelligence.storage import IntelligenceStore, utc_now_iso
from intelligence.webposto_bridge import load_csv_records, parse_csv_text

_BIRTH_FORMATS = (
    "%Y-%m-%d",
    "%d/%m/%Y",
    "%d-%m-%Y",
    "%Y/%m/%d",
)


def _norm_name(val: Any) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    nfkd = unicodedata.normalize("NFKD", s)
    ascii_only = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return " ".join(ascii_only.upper().split())


def _parse_birth_date(val: Any) -> Optional[str]:
    s = str(val or "").strip()
    if not s:
        return None
    token = s.split()[0]
    for fmt in _BIRTH_FORMATS:
        try:
            dt = datetime.strptime(token, fmt).date()
            if 1900 <= dt.year <= date.today().year:
                return dt.isoformat()
        except ValueError:
            continue
    return None


def _pick(row: dict[str, Any], candidates: tuple[str, ...]) -> Any:
    lower_map = {k.strip().lower(): v for k, v in row.items() if k is not None}
    for c in candidates:
        if c in lower_map and lower_map[c] not in (None, ""):
            return lower_map[c]
    return None


def enrich_customers_from_records(
    store: IntelligenceStore,
    records: list[dict[str, Any]],
    *,
    default_ddd: str = "81",
) -> dict[str, Any]:
    """Atualiza telefone, CPF e data_nascimento na tabela `customers`."""
    with store.connect() as conn:
        existing_rows = [dict(r) for r in conn.execute("SELECT * FROM customers").fetchall()]

    by_id: dict[str, dict[str, Any]] = {str(r["id_tx_pessoa"]): r for r in existing_rows}
    by_cpf: dict[str, str] = {}
    name_counts: Counter[str] = Counter()
    name_to_id: dict[str, str] = {}

    for r in existing_rows:
        cid = str(r["id_tx_pessoa"])
        cpf_norm = clean_digits(r.get("cpf"))
        if cpf_norm and len(cpf_norm) == 11:
            by_cpf[cpf_norm] = cid
        nm = _norm_name(r.get("nome"))
        if nm:
            name_counts[nm] += 1
            name_to_id[nm] = cid

    unique_by_name = {nm: cid for nm, cid in name_to_id.items() if name_counts[nm] == 1}

    matches_id = 0
    matches_cpf = 0
    matches_name = 0
    not_found = 0
    skipped_ambiguous_name = 0
    phones_updated = 0
    births_updated = 0
    cpfs_updated = 0

    now = utc_now_iso()
    updates: list[tuple[Optional[str], Optional[str], Optional[str], str, str]] = []

    for raw in records:
        tel = normalize_phone_br(
            _pick(raw, ("telefone", "telefone_preencher", "celular", "whatsapp", "fone", "phone", "telefone_cliente")),
            default_ddd=default_ddd,
        )
        cpf = clean_digits(_pick(raw, ("cpf", "cpf_preencher", "cpf_cnpj", "documento")))
        if cpf and len(cpf) != 11:
            cpf = None
        birth = _parse_birth_date(
            _pick(
                raw,
                ("data_nascimento", "data_nascimento_preencher", "nascimento", "dt_nasc", "aniversario", "birth_date"),
            )
        )

        if not tel and not cpf and not birth:
            continue

        target_id: Optional[str] = None
        raw_id = str(_pick(raw, ("id_tx_pessoa", "id_pessoa", "id_cliente", "id")) or "").strip()
        if raw_id and raw_id in by_id:
            target_id = raw_id
            matches_id += 1
        elif cpf and cpf in by_cpf:
            target_id = by_cpf[cpf]
            matches_cpf += 1
        else:
            raw_name = _norm_name(_pick(raw, ("nome", "nome_cadastro", "nome_cliente", "cliente", "pessoa")))
            if raw_name and raw_name in unique_by_name:
                target_id = unique_by_name[raw_name]
                matches_name += 1
            elif raw_name and name_counts.get(raw_name, 0) > 1:
                skipped_ambiguous_name += 1
                continue
            else:
                not_found += 1
                continue

        curr = by_id[target_id]
        if tel and tel != curr.get("telefone"):
            phones_updated += 1
            curr["telefone"] = tel
        if birth and birth != curr.get("data_nascimento"):
            births_updated += 1
            curr["data_nascimento"] = birth
        if cpf and cpf != curr.get("cpf"):
            cpfs_updated += 1
            curr["cpf"] = cpf

        updates.append((tel, cpf, birth, now, target_id))

    if updates:
        with store.connect() as conn:
            conn.executemany(
                """
                UPDATE customers
                SET telefone = COALESCE(?, telefone),
                    cpf = COALESCE(?, cpf),
                    data_nascimento = COALESCE(?, data_nascimento),
                    updated_at = ?
                WHERE id_tx_pessoa = ?
                """,
                updates,
            )
            conn.execute(
                """
                UPDATE operations
                SET cliente_cpf = (
                    SELECT c.cpf FROM customers c WHERE c.id_tx_pessoa = operations.id_tx_pessoa
                )
                WHERE cliente_cpf IS NULL
                """
            )

    with store.connect() as conn:
        stats = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN telefone IS NOT NULL AND telefone != '' THEN 1 ELSE 0 END) AS com_tel,
                   SUM(CASE WHEN data_nascimento IS NOT NULL AND data_nascimento != '' THEN 1 ELSE 0 END) AS com_nasc
            FROM customers
            """
        ).fetchone()

    return {
        "registros_recebidos": len(records),
        "matches_por_id": matches_id,
        "matches_por_cpf": matches_cpf,
        "matches_por_nome_unico": matches_name,
        "ignorados_nome_ambiguo": skipped_ambiguous_name,
        "nao_encontrados": not_found,
        "telefones_atualizados": phones_updated,
        "cpfs_atualizados": cpfs_updated,
        "nascimentos_atualizados": births_updated,
        "base_total_clientes": int(stats["total"] or 0),
        "base_com_telefone": int(stats["com_tel"] or 0),
        "base_com_nascimento": int(stats["com_nasc"] or 0),
        "base_ainda_sem_telefone": int((stats["total"] or 0) - (stats["com_tel"] or 0)),
    }


def enrich_customers_from_csv_text(
    store: IntelligenceStore,
    csv_content: str,
    *,
    default_ddd: str = "81",
) -> dict[str, Any]:
    records = parse_csv_text(csv_content)
    return enrich_customers_from_records(store, records, default_ddd=default_ddd)


async def sync_customers_from_webposto_api(
    store: IntelligenceStore,
    *,
    default_ddd: str = "81",
    rerun_commercial: bool = True,
    reference_date: Optional[date] = None,
) -> dict[str, Any]:
    """Puxa cadastro de clientes de `/INTEGRACAO/V1/CLIENTES` do WebPosto e enriquece telefones/CPFs."""
    from intelligence.webposto_api_client import WebPostoApiClient, WebPostoApiConfig

    cfg = WebPostoApiConfig.from_env()
    async with WebPostoApiClient(cfg) as client:
        raw_clients = await client.fetch_clientes()

    normalized: list[dict[str, Any]] = []
    for c in raw_clients:
        tel = c.get("celular") or c.get("telefone") or c.get("outroTelefone")
        cpf = c.get("cnpjCpf") or c.get("cpf")
        nome = c.get("razao") or c.get("fantasia") or c.get("nome")
        nasc = c.get("dataNascimento") or c.get("nascimento")
        if not (tel or cpf or nasc):
            continue
        normalized.append(
            {
                "nome": nome,
                "cpf": cpf,
                "telefone": tel,
                "data_nascimento": nasc,
            }
        )

    res = enrich_customers_from_records(store, normalized, default_ddd=default_ddd)
    res["clientes_webposto_lidos"] = len(raw_clients)
    if rerun_commercial:
        res["commercial_rerun"] = CommercialEngine(store).run(reference_date=reference_date)
    return res


def main() -> None:
    parser = argparse.ArgumentParser(description="Enriquece telefones/CPFs/aniversarios dos clientes a partir de CSV.")
    parser.add_argument("--csv", type=Path, required=True, help="Caminho do arquivo CSV de clientes.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--ddd", type=str, default="81")
    parser.add_argument("--rerun-commercial", action="store_true", help="Re-executa motor comercial apos enriquecer.")
    args = parser.parse_args()

    store = IntelligenceStore(args.db)
    records = load_csv_records(args.csv)
    result = enrich_customers_from_records(store, records, default_ddd=args.ddd)
    if args.rerun_commercial:
        result["commercial_rerun"] = CommercialEngine(store).run()
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
