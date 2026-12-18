"""
Sincronizacao de operacoes e clientes para o banco SQLite de Inteligencia.

Suporta 3 fontes:
1. API GAS4YOU ao vivo (`faturamento_app` + `movimento` para estornos/manuais).
2. Arquivos locais ja extraidos (`clientes_gasforyou_raw.json` e
   `clientes_gasforyou_enriched.csv`) para bootstrap instantaneo sem re-baixar tudo.
3. Enriquecimento opcional de frentistas/caixas vindo do WebPosto_API.
"""

from __future__ import annotations

import csv
import json
import logging
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Optional

from gasforyou_client import GasForYouClient, GasForYouError, PostoCredencial, carregar_postos
from intelligence.config import ROOT_DIR, clean_digits, normalize_phone_br
from intelligence.storage import IntelligenceStore

logger = logging.getLogger("intelligence.sync")


def _safe_float(val: Any) -> float:
    if val in (None, ""):
        return 0.0
    try:
        return float(val)
    except (TypeError, ValueError):
        return 0.0


def _safe_int(val: Any) -> int:
    if val in (None, ""):
        return 0
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return 0


def _clean_plate(val: Any) -> Optional[str]:
    if not val:
        return None
    s = "".join(ch for ch in str(val).strip().upper() if ch.isalnum())
    if not s or set(s) <= {"0"}:
        return None
    return s


def normalize_faturamento_record(
    raw: dict[str, Any],
    *,
    id_posto_fallback: Optional[int] = None,
    posto_nome_fallback: str = "",
) -> Optional[dict[str, Any]]:
    """Converte um registro cru de `faturamento_app` para o schema `operations`."""
    id_op = _safe_int(raw.get("id_operacao"))
    id_pessoa = str(raw.get("id_tx_pessoa") or "").strip()
    data_hora = str(raw.get("data_hora_operacao") or "").strip()
    if id_op <= 0 or not id_pessoa or id_pessoa == "0" or len(data_hora) < 10:
        return None

    data_dia = data_hora[:10]
    try:
        hora = int(data_hora[11:13]) if len(data_hora) >= 13 else 0
    except ValueError:
        hora = 0

    id_posto = _safe_int(raw.get("_posto_webposto") or raw.get("id_tx_estabelecimento") or id_posto_fallback)
    posto_nome = str(posto_nome_fallback or raw.get("_posto_nome") or raw.get("estabelecimento") or "").strip()
    canal = "caixa" if str(raw.get("caixa") or "S").upper() == "S" else "app"

    return {
        "id_operacao": id_op,
        "id_posto": id_posto,
        "posto_nome": posto_nome,
        "id_tx_pessoa": id_pessoa,
        "cliente_nome": str(raw.get("pessoa") or "").strip(),
        "cliente_cpf": None,
        "cpf_frentista": clean_digits(raw.get("cpf_frentista")),
        "nome_frentista": (raw.get("nome_pessoa_frentista") or "").strip() or None,
        "cpf_caixa": clean_digits(raw.get("cpf_caixa")),
        "data_hora": data_hora,
        "data_dia": data_dia,
        "hora": hora,
        "id_produto": _safe_int(raw.get("id_produto")),
        "produto": str(raw.get("produto") or "").strip(),
        "litros": _safe_float(raw.get("quantidade")),
        "unitario": _safe_float(raw.get("unitario")),
        "unitario_sem_desconto": _safe_float(raw.get("unitario_sem_desconto")),
        "total": _safe_float(raw.get("total")),
        "total_sem_desconto": _safe_float(raw.get("total_sem_desconto")),
        "desconto": _safe_float(raw.get("desconto")),
        "perc_desconto": _safe_float(raw.get("perc_desconto")),
        "valor_pago": _safe_float(raw.get("valor_pago")),
        "placa": _clean_plate(raw.get("placa")),
        "canal": canal,
        "fraude_nativa": 1 if str(raw.get("fraude") or "N").upper() == "S" else 0,
        "operacao_tipo": "CONSUMO",
        "operacao_contrapartida_id": 0,
        "manual": 0,
        "origem": "faturamento_app",
    }


def normalize_movimento_record(
    raw: dict[str, Any],
    *,
    id_posto_fallback: Optional[int] = None,
    posto_nome_fallback: str = "",
) -> Optional[dict[str, Any]]:
    """Converte um registro cru de `movimento` (util para estornos, cancelamentos e manuais)."""
    id_op = _safe_int(raw.get("id_operacao"))
    id_pessoa = str(raw.get("id_tx_pessoa") or "").strip()
    data_hora = str(raw.get("data_hora_operacao") or "").strip()
    if id_op <= 0 or not id_pessoa or id_pessoa == "0" or len(data_hora) < 10:
        return None

    data_dia = data_hora[:10]
    try:
        hora = int(data_hora[11:13]) if len(data_hora) >= 13 else 0
    except ValueError:
        hora = 0

    valor_abs = abs(_safe_float(raw.get("valor")))
    litros = abs(_safe_float(raw.get("litros")))
    unit_bomba = _safe_float(raw.get("valor_bomba"))
    unit_promo = _safe_float(raw.get("valor_promocao"))
    total_bruto = round(litros * unit_bomba, 2) if litros > 0 and unit_bomba > 0 else valor_abs
    desconto = max(0.0, round(total_bruto - valor_abs, 2))
    perc_desc = round((desconto / total_bruto) * 100.0, 2) if total_bruto > 0 else 0.0

    return {
        "id_operacao": id_op,
        "id_posto": _safe_int(raw.get("id_tx_estabelecimento") or id_posto_fallback),
        "posto_nome": str(posto_nome_fallback or raw.get("estabelecimento") or "").strip(),
        "id_tx_pessoa": id_pessoa,
        "cliente_nome": str(raw.get("pessoa") or "").strip(),
        "cliente_cpf": None,
        "cpf_frentista": clean_digits(raw.get("cpf_frentista")),
        "nome_frentista": (raw.get("nome_frentista") or "").strip() or None,
        "cpf_caixa": clean_digits(raw.get("cpf_caixa")),
        "data_hora": data_hora,
        "data_dia": data_dia,
        "hora": hora,
        "id_produto": _safe_int(raw.get("id_produto")),
        "produto": str(raw.get("produto") or "").strip(),
        "litros": litros,
        "unitario": unit_promo or unit_bomba,
        "unitario_sem_desconto": unit_bomba,
        "total": valor_abs,
        "total_sem_desconto": total_bruto,
        "desconto": desconto,
        "perc_desconto": perc_desc,
        "valor_pago": valor_abs,
        "placa": _clean_plate(raw.get("placa")),
        "canal": "caixa" if str(raw.get("caixa") or "S").upper() == "S" else "app",
        "fraude_nativa": 1 if str(raw.get("fraude") or "N").upper() == "S" else 0,
        "operacao_tipo": str(raw.get("operacao") or "CONSUMO").strip().upper(),
        "operacao_contrapartida_id": _safe_int(raw.get("operacao_contrapartida_id")),
        "manual": 1 if str(raw.get("manual") or "N").upper() == "S" else 0,
        "origem": "movimento",
    }


def import_local_seed(
    store: IntelligenceStore,
    *,
    raw_json_path: Path = ROOT_DIR / "clientes_gasforyou_raw.json",
    enriched_csv_path: Path = ROOT_DIR / "clientes_gasforyou_enriched.csv",
) -> dict[str, int]:
    """Importa arquivos locais ja extraidos para bootstrap rapido do banco."""
    ops_imported = 0
    customers_imported = 0

    if raw_json_path.exists():
        raw_ops = json.loads(raw_json_path.read_text(encoding="utf-8"))
        normalized = []
        seen_customers: dict[str, dict[str, Any]] = {}
        for item in raw_ops:
            rec = normalize_faturamento_record(item)
            if rec is not None:
                normalized.append(rec)
                seen_customers.setdefault(
                    rec["id_tx_pessoa"],
                    {"id_tx_pessoa": rec["id_tx_pessoa"], "nome": rec["cliente_nome"]},
                )
        ops_imported = store.upsert_operations(normalized)
        customers_imported += store.upsert_customers(list(seen_customers.values()))

    if enriched_csv_path.exists():
        enriched_rows: list[dict[str, Any]] = []
        with enriched_csv_path.open("r", encoding="utf-8-sig", errors="replace") as f:
            for row in csv.DictReader(f):
                id_pessoa = str(row.get("id_tx_pessoa") or "").strip()
                if not id_pessoa:
                    continue
                enriched_rows.append(
                    {
                        "id_tx_pessoa": id_pessoa,
                        "cpf": clean_digits(row.get("cpf")),
                        "nome": (row.get("nome") or "").strip(),
                        "telefone": normalize_phone_br(row.get("telefone")),
                        "situacao_cadastro": (row.get("situacao") or "").strip() or None,
                    }
                )
        customers_imported = store.upsert_customers(enriched_rows)
        # Propaga CPF enriquecido para operacoes ainda sem cliente_cpf
        with store.connect() as conn:
            conn.execute(
                """
                UPDATE operations
                SET cliente_cpf = (
                    SELECT c.cpf FROM customers c WHERE c.id_tx_pessoa = operations.id_tx_pessoa
                )
                WHERE cliente_cpf IS NULL
                """
            )

    return {"operations_imported": ops_imported, "customers_imported": customers_imported}


async def sync_from_gasforyou(
    store: IntelligenceStore,
    client: GasForYouClient,
    *,
    postos: Optional[list[PostoCredencial]] = None,
    data_inicial: Optional[date] = None,
    data_final: Optional[date] = None,
    include_movimento: bool = True,
    max_pages_per_posto: int = 200,
) -> dict[str, Any]:
    """
    Sincroniza operacoes da GAS4YOU (faturamento_app + opcionalmente movimento)
    para todos os postos configurados.
    """
    postos_alvo = postos if postos is not None else carregar_postos()
    hoje = data_final or date.today()
    inicio = data_inicial or (hoje - timedelta(days=7))

    total_fat = 0
    total_mov = 0
    erros: list[dict[str, Any]] = []
    por_posto: dict[int, dict[str, int]] = {}

    for posto in postos_alvo:
        fat_rows: list[dict[str, Any]] = []
        cust_rows: dict[str, dict[str, Any]] = {}

        # 1) faturamento_app (principal: valores, descontos, litros, frentista, caixa, placa)
        page = 1
        while page <= max_pages_per_posto:
            try:
                res = await client.faturamento_app(
                    posto.cnpj,
                    posto.identificador,
                    data_inicial=inicio,
                    data_final=hoje,
                    page=page,
                    size=50,
                )
            except GasForYouError as exc:
                erros.append({"posto": posto.id_posto_webposto, "endpoint": "faturamento_app", "erro": str(exc)})
                break

            linhas = res.get("data") or []
            for linha in linhas:
                rec = normalize_faturamento_record(
                    linha,
                    id_posto_fallback=posto.id_posto_webposto,
                    posto_nome_fallback=posto.nome,
                )
                if rec is not None:
                    fat_rows.append(rec)
                    cust_rows[rec["id_tx_pessoa"]] = {
                        "id_tx_pessoa": rec["id_tx_pessoa"],
                        "nome": rec["cliente_nome"],
                    }

            param = res.get("param") or {}
            total_pages = _safe_int(param.get("_pages"))
            if total_pages and page >= total_pages:
                break
            if not total_pages and len(linhas) < 50:
                break
            page += 1

        store.upsert_operations(fat_rows)
        store.upsert_customers(list(cust_rows.values()))
        total_fat += len(fat_rows)

        # 2) movimento (complementa operacao_tipo, estornos/contrapartidas e flag manual)
        mov_rows: list[dict[str, Any]] = []
        if include_movimento:
            page = 1
            while page <= max_pages_per_posto:
                try:
                    res = await client.movimento(
                        posto.cnpj,
                        posto.identificador,
                        data_operacao_inicial=inicio,
                        data_operacao_final=hoje,
                        page=page,
                        size=50,
                    )
                except GasForYouError as exc:
                    erros.append({"posto": posto.id_posto_webposto, "endpoint": "movimento", "erro": str(exc)})
                    break

                linhas = res.get("data") or []
                for linha in linhas:
                    rec = normalize_movimento_record(
                        linha,
                        id_posto_fallback=posto.id_posto_webposto,
                        posto_nome_fallback=posto.nome,
                    )
                    if rec is not None:
                        mov_rows.append(rec)

                param = res.get("param") or {}
                total_pages = _safe_int(param.get("_pages"))
                if total_pages and page >= total_pages:
                    break
                if not total_pages and len(linhas) < 50:
                    break
                page += 1

            store.upsert_operations(mov_rows)
            total_mov += len(mov_rows)

        por_posto[posto.id_posto_webposto] = {
            "faturamento_ops": len(fat_rows),
            "movimento_ops": len(mov_rows),
        }

    # Propaga CPFs ja conhecidos na tabela customers para novas operacoes
    with store.connect() as conn:
        conn.execute(
            """
            UPDATE operations
            SET cliente_cpf = (
                SELECT c.cpf FROM customers c WHERE c.id_tx_pessoa = operations.id_tx_pessoa
            )
            WHERE cliente_cpf IS NULL
            """
        )

    return {
        "periodo": {"inicio": inicio.isoformat(), "fim": hoje.isoformat()},
        "faturamento_ops": total_fat,
        "movimento_ops": total_mov,
        "por_posto": por_posto,
        "erros": erros,
    }
