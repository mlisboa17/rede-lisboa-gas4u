r"""
Ponte de enriquecimento WebPosto -> Auditoria GAS4YOU.

Como a API da GAS4YOU hoje retorna `cpf_frentista` e `cpf_caixa` em branco,
este modulo cruza os abastecimentos do WebPosto (via CSV exportado do WebPosto
ou JSON do `WebPosto_API`) com a tabela `operations` usando:
1. Match direto por `id_operacao` (quando disponivel); ou
2. Match temporal + financeiro: mesmo `id_posto`, diferenca de horario <= `window_minutes`
   (padrao 5 min) e diferenca de valor bruto <= `value_tolerance` (padrao R$ 0,50)
   ou diferenca de litros <= `liters_tolerance` (padrao 0,20 L).

Uso via CLI:
    .\.venv\Scripts\python.exe -m intelligence.webposto_bridge --csv caminho_abastecimentos.csv --posto 425
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from intelligence.audit_engine import AuditEngine
from intelligence.config import DEFAULT_DB_PATH, clean_digits
from intelligence.storage import IntelligenceStore

_DATE_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%Y-%m-%d %H:%M",
)


def _parse_dt(val: Any) -> Optional[datetime]:
    s = str(val or "").strip()
    if not s:
        return None
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(s[:19], fmt)
        except ValueError:
            continue
    return None


def _parse_float(val: Any) -> float:
    if val in (None, ""):
        return 0.0
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip().replace("R$", "").replace(" ", "")
    if "," in s and "." in s:
        s = s.replace(".", "").replace(",", ".")
    elif "," in s:
        s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return 0.0


def _pick(row: dict[str, Any], candidates: tuple[str, ...]) -> Any:
    lower_map = {k.strip().lower(): v for k, v in row.items()}
    for c in candidates:
        if c in lower_map and lower_map[c] not in (None, ""):
            return lower_map[c]
    return None


def enrich_from_webposto_records(
    store: IntelligenceStore,
    records: list[dict[str, Any]],
    *,
    default_posto: Optional[int] = None,
    window_minutes: float = 5.0,
    value_tolerance: float = 0.50,
    liters_tolerance: float = 0.25,
) -> dict[str, Any]:
    """
    Cruza registros do WebPosto com `operations` no SQLite e preenche
    `cpf_frentista`, `nome_frentista` e `cpf_caixa`.
    """
    direct_updates: list[dict[str, Any]] = []
    fuzzy_candidates: list[dict[str, Any]] = []

    for raw in records:
        cpf_frent = clean_digits(
            _pick(raw, ("cpf_frentista", "frentista_cpf", "cpf_funcionario", "cod_frentista", "id_frentista"))
        )
        nome_frent = str(
            _pick(raw, ("nome_frentista", "frentista", "funcionario", "vendedor", "nome_funcionario")) or ""
        ).strip() or None
        cpf_caixa = clean_digits(_pick(raw, ("cpf_caixa", "caixa_cpf", "operador_cpf")))

        if not cpf_frent and not nome_frent and not cpf_caixa:
            continue

        # Se nao houver CPF mas houver nome/codigo, gera identificador estavel para agrupamento
        if not cpf_frent and nome_frent:
            cpf_frent = f"WP:{nome_frent.upper()}"

        id_op_raw = _pick(raw, ("id_operacao", "id_operacao_gas4u", "operacao_id"))
        if id_op_raw is not None:
            try:
                direct_updates.append(
                    {
                        "id_operacao": int(id_op_raw),
                        "cpf_frentista": cpf_frent,
                        "nome_frentista": nome_frent,
                        "cpf_caixa": cpf_caixa,
                    }
                )
                continue
            except (TypeError, ValueError):
                pass

        dt = _parse_dt(_pick(raw, ("data_hora", "data_hora_abastecimento", "data", "data_venda", "hora")))
        posto_val = _pick(raw, ("id_posto", "id_posto_webposto", "posto", "filial"))
        id_posto = int(posto_val) if posto_val is not None else default_posto
        if dt is None or id_posto is None:
            continue

        fuzzy_candidates.append(
            {
                "id_posto": id_posto,
                "dt": dt,
                "dia": dt.strftime("%Y-%m-%d"),
                "valor": _parse_float(_pick(raw, ("total_sem_desconto", "valor_bruto", "valor", "total"))),
                "litros": _parse_float(_pick(raw, ("litros", "quantidade", "volume"))),
                "cpf_frentista": cpf_frent,
                "nome_frentista": nome_frent,
                "cpf_caixa": cpf_caixa,
            }
        )

    matched_updates: list[dict[str, Any]] = list(direct_updates)
    fuzzy_matched = 0

    if fuzzy_candidates:
        dias = sorted({c["dia"] for c in fuzzy_candidates})
        postos = sorted({c["id_posto"] for c in fuzzy_candidates})
        placeholders_d = ",".join("?" for _ in dias)
        placeholders_p = ",".join("?" for _ in postos)
        with store.connect() as conn:
            ops = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT id_operacao, id_posto, data_hora, data_dia, total, total_sem_desconto, litros
                    FROM operations
                    WHERE id_posto IN ({placeholders_p}) AND data_dia IN ({placeholders_d})
                    """,
                    [*postos, *dias],
                ).fetchall()
            ]

        ops_by_key: dict[tuple[int, str], list[tuple[datetime, dict[str, Any]]]] = {}
        for op in ops:
            odt = _parse_dt(op["data_hora"])
            if odt:
                ops_by_key.setdefault((int(op["id_posto"]), op["data_dia"]), []).append((odt, op))

        used_ops: set[int] = {u["id_operacao"] for u in direct_updates}
        for cand in fuzzy_candidates:
            pool = ops_by_key.get((cand["id_posto"], cand["dia"]), [])
            best_op: Optional[dict[str, Any]] = None
            best_score = float("inf")

            for odt, op in pool:
                if op["id_operacao"] in used_ops:
                    continue
                dt_min = abs((odt - cand["dt"]).total_seconds()) / 60.0
                if dt_min > window_minutes:
                    continue

                val_ok = False
                if cand["valor"] > 0:
                    diff_bruto = abs(float(op["total_sem_desconto"]) - cand["valor"])
                    diff_liq = abs(float(op["total"]) - cand["valor"])
                    val_ok = min(diff_bruto, diff_liq) <= value_tolerance

                lit_ok = False
                if cand["litros"] > 0 and float(op["litros"]) > 0:
                    lit_ok = abs(float(op["litros"]) - cand["litros"]) <= liters_tolerance

                if not (val_ok or lit_ok):
                    continue

                score = dt_min
                if score < best_score:
                    best_score = score
                    best_op = op

            if best_op is not None:
                used_ops.add(int(best_op["id_operacao"]))
                matched_updates.append(
                    {
                        "id_operacao": int(best_op["id_operacao"]),
                        "cpf_frentista": cand["cpf_frentista"],
                        "nome_frentista": cand["nome_frentista"],
                        "cpf_caixa": cand["cpf_caixa"],
                    }
                )
                fuzzy_matched += 1

    updated = store.enrich_operation_attendants(matched_updates)
    return {
        "registros_recebidos": len(records),
        "matches_diretos": len(direct_updates),
        "matches_por_horario_valor": fuzzy_matched,
        "operacoes_atualizadas": updated,
    }


def parse_csv_text(raw_text: str) -> list[dict[str, Any]]:
    cleaned = raw_text.lstrip("\ufeff")
    lines = [ln for ln in cleaned.splitlines() if ln.strip()]
    if not lines:
        return []
    first_line = lines[0]
    delimiter = ";" if first_line.count(";") >= first_line.count(",") else ","
    reader = csv.DictReader(lines, delimiter=delimiter)
    return [dict(r) for r in reader]


def load_csv_records(csv_path: Path) -> list[dict[str, Any]]:
    raw_text = csv_path.read_text(encoding="utf-8-sig", errors="replace")
    return parse_csv_text(raw_text)


def main() -> None:
    parser = argparse.ArgumentParser(description="Cruza exportacao de abastecimentos do WebPosto com GAS4YOU.")
    parser.add_argument("--csv", type=Path, help="Arquivo CSV exportado do WebPosto.")
    parser.add_argument("--json", type=Path, help="Arquivo JSON de abastecimentos do WebPosto_API.")
    parser.add_argument("--posto", type=int, default=None, help="ID do posto WebPosto (se nao estiver na planilha).")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--window-minutes", type=float, default=5.0)
    parser.add_argument("--rerun-audit", action="store_true", help="Re-executa o motor de auditoria apos enriquecer.")
    args = parser.parse_args()

    if not args.csv and not args.json:
        raise SystemExit("Informe --csv ou --json.")

    records = load_csv_records(args.csv) if args.csv else json.loads(args.json.read_text(encoding="utf-8"))
    store = IntelligenceStore(args.db)
    result = enrich_from_webposto_records(
        store,
        records,
        default_posto=args.posto,
        window_minutes=args.window_minutes,
    )
    if args.rerun_audit:
        result["audit_rerun"] = AuditEngine(store).run(lookback_days=90)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
