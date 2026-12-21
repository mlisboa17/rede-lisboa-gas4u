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
import asyncio
import csv
import json
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from intelligence.audit_engine import AuditEngine
from intelligence.config import DEFAULT_DB_PATH, clean_digits
from intelligence.storage import IntelligenceStore
from intelligence.webposto_api_client import (
    WebPostoApiClient,
    WebPostoApiConfig,
    load_station_lookup_maps,
)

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
    # Remove sufixo de milissegundos/fuso horario ISO (ex.: 2026-12-10T06:55:12.000-03:00)
    clean_s = s.replace("Z", "")
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(clean_s[:19], fmt)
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
        c_low = c.lower()
        if c_low in lower_map and lower_map[c_low] not in (None, ""):
            return lower_map[c_low]
    return None


def _extract_attendant_fields(raw: dict[str, Any]) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Extrai (cpf_frentista, nome_frentista, cpf_caixa) de payloads planos ou aninhados do WebPosto."""
    nested_frent = None
    for key in ("frentista", "funcionario", "vendedor", "colaborador"):
        val = _pick(raw, (key,))
        if isinstance(val, dict):
            nested_frent = val
            break

    cpf_frent = clean_digits(
        _pick(
            raw,
            (
                "cpf_frentista",
                "cpffrentista",
                "frentista_cpf",
                "frentistacpf",
                "cpf_funcionario",
                "cpffuncionario",
                "funcionariocpf",
            ),
        )
        or (nested_frent and _pick(nested_frent, ("cpf", "documento", "cpf_frentista")))
    )

    nome_frent_raw = (
        _pick(
            raw,
            (
                "nome_frentista",
                "nomefrentista",
                "frentistanome",
                "frentista_nome",
                "nome_funcionario",
                "nomefuncionario",
                "funcionarionome",
                "funcionario_nome",
                "vendedornome",
                "nomevendedor",
                "nome_vendedor",
            ),
        )
        or (nested_frent and _pick(nested_frent, ("nome", "nomeCompleto", "razaoSocial", "descricao")))
    )
    if nome_frent_raw is None:
        # Aceita chave plana `frentista` / `funcionario` / `vendedor` apenas se for string (nao dict)
        flat_name = _pick(raw, ("frentista", "funcionario", "vendedor"))
        if isinstance(flat_name, str):
            nome_frent_raw = flat_name

    nome_frent = str(nome_frent_raw or "").strip() or None

    cod_frent = _pick(
        raw,
        (
            "cod_frentista",
            "id_frentista",
            "frentistacodigo",
            "codigofrentista",
            "frentista_codigo",
            "funcionariocodigo",
            "codigofuncionario",
            "funcionario_codigo",
            "vendedorcodigo",
        ),
    ) or (nested_frent and _pick(nested_frent, ("codigo", "id")))

    if not nome_frent and cod_frent not in (None, ""):
        nome_frent = f"Frentista #{cod_frent}"

    if not cpf_frent and cod_frent not in (None, ""):
        cpf_frent = f"WP_COD:{cod_frent}"
    elif not cpf_frent and nome_frent:
        cpf_frent = f"WP:{nome_frent.upper()}"

    nested_caixa = _pick(raw, ("caixa", "operador"))
    cpf_caixa = clean_digits(
        _pick(raw, ("cpf_caixa", "cpfcaixa", "caixa_cpf", "caixacpf", "operador_cpf", "cpfoperador"))
        or (isinstance(nested_caixa, dict) and _pick(nested_caixa, ("cpf", "documento")))
    )

    return cpf_frent, nome_frent, cpf_caixa


def _resolve_posto_id(
    raw: dict[str, Any],
    *,
    default_posto: Optional[int],
    cnpj_to_posto: dict[str, int],
    empresa_to_posto: dict[int, int],
) -> Optional[int]:
    nested_emp = _pick(raw, ("empresa", "filial", "posto"))
    cnpj_val = _pick(raw, ("cnpj_empresa", "cnpjempresa", "empresacnpj", "empresa_cnpj", "cnpj", "cnpjfilial")) or (
        isinstance(nested_emp, dict) and _pick(nested_emp, ("cnpj", "documento"))
    )
    cnpj_digits = clean_digits(cnpj_val)
    if cnpj_digits and cnpj_digits in cnpj_to_posto:
        return cnpj_to_posto[cnpj_digits]

    posto_val = _pick(
        raw,
        (
            "id_posto",
            "id_posto_webposto",
            "idposto",
            "empresacodigo",
            "empresa_codigo",
            "codigoempresa",
            "codigo_empresa",
            "filialcodigo",
            "codigofilial",
            "posto",
            "filial",
        ),
    )
    if isinstance(posto_val, dict):
        posto_val = _pick(posto_val, ("codigo", "id"))
    if posto_val is not None:
        try:
            pid = int(str(posto_val).strip())
            return empresa_to_posto.get(pid, pid)
        except ValueError:
            pass
    return default_posto


def _extract_datetimes(raw: dict[str, Any]) -> list[datetime]:
    dts: list[datetime] = []

    def _add(dt_val: Optional[datetime]) -> None:
        if dt_val is not None and dt_val not in dts:
            dts.append(dt_val)

    direct = _pick(
        raw,
        (
            "data_hora",
            "datahora",
            "data_hora_abastecimento",
            "datahoraabastecimento",
            "data_hora_operacao",
            "datahoraoperacao",
            "dataabastecimento",
            "data_abastecimento",
            "datavenda",
            "data_venda",
            "data",
        ),
    )
    hora_sep = _pick(raw, ("hora_abastecimento", "horaabastecimento", "hora"))
    if direct and hora_sep and len(str(direct).strip()) <= 10:
        _add(_parse_dt(f"{str(direct).strip()} {str(hora_sep).strip()}"))
    else:
        _add(_parse_dt(direct))

    # Quality Automacao WebPosto tambem retorna dataFiscal + horaFiscal (horario do caixa/cupom)
    d_fiscal = _pick(raw, ("datafiscal", "data_fiscal"))
    h_fiscal = _pick(raw, ("horafiscal", "hora_fiscal"))
    if d_fiscal and h_fiscal:
        _add(_parse_dt(f"{str(d_fiscal).strip()} {str(h_fiscal).strip()}"))

    return dts


def enrich_from_webposto_records(
    store: IntelligenceStore,
    records: list[dict[str, Any]],
    *,
    default_posto: Optional[int] = None,
    window_minutes: float = 5.0,
    value_tolerance: float = 0.50,
    liters_tolerance: float = 0.25,
    cnpj_to_posto: Optional[dict[str, int]] = None,
    empresa_to_posto: Optional[dict[int, int]] = None,
) -> dict[str, Any]:
    """
    Cruza registros do WebPosto (CSV ou JSON da API `/INTEGRACAO/V1/ABASTECIMENTOS`)
    com `operations` no SQLite e preenche `cpf_frentista`, `nome_frentista` e `cpf_caixa`.
    """
    if cnpj_to_posto is None or empresa_to_posto is None:
        auto_cnpj, auto_emp, _ = load_station_lookup_maps()
        cnpj_to_posto = auto_cnpj if cnpj_to_posto is None else cnpj_to_posto
        empresa_to_posto = auto_emp if empresa_to_posto is None else empresa_to_posto

    direct_updates: list[dict[str, Any]] = []
    fuzzy_candidates: list[dict[str, Any]] = []

    for raw in records:
        if not isinstance(raw, dict):
            continue
        cpf_frent, nome_frent, cpf_caixa = _extract_attendant_fields(raw)
        if not cpf_frent and not nome_frent and not cpf_caixa:
            continue

        wp_valor = _parse_float(
            _pick(
                raw,
                (
                    "total_sem_desconto",
                    "valor_bruto",
                    "valorbruto",
                    "valortotal",
                    "valor_total",
                    "valor",
                    "total",
                ),
            )
        )
        wp_litros = _parse_float(
            _pick(raw, ("litros", "quantidade", "quantidadelitros", "quantidade_litros", "volume"))
        )
        wp_desc_raw = _pick(
            raw,
            ("desconto", "valor_desconto", "valordesconto", "desconto_total", "descontototal", "descontovalor"),
        )
        wp_desconto = _parse_float(wp_desc_raw) if wp_desc_raw not in (None, "") else None

        id_op_raw = _pick(raw, ("id_operacao", "id_operacao_gas4u", "operacao_id", "idoperacaogas4u"))
        if id_op_raw is not None:
            try:
                direct_updates.append(
                    {
                        "id_operacao": int(id_op_raw),
                        "cpf_frentista": cpf_frent,
                        "nome_frentista": nome_frent,
                        "cpf_caixa": cpf_caixa,
                        "webposto_confirmado": 1,
                        "webposto_valor": wp_valor if wp_valor > 0 else None,
                        "webposto_litros": wp_litros if wp_litros > 0 else None,
                        "webposto_desconto": wp_desconto,
                        "webposto_divergencia_rs": None,
                    }
                )
                continue
            except (TypeError, ValueError):
                pass

        dts = _extract_datetimes(raw)
        id_posto = _resolve_posto_id(
            raw,
            default_posto=default_posto,
            cnpj_to_posto=cnpj_to_posto,
            empresa_to_posto=empresa_to_posto,
        )
        if not dts or id_posto is None:
            continue

        fuzzy_candidates.append(
            {
                "id_posto": id_posto,
                "dts": dts,
                "dias": sorted({d.strftime("%Y-%m-%d") for d in dts}),
                "valor": wp_valor,
                "litros": wp_litros,
                "desconto": wp_desconto,
                "cpf_frentista": cpf_frent,
                "nome_frentista": nome_frent,
                "cpf_caixa": cpf_caixa,
            }
        )

    matched_updates: list[dict[str, Any]] = list(direct_updates)
    fuzzy_matched = 0

    if fuzzy_candidates:
        dias = sorted({dia for c in fuzzy_candidates for dia in c["dias"]})
        postos = sorted({c["id_posto"] for c in fuzzy_candidates})
        placeholders_d = ",".join("?" for _ in dias)
        placeholders_p = ",".join("?" for _ in postos)
        with store.connect() as conn:
            ops = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT id_operacao, id_posto, data_hora, data_dia, total, total_sem_desconto, desconto, litros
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
            pool: list[tuple[datetime, dict[str, Any]]] = []
            for dia in cand["dias"]:
                pool.extend(ops_by_key.get((cand["id_posto"], dia), []))
            best_op: Optional[dict[str, Any]] = None
            best_score = float("inf")

            for odt, op in pool:
                if op["id_operacao"] in used_ops:
                    continue
                dt_min = min(abs((odt - cdt).total_seconds()) / 60.0 for cdt in cand["dts"])
                if dt_min > window_minutes:
                    continue

                val_ok = False
                if cand["valor"] > 0:
                    diff_bruto = abs(float(op["total_sem_desconto"]) - cand["valor"])
                    diff_liq = abs(float(op["total"]) - cand["valor"])
                    val_ok = min(diff_bruto, diff_liq) <= value_tolerance

                lit_ok = False
                lit_diff = 999.0
                if cand["litros"] > 0 and float(op["litros"]) > 0:
                    lit_diff = abs(float(op["litros"]) - cand["litros"])
                    lit_ok = lit_diff <= liters_tolerance

                if not (val_ok or lit_ok):
                    continue

                # Prioriza match exato de litros + menor diferenca de horario
                score = dt_min + (0.0 if lit_diff <= 0.05 else 1.5)
                if score < best_score:
                    best_score = score
                    best_op = op

            if best_op is not None:
                used_ops.add(int(best_op["id_operacao"]))
                div_rs = 0.0
                if cand.get("desconto") is not None:
                    div_rs = max(div_rs, round(abs(float(best_op.get("desconto") or 0.0) - float(cand["desconto"])), 2))
                if cand["valor"] > 0:
                    diff_bruto = abs(float(best_op["total_sem_desconto"]) - cand["valor"])
                    diff_liq = abs(float(best_op["total"]) - cand["valor"])
                    min_val_diff = round(min(diff_bruto, diff_liq), 2)
                    if min_val_diff > value_tolerance:
                        div_rs = max(div_rs, min_val_diff)
                matched_updates.append(
                    {
                        "id_operacao": int(best_op["id_operacao"]),
                        "cpf_frentista": cand["cpf_frentista"],
                        "nome_frentista": cand["nome_frentista"],
                        "cpf_caixa": cand["cpf_caixa"],
                        "webposto_confirmado": 1,
                        "webposto_valor": cand["valor"] if cand["valor"] > 0 else None,
                        "webposto_litros": cand["litros"] if cand["litros"] > 0 else None,
                        "webposto_desconto": cand.get("desconto"),
                        "webposto_divergencia_rs": div_rs,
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


async def sync_attendants_from_webposto_api(
    store: IntelligenceStore,
    *,
    data_inicial: Optional[date] = None,
    data_final: Optional[date] = None,
    id_posto: Optional[int] = None,
    window_minutes: float = 5.0,
    rerun_audit: bool = True,
    lookback_days: int = 90,
    client: Optional[WebPostoApiClient] = None,
    config: Optional[WebPostoApiConfig] = None,
) -> dict[str, Any]:
    """
    Consulta a API de Integracao do WebPosto (`/EMPRESAS` + `/FUNCIONARIOS` + `/ABASTECIMENTOS`),
    cruza automaticamente o nome/CPF real do frentista com `operations` e opcionalmente
    re-executa o motor de auditoria.
    """
    cfg = client.config if client is not None else (config or WebPostoApiConfig.from_env())
    hoje = data_final or date.today()
    inicio = data_inicial or (hoje - timedelta(days=7))

    if client is not None:
        fetched = await client.fetch_enriched_abastecimentos(
            data_inicial=inicio,
            data_final=hoje,
            id_posto_filter=id_posto,
        )
    else:
        async with WebPostoApiClient(cfg) as api_client:
            fetched = await api_client.fetch_enriched_abastecimentos(
                data_inicial=inicio,
                data_final=hoje,
                id_posto_filter=id_posto,
            )

    records = fetched["registros"]
    result = enrich_from_webposto_records(
        store,
        records,
        default_posto=id_posto,
        window_minutes=window_minutes,
        cnpj_to_posto=cfg.cnpj_to_posto,
        empresa_to_posto=cfg.empresa_to_posto,
    )
    result["periodo"] = {"inicio": inicio.isoformat(), "fim": hoje.isoformat()}
    result["id_posto_filtro"] = id_posto
    result["fonte"] = f"{cfg.base_url}{cfg.abastecimentos_path}"
    result["tokens_consultados"] = fetched["tokens_consultados"]
    result["empresas_descobertas"] = fetched["empresas_descobertas"]
    result["funcionarios_carregados"] = fetched["funcionarios_carregados"]

    if rerun_audit and result["operacoes_atualizadas"] > 0:
        result["audit_rerun"] = AuditEngine(store).run(lookback_days=lookback_days)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Cruza abastecimentos do WebPosto (API, CSV ou JSON) com GAS4YOU.")
    parser.add_argument("--from-api", action="store_true", help="Busca abastecimentos direto da API do WebPosto (.env).")
    parser.add_argument("--data-inicial", type=str, default=None, help="Data inicial YYYY-MM-DD (com --from-api).")
    parser.add_argument("--data-final", type=str, default=None, help="Data final YYYY-MM-DD (com --from-api).")
    parser.add_argument("--csv", type=Path, help="Arquivo CSV exportado do WebPosto.")
    parser.add_argument("--json", type=Path, help="Arquivo JSON de abastecimentos do WebPosto_API.")
    parser.add_argument("--posto", type=int, default=None, help="ID do posto WebPosto (se nao estiver na planilha).")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--window-minutes", type=float, default=5.0)
    parser.add_argument("--rerun-audit", action="store_true", help="Re-executa o motor de auditoria apos enriquecer.")
    args = parser.parse_args()

    store = IntelligenceStore(args.db)
    if args.from_api:
        d_ini = date.fromisoformat(args.data_inicial) if args.data_inicial else None
        d_fim = date.fromisoformat(args.data_final) if args.data_final else None
        result = asyncio.run(
            sync_attendants_from_webposto_api(
                store,
                data_inicial=d_ini,
                data_final=d_fim,
                id_posto=args.posto,
                window_minutes=args.window_minutes,
                rerun_audit=args.rerun_audit,
            )
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    if not args.csv and not args.json:
        raise SystemExit("Informe --from-api, --csv ou --json.")

    records = load_csv_records(args.csv) if args.csv else json.loads(args.json.read_text(encoding="utf-8"))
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
