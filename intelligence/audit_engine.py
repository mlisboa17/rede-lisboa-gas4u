"""
Motor de Auditoria e Prevencao de Perdas (Modulo 1 — Isolado do Comercial).

Implementa regras configuraveis para detectar comportamentos fora do padrao:
1. Repeticao de cliente/CPF no mesmo dia (global e por frentista quando disponivel)
2. Abastecimentos do mesmo cliente em intervalo muito curto (poucos minutos)
3. Viagem impossivel (mesmo cliente em postos diferentes em poucos minutos)
4. Concentracao anormal de CPFs por frentista (ativo quando cpf_frentista existir)
5. Exclusividade suspeita CPF <-> frentista (ativo quando cpf_frentista existir)
6. Volume incompativel com historico do cliente ou capacidade de tanque
7. Descontos fora do padrao
8. Repeticao em horario de madrugada
9. Estornos/cancelamentos e operacoes manuais atipicas
10. Flag nativa de fraude da GAS4YOU

IMPORTANTE: Alertas indicam ocorrencias para verificacao humana pelo auditor —
nao conclusao de culpa (frotas, motoristas de aplicativo e compras compartilhadas
podem gerar padroes legitimos).
"""

from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from typing import Any, Optional

from intelligence.config import AuditThresholds, mask_cpf
from intelligence.storage import IntelligenceStore

DIESEL_PRODUCT_IDS = {5, 6, 7, 8}
LIGHT_FUEL_PRODUCT_IDS = {1, 2, 3, 4, 9, 10}


def _parse_dt(ts: str) -> Optional[datetime]:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(ts[:19], fmt)
        except ValueError:
            continue
    return None


def _severity_for_daily_repeats(count: int, cfg: AuditThresholds) -> Optional[tuple[str, int]]:
    if count >= cfg.cpf_day_high:
        return ("alta", 95)
    if count >= cfg.cpf_day_investigate:
        return ("investigar", 70)
    if count >= cfg.cpf_day_attention:
        return ("atencao", 45)
    return None


class AuditEngine:
    """Executa rotinas de auditoria sobre operacoes sincronizadas e persiste ocorrencias."""

    def __init__(
        self,
        store: IntelligenceStore,
        thresholds: Optional[AuditThresholds] = None,
    ) -> None:
        self.store = store
        self.cfg = thresholds or AuditThresholds()

    def run(
        self,
        *,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        lookback_days: int = 30,
    ) -> dict[str, Any]:
        """Executa todas as regras de auditoria na janela especificada (idempotente)."""
        with self.store.connect() as conn:
            if data_fim is None:
                row_max = conn.execute("SELECT MAX(data_dia) AS max_d FROM operations").fetchone()
                data_fim = date.fromisoformat(row_max["max_d"]) if row_max and row_max["max_d"] else date.today()
            if data_inicio is None:
                data_inicio = data_fim - timedelta(days=lookback_days)

            fleet_ids = {
                str(r["id_tx_pessoa"])
                for r in conn.execute("SELECT id_tx_pessoa FROM customers WHERE is_frota = 1").fetchall()
            }

            ops = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT * FROM operations
                    WHERE data_dia BETWEEN ? AND ?
                    ORDER BY data_hora ASC, id_operacao ASC
                    """,
                    (data_inicio.isoformat(), data_fim.isoformat()),
                ).fetchall()
            ]

            # Historico completo de litros por cliente para baseline de volume atipico
            hist_rows = conn.execute(
                "SELECT id_tx_pessoa, litros FROM operations WHERE operacao_tipo = 'CONSUMO' AND litros > 0"
            ).fetchall()

            # Primeira aparicao de cada conta para detectar contas novas em rajadas de turno
            first_seen_rows = conn.execute(
                "SELECT id_tx_pessoa, MIN(data_dia) AS first_day FROM operations GROUP BY id_tx_pessoa"
            ).fetchall()

        first_seen_by_customer = {
            str(r["id_tx_pessoa"]): date.fromisoformat(r["first_day"])
            for r in first_seen_rows
            if r["first_day"]
        }

        liters_by_customer: dict[str, list[float]] = defaultdict(list)
        for r in hist_rows:
            liters_by_customer[str(r["id_tx_pessoa"])].append(float(r["litros"]))

        customer_medians = {
            cid: statistics.median(vals)
            for cid, vals in liters_by_customer.items()
            if len(vals) >= self.cfg.volume_min_history
        }

        alerts_to_save: list[dict[str, Any]] = []
        consumo_ops = [op for op in ops if op["operacao_tipo"] == "CONSUMO"]

        alerts_to_save.extend(self._rule_shift_change_burst(consumo_ops, first_seen_by_customer, fleet_ids))
        alerts_to_save.extend(self._rule_daily_repeats(consumo_ops, fleet_ids))
        alerts_to_save.extend(self._rule_short_intervals_and_impossible_travel(consumo_ops, fleet_ids))
        alerts_to_save.extend(self._rule_attendant_concentration(consumo_ops, data_inicio, data_fim))
        alerts_to_save.extend(self._rule_customer_attendant_exclusivity(consumo_ops, fleet_ids, data_inicio, data_fim))
        alerts_to_save.extend(self._rule_atypical_volume(consumo_ops, customer_medians, fleet_ids))
        alerts_to_save.extend(self._rule_atypical_discount(consumo_ops))
        alerts_to_save.extend(self._rule_odd_hours(consumo_ops, fleet_ids))
        alerts_to_save.extend(self._rule_reversals_and_manual(ops))
        alerts_to_save.extend(self._rule_native_fraud_flag(ops))

        created, updated = self.store.upsert_audit_alerts_batch(alerts_to_save)
        by_rule: Counter[str] = Counter(a["rule_code"] for a in alerts_to_save)
        by_severity: Counter[str] = Counter(a["severity"] for a in alerts_to_save)

        attendant_ops = sum(1 for op in consumo_ops if op.get("cpf_frentista"))
        return {
            "periodo": {"inicio": data_inicio.isoformat(), "fim": data_fim.isoformat()},
            "operacoes_analisadas": len(ops),
            "operacoes_com_frentista": attendant_ops,
            "cobertura_frentista_pct": round((attendant_ops / len(consumo_ops)) * 100.0, 2) if consumo_ops else 0.0,
            "alertas_gerados_novos": created,
            "alertas_atualizados": updated,
            "por_regra": dict(sorted(by_rule.items())),
            "por_severidade": dict(by_severity),
        }

    # -- Regras individuais ----------------------------------------------------

    def _rule_daily_repeats(self, ops: list[dict[str, Any]], fleet_ids: set[str]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        # Agrupamento (cliente, dia) e (cliente, frentista, dia)
        by_cust_day: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        by_cust_att_day: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)

        for op in ops:
            cid = str(op["id_tx_pessoa"])
            if cid in fleet_ids:
                continue
            dia = op["data_dia"]
            by_cust_day[(cid, dia)].append(op)
            if op.get("cpf_frentista"):
                by_cust_att_day[(cid, str(op["cpf_frentista"]), dia)].append(op)

        # 1A: Repeticao por mesmo frentista no dia (quando disponivel)
        for (cid, cpf_frent, dia), grp in by_cust_att_day.items():
            sev = _severity_for_daily_repeats(len(grp), self.cfg)
            if not sev:
                continue
            severity, score = sev
            min_gap = _min_gap_minutes(grp)
            if min_gap is not None and min_gap <= self.cfg.short_interval_minutes:
                severity, score = "alta", max(score, 90)
            posto_id = grp[0]["id_posto"]
            posto_nome = grp[0]["posto_nome"]
            nome_frent = next((g.get("nome_frentista") for g in grp if g.get("nome_frentista")), None)
            nome_cust = next((g.get("cliente_nome") for g in grp if g.get("cliente_nome")), None)
            frent_lbl = f"{nome_frent} ({mask_cpf(cpf_frent)})" if nome_frent else str(mask_cpf(cpf_frent))
            cust_lbl = f"{nome_cust} (ID {cid})" if nome_cust else cid
            alerts.append(
                {
                    "dedup_key": f"CPF_REPETIDO_FRENTISTA_DIA:{dia}:{cid}:{cpf_frent}",
                    "rule_code": "CPF_REPETIDO_FRENTISTA_DIA",
                    "severity": severity,
                    "risk_score": score,
                    "id_posto": posto_id,
                    "posto_nome": posto_nome,
                    "data_referencia": dia,
                    "id_tx_pessoa": cid,
                    "cpf_frentista": cpf_frent,
                    "summary": (
                        f"Cliente {cust_lbl} realizou {len(grp)} abastecimentos em {dia} "
                        f"com o mesmo frentista {frent_lbl}."
                    ),
                    "evidence": _build_group_evidence(grp, min_gap),
                }
            )

        # 1B: Repeticao global do cliente no dia (funciona mesmo sem cpf_frentista!)
        for (cid, dia), grp in by_cust_day.items():
            sev = _severity_for_daily_repeats(len(grp), self.cfg)
            if not sev:
                continue
            severity, score = sev
            min_gap = _min_gap_minutes(grp)
            postos_set = sorted({g["id_posto"] for g in grp})
            frentistas_set = sorted({g["cpf_frentista"] for g in grp if g.get("cpf_frentista")})
            alerts.append(
                {
                    "dedup_key": f"CPF_REPETIDO_DIA:{dia}:{cid}",
                    "rule_code": "CPF_REPETIDO_DIA",
                    "severity": severity,
                    "risk_score": score,
                    "id_posto": grp[0]["id_posto"],
                    "posto_nome": grp[0]["posto_nome"],
                    "data_referencia": dia,
                    "id_tx_pessoa": cid,
                    "cpf_frentista": frentistas_set[0] if len(frentistas_set) == 1 else None,
                    "summary": (
                        f"Cliente {cid} registrou {len(grp)} abastecimentos em {dia} "
                        f"(postos: {postos_set}, litros: {round(sum(g['litros'] for g in grp), 1)}L)."
                    ),
                    "evidence": _build_group_evidence(grp, min_gap),
                }
            )

        return alerts

    def _rule_short_intervals_and_impossible_travel(
        self, ops: list[dict[str, Any]], fleet_ids: set[str]
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        by_cust: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for op in ops:
            cid = str(op["id_tx_pessoa"])
            if cid not in fleet_ids:
                by_cust[cid].append(op)

        for cid, grp in by_cust.items():
            if len(grp) < 2:
                continue
            for prev_op, curr_op in zip(grp, grp[1:]):
                t1 = _parse_dt(prev_op["data_hora"])
                t2 = _parse_dt(curr_op["data_hora"])
                if not t1 or not t2:
                    continue
                delta_min = (t2 - t1).total_seconds() / 60.0
                if delta_min < 0:
                    continue

                different_station = prev_op["id_posto"] != curr_op["id_posto"]
                if different_station and delta_min <= self.cfg.impossible_travel_minutes:
                    alerts.append(
                        {
                            "dedup_key": f"VIAGEM_IMPOSSIVEL:{prev_op['id_operacao']}:{curr_op['id_operacao']}",
                            "rule_code": "VIAGEM_IMPOSSIVEL",
                            "severity": "alta",
                            "risk_score": 92,
                            "id_posto": curr_op["id_posto"],
                            "posto_nome": curr_op["posto_nome"],
                            "data_referencia": curr_op["data_dia"],
                            "id_tx_pessoa": cid,
                            "cpf_frentista": curr_op.get("cpf_frentista"),
                            "summary": (
                                f"Cliente {cid} abasteceu em 2 postos distintos "
                                f"({prev_op['id_posto']} -> {curr_op['id_posto']}) em {delta_min:.1f} min."
                            ),
                            "evidence": {
                                "intervalo_minutos": round(delta_min, 2),
                                "operacao_1": _op_brief(prev_op),
                                "operacao_2": _op_brief(curr_op),
                            },
                        }
                    )
                elif not different_station and delta_min <= self.cfg.short_interval_minutes:
                    alerts.append(
                        {
                            "dedup_key": f"INTERVALO_CURTO:{prev_op['id_operacao']}:{curr_op['id_operacao']}",
                            "rule_code": "INTERVALO_CURTO",
                            "severity": "alta",
                            "risk_score": 88,
                            "id_posto": curr_op["id_posto"],
                            "posto_nome": curr_op["posto_nome"],
                            "data_referencia": curr_op["data_dia"],
                            "id_tx_pessoa": cid,
                            "cpf_frentista": curr_op.get("cpf_frentista"),
                            "summary": (
                                f"Cliente {cid} realizou dois abastecimentos no posto {curr_op['id_posto']} "
                                f"com apenas {delta_min:.1f} min de intervalo."
                            ),
                            "evidence": {
                                "intervalo_minutos": round(delta_min, 2),
                                "operacao_1": _op_brief(prev_op),
                                "operacao_2": _op_brief(curr_op),
                            },
                        }
                    )
        return alerts

    def _rule_attendant_concentration(
        self, ops: list[dict[str, Any]], data_inicio: date, data_fim: date
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        by_att: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for op in ops:
            if op.get("cpf_frentista"):
                by_att[str(op["cpf_frentista"])].append(op)

        for cpf_frent, grp in by_att.items():
            if len(grp) < self.cfg.attendant_min_ops:
                continue
            cust_counts = Counter(str(g["id_tx_pessoa"]) for g in grp)
            top3 = cust_counts.most_common(3)
            top3_ops = sum(cnt for _, cnt in top3)
            share = top3_ops / len(grp)
            if share < self.cfg.attendant_top3_share_attention:
                continue
            severity = "alta" if share >= self.cfg.attendant_top3_share_high else "investigar"
            score = 85 if severity == "alta" else 65
            posto_principal = Counter(g["id_posto"] for g in grp).most_common(1)[0][0]
            posto_nome = next((g["posto_nome"] for g in grp if g["id_posto"] == posto_principal), "")
            nome_frent = next((g.get("nome_frentista") for g in grp if g.get("nome_frentista")), None)
            frent_lbl = f"{nome_frent} ({mask_cpf(cpf_frent)})" if nome_frent else str(mask_cpf(cpf_frent))
            cust_name_local: dict[str, str] = {}
            for g in grp:
                cid_g = str(g["id_tx_pessoa"])
                if g.get("cliente_nome") and cid_g not in cust_name_local:
                    cust_name_local[cid_g] = str(g["cliente_nome"]).strip()
            top3_ids = {c for c, _ in top3}
            top3_sample_ops = [_op_brief(g) for g in grp if str(g["id_tx_pessoa"]) in top3_ids][-15:]
            alerts.append(
                {
                    "dedup_key": f"CONCENTRACAO_FRENTISTA:{data_inicio.isoformat()}:{data_fim.isoformat()}:{cpf_frent}",
                    "rule_code": "CONCENTRACAO_FRENTISTA",
                    "severity": severity,
                    "risk_score": score,
                    "id_posto": posto_principal,
                    "posto_nome": posto_nome,
                    "data_referencia": data_fim.isoformat(),
                    "id_tx_pessoa": None,
                    "cpf_frentista": cpf_frent,
                    "summary": (
                        f"Frentista {frent_lbl} concentrou {share * 100:.1f}% "
                        f"({top3_ops}/{len(grp)}) dos abastecimentos em apenas 3 clientes "
                        f"({len(cust_counts)} clientes unicos)."
                    ),
                    "evidence": {
                        "nome_frentista": nome_frent,
                        "cpf_frentista_mascarado": mask_cpf(cpf_frent),
                        "total_abastecimentos": len(grp),
                        "clientes_unicos": len(cust_counts),
                        "top3_share_pct": round(share * 100.0, 2),
                        "top3_clientes": [
                            {"id_tx_pessoa": c, "cliente_nome": cust_name_local.get(c, ""), "qtd": q}
                            for c, q in top3
                        ],
                        "operacoes": top3_sample_ops,
                    },
                }
            )
        return alerts

    def _rule_customer_attendant_exclusivity(
        self, ops: list[dict[str, Any]], fleet_ids: set[str], data_inicio: date, data_fim: date
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        attendants_per_station: dict[int, set[str]] = defaultdict(set)
        by_cust: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for op in ops:
            if not op.get("cpf_frentista"):
                continue
            attendants_per_station[op["id_posto"]].add(str(op["cpf_frentista"]))
            cid = str(op["id_tx_pessoa"])
            if cid not in fleet_ids:
                by_cust[cid].append(op)

        for cid, grp in by_cust.items():
            if len(grp) < self.cfg.exclusivity_min_visits:
                continue
            att_counts = Counter(str(g["cpf_frentista"]) for g in grp)
            top_att, top_cnt = att_counts.most_common(1)[0]
            ratio = top_cnt / len(grp)
            posto_id = Counter(g["id_posto"] for g in grp).most_common(1)[0][0]
            # So alerta se o posto possui mais de 1 frentista registrado na janela
            if ratio >= self.cfg.exclusivity_min_ratio and len(attendants_per_station[posto_id]) >= 2:
                posto_nome = next((g["posto_nome"] for g in grp if g["id_posto"] == posto_id), "")
                nome_frent = next(
                    (g.get("nome_frentista") for g in grp if str(g.get("cpf_frentista")) == top_att and g.get("nome_frentista")),
                    None,
                )
                nome_cust = next((g.get("cliente_nome") for g in grp if g.get("cliente_nome")), None)
                frent_lbl = f"{nome_frent} ({mask_cpf(top_att)})" if nome_frent else str(mask_cpf(top_att))
                cust_lbl = f"{nome_cust} (ID {cid})" if nome_cust else cid
                alerts.append(
                    {
                        "dedup_key": f"EXCLUSIVIDADE_CPF_FRENTISTA:{data_inicio.isoformat()}:{data_fim.isoformat()}:{cid}:{top_att}",
                        "rule_code": "EXCLUSIVIDADE_CPF_FRENTISTA",
                        "severity": "investigar",
                        "risk_score": 75,
                        "id_posto": posto_id,
                        "posto_nome": posto_nome,
                        "data_referencia": data_fim.isoformat(),
                        "id_tx_pessoa": cid,
                        "cpf_frentista": top_att,
                        "summary": (
                            f"Cliente {cust_lbl} foi atendido em {top_cnt}/{len(grp)} ({ratio * 100:.0f}%) "
                            f"das visitas exclusivamente pelo frentista {frent_lbl}."
                        ),
                        "evidence": {
                            "nome_frentista": nome_frent,
                            "visitas_totais": len(grp),
                            "visitas_com_frentista": top_cnt,
                            "proporcao_pct": round(ratio * 100.0, 2),
                            "frentistas_no_posto": len(attendants_per_station[posto_id]),
                            "id_operacoes": [g["id_operacao"] for g in grp[-10:]],
                            "operacoes": [_op_brief(g) for g in grp[-10:]],
                        },
                    }
                )
        return alerts

    def _rule_atypical_volume(
        self,
        ops: list[dict[str, Any]],
        customer_medians: dict[str, float],
        fleet_ids: set[str],
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for op in ops:
            cid = str(op["id_tx_pessoa"])
            if cid in fleet_ids:
                continue
            litros = float(op["litros"])
            if litros <= 0:
                continue

            id_prod = int(op["id_produto"])
            tank_limit = self.cfg.max_liters_diesel if id_prod in DIESEL_PRODUCT_IDS else self.cfg.max_liters_light_fuel
            exceeds_tank = litros > tank_limit

            med = customer_medians.get(cid)
            exceeds_history = med is not None and med >= 5.0 and litros >= 40.0 and litros >= med * self.cfg.volume_median_multiplier

            if not exceeds_tank and not exceeds_history:
                continue

            severity = "alta" if exceeds_tank else "investigar"
            score = 85 if exceeds_tank else 68
            motivo = (
                f"acima do teto de {tank_limit:.0f}L para {op['produto']}"
                if exceeds_tank
                else f"{litros / med:.1f}x a mediana historica do cliente ({med:.1f}L)"
            )
            alerts.append(
                {
                    "dedup_key": f"VOLUME_ATIPICO:{op['id_operacao']}",
                    "rule_code": "VOLUME_ATIPICO",
                    "severity": severity,
                    "risk_score": score,
                    "id_posto": op["id_posto"],
                    "posto_nome": op["posto_nome"],
                    "data_referencia": op["data_dia"],
                    "id_tx_pessoa": cid,
                    "cpf_frentista": op.get("cpf_frentista"),
                    "summary": f"Volume atipico de {litros:.1f}L para cliente {cid} ({motivo}).",
                    "evidence": {
                        "operacao": _op_brief(op),
                        "mediana_historica_litros": round(med, 2) if med is not None else None,
                        "limite_tanque_litros": tank_limit,
                    },
                }
            )
        return alerts

    def _rule_atypical_discount(self, ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for op in ops:
            perc = float(op["perc_desconto"])
            if perc <= self.cfg.max_normal_discount_pct:
                continue
            alerts.append(
                {
                    "dedup_key": f"DESCONTO_FORA_PADRAO:{op['id_operacao']}",
                    "rule_code": "DESCONTO_FORA_PADRAO",
                    "severity": "investigar",
                    "risk_score": 72,
                    "id_posto": op["id_posto"],
                    "posto_nome": op["posto_nome"],
                    "data_referencia": op["data_dia"],
                    "id_tx_pessoa": str(op["id_tx_pessoa"]),
                    "cpf_frentista": op.get("cpf_frentista"),
                    "summary": (
                        f"Desconto de {perc:.2f}% (R$ {op['desconto']:.2f}) acima do teto "
                        f"de {self.cfg.max_normal_discount_pct:.1f}% no posto {op['id_posto']}."
                    ),
                    "evidence": {"operacao": _op_brief(op), "perc_desconto": perc},
                }
            )
        return alerts

    def _rule_odd_hours(self, ops: list[dict[str, Any]], fleet_ids: set[str]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        by_cust_day: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for op in ops:
            cid = str(op["id_tx_pessoa"])
            if cid in fleet_ids:
                continue
            if self.cfg.odd_hour_start <= int(op["hora"]) <= self.cfg.odd_hour_end:
                by_cust_day[(cid, op["data_dia"])].append(op)

        for (cid, dia), grp in by_cust_day.items():
            if len(grp) < self.cfg.odd_hour_min_repeats:
                continue
            alerts.append(
                {
                    "dedup_key": f"HORARIO_ATIPICO:{dia}:{cid}",
                    "rule_code": "HORARIO_ATIPICO",
                    "severity": "investigar" if len(grp) >= 3 else "atencao",
                    "risk_score": 70 if len(grp) >= 3 else 45,
                    "id_posto": grp[0]["id_posto"],
                    "posto_nome": grp[0]["posto_nome"],
                    "data_referencia": dia,
                    "id_tx_pessoa": cid,
                    "cpf_frentista": grp[0].get("cpf_frentista"),
                    "summary": (
                        f"Cliente {cid} realizou {len(grp)} abastecimentos na madrugada "
                        f"({self.cfg.odd_hour_start:02d}h-{self.cfg.odd_hour_end:02d}h) em {dia}."
                    ),
                    "evidence": _build_group_evidence(grp, _min_gap_minutes(grp)),
                }
            )
        return alerts

    def _rule_reversals_and_manual(self, ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        reversals_by_station_day: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
        manuals_by_station_day: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)

        for op in ops:
            is_reversal = op["operacao_tipo"] != "CONSUMO" or int(op["operacao_contrapartida_id"]) > 0
            if is_reversal:
                reversals_by_station_day[(op["id_posto"], op["data_dia"])].append(op)
            if int(op["manual"]) == 1:
                manuals_by_station_day[(op["id_posto"], op["data_dia"])].append(op)

        for (posto_id, dia), grp in reversals_by_station_day.items():
            if len(grp) < self.cfg.reversals_day_attention:
                continue
            alerts.append(
                {
                    "dedup_key": f"ESTORNO_CANCELAMENTO:{dia}:{posto_id}",
                    "rule_code": "ESTORNO_CANCELAMENTO",
                    "severity": "alta" if len(grp) >= self.cfg.reversals_day_attention * 2 else "investigar",
                    "risk_score": 82 if len(grp) >= self.cfg.reversals_day_attention * 2 else 65,
                    "id_posto": posto_id,
                    "posto_nome": grp[0]["posto_nome"],
                    "data_referencia": dia,
                    "id_tx_pessoa": None,
                    "cpf_frentista": None,
                    "summary": f"Posto {posto_id} teve {len(grp)} estornos/cancelamentos em {dia}.",
                    "evidence": {"quantidade": len(grp), "operacoes": [_op_brief(g) for g in grp[:15]]},
                }
            )

        for (posto_id, dia), grp in manuals_by_station_day.items():
            if len(grp) < self.cfg.manual_ops_day_attention:
                continue
            alerts.append(
                {
                    "dedup_key": f"MANUAL_ATIPICO:{dia}:{posto_id}",
                    "rule_code": "MANUAL_ATIPICO",
                    "severity": "investigar",
                    "risk_score": 65,
                    "id_posto": posto_id,
                    "posto_nome": grp[0]["posto_nome"],
                    "data_referencia": dia,
                    "id_tx_pessoa": None,
                    "cpf_frentista": None,
                    "summary": f"Posto {posto_id} registrou {len(grp)} operacoes manuais em {dia}.",
                    "evidence": {"quantidade": len(grp), "operacoes": [_op_brief(g) for g in grp[:15]]},
                }
            )
        return alerts

    def _rule_native_fraud_flag(self, ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for op in ops:
            if int(op["fraude_nativa"]) != 1:
                continue
            alerts.append(
                {
                    "dedup_key": f"FRAUDE_NATIVA_GAS4YOU:{op['id_operacao']}",
                    "rule_code": "FRAUDE_NATIVA_GAS4YOU",
                    "severity": "alta",
                    "risk_score": 95,
                    "id_posto": op["id_posto"],
                    "posto_nome": op["posto_nome"],
                    "data_referencia": op["data_dia"],
                    "id_tx_pessoa": str(op["id_tx_pessoa"]),
                    "cpf_frentista": op.get("cpf_frentista"),
                    "summary": f"Operacao {op['id_operacao']} sinalizada com fraude='S' pela propria GAS4YOU.",
                    "evidence": {"operacao": _op_brief(op)},
                }
            )
        return alerts

    def _rule_shift_change_burst(
        self,
        ops: list[dict[str, Any]],
        first_seen_by_customer: dict[str, date],
        fleet_ids: set[str],
    ) -> list[dict[str, Any]]:
        """
        Regra dedicada `RAJADA_FECHAMENTO_TURNO` (alta prioridade):
        Detecta contas novas (<= shift_burst_new_account_max_days) com multiplos
        lancamentos de combustiveis distintos em < 3 minutos proximos a virada de turno.
        """
        alerts: list[dict[str, Any]] = []
        max_gap_secs = self.cfg.shift_burst_max_minutes * 60.0

        by_cust_station: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        for op in ops:
            cid = str(op["id_tx_pessoa"])
            if cid in fleet_ids:
                continue
            by_cust_station[(cid, int(op["id_posto"]))].append(op)

        for (cid, posto_id), grp in by_cust_station.items():
            if len(grp) < 2:
                continue
            first_seen = first_seen_by_customer.get(cid)

            # Constroi clusters consecutivos dentro de janela de turno com intervalo < 3 min
            clusters: list[tuple[str, list[dict[str, Any]]]] = []
            curr_cluster: list[dict[str, Any]] = []
            curr_window: Optional[str] = None
            prev_dt: Optional[datetime] = None

            for op in grp:
                dt = _parse_dt(op["data_hora"])
                if dt is None:
                    continue
                window_label = _match_shift_window(dt, self.cfg.shift_burst_windows)
                if window_label is None:
                    if len(curr_cluster) >= 2 and curr_window is not None:
                        clusters.append((curr_window, curr_cluster))
                    curr_cluster = []
                    curr_window = None
                    prev_dt = None
                    continue

                if (
                    curr_cluster
                    and prev_dt is not None
                    and window_label == curr_window
                    and 0 <= (dt - prev_dt).total_seconds() < max_gap_secs
                ):
                    curr_cluster.append(op)
                else:
                    if len(curr_cluster) >= 2 and curr_window is not None:
                        clusters.append((curr_window, curr_cluster))
                    curr_cluster = [op]
                    curr_window = window_label
                prev_dt = dt

            if len(curr_cluster) >= 2 and curr_window is not None:
                clusters.append((curr_window, curr_cluster))

            for window_label, cluster in clusters:
                op_day = date.fromisoformat(cluster[0]["data_dia"])
                age_days = (op_day - first_seen).days if first_seen is not None else 0
                if age_days > self.cfg.shift_burst_new_account_max_days:
                    continue

                distinct_fuels = {
                    str(o["id_produto"]) if int(o.get("id_produto") or 0) > 0 else (o.get("produto") or "").strip().lower()
                    for o in cluster
                    if int(o.get("id_produto") or 0) > 0 or (o.get("produto") or "").strip()
                }
                if len(distinct_fuels) < self.cfg.shift_burst_min_distinct_fuels:
                    continue

                t_start = _parse_dt(cluster[0]["data_hora"])
                t_end = _parse_dt(cluster[-1]["data_hora"])
                dur_secs = round((t_end - t_start).total_seconds(), 1) if (t_start and t_end) else 0.0
                total_litros = round(sum(float(o["litros"]) for o in cluster), 2)
                total_valor = round(sum(float(o["total"]) for o in cluster), 2)
                total_desc = round(sum(float(o["desconto"]) for o in cluster), 2)
                fuel_names = sorted({o["produto"] for o in cluster if o.get("produto")})
                frentistas = sorted({o["cpf_frentista"] for o in cluster if o.get("cpf_frentista")})

                alerts.append(
                    {
                        "dedup_key": f"RAJADA_FECHAMENTO_TURNO:{cluster[0]['id_operacao']}:{cluster[-1]['id_operacao']}",
                        "rule_code": "RAJADA_FECHAMENTO_TURNO",
                        "severity": "alta",
                        "risk_score": 96,
                        "id_posto": posto_id,
                        "posto_nome": cluster[0]["posto_nome"],
                        "data_referencia": cluster[0]["data_dia"],
                        "id_tx_pessoa": cid,
                        "cpf_frentista": frentistas[0] if len(frentistas) == 1 else None,
                        "summary": (
                            f"Conta nova ({age_days}d) {cid} disparou rajada de {len(cluster)} abastecimentos "
                            f"({len(distinct_fuels)} combustiveis: {', '.join(fuel_names)}) em {dur_secs:.0f}s "
                            f"na janela {window_label} ({total_litros:.1f}L / R$ {total_valor:.2f} / desc. R$ {total_desc:.2f})."
                        ),
                        "evidence": {
                            "idade_conta_dias": age_days,
                            "janela_turno": window_label,
                            "duracao_segundos": dur_secs,
                            "combustiveis_distintos": fuel_names,
                            "quantidade": len(cluster),
                            "total_litros": total_litros,
                            "total_valor": total_valor,
                            "total_desconto": total_desc,
                            "min_intervalo_minutos": _min_gap_minutes(cluster),
                            "operacoes": [_op_brief(o) for o in cluster],
                        },
                    }
                )
        return alerts

    # -- Painel e Rankings -----------------------------------------------------

    def get_dashboard(
        self,
        *,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        id_posto: Optional[int] = None,
    ) -> dict[str, Any]:
        """Retorna indicadores consolidados para o Painel de Auditoria (filtraveis por periodo/posto)."""
        op_clauses = ["1=1"]
        op_params: list[Any] = []
        al_clauses = ["1=1"]
        al_params: list[Any] = []

        if data_inicio is not None:
            op_clauses.append("data_dia >= ?")
            op_params.append(data_inicio.isoformat())
            al_clauses.append("data_referencia >= ?")
            al_params.append(data_inicio.isoformat())
        if data_fim is not None:
            op_clauses.append("data_dia <= ?")
            op_params.append(data_fim.isoformat())
            al_clauses.append("data_referencia <= ?")
            al_params.append(data_fim.isoformat())
        if id_posto is not None:
            op_clauses.append("id_posto = ?")
            op_params.append(id_posto)
            al_clauses.append("id_posto = ?")
            al_params.append(id_posto)

        op_where = " AND ".join(op_clauses)
        al_where = " AND ".join(al_clauses)

        with self.store.connect() as conn:
            total_ops = conn.execute(f"SELECT COUNT(*) AS n FROM operations WHERE {op_where}", op_params).fetchone()["n"]
            ops_com_frentista = conn.execute(
                f"SELECT COUNT(*) AS n FROM operations WHERE {op_where} AND cpf_frentista IS NOT NULL",
                op_params,
            ).fetchone()["n"]

            status_rows = conn.execute(
                f"SELECT status, COUNT(*) AS n FROM audit_alerts WHERE {al_where} GROUP BY status",
                al_params,
            ).fetchall()
            by_status = {r["status"]: r["n"] for r in status_rows}

            sev_rows = conn.execute(
                f"SELECT severity, COUNT(*) AS n FROM audit_alerts WHERE {al_where} AND status IN ('aberta', 'em_analise') GROUP BY severity",
                al_params,
            ).fetchall()
            open_by_sev = {r["severity"]: r["n"] for r in sev_rows}

            rule_rows = conn.execute(
                f"SELECT rule_code, COUNT(*) AS n FROM audit_alerts WHERE {al_where} GROUP BY rule_code ORDER BY n DESC",
                al_params,
            ).fetchall()
            by_rule = {r["rule_code"]: r["n"] for r in rule_rows}

            posto_rows = conn.execute(
                f"""
                SELECT id_posto,
                       MAX(posto_nome) AS posto_nome,
                       COUNT(*) AS total_alertas,
                       SUM(CASE WHEN status IN ('aberta', 'em_analise') THEN 1 ELSE 0 END) AS pendentes,
                       SUM(CASE WHEN severity = 'alta' AND status IN ('aberta', 'em_analise') THEN 1 ELSE 0 END) AS alta_prioridade
                FROM audit_alerts
                WHERE {al_where}
                GROUP BY id_posto
                ORDER BY alta_prioridade DESC, pendentes DESC
                """,
                al_params,
            ).fetchall()

            cpfs_repetidos = conn.execute(
                f"SELECT COUNT(DISTINCT id_tx_pessoa) AS n FROM audit_alerts WHERE {al_where} AND rule_code IN ('CPF_REPETIDO_DIA', 'CPF_REPETIDO_FRENTISTA_DIA')",
                al_params,
            ).fetchone()["n"]

            fin_summary, fin_by_posto_mes, fin_by_posto = self._compute_financial_impact(
                conn, data_inicio=data_inicio, data_fim=data_fim, id_posto=id_posto
            )

            all_postos_rows = conn.execute(
                """
                SELECT id_posto, MAX(posto_nome) AS posto_nome
                FROM (
                    SELECT id_posto, posto_nome FROM operations WHERE id_posto IS NOT NULL
                    UNION ALL
                    SELECT id_posto, posto_nome FROM audit_alerts WHERE id_posto IS NOT NULL
                )
                GROUP BY id_posto
                ORDER BY id_posto ASC
                """
            ).fetchall()
            postos_disponiveis = [
                {"id_posto": int(r["id_posto"]), "posto_nome": r["posto_nome"] or str(r["id_posto"])}
                for r in all_postos_rows
            ]
            max_day_row = conn.execute("SELECT MAX(data_dia) AS max_d FROM operations").fetchone()
            data_max_operacao = max_day_row["max_d"] if max_day_row else None

        ocorrencias_posto = []
        for r in posto_rows:
            item = dict(r)
            p_fin = fin_by_posto.get(item["id_posto"], {})
            item["total_desconto_rs"] = p_fin.get("total_desconto_rs", 0.0)
            item["total_valor_rs"] = p_fin.get("total_valor_rs", 0.0)
            item["operacoes_unicas_alerta"] = p_fin.get("operacoes_unicas", 0)
            ocorrencias_posto.append(item)

        return {
            "aviso_governanca": (
                "Indicadores de auditoria sinalizam anomalias para verificacao humana "
                "e NAO constituem prova de fraude ou culpa."
            ),
            "filtros": {
                "data_inicio": data_inicio.isoformat() if data_inicio else None,
                "data_fim": data_fim.isoformat() if data_fim else None,
                "id_posto": id_posto,
            },
            "data_max_operacao": data_max_operacao,
            "postos_disponiveis": postos_disponiveis,
            "total_abastecimentos_analisados": total_ops,
            "cobertura_cpf_frentista_pct": round((ops_com_frentista / total_ops) * 100.0, 2) if total_ops else 0.0,
            "cpfs_com_repeticao_sinalizada": cpfs_repetidos,
            "alertas_pendentes": by_status.get("aberta", 0) + by_status.get("em_analise", 0),
            "alertas_concluidos": (
                by_status.get("justificada_frota", 0)
                + by_status.get("justificada_outro", 0)
                + by_status.get("confirmada", 0)
            ),
            "pendentes_por_severidade": open_by_sev,
            "por_status": by_status,
            "por_regra": by_rule,
            "resumo_financeiro": fin_summary,
            "impacto_financeiro_por_posto_mes": fin_by_posto_mes,
            "ocorrencias_por_posto": ocorrencias_posto,
            "ranking_frentistas": self.get_attendant_ranking(
                limit=50, id_posto=id_posto, data_inicio=data_inicio, data_fim=data_fim
            ),
        }

    def _compute_financial_impact(
        self,
        conn: Any,
        *,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        id_posto: Optional[int] = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], dict[int, dict[str, Any]]]:
        """
        Calcula o impacto financeiro real em R$ de descontos concedidos em operacoes
        sinalizadas (excluindo alertas ja justificados), deduplicado por `id_operacao`
        para nunca contar o mesmo abastecimento duas vezes, agrupado por posto e mes.
        """
        clauses = ["status NOT IN ('justificada_frota', 'justificada_outro')"]
        params: list[Any] = []
        if data_inicio is not None:
            clauses.append("data_referencia >= ?")
            params.append(data_inicio.isoformat())
        if data_fim is not None:
            clauses.append("data_referencia <= ?")
            params.append(data_fim.isoformat())
        if id_posto is not None:
            clauses.append("id_posto = ?")
            params.append(id_posto)

        alert_rows = conn.execute(
            f"""
            SELECT id_posto, posto_nome, substr(data_referencia, 1, 7) AS mes, evidence_json
            FROM audit_alerts
            WHERE {' AND '.join(clauses)}
            """,
            params,
        ).fetchall()

        op_ids_all: set[int] = set()
        alerts_per_posto_mes: Counter[tuple[str, int]] = Counter()
        posto_names: dict[int, str] = {}

        for row in alert_rows:
            posto_id = row["id_posto"]
            mes = row["mes"]
            if posto_id is not None and mes:
                alerts_per_posto_mes[(mes, int(posto_id))] += 1
                if row["posto_nome"]:
                    posto_names[int(posto_id)] = row["posto_nome"]
            try:
                ev = json.loads(row["evidence_json"])
            except (TypeError, ValueError):
                ev = {}
            op_ids_all.update(_extract_alert_op_ids(ev))

        if not op_ids_all:
            return (
                {"total_desconto_rs": 0.0, "total_valor_rs": 0.0, "total_litros": 0.0, "operacoes_unicas": 0},
                [],
                {},
            )

        # Consulta operacoes unicas em lotes seguros para limite de parametros SQLite
        op_id_list = sorted(op_ids_all)
        ops_data: list[dict[str, Any]] = []
        chunk_size = 500
        for i in range(0, len(op_id_list), chunk_size):
            chunk = op_id_list[i : i + chunk_size]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT id_operacao, id_posto, posto_nome, substr(data_dia, 1, 7) AS mes,
                       desconto, total, litros
                FROM operations
                WHERE id_operacao IN ({placeholders})
                """,
                chunk,
            ).fetchall()
            ops_data.extend(dict(r) for r in rows)

        by_posto_mes: dict[tuple[str, int], dict[str, Any]] = {}
        by_posto: dict[int, dict[str, Any]] = {}
        total_desc = 0.0
        total_val = 0.0
        total_lit = 0.0

        for op in ops_data:
            mes = op["mes"]
            pid = int(op["id_posto"])
            pnome = posto_names.get(pid) or op["posto_nome"] or str(pid)
            desc = float(op["desconto"] or 0.0)
            val = float(op["total"] or 0.0)
            lit = float(op["litros"] or 0.0)

            total_desc += desc
            total_val += val
            total_lit += lit

            bucket = by_posto_mes.setdefault(
                (mes, pid),
                {
                    "mes": mes,
                    "id_posto": pid,
                    "posto_nome": pnome,
                    "qtd_alertas": alerts_per_posto_mes.get((mes, pid), 0),
                    "operacoes_unicas": 0,
                    "total_desconto_rs": 0.0,
                    "total_valor_rs": 0.0,
                    "total_litros": 0.0,
                },
            )
            bucket["operacoes_unicas"] += 1
            bucket["total_desconto_rs"] += desc
            bucket["total_valor_rs"] += val
            bucket["total_litros"] += lit

            p_bucket = by_posto.setdefault(
                pid,
                {"operacoes_unicas": 0, "total_desconto_rs": 0.0, "total_valor_rs": 0.0, "total_litros": 0.0},
            )
            p_bucket["operacoes_unicas"] += 1
            p_bucket["total_desconto_rs"] += desc
            p_bucket["total_valor_rs"] += val
            p_bucket["total_litros"] += lit

        fin_list = []
        for b in by_posto_mes.values():
            b["total_desconto_rs"] = round(b["total_desconto_rs"], 2)
            b["total_valor_rs"] = round(b["total_valor_rs"], 2)
            b["total_litros"] = round(b["total_litros"], 2)
            fin_list.append(b)
        fin_list.sort(key=lambda x: (x["mes"], x["total_desconto_rs"]), reverse=True)

        for pb in by_posto.values():
            pb["total_desconto_rs"] = round(pb["total_desconto_rs"], 2)
            pb["total_valor_rs"] = round(pb["total_valor_rs"], 2)
            pb["total_litros"] = round(pb["total_litros"], 2)

        summary = {
            "total_desconto_rs": round(total_desc, 2),
            "total_valor_rs": round(total_val, 2),
            "total_litros": round(total_lit, 2),
            "operacoes_unicas": len(ops_data),
        }
        return summary, fin_list, by_posto

    def get_attendant_ranking(
        self,
        *,
        limit: int = 20,
        id_posto: Optional[int] = None,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        priority: Optional[str] = None,
        search: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Ranking de anomalias por frentista (filtravel por posto, periodo, prioridade e busca)."""
        op_clauses = ["cpf_frentista IS NOT NULL"]
        op_params: list[Any] = []
        al_clauses = ["cpf_frentista IS NOT NULL"]
        al_params: list[Any] = []

        if id_posto is not None:
            op_clauses.append("id_posto = ?")
            op_params.append(id_posto)
            al_clauses.append("id_posto = ?")
            al_params.append(id_posto)
        if data_inicio is not None:
            op_clauses.append("data_dia >= ?")
            op_params.append(data_inicio.isoformat())
            al_clauses.append("data_referencia >= ?")
            al_params.append(data_inicio.isoformat())
        if data_fim is not None:
            op_clauses.append("data_dia <= ?")
            op_params.append(data_fim.isoformat())
            al_clauses.append("data_referencia <= ?")
            al_params.append(data_fim.isoformat())

        with self.store.connect() as conn:
            ops_rows = conn.execute(
                f"""
                SELECT cpf_frentista,
                       MAX(nome_frentista) AS nome_frentista,
                       MAX(id_posto) AS id_posto_principal,
                       MAX(posto_nome) AS posto_nome,
                       COUNT(*) AS abastecimentos
                FROM operations
                WHERE {' AND '.join(op_clauses)}
                GROUP BY cpf_frentista
                """,
                op_params,
            ).fetchall()

            alert_rows = conn.execute(
                f"""
                SELECT cpf_frentista,
                       COUNT(*) AS total_alertas,
                       SUM(CASE WHEN status IN ('aberta', 'em_analise') THEN 1 ELSE 0 END) AS alertas_pendentes,
                       SUM(CASE WHEN severity = 'alta' AND status IN ('aberta', 'em_analise') THEN 1 ELSE 0 END) AS alertas_alta,
                       MAX(risk_score) AS max_risk_score
                FROM audit_alerts
                WHERE {' AND '.join(al_clauses)}
                GROUP BY cpf_frentista
                """,
                al_params,
            ).fetchall()

        alerts_map = {r["cpf_frentista"]: dict(r) for r in alert_rows}
        search_q = (search or "").strip().lower()
        ranking: list[dict[str, Any]] = []
        for row in ops_rows:
            cpf = row["cpf_frentista"]
            al = alerts_map.get(cpf, {})
            pendentes = int(al.get("alertas_pendentes") or 0)
            altas = int(al.get("alertas_alta") or 0)
            if altas >= 2 or pendentes >= 10:
                prioridade = "alta"
            elif altas >= 1 or pendentes >= 4:
                prioridade = "media"
            else:
                prioridade = "baixa"

            if priority and prioridade != priority:
                continue

            nome = row["nome_frentista"] or "Nao informado"
            masked = mask_cpf(cpf) or ""
            if search_q and search_q not in nome.lower() and search_q not in masked.lower():
                continue

            ranking.append(
                {
                    "frentista_mascarado": masked,
                    "nome_frentista": nome,
                    "id_posto_principal": row["id_posto_principal"],
                    "posto_nome": row["posto_nome"] or "",
                    "abastecimentos": int(row["abastecimentos"]),
                    "alertas_pendentes": pendentes,
                    "alertas_totais": int(al.get("total_alertas") or 0),
                    "alertas_alta_prioridade": altas,
                    "prioridade_verificacao": prioridade,
                }
            )

        ranking.sort(
            key=lambda x: (
                {"alta": 3, "media": 2, "baixa": 1}[x["prioridade_verificacao"]],
                x["alertas_pendentes"],
                x["alertas_totais"],
            ),
            reverse=True,
        )
        return ranking[:limit]

    def list_alerts(
        self,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        id_posto: Optional[int] = None,
        rule_code: Optional[str] = None,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        search: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if status:
            clauses.append("a.status = ?")
            params.append(status)
        if severity:
            clauses.append("a.severity = ?")
            params.append(severity)
        if id_posto is not None:
            clauses.append("a.id_posto = ?")
            params.append(id_posto)
        if rule_code:
            clauses.append("a.rule_code = ?")
            params.append(rule_code)
        if data_inicio is not None:
            clauses.append("a.data_referencia >= ?")
            params.append(data_inicio.isoformat())
        if data_fim is not None:
            clauses.append("a.data_referencia <= ?")
            params.append(data_fim.isoformat())
        if search and search.strip():
            q = f"%{search.strip()}%"
            clauses.append(
                "(CAST(a.id AS TEXT) LIKE ? OR COALESCE(a.id_tx_pessoa, '') LIKE ? "
                "OR a.summary LIKE ? OR COALESCE(a.posto_nome, '') LIKE ? "
                "OR COALESCE(c.nome, '') LIKE ? "
                "OR EXISTS (SELECT 1 FROM operations o WHERE o.cpf_frentista = a.cpf_frentista AND o.nome_frentista LIKE ?))"
            )
            params.extend([q, q, q, q, q, q])

        sql = f"""
        SELECT a.*, c.nome AS cliente_nome_cadastro
        FROM audit_alerts a
        LEFT JOIN customers c ON c.id_tx_pessoa = a.id_tx_pessoa
        WHERE {' AND '.join(clauses)}
        ORDER BY a.risk_score DESC, a.data_referencia DESC, a.id DESC
        LIMIT ?
        """
        params.append(limit)
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()

            parsed: list[tuple[dict[str, Any], Optional[str]]] = []
            op_ids_needed: set[int] = set()
            person_ids_needed: set[str] = set()
            frentista_cpfs_needed: set[str] = set()

            for r in rows:
                item = dict(r)
                raw_cpf_frent = item.pop("cpf_frentista", None)
                item["cpf_frentista_mascarado"] = mask_cpf(raw_cpf_frent)
                ev = json.loads(item.pop("evidence_json"))
                item["evidence"] = ev
                op_ids_needed.update(_extract_alert_op_ids(ev))
                if isinstance(ev, dict) and isinstance(ev.get("top3_clientes"), list):
                    for tc in ev["top3_clientes"]:
                        if isinstance(tc, dict) and tc.get("id_tx_pessoa"):
                            person_ids_needed.add(str(tc["id_tx_pessoa"]))
                if item.get("id_tx_pessoa"):
                    person_ids_needed.add(str(item["id_tx_pessoa"]))
                if raw_cpf_frent:
                    frentista_cpfs_needed.add(str(raw_cpf_frent))
                parsed.append((item, raw_cpf_frent))

            # Hidrata operacoes em lote (nome do posto, nome do cliente, nome do frentista, hora)
            ops_map: dict[int, dict[str, Any]] = {}
            if op_ids_needed:
                op_id_list = sorted(op_ids_needed)
                for i in range(0, len(op_id_list), 500):
                    chunk = op_id_list[i : i + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    for orow in conn.execute(
                        f"""
                        SELECT id_operacao, id_posto, posto_nome, data_hora,
                               id_tx_pessoa, cliente_nome, cpf_frentista, nome_frentista,
                               produto, litros, total, desconto, perc_desconto
                        FROM operations
                        WHERE id_operacao IN ({placeholders})
                        """,
                        chunk,
                    ).fetchall():
                        od = dict(orow)
                        ops_map[int(od["id_operacao"])] = od
                        if od.get("id_tx_pessoa"):
                            person_ids_needed.add(str(od["id_tx_pessoa"]))

            # Nomes de clientes cadastrados
            customers_name_map: dict[str, str] = {}
            if person_ids_needed:
                pid_list = sorted(person_ids_needed)
                for i in range(0, len(pid_list), 500):
                    chunk = pid_list[i : i + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    for crow in conn.execute(
                        f"SELECT id_tx_pessoa, nome FROM customers WHERE id_tx_pessoa IN ({placeholders})",
                        chunk,
                    ).fetchall():
                        if crow["nome"]:
                            customers_name_map[str(crow["id_tx_pessoa"])] = str(crow["nome"]).strip()

            # Nomes de frentistas conhecidos por CPF
            frentista_name_map: dict[str, str] = {}
            if frentista_cpfs_needed:
                f_list = sorted(frentista_cpfs_needed)
                for i in range(0, len(f_list), 500):
                    chunk = f_list[i : i + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    for frow in conn.execute(
                        f"""
                        SELECT cpf_frentista, MAX(nome_frentista) AS nome_frentista
                        FROM operations
                        WHERE cpf_frentista IN ({placeholders}) AND nome_frentista IS NOT NULL
                        GROUP BY cpf_frentista
                        """,
                        chunk,
                    ).fetchall():
                        if frow["nome_frentista"]:
                            frentista_name_map[str(frow["cpf_frentista"])] = str(frow["nome_frentista"]).strip()

            # Mapa de fallback de nomes dos postos
            posto_name_map: dict[int, str] = {}
            for prow in conn.execute(
                "SELECT id_posto, MAX(posto_nome) AS posto_nome FROM operations WHERE posto_nome IS NOT NULL GROUP BY id_posto"
            ).fetchall():
                if prow["posto_nome"]:
                    posto_name_map[int(prow["id_posto"])] = str(prow["posto_nome"]).strip()

        def _hydrate_op(o: dict[str, Any]) -> None:
            oid = o.get("id_operacao")
            db_op = ops_map.get(int(oid)) if oid is not None else None
            pid = db_op["id_posto"] if db_op else o.get("id_posto")
            dh = (db_op["data_hora"] if db_op else o.get("data_hora")) or ""
            o["data_hora"] = dh
            o["data"] = dh[:10] if len(dh) >= 10 else ""
            o["hora"] = dh[11:19] if len(dh) >= 19 else (dh[11:] if len(dh) > 11 else "")
            if pid is not None:
                o["id_posto"] = int(pid)
                o["posto_nome"] = (
                    (db_op.get("posto_nome") if db_op else None)
                    or o.get("posto_nome")
                    or posto_name_map.get(int(pid))
                    or f"Posto {pid}"
                )
            cid = str(db_op["id_tx_pessoa"]) if (db_op and db_op.get("id_tx_pessoa")) else (str(o["id_tx_pessoa"]) if o.get("id_tx_pessoa") else None)
            if cid:
                o["id_tx_pessoa"] = cid
                o["cliente_nome"] = (
                    customers_name_map.get(cid)
                    or (db_op.get("cliente_nome") if db_op else None)
                    or o.get("cliente_nome")
                    or ""
                ).strip()
            if db_op:
                o["nome_frentista"] = (db_op.get("nome_frentista") or "").strip() or None
                o["cpf_frentista_mascarado"] = mask_cpf(db_op.get("cpf_frentista"))
                o["desconto"] = round(float(db_op.get("desconto") or 0.0), 2)
                o["perc_desconto"] = round(float(db_op.get("perc_desconto") or 0.0), 2)
            else:
                o.setdefault("nome_frentista", None)

        result = []
        for item, raw_cpf_frent in parsed:
            ev = item["evidence"]
            hydrated_ops: list[dict[str, Any]] = []
            if isinstance(ev, dict):
                if isinstance(ev.get("operacoes"), list):
                    for o in ev["operacoes"]:
                        if isinstance(o, dict):
                            _hydrate_op(o)
                            hydrated_ops.append(o)
                if isinstance(ev.get("operacao"), dict):
                    _hydrate_op(ev["operacao"])
                    hydrated_ops.append(ev["operacao"])
                for key in ("operacao_1", "operacao_2"):
                    if isinstance(ev.get(key), dict):
                        _hydrate_op(ev[key])
                        hydrated_ops.append(ev[key])

            cid_alert = str(item["id_tx_pessoa"]) if item.get("id_tx_pessoa") else None
            cliente_nome = (
                (item.pop("cliente_nome_cadastro", None) or "").strip()
                or (customers_name_map.get(cid_alert) if cid_alert else "")
                or next((o.get("cliente_nome") for o in hydrated_ops if o.get("cliente_nome")), "")
            )
            item["cliente_nome"] = cliente_nome or None

            nome_frent = (
                (frentista_name_map.get(str(raw_cpf_frent)) if raw_cpf_frent else None)
                or (ev.get("nome_frentista") if isinstance(ev, dict) else None)
                or next((o.get("nome_frentista") for o in hydrated_ops if o.get("nome_frentista")), None)
            )
            item["nome_frentista"] = nome_frent

            # Hidrata top3_clientes e resumo com o nome real do frentista (inclusive alertas antigos)
            if isinstance(ev, dict):
                if nome_frent and not ev.get("nome_frentista"):
                    ev["nome_frentista"] = nome_frent
                if isinstance(ev.get("top3_clientes"), list):
                    for tc in ev["top3_clientes"]:
                        if isinstance(tc, dict) and tc.get("id_tx_pessoa") and not tc.get("cliente_nome"):
                            tc["cliente_nome"] = customers_name_map.get(str(tc["id_tx_pessoa"]), "")

            cpf_masc = item.get("cpf_frentista_mascarado")
            if nome_frent and cpf_masc and nome_frent not in (item.get("summary") or ""):
                item["summary"] = (item.get("summary") or "").replace(
                    f"({cpf_masc})", f"{nome_frent} ({cpf_masc})"
                )
                if nome_frent not in item["summary"]:
                    item["summary"] = item["summary"].replace(cpf_masc, f"{nome_frent} ({cpf_masc})")

            if item.get("id_posto") is not None and not item.get("posto_nome"):
                item["posto_nome"] = posto_name_map.get(int(item["id_posto"]))

            result.append(item)
        return result


def _min_gap_minutes(grp: list[dict[str, Any]]) -> Optional[float]:
    times = sorted(t for t in (_parse_dt(g["data_hora"]) for g in grp) if t is not None)
    if len(times) < 2:
        return None
    gaps = [(b - a).total_seconds() / 60.0 for a, b in zip(times, times[1:])]
    return round(min(gaps), 2)


def _op_brief(op: dict[str, Any]) -> dict[str, Any]:
    dh = str(op.get("data_hora") or "")
    return {
        "id_operacao": op["id_operacao"],
        "id_posto": op["id_posto"],
        "posto_nome": (op.get("posto_nome") or "").strip() or None,
        "data_hora": dh,
        "data": dh[:10] if len(dh) >= 10 else "",
        "hora": dh[11:19] if len(dh) >= 19 else (dh[11:] if len(dh) > 11 else ""),
        "id_tx_pessoa": str(op.get("id_tx_pessoa") or ""),
        "cliente_nome": (op.get("cliente_nome") or "").strip(),
        "nome_frentista": (op.get("nome_frentista") or "").strip() or None,
        "produto": op["produto"],
        "litros": round(float(op["litros"]), 3),
        "total": round(float(op["total"]), 2),
        "desconto": round(float(op["desconto"]), 2),
        "perc_desconto": round(float(op["perc_desconto"]), 2),
        "cpf_frentista_mascarado": mask_cpf(op.get("cpf_frentista")),
    }


def _build_group_evidence(grp: list[dict[str, Any]], min_gap: Optional[float]) -> dict[str, Any]:
    return {
        "quantidade": len(grp),
        "total_litros": round(sum(float(g["litros"]) for g in grp), 3),
        "total_valor": round(sum(float(g["total"]) for g in grp), 2),
        "total_desconto": round(sum(float(g["desconto"]) for g in grp), 2),
        "min_intervalo_minutos": min_gap,
        "postos": sorted({int(g["id_posto"]) for g in grp}),
        "operacoes": [_op_brief(g) for g in grp[:15]],
    }


def _match_shift_window(dt: datetime, windows: tuple[tuple[str, str, str], ...]) -> Optional[str]:
    minute_of_day = dt.hour * 60 + dt.minute
    for start_hhmm, end_hhmm, label in windows:
        sh, sm = (int(x) for x in start_hhmm.split(":"))
        eh, em = (int(x) for x in end_hhmm.split(":"))
        if (sh * 60 + sm) <= minute_of_day <= (eh * 60 + em):
            return label
    return None


def _extract_alert_op_ids(ev: dict[str, Any]) -> set[int]:
    ids: set[int] = set()
    if not isinstance(ev, dict):
        return ids
    if isinstance(ev.get("operacoes"), list):
        for o in ev["operacoes"]:
            if isinstance(o, dict) and o.get("id_operacao"):
                ids.add(int(o["id_operacao"]))
    if isinstance(ev.get("operacao"), dict) and ev["operacao"].get("id_operacao"):
        ids.add(int(ev["operacao"]["id_operacao"]))
    for key in ("operacao_1", "operacao_2"):
        if isinstance(ev.get(key), dict) and ev[key].get("id_operacao"):
            ids.add(int(ev[key]["id_operacao"]))
    if isinstance(ev.get("id_operacoes"), list):
        for x in ev["id_operacoes"]:
            try:
                ids.add(int(x))
            except (TypeError, ValueError):
                pass
    return ids
