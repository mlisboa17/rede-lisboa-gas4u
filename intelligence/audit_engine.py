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

import hashlib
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
        alerts_to_save.extend(self._rule_old_account_incompatible_burst(consumo_ops, first_seen_by_customer, fleet_ids))
        alerts_to_save.extend(self._rule_daily_repeats(consumo_ops, fleet_ids))
        alerts_to_save.extend(self._rule_short_intervals_and_impossible_travel(consumo_ops, fleet_ids))
        alerts_to_save.extend(self._rule_attendant_concentration(consumo_ops, data_inicio, data_fim))
        alerts_to_save.extend(self._rule_customer_attendant_exclusivity(consumo_ops, fleet_ids, data_inicio, data_fim))
        alerts_to_save.extend(self._rule_attendant_customer_collusion(consumo_ops, fleet_ids, data_inicio, data_fim))
        alerts_to_save.extend(self._rule_atypical_volume(consumo_ops, customer_medians, fleet_ids))
        alerts_to_save.extend(self._rule_atypical_discount(consumo_ops))
        alerts_to_save.extend(self._rule_monthly_discount_cap(consumo_ops, fleet_ids))
        alerts_to_save.extend(self._rule_odd_hours(consumo_ops, fleet_ids))
        alerts_to_save.extend(self._rule_reversals_and_manual(ops))
        alerts_to_save.extend(self._rule_native_fraud_flag(ops))
        alerts_to_save.extend(self._rule_webposto_financial_divergence(consumo_ops))
        alerts_to_save.extend(self._rule_unmatched_webposto_on_synced_day(consumo_ops))
        alerts_to_save.extend(self._rule_zero_liter_consumption(consumo_ops))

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
            perc = float(op["perc_desconto"] or 0.0)
            desc_rs = float(op["desconto"] or 0.0)
            exceeds_pct = perc > self.cfg.max_normal_discount_pct
            exceeds_rs = desc_rs >= self.cfg.max_single_discount_rs
            if not exceeds_pct and not exceeds_rs:
                continue
            severity = "alta" if (exceeds_rs or perc >= 8.0) else "investigar"
            score = 86 if severity == "alta" else 74
            motivos = []
            if exceeds_pct:
                motivos.append(f"{perc:.2f}% > teto {self.cfg.max_normal_discount_pct:.1f}%")
            if exceeds_rs:
                motivos.append(f"R$ {desc_rs:.2f} >= teto R$ {self.cfg.max_single_discount_rs:.2f}")
            alerts.append(
                {
                    "dedup_key": f"DESCONTO_FORA_PADRAO:{op['id_operacao']}",
                    "rule_code": "DESCONTO_FORA_PADRAO",
                    "severity": severity,
                    "risk_score": score,
                    "id_posto": op["id_posto"],
                    "posto_nome": op["posto_nome"],
                    "data_referencia": op["data_dia"],
                    "id_tx_pessoa": str(op["id_tx_pessoa"]),
                    "cpf_frentista": op.get("cpf_frentista"),
                    "summary": (
                        f"Desconto atipico ({' e '.join(motivos)}) na operacao {op['id_operacao']} "
                        f"do posto {op['id_posto']} ({float(op['litros'] or 0):.1f}L / total R$ {float(op['total'] or 0):.2f})."
                    ),
                    "evidence": {
                        "operacao": _op_brief(op),
                        "perc_desconto": perc,
                        "desconto_rs": round(desc_rs, 2),
                    },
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

    def _rule_webposto_financial_divergence(self, ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Detecta operacoes onde o valor/desconto na GAS4YOU diverge do registro real no WebPosto."""
        alerts: list[dict[str, Any]] = []
        for op in ops:
            if int(op.get("webposto_confirmado") or 0) != 1:
                continue
            div_rs = float(op.get("webposto_divergencia_rs") or 0.0)
            if div_rs <= 1.0:
                continue
            alerts.append(
                {
                    "dedup_key": f"DIVERGENCIA_WEBPOSTO:{op['id_operacao']}",
                    "rule_code": "DIVERGENCIA_WEBPOSTO",
                    "severity": "alta",
                    "risk_score": 93,
                    "id_posto": op["id_posto"],
                    "posto_nome": op["posto_nome"],
                    "data_referencia": op["data_dia"],
                    "id_tx_pessoa": str(op["id_tx_pessoa"]),
                    "cpf_frentista": op.get("cpf_frentista"),
                    "summary": (
                        f"Divergencia de R$ {div_rs:.2f} entre GAS4YOU (total R$ {float(op['total']):.2f} / "
                        f"desc. R$ {float(op['desconto']):.2f}) e WebPosto na operacao {op['id_operacao']}."
                    ),
                    "evidence": {
                        "operacao": _op_brief(op),
                        "webposto_valor": op.get("webposto_valor"),
                        "webposto_litros": op.get("webposto_litros"),
                        "webposto_desconto": op.get("webposto_desconto"),
                        "divergencia_rs": round(div_rs, 2),
                    },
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

    def _rule_old_account_incompatible_burst(
        self,
        ops: list[dict[str, Any]],
        first_seen_by_customer: dict[str, date],
        fleet_ids: set[str],
    ) -> list[dict[str, Any]]:
        """
        Regra `RAJADA_CONTA_ANTIGA`: contas com historico (>15d) disparando 2+ combustiveis
        incompativeis (excluindo pares com GNV) em < 5 minutos no mesmo posto em qualquer horario.
        """
        alerts: list[dict[str, Any]] = []
        max_gap_secs = self.cfg.old_account_burst_max_minutes * 60.0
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
            clusters: list[list[dict[str, Any]]] = []
            curr: list[dict[str, Any]] = []
            prev_dt: Optional[datetime] = None

            for op in grp:
                dt = _parse_dt(op["data_hora"])
                if dt is None:
                    continue
                if curr and prev_dt is not None and 0 <= (dt - prev_dt).total_seconds() <= max_gap_secs:
                    curr.append(op)
                else:
                    if len(curr) >= 2:
                        clusters.append(curr)
                    curr = [op]
                prev_dt = dt
            if len(curr) >= 2:
                clusters.append(curr)

            for cluster in clusters:
                op_day = date.fromisoformat(cluster[0]["data_dia"])
                age_days = (op_day - first_seen).days if first_seen is not None else 0
                if age_days <= self.cfg.shift_burst_new_account_max_days:
                    continue
                # Ignora se houver GNV no cluster (combinacao GNV + liquido e legitima em carros flex/kit gas)
                if any("gnv" in str(o.get("produto") or "").lower() for o in cluster):
                    continue
                distinct_fuels = {
                    (o.get("produto") or "").strip().lower()
                    for o in cluster
                    if (o.get("produto") or "").strip()
                }
                if len(distinct_fuels) < 2:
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
                        "dedup_key": f"RAJADA_CONTA_ANTIGA:{cluster[0]['id_operacao']}:{cluster[-1]['id_operacao']}",
                        "rule_code": "RAJADA_CONTA_ANTIGA",
                        "severity": "alta",
                        "risk_score": 90,
                        "id_posto": posto_id,
                        "posto_nome": cluster[0]["posto_nome"],
                        "data_referencia": cluster[0]["data_dia"],
                        "id_tx_pessoa": cid,
                        "cpf_frentista": frentistas[0] if len(frentistas) == 1 else None,
                        "summary": (
                            f"Conta antiga ({age_days}d) {cid} disparou rajada de {len(cluster)} abastecimentos "
                            f"de combustiveis incompativeis ({', '.join(fuel_names)}) em {dur_secs:.0f}s "
                            f"({total_litros:.1f}L / desc. R$ {total_desc:.2f})."
                        ),
                        "evidence": {
                            "idade_conta_dias": age_days,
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

    def _rule_attendant_customer_collusion(
        self,
        ops: list[dict[str, Any]],
        fleet_ids: set[str],
        data_inicio: date,
        data_fim: date,
    ) -> list[dict[str, Any]]:
        """
        Regra `CONLUIO_FRENTISTA_CONTA`: em postos com >= 3 frentistas ativos,
        sinaliza contas concentradas nos mesmos 1-2 frentistas (top1 >= 50% com >=4 ops
        ou top2 >= 75% com >=6 ops) — padrao incompativel com frota ou cliente comum.
        """
        alerts: list[dict[str, Any]] = []
        attendants_per_station: dict[int, set[str]] = defaultdict(set)
        by_cust: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for op in ops:
            if not op.get("cpf_frentista"):
                continue
            attendants_per_station[int(op["id_posto"])].add(str(op["cpf_frentista"]))
            cid = str(op["id_tx_pessoa"])
            if cid not in fleet_ids:
                by_cust[cid].append(op)

        for cid, grp in by_cust.items():
            posto_id = Counter(int(g["id_posto"]) for g in grp).most_common(1)[0][0]
            st_att_count = len(attendants_per_station[posto_id])
            if st_att_count < self.cfg.collusion_min_station_attendants:
                continue

            att_counts = Counter(str(g["cpf_frentista"]) for g in grp)
            top2 = att_counts.most_common(2)
            top1_cpf, top1_cnt = top2[0]
            top1_ratio = top1_cnt / len(grp)
            top2_cnt = sum(c for _, c in top2)
            top2_ratio = top2_cnt / len(grp)

            hit_top1 = len(grp) >= self.cfg.collusion_min_visits_top1 and top1_ratio >= self.cfg.collusion_top1_ratio
            hit_top2 = (
                st_att_count >= 4
                and len(grp) >= self.cfg.collusion_min_visits_top2
                and top2_ratio >= self.cfg.collusion_top2_ratio
            )
            if not (hit_top1 or hit_top2):
                continue

            total_desc = round(sum(float(g["desconto"] or 0.0) for g in grp), 2)
            severity = "alta" if (top1_ratio >= 0.65 or (hit_top1 and total_desc >= 80.0)) else "investigar"
            score = 88 if severity == "alta" else 78
            posto_nome = next((g["posto_nome"] for g in grp if int(g["id_posto"]) == posto_id), "")
            nome_frent = next(
                (g.get("nome_frentista") for g in grp if str(g.get("cpf_frentista")) == top1_cpf and g.get("nome_frentista")),
                None,
            )
            nome_cust = next((g.get("cliente_nome") for g in grp if g.get("cliente_nome")), None)
            frent_lbl = f"{nome_frent} ({mask_cpf(top1_cpf)})" if nome_frent else str(mask_cpf(top1_cpf))
            cust_lbl = f"{nome_cust} (ID {cid})" if nome_cust else cid

            alerts.append(
                {
                    "dedup_key": f"CONLUIO_FRENTISTA_CONTA:{data_inicio.isoformat()}:{data_fim.isoformat()}:{cid}:{top1_cpf}",
                    "rule_code": "CONLUIO_FRENTISTA_CONTA",
                    "severity": severity,
                    "risk_score": score,
                    "id_posto": posto_id,
                    "posto_nome": posto_nome,
                    "data_referencia": data_fim.isoformat(),
                    "id_tx_pessoa": cid,
                    "cpf_frentista": top1_cpf,
                    "summary": (
                        f"Conta {cust_lbl} concentrou {top1_cnt}/{len(grp)} ({top1_ratio * 100:.1f}%) "
                        f"no frentista {frent_lbl} (Top 2: {top2_ratio * 100:.1f}% em posto com {st_att_count} frentistas; "
                        f"desc. R$ {total_desc:.2f})."
                    ),
                    "evidence": {
                        "nome_frentista": nome_frent,
                        "visitas_com_frentista_identificado": len(grp),
                        "top1_qtd": top1_cnt,
                        "top1_pct": round(top1_ratio * 100.0, 1),
                        "top2_pct": round(top2_ratio * 100.0, 1),
                        "frentistas_ativos_no_posto": st_att_count,
                        "total_desconto_rs": total_desc,
                        "operacoes": [_op_brief(g) for g in grp[-12:]],
                    },
                }
            )
        return alerts

    def _rule_unmatched_webposto_on_synced_day(self, ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Regra `SEM_LASTRO_WEBPOSTO`: em dias/postos onde a API WebPosto ja sincronizou
        abastecimentos (>=3 ops com frentista), sinaliza operacoes GAS4YOU que NAO
        bateram com nenhum abastecimento fisico do WebPosto.
        """
        alerts: list[dict[str, Any]] = []
        synced_counts: Counter[tuple[int, str]] = Counter()
        for op in ops:
            if op.get("cpf_frentista") or int(op.get("webposto_confirmado") or 0) == 1:
                synced_counts[(int(op["id_posto"]), op["data_dia"])] += 1

        synced_days = {
            key for key, cnt in synced_counts.items() if cnt >= self.cfg.webposto_synced_day_min_ops
        }
        if not synced_days:
            return alerts

        for op in ops:
            key = (int(op["id_posto"]), op["data_dia"])
            if key not in synced_days:
                continue
            if op.get("cpf_frentista") or int(op.get("webposto_confirmado") or 0) == 1:
                continue
            desc_rs = float(op["desconto"] or 0.0)
            alerts.append(
                {
                    "dedup_key": f"SEM_LASTRO_WEBPOSTO:{op['id_operacao']}",
                    "rule_code": "SEM_LASTRO_WEBPOSTO",
                    "severity": "alta",
                    "risk_score": 91,
                    "id_posto": op["id_posto"],
                    "posto_nome": op["posto_nome"],
                    "data_referencia": op["data_dia"],
                    "id_tx_pessoa": str(op["id_tx_pessoa"]),
                    "cpf_frentista": None,
                    "summary": (
                        f"Operacao GAS4YOU #{op['id_operacao']} (R$ {float(op['total'] or 0):.2f} / desc. R$ {desc_rs:.2f}) "
                        f"sem correspondente no WebPosto em dia sincronizado ({op['data_dia']}, Posto {op['id_posto']})."
                    ),
                    "evidence": {
                        "operacao": _op_brief(op),
                        "ops_webposto_no_dia": synced_counts[key],
                    },
                }
            )
        return alerts

    def _rule_monthly_discount_cap(
        self, ops: list[dict[str, Any]], fleet_ids: set[str]
    ) -> list[dict[str, Any]]:
        """Regra `ACUMULO_DESCONTO_MENSAL`: conta nao-frota drenando desconto mensal acima do teto."""
        alerts: list[dict[str, Any]] = []
        by_cust_mes: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for op in ops:
            cid = str(op["id_tx_pessoa"])
            if cid in fleet_ids:
                continue
            mes = str(op["data_dia"])[:7]
            by_cust_mes[(cid, mes)].append(op)

        for (cid, mes), grp in by_cust_mes.items():
            total_desc = round(sum(float(o["desconto"] or 0.0) for o in grp), 2)
            if total_desc < self.cfg.monthly_discount_attention_rs:
                continue
            total_litros = round(sum(float(o["litros"] or 0.0) for o in grp), 1)
            total_val = round(sum(float(o["total"] or 0.0) for o in grp), 2)
            posto_id = Counter(int(o["id_posto"]) for o in grp).most_common(1)[0][0]
            posto_nome = next((o["posto_nome"] for o in grp if int(o["id_posto"]) == posto_id), "")
            severity = "alta" if total_desc >= self.cfg.monthly_discount_high_rs else "investigar"
            score = 84 if severity == "alta" else 70
            alerts.append(
                {
                    "dedup_key": f"ACUMULO_DESCONTO_MENSAL:{mes}:{cid}",
                    "rule_code": "ACUMULO_DESCONTO_MENSAL",
                    "severity": severity,
                    "risk_score": score,
                    "id_posto": posto_id,
                    "posto_nome": posto_nome,
                    "data_referencia": max(o["data_dia"] for o in grp),
                    "id_tx_pessoa": cid,
                    "cpf_frentista": None,
                    "summary": (
                        f"Conta {cid} acumulou R$ {total_desc:.2f} em descontos no mes {mes} "
                        f"({len(grp)} ops / {total_litros:.1f}L / R$ {total_val:.2f}) sem cadastro validado de frota."
                    ),
                    "evidence": {
                        "mes": mes,
                        "quantidade": len(grp),
                        "total_litros": total_litros,
                        "total_valor": total_val,
                        "total_desconto": total_desc,
                        "operacoes": [_op_brief(o) for o in grp[-12:]],
                    },
                }
            )
        return alerts

    def _rule_zero_liter_consumption(self, ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Regra `OPERACAO_SEM_LITROS`: operacoes de CONSUMO com litros <= 0 e valor financeiro > 0."""
        alerts: list[dict[str, Any]] = []
        for op in ops:
            litros = float(op["litros"] or 0.0)
            total = float(op["total"] or 0.0)
            if litros > 0 or total <= 0:
                continue
            alerts.append(
                {
                    "dedup_key": f"OPERACAO_SEM_LITROS:{op['id_operacao']}",
                    "rule_code": "OPERACAO_SEM_LITROS",
                    "severity": "investigar",
                    "risk_score": 74,
                    "id_posto": op["id_posto"],
                    "posto_nome": op["posto_nome"],
                    "data_referencia": op["data_dia"],
                    "id_tx_pessoa": str(op["id_tx_pessoa"]),
                    "cpf_frentista": op.get("cpf_frentista"),
                    "summary": (
                        f"Operacao #{op['id_operacao']} registrada com 0 litros e produto vazio/invalido, "
                        f"mas valor de R$ {total:.2f} no Posto {op['id_posto']}."
                    ),
                    "evidence": {"operacao": _op_brief(op)},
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

    # -- Analytics Visual (Evolucao Mensal, Mapa de Calor, Historico) & Raio-X 360 --

    def get_analytics(
        self,
        *,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        id_posto: Optional[int] = None,
    ) -> dict[str, Any]:
        """
        Consolida dados visuais para graficos de tendencia mensal (R$ descontos em alertas),
        mapa de calor (Dia da Semana x Hora do Dia) e historico de auditorias concluidas.
        """
        al_clauses = ["1=1"]
        al_params: list[Any] = []
        if data_inicio is not None:
            al_clauses.append("data_referencia >= ?")
            al_params.append(data_inicio.isoformat())
        if data_fim is not None:
            al_clauses.append("data_referencia <= ?")
            al_params.append(data_fim.isoformat())
        if id_posto is not None:
            al_clauses.append("id_posto = ?")
            al_params.append(id_posto)
        al_where = " AND ".join(al_clauses)

        with self.store.connect() as conn:
            # 1) Evolucao mensal deduplicada por operacao (reusa _compute_financial_impact)
            _, fin_by_posto_mes, _ = self._compute_financial_impact(
                conn, data_inicio=data_inicio, data_fim=data_fim, id_posto=id_posto
            )
            by_mes: dict[str, dict[str, Any]] = {}
            for row in fin_by_posto_mes:
                m = row["mes"]
                bucket = by_mes.setdefault(
                    m,
                    {"mes": m, "qtd_alertas": 0, "operacoes_unicas": 0, "total_desconto_rs": 0.0, "total_valor_rs": 0.0},
                )
                bucket["qtd_alertas"] += int(row["qtd_alertas"])
                bucket["operacoes_unicas"] += int(row["operacoes_unicas"])
                bucket["total_desconto_rs"] = round(bucket["total_desconto_rs"] + float(row["total_desconto_rs"]), 2)
                bucket["total_valor_rs"] = round(bucket["total_valor_rs"] + float(row["total_valor_rs"]), 2)
            evolucao_mensal = [by_mes[k] for k in sorted(by_mes.keys())]

            # 2) Mapa de calor (Dia da Semana 0=Seg..6=Dom x Hora 0..23) nas operacoes com alerta ativo
            active_rows = conn.execute(
                f"""
                SELECT evidence_json
                FROM audit_alerts
                WHERE {al_where} AND status NOT IN ('justificada_frota', 'justificada_outro')
                """,
                al_params,
            ).fetchall()
            op_ids_active: set[int] = set()
            for r in active_rows:
                try:
                    op_ids_active.update(_extract_alert_op_ids(json.loads(r["evidence_json"])))
                except (TypeError, ValueError):
                    pass

            matrix = [[0 for _ in range(24)] for _ in range(7)]
            dias_labels = ["Seg", "Ter", "Qua", "Qui", "Sex", "Sáb", "Dom"]
            if op_ids_active:
                op_list = sorted(op_ids_active)
                for i in range(0, len(op_list), 500):
                    chunk = op_list[i : i + 500]
                    ph = ",".join("?" for _ in chunk)
                    for orow in conn.execute(
                        f"SELECT data_dia, hora FROM operations WHERE id_operacao IN ({ph})", chunk
                    ).fetchall():
                        try:
                            wd = date.fromisoformat(orow["data_dia"]).weekday()
                            hr = max(0, min(23, int(orow["hora"] or 0)))
                            matrix[wd][hr] += 1
                        except (TypeError, ValueError):
                            pass

            max_cell = max((max(row) for row in matrix), default=0)
            hour_totals = [sum(matrix[d][h] for d in range(7)) for h in range(24)]
            day_totals = [sum(matrix[d]) for d in range(7)]
            pico_hora = hour_totals.index(max(hour_totals)) if any(hour_totals) else None
            pico_dia = dias_labels[day_totals.index(max(day_totals))] if any(day_totals) else None

            # 3) Historico de auditorias concluidas (confirmadas + justificadas) com R$ envolvido
            concl_rows = conn.execute(
                f"""
                SELECT a.id, a.rule_code, a.severity, a.status, a.id_posto, a.posto_nome,
                       a.data_referencia, a.id_tx_pessoa, a.summary, a.evidence_json,
                       a.resolved_by, a.resolution_note, a.updated_at,
                       c.nome AS cliente_nome
                FROM audit_alerts a
                LEFT JOIN customers c ON c.id_tx_pessoa = a.id_tx_pessoa
                WHERE {al_where.replace('data_referencia', 'a.data_referencia').replace('id_posto', 'a.id_posto')}
                  AND a.status IN ('justificada_frota', 'justificada_outro', 'confirmada')
                ORDER BY a.updated_at DESC, a.id DESC
                LIMIT 150
                """,
                al_params,
            ).fetchall()

            concl_op_ids: set[int] = set()
            concl_parsed: list[tuple[dict[str, Any], set[int]]] = []
            for r in concl_rows:
                rd = dict(r)
                ev_str = rd.pop("evidence_json", "{}")
                try:
                    oids = _extract_alert_op_ids(json.loads(ev_str))
                except (TypeError, ValueError):
                    oids = set()
                concl_op_ids.update(oids)
                concl_parsed.append((rd, oids))

            op_desc_map: dict[int, float] = {}
            if concl_op_ids:
                olist = sorted(concl_op_ids)
                for i in range(0, len(olist), 500):
                    chunk = olist[i : i + 500]
                    ph = ",".join("?" for _ in chunk)
                    for orow in conn.execute(
                        f"SELECT id_operacao, desconto FROM operations WHERE id_operacao IN ({ph})", chunk
                    ).fetchall():
                        op_desc_map[int(orow["id_operacao"])] = float(orow["desconto"] or 0.0)

        historico_itens: list[dict[str, Any]] = []
        conf_ops: set[int] = set()
        just_ops: set[int] = set()
        cnt_conf = 0
        cnt_just_frota = 0
        cnt_just_outro = 0
        for rd, oids in concl_parsed:
            desc_rs = round(sum(op_desc_map.get(oid, 0.0) for oid in oids), 2)
            rd["desconto_rs"] = desc_rs
            historico_itens.append(rd)
            if rd["status"] == "confirmada":
                cnt_conf += 1
                conf_ops.update(oids)
            elif rd["status"] == "justificada_frota":
                cnt_just_frota += 1
                just_ops.update(oids)
            else:
                cnt_just_outro += 1
                just_ops.update(oids)

        return {
            "evolucao_mensal": evolucao_mensal,
            "mapa_calor": {
                "dias": dias_labels,
                "matriz": matrix,
                "max_celula": max_cell,
                "totais_por_hora": hour_totals,
                "pico_hora": pico_hora,
                "pico_dia": pico_dia,
                "operacoes_unicas_analisadas": len(op_ids_active),
            },
            "historico_resumo": {
                "total_concluidas": len(historico_itens),
                "confirmadas": cnt_conf,
                "justificadas_frota": cnt_just_frota,
                "justificadas_outro": cnt_just_outro,
                "desconto_confirmado_rs": round(sum(op_desc_map.get(oid, 0.0) for oid in conf_ops), 2),
                "desconto_justificado_rs": round(sum(op_desc_map.get(oid, 0.0) for oid in just_ops), 2),
            },
            "historico_itens": historico_itens,
        }

    def get_attendant_xray(
        self,
        *,
        nome: Optional[str] = None,
        cpf_mascarado: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        """Retorna ficha Raio-X 360 completa de um frentista (operacoes, horarios, top clientes e alertas)."""
        if not nome and not cpf_mascarado:
            return None
        with self.store.connect() as conn:
            target_cpf: Optional[str] = None
            if nome:
                row = conn.execute(
                    """
                    SELECT cpf_frentista
                    FROM operations
                    WHERE cpf_frentista IS NOT NULL AND UPPER(COALESCE(nome_frentista, '')) = UPPER(?)
                    LIMIT 1
                    """,
                    (nome.strip(),),
                ).fetchone()
                if row is None:
                    row = conn.execute(
                        """
                        SELECT cpf_frentista
                        FROM operations
                        WHERE cpf_frentista IS NOT NULL AND LOWER(COALESCE(nome_frentista, '')) LIKE ?
                        LIMIT 1
                        """,
                        (f"%{nome.strip().lower()}%",),
                    ).fetchone()
                if row:
                    target_cpf = str(row["cpf_frentista"])

            if target_cpf is None and cpf_mascarado:
                cand_rows = conn.execute(
                    "SELECT DISTINCT cpf_frentista FROM operations WHERE cpf_frentista IS NOT NULL"
                ).fetchall()
                for cr in cand_rows:
                    if mask_cpf(cr["cpf_frentista"]) == cpf_mascarado.strip():
                        target_cpf = str(cr["cpf_frentista"])
                        break

            if target_cpf is None:
                return None

            ops = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id_operacao, id_posto, posto_nome, data_hora, data_dia, hora,
                           id_tx_pessoa, cliente_nome, nome_frentista, produto,
                           litros, total, desconto, perc_desconto
                    FROM operations
                    WHERE cpf_frentista = ?
                    ORDER BY data_hora DESC, id_operacao DESC
                    """,
                    (target_cpf,),
                ).fetchall()
            ]
            if not ops:
                return None

            alerts_raw = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, rule_code, severity, risk_score, status, data_referencia,
                           id_posto, posto_nome, id_tx_pessoa, summary
                    FROM audit_alerts
                    WHERE cpf_frentista = ?
                    ORDER BY risk_score DESC, data_referencia DESC, id DESC
                    LIMIT 30
                    """,
                    (target_cpf,),
                ).fetchall()
            ]

        nome_real = next((o["nome_frentista"] for o in ops if o.get("nome_frentista")), None) or "Frentista"
        total_ops = len(ops)
        total_litros = round(sum(float(o["litros"] or 0) for o in ops), 2)
        total_valor = round(sum(float(o["total"] or 0) for o in ops), 2)
        total_desc = round(sum(float(o["desconto"] or 0) for o in ops), 2)
        avg_desc_pct = round(sum(float(o["perc_desconto"] or 0) for o in ops) / total_ops, 2) if total_ops else 0.0

        postos_cnt = Counter((int(o["id_posto"]), o["posto_nome"] or str(o["id_posto"])) for o in ops)
        por_hora = [0] * 24
        cust_agg: dict[str, dict[str, Any]] = {}
        for o in ops:
            hr = max(0, min(23, int(o["hora"] or 0)))
            por_hora[hr] += 1
            cid = str(o["id_tx_pessoa"])
            b = cust_agg.setdefault(
                cid,
                {"id_tx_pessoa": cid, "cliente_nome": o.get("cliente_nome") or "", "qtd": 0, "total_rs": 0.0, "desconto_rs": 0.0},
            )
            if not b["cliente_nome"] and o.get("cliente_nome"):
                b["cliente_nome"] = o["cliente_nome"]
            b["qtd"] += 1
            b["total_rs"] = round(b["total_rs"] + float(o["total"] or 0), 2)
            b["desconto_rs"] = round(b["desconto_rs"] + float(o["desconto"] or 0), 2)

        top_clientes = sorted(cust_agg.values(), key=lambda x: (x["qtd"], x["total_rs"]), reverse=True)[:8]

        return {
            "nome_frentista": nome_real,
            "cpf_frentista_mascarado": mask_cpf(target_cpf),
            "total_abastecimentos": total_ops,
            "clientes_unicos": len(cust_agg),
            "total_litros": total_litros,
            "total_valor_rs": total_valor,
            "total_desconto_rs": total_desc,
            "desconto_medio_pct": avg_desc_pct,
            "primeiro_dia": ops[-1]["data_dia"],
            "ultimo_dia": ops[0]["data_dia"],
            "postos": [{"id_posto": pid, "posto_nome": pnome, "qtd": cnt} for (pid, pnome), cnt in postos_cnt.most_common()],
            "por_hora": por_hora,
            "top_clientes": top_clientes,
            "alertas": alerts_raw,
            "ultimas_operacoes": [
                {
                    "id_operacao": o["id_operacao"],
                    "data": str(o["data_hora"] or "")[:10],
                    "hora": str(o["data_hora"] or "")[11:19],
                    "id_posto": o["id_posto"],
                    "posto_nome": o["posto_nome"],
                    "id_tx_pessoa": o["id_tx_pessoa"],
                    "cliente_nome": o["cliente_nome"],
                    "produto": o["produto"],
                    "litros": round(float(o["litros"] or 0), 2),
                    "total": round(float(o["total"] or 0), 2),
                    "desconto": round(float(o["desconto"] or 0), 2),
                }
                for o in ops[:30]
            ],
        }

    def get_customer_xray_audit(self, id_tx_pessoa: str) -> Optional[dict[str, Any]]:
        """Retorna ficha Raio-X 360 de auditoria de uma conta/cliente."""
        cid = str(id_tx_pessoa).strip()
        with self.store.connect() as conn:
            cust = conn.execute("SELECT * FROM customers WHERE id_tx_pessoa = ?", (cid,)).fetchone()
            ops = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id_operacao, id_posto, posto_nome, data_hora, data_dia, hora,
                           cliente_nome, cpf_frentista, nome_frentista, produto,
                           litros, total, desconto, perc_desconto
                    FROM operations
                    WHERE id_tx_pessoa = ?
                    ORDER BY data_hora DESC, id_operacao DESC
                    """,
                    (cid,),
                ).fetchall()
            ]
            if not ops:
                return None
            alerts_raw = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, rule_code, severity, risk_score, status, data_referencia,
                           id_posto, posto_nome, summary
                    FROM audit_alerts
                    WHERE id_tx_pessoa = ?
                    ORDER BY risk_score DESC, data_referencia DESC, id DESC
                    LIMIT 30
                    """,
                    (cid,),
                ).fetchall()
            ]

        nome = (cust["nome"] if cust and cust["nome"] else None) or next(
            (o["cliente_nome"] for o in ops if o.get("cliente_nome")), cid
        )
        dias_distintos = len({o["data_dia"] for o in ops})
        postos_cnt = Counter((int(o["id_posto"]), o["posto_nome"] or str(o["id_posto"])) for o in ops)
        frent_cnt = Counter(
            (o["nome_frentista"] or mask_cpf(o["cpf_frentista"]) or "Não informado")
            for o in ops
            if o.get("nome_frentista") or o.get("cpf_frentista")
        )
        por_hora = [0] * 24
        for o in ops:
            por_hora[max(0, min(23, int(o["hora"] or 0)))] += 1

        return {
            "id_tx_pessoa": cid,
            "cliente_nome": nome,
            "is_frota": bool(cust["is_frota"]) if cust else False,
            "total_abastecimentos": len(ops),
            "dias_distintos": dias_distintos,
            "total_litros": round(sum(float(o["litros"] or 0) for o in ops), 2),
            "total_valor_rs": round(sum(float(o["total"] or 0) for o in ops), 2),
            "total_desconto_rs": round(sum(float(o["desconto"] or 0) for o in ops), 2),
            "primeiro_dia": ops[-1]["data_dia"],
            "ultimo_dia": ops[0]["data_dia"],
            "postos": [{"id_posto": pid, "posto_nome": pnome, "qtd": cnt} for (pid, pnome), cnt in postos_cnt.most_common()],
            "frentistas": [{"nome": nm, "qtd": cnt} for nm, cnt in frent_cnt.most_common(6)],
            "por_hora": por_hora,
            "alertas": alerts_raw,
            "ultimas_operacoes": [
                {
                    "id_operacao": o["id_operacao"],
                    "data": str(o["data_hora"] or "")[:10],
                    "hora": str(o["data_hora"] or "")[11:19],
                    "id_posto": o["id_posto"],
                    "posto_nome": o["posto_nome"],
                    "nome_frentista": o.get("nome_frentista"),
                    "produto": o["produto"],
                    "litros": round(float(o["litros"] or 0), 2),
                    "total": round(float(o["total"] or 0), 2),
                    "desconto": round(float(o["desconto"] or 0), 2),
                }
                for o in ops[:30]
            ],
        }

    # -- Rede de Conluio do Frentista (Grafo Frentista <-> Multiplas Contas) --

    def get_attendant_networks(
        self,
        *,
        id_posto: Optional[int] = None,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        min_accounts: int = 1,
        risk_level: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """
        Consolida todas as contas concentradas no mesmo frentista em um Dossie de Rede
        por operador (soma R$ de descontos, contas vinculadas, repeticoes rapidas <=10 min,
        concentracao em virada de turno e indice de risco da rede).
        """
        networks, _ = self._compute_attendant_networks(
            id_posto=id_posto,
            data_inicio=data_inicio,
            data_fim=data_fim,
        )
        ai_map = self.store.get_attendant_network_ai_map()
        search_q = (search or "").strip().lower()

        filtered: list[dict[str, Any]] = []
        for net in networks:
            if net["contas_concentradas_qtd"] < max(1, min_accounts):
                continue
            if risk_level and net["nivel_risco"] != risk_level:
                continue
            if search_q:
                hay = (
                    f"{net['nome_frentista']} {net['frentista_mascarado']} {net['id_posto_principal']} "
                    f"{net['posto_nome']} "
                    + " ".join(f"{c['id_tx_pessoa']} {c['cliente_nome']}" for c in net["contas_vinculadas"])
                ).lower()
                if search_q not in hay:
                    continue
            net["parecer_ia"] = ai_map.get(net["attendant_key"])
            filtered.append(net)

        total_contas = sum(n["contas_concentradas_qtd"] for n in filtered)
        total_desc = round(sum(n["desconto_rede_concentrada_rs"] for n in filtered), 2)
        criticos = sum(1 for n in filtered if n["nivel_risco"] == "critico")
        altos = sum(1 for n in filtered if n["nivel_risco"] == "alto")

        return {
            "resumo": {
                "frentistas_com_rede": len(filtered),
                "contas_concentradas_total": total_contas,
                "desconto_total_redes_rs": total_desc,
                "redes_criticas": criticos,
                "redes_altas": altos,
            },
            "redes": filtered[:limit],
        }

    def get_attendant_network_detail(
        self,
        attendant_key: str,
        *,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
    ) -> Optional[dict[str, Any]]:
        """Retorna dossie detalhado da Rede de um Frentista (contas, timeline de operacoes e parecer IA)."""
        networks, ops_by_key = self._compute_attendant_networks(
            data_inicio=data_inicio,
            data_fim=data_fim,
            target_key=attendant_key,
        )
        match = next((n for n in networks if n["attendant_key"] == attendant_key), None)
        if match is None:
            return None
        ai_map = self.store.get_attendant_network_ai_map()
        match["parecer_ia"] = ai_map.get(attendant_key)

        raw_ops = ops_by_key.get(attendant_key) or []
        raw_ops.sort(key=lambda x: (x["data_hora"], x["id_operacao"]))
        timeline: list[dict[str, Any]] = []
        prev_by_cust: dict[str, datetime] = {}
        for o in raw_ops[-40:]:
            cid = str(o["id_tx_pessoa"])
            dt = _parse_dt(o["data_hora"])
            prev_dt = prev_by_cust.get(cid)
            gap = round((dt - prev_dt).total_seconds() / 60.0, 2) if (dt and prev_dt) else None
            if dt:
                prev_by_cust[cid] = dt
            timeline.append(
                {
                    "id_operacao": o["id_operacao"],
                    "data_hora": o["data_hora"],
                    "id_posto": o["id_posto"],
                    "posto_nome": o["posto_nome"],
                    "id_tx_pessoa": cid,
                    "cliente_nome": (o.get("cliente_nome") or "").strip(),
                    "produto": o["produto"],
                    "litros": round(float(o["litros"] or 0.0), 2),
                    "total_rs": round(float(o["total"] or 0.0), 2),
                    "desconto_rs": round(float(o["desconto"] or 0.0), 2),
                    "perc_desconto": round(float(o["perc_desconto"] or 0.0), 2),
                    "gap_min_mesmo_cliente": gap,
                }
            )
        timeline.reverse()
        match["operacoes_rede"] = timeline
        return match

    def _compute_attendant_networks(
        self,
        *,
        id_posto: Optional[int] = None,
        data_inicio: Optional[date] = None,
        data_fim: Optional[date] = None,
        target_key: Optional[str] = None,
    ) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
        clauses = ["operacao_tipo = 'CONSUMO'", "cpf_frentista IS NOT NULL"]
        params: list[Any] = []
        if id_posto is not None:
            clauses.append("id_posto = ?")
            params.append(id_posto)
        if data_inicio is not None:
            clauses.append("data_dia >= ?")
            params.append(data_inicio.isoformat())
        if data_fim is not None:
            clauses.append("data_dia <= ?")
            params.append(data_fim.isoformat())

        with self.store.connect() as conn:
            ops = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT id_operacao, id_posto, posto_nome, id_tx_pessoa, cliente_nome,
                           cpf_frentista, nome_frentista, data_hora, data_dia, hora,
                           produto, litros, total, desconto, perc_desconto
                    FROM operations
                    WHERE {' AND '.join(clauses)}
                    ORDER BY data_hora ASC, id_operacao ASC
                    """,
                    params,
                ).fetchall()
            ]
            fleet_ids = {
                str(r["id_tx_pessoa"])
                for r in conn.execute("SELECT id_tx_pessoa FROM customers WHERE is_frota = 1").fetchall()
            }
            cust_names = {
                str(r["id_tx_pessoa"]): str(r["nome"]).strip()
                for r in conn.execute("SELECT id_tx_pessoa, nome FROM customers WHERE nome IS NOT NULL AND nome != ''").fetchall()
            }
            open_alerts_rows = conn.execute(
                """
                SELECT id_tx_pessoa, cpf_frentista, rule_code, severity
                FROM audit_alerts
                WHERE status IN ('aberta', 'em_analise')
                """
            ).fetchall()

        if not ops:
            return [], {}

        alerts_by_cust: dict[str, list[dict[str, Any]]] = defaultdict(list)
        alerts_by_att: Counter[str] = Counter()
        direct_link_pairs: set[tuple[str, str]] = set()
        for ar in open_alerts_rows:
            cid = str(ar["id_tx_pessoa"]) if ar["id_tx_pessoa"] else None
            cpf_f = str(ar["cpf_frentista"]) if ar["cpf_frentista"] else None
            if cid:
                alerts_by_cust[cid].append({"rule_code": ar["rule_code"], "severity": ar["severity"]})
            if cpf_f:
                alerts_by_att[cpf_f] += 1
            if cid and cpf_f and ar["rule_code"] in (
                "CONLUIO_FRENTISTA_CONTA",
                "EXCLUSIVIDADE_CPF_FRENTISTA",
                "CPF_REPETIDO_FRENTISTA_DIA",
                "RAJADA_FECHAMENTO_TURNO",
                "RAJADA_CONTA_ANTIGA",
                "DIVERGENCIA_WEBPOSTO",
            ):
                direct_link_pairs.add((cpf_f, cid))

        station_attendants: dict[int, set[str]] = defaultdict(set)
        by_cust_ops: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_att_ops: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_att_cust_ops: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

        for o in ops:
            cpf_f = str(o["cpf_frentista"])
            cid = str(o["id_tx_pessoa"])
            station_attendants[int(o["id_posto"])].add(cpf_f)
            by_att_ops[cpf_f].append(o)
            by_cust_ops[cid].append(o)
            by_att_cust_ops[(cpf_f, cid)].append(o)

        networks: list[dict[str, Any]] = []
        ops_by_net_key: dict[str, list[dict[str, Any]]] = {}

        for cpf_f, att_ops in by_att_ops.items():
            att_key = "frent_net:" + hashlib.sha256(cpf_f.encode("utf-8")).hexdigest()[:12]
            if target_key is not None and att_key != target_key:
                continue

            posto_main = Counter(int(o["id_posto"]) for o in att_ops).most_common(1)[0][0]
            posto_nome = next((o["posto_nome"] for o in att_ops if int(o["id_posto"]) == posto_main and o.get("posto_nome")), "")
            st_att_count = len(station_attendants[posto_main])
            nome_frent = next((o["nome_frentista"] for o in att_ops if o.get("nome_frentista")), None) or "Não informado"
            masked = mask_cpf(cpf_f) or "***"

            # Repeticoes rapidas <=10 min do mesmo cliente com este frentista
            rapid_10m = 0
            for a, b in zip(att_ops, att_ops[1:]):
                if a["id_tx_pessoa"] == b["id_tx_pessoa"]:
                    t1 = _parse_dt(a["data_hora"])
                    t2 = _parse_dt(b["data_hora"])
                    if t1 and t2 and 0 <= (t2 - t1).total_seconds() / 60.0 <= 10.0:
                        rapid_10m += 1

            # Encontra todas as contas nao-frota concentradas neste frentista
            cust_ids_served = {str(o["id_tx_pessoa"]) for o in att_ops}
            linked_accounts: list[dict[str, Any]] = []
            net_ops: list[dict[str, Any]] = []

            for cid in cust_ids_served:
                if cid in fleet_ids:
                    continue
                pair_ops = by_att_cust_ops[(cpf_f, cid)]
                tot_cust_ops = len(by_cust_ops[cid])
                share_pct = round((len(pair_ops) / tot_cust_ops) * 100.0, 1) if tot_cust_ops else 0.0
                is_direct_alert_link = (cpf_f, cid) in direct_link_pairs
                is_concentrated = (
                    st_att_count >= 3 and tot_cust_ops >= 3 and len(pair_ops) >= 2 and share_pct >= 40.0
                )
                if not (is_concentrated or is_direct_alert_link):
                    continue

                desc_pair = round(sum(float(o["desconto"] or 0.0) for o in pair_ops), 2)
                val_pair = round(sum(float(o["total"] or 0.0) for o in pair_ops), 2)
                lit_pair = round(sum(float(o["litros"] or 0.0) for o in pair_ops), 1)
                c_alerts = alerts_by_cust.get(cid, [])
                c_rules = sorted({a["rule_code"] for a in c_alerts})
                cname = cust_names.get(cid) or next((o["cliente_nome"] for o in pair_ops if o.get("cliente_nome")), "")
                linked_accounts.append(
                    {
                        "id_tx_pessoa": cid,
                        "case_key": f"cliente:{cid}",
                        "cliente_nome": cname or f"Conta {cid}",
                        "ops_com_frentista": len(pair_ops),
                        "ops_totais_conta": tot_cust_ops,
                        "share_frentista_pct": share_pct,
                        "litros_com_frentista": lit_pair,
                        "valor_com_frentista_rs": val_pair,
                        "desconto_com_frentista_rs": desc_pair,
                        "alertas_abertos": len(c_alerts),
                        "regras_abertas": c_rules,
                        "primeiro_dia": pair_ops[0]["data_dia"],
                        "ultimo_dia": pair_ops[-1]["data_dia"],
                    }
                )
                net_ops.extend(pair_ops)

            if not linked_accounts:
                continue

            linked_accounts.sort(key=lambda x: (x["desconto_com_frentista_rs"], x["share_frentista_pct"], x["ops_com_frentista"]), reverse=True)
            desconto_rede = round(sum(x["desconto_com_frentista_rs"] for x in linked_accounts), 2)
            valor_rede = round(sum(x["valor_com_frentista_rs"] for x in linked_accounts), 2)
            contas_com_alerta = sum(1 for x in linked_accounts if x["alertas_abertos"] > 0)
            alertas_contas = sum(x["alertas_abertos"] for x in linked_accounts)
            alertas_proprios = int(alerts_by_att.get(cpf_f, 0))

            shift_hits = sum(
                1 for o in net_ops if (_parse_dt(o["data_hora"]) and _match_shift_window(_parse_dt(o["data_hora"]), self.cfg.shift_burst_windows))
            )
            pct_virada = round((shift_hits / len(net_ops)) * 100.0, 1) if net_ops else 0.0

            # Indice deterministico de risco da rede (0..100)
            risk = 0
            if len(linked_accounts) >= 5:
                risk += 38
            elif len(linked_accounts) >= 3:
                risk += 26
            elif len(linked_accounts) == 2:
                risk += 16
            else:
                risk += 8

            if desconto_rede >= 350.0:
                risk += 28
            elif desconto_rede >= 150.0:
                risk += 18
            elif desconto_rede >= 60.0:
                risk += 10

            if rapid_10m >= 10:
                risk += 20
            elif rapid_10m >= 4:
                risk += 12
            elif rapid_10m >= 1:
                risk += 5

            if alertas_proprios >= 2:
                risk += 18
            elif alertas_proprios >= 1:
                risk += 10

            if any(a["share_frentista_pct"] >= 65.0 and a["ops_com_frentista"] >= 5 for a in linked_accounts):
                risk += 15
            if pct_virada >= 35.0:
                risk += 10
            risk = min(100, risk)

            nivel = "critico" if risk >= 75 else ("alto" if risk >= 50 else ("moderado" if risk >= 25 else "baixo"))

            networks.append(
                {
                    "attendant_key": att_key,
                    "nome_frentista": nome_frent,
                    "frentista_mascarado": masked,
                    "id_posto_principal": posto_main,
                    "posto_nome": posto_nome,
                    "frentistas_ativos_no_posto": st_att_count,
                    "total_ops_frentista": len(att_ops),
                    "total_desconto_frentista_rs": round(sum(float(o["desconto"] or 0.0) for o in att_ops), 2),
                    "contas_concentradas_qtd": len(linked_accounts),
                    "contas_com_alerta_qtd": contas_com_alerta,
                    "desconto_rede_concentrada_rs": desconto_rede,
                    "valor_rede_concentrada_rs": valor_rede,
                    "ops_rede_concentrada": len(net_ops),
                    "alertas_proprios_frentista": alertas_proprios,
                    "alertas_abertos_contas_rede": alertas_contas,
                    "repeticoes_rapidas_10m": rapid_10m,
                    "pct_virada_turno": pct_virada,
                    "indice_risco_rede": risk,
                    "nivel_risco": nivel,
                    "contas_vinculadas": linked_accounts,
                }
            )
            ops_by_net_key[att_key] = net_ops

        networks.sort(
            key=lambda x: (x["indice_risco_rede"], x["desconto_rede_concentrada_rs"], x["contas_concentradas_qtd"]),
            reverse=True,
        )
        return networks, ops_by_net_key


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
