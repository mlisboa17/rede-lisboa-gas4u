"""
Gerador do Resumo Executivo Matinal (Auditoria + Saude dos 9 Postos + Comercial).

Consolida diariamente em um formato escaneavel (JSON, Markdown, texto pronto para
WhatsApp da diretoria e HTML):
- Saude operacional dos 9 postos (alertando unidades zeradas no dia ou nos ultimos 7d)
- Novas ocorrencias de auditoria (foco em RAJADA_FECHAMENTO_TURNO e severidade alta)
  com impacto financeiro real em R$ de descontos (deduplicado por id_operacao)
- Resumo comercial blindado (VIPs reais em risco, ciclo ultrapassado, ROI)
"""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Optional

from intelligence.ai_auditor import AuditAIOrchestrator
from intelligence.audit_engine import AuditEngine, _extract_alert_op_ids
from intelligence.commercial_engine import CommercialEngine
from intelligence.config import ROOT_DIR
from intelligence.storage import IntelligenceStore, utc_now_iso

DEFAULT_STATIONS_CATALOG: dict[int, str] = {
    424: "Posto Casa Caiada",
    425: "Posto Enseada do Norte",
    426: "Posto Doze Filial",
    427: "Posto Vip Rio Doce",
    460: "Posto BR Shopping",
    461: "Posto Avenida",
    462: "Posto Doze Matriz",
    463: "Auto Posto Globo",
    466: "Posto Cidade Patrimonio",
}


def _load_expected_stations(produtos_path: Path = ROOT_DIR / "produtos_gasforyou.json") -> dict[int, str]:
    if produtos_path.exists():
        try:
            data = json.loads(produtos_path.read_text(encoding="utf-8"))
            postos = data.get("postos") or {}
            if postos:
                return {int(k): str(v.get("nome") or k) for k, v in postos.items()}
        except (ValueError, OSError):
            pass
    return dict(DEFAULT_STATIONS_CATALOG)


def _fmt_brl(val: float) -> str:
    s = f"{val:,.2f}"
    return "R$ " + s.replace(",", "X").replace(".", ",").replace("X", ".")


def _fmt_int(val: int) -> str:
    return f"{val:,}".replace(",", ".")


def build_daily_briefing(
    store: IntelligenceStore,
    *,
    target_date: Optional[date] = None,
    expected_stations: Optional[dict[int, str]] = None,
    id_posto: Optional[int] = None,
    ai_narrative: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Monta o resumo executivo matinal completo para `target_date` (padrao: ultimo dia no banco)."""
    all_stations_map = expected_stations if expected_stations is not None else _load_expected_stations()
    if id_posto is not None:
        stations_map = {id_posto: all_stations_map.get(id_posto, f"Posto {id_posto}")}
    else:
        stations_map = all_stations_map

    with store.connect() as conn:
        if target_date is None:
            row_max = conn.execute("SELECT MAX(data_dia) AS max_d FROM operations").fetchone()
            target_date = date.fromisoformat(row_max["max_d"]) if row_max and row_max["max_d"] else date.today()

        day_str = target_date.isoformat()
        week_start_str = (target_date - timedelta(days=6)).isoformat()
        month_prefix = day_str[:7]

        # 1) Saude operacional dos postos (dia alvo e janela de 7 dias)
        day_ops_rows = conn.execute(
            """
            SELECT id_posto, COUNT(*) AS ops, ROUND(SUM(total), 2) AS total_rs,
                   ROUND(SUM(desconto), 2) AS desconto_rs, ROUND(SUM(litros), 2) AS litros
            FROM operations
            WHERE operacao_tipo = 'CONSUMO' AND data_dia = ?
            GROUP BY id_posto
            """,
            (day_str,),
        ).fetchall()
        day_ops_map = {int(r["id_posto"]): dict(r) for r in day_ops_rows}

        week_ops_rows = conn.execute(
            """
            SELECT id_posto, COUNT(*) AS ops_7d, MAX(data_dia) AS ultimo_dia
            FROM operations
            WHERE operacao_tipo = 'CONSUMO' AND data_dia BETWEEN ? AND ?
            GROUP BY id_posto
            """,
            (week_start_str, day_str),
        ).fetchall()
        week_ops_map = {int(r["id_posto"]): dict(r) for r in week_ops_rows}

        last_seen_rows = conn.execute(
            "SELECT id_posto, MAX(data_dia) AS ultimo_dia FROM operations GROUP BY id_posto"
        ).fetchall()
        last_seen_map = {int(r["id_posto"]): r["ultimo_dia"] for r in last_seen_rows}

        # 2) Alertas do dia alvo e dos ultimos 7 dias + impacto financeiro deduplicado do dia
        day_alert_where = ["data_referencia = ?", "status NOT IN ('justificada_frota', 'justificada_outro')"]
        day_alert_params: list[Any] = [day_str]
        if id_posto is not None:
            day_alert_where.append("id_posto = ?")
            day_alert_params.append(id_posto)

        day_alerts = [
            dict(r)
            for r in conn.execute(
                f"""
                SELECT id, rule_code, severity, risk_score, id_posto, posto_nome,
                       id_tx_pessoa, summary, status, evidence_json
                FROM audit_alerts
                WHERE {' AND '.join(day_alert_where)}
                ORDER BY risk_score DESC, id DESC
                """,
                day_alert_params,
            ).fetchall()
        ]

        week_alert_where = [
            "data_referencia BETWEEN ? AND ?",
            "status NOT IN ('justificada_frota', 'justificada_outro')",
        ]
        week_alert_params: list[Any] = [week_start_str, day_str]
        if id_posto is not None:
            week_alert_where.append("id_posto = ?")
            week_alert_params.append(id_posto)

        week_alerts_row = conn.execute(
            f"""
            SELECT COUNT(*) AS total_7d,
                   SUM(CASE WHEN severity = 'alta' THEN 1 ELSE 0 END) AS alta_7d,
                   SUM(CASE WHEN rule_code = 'RAJADA_FECHAMENTO_TURNO' THEN 1 ELSE 0 END) AS rajadas_7d
            FROM audit_alerts
            WHERE {' AND '.join(week_alert_where)}
            """,
            week_alert_params,
        ).fetchone()

        # Desconto deduplicado nas operacoes com alerta no dia alvo
        day_op_ids: set[int] = set()
        for al in day_alerts:
            try:
                day_op_ids.update(_extract_alert_op_ids(json.loads(al["evidence_json"])))
            except (TypeError, ValueError):
                pass

        day_alert_discount = 0.0
        day_alert_value = 0.0
        if day_op_ids:
            op_list = sorted(day_op_ids)
            placeholders = ",".join("?" for _ in op_list)
            row_fin = conn.execute(
                f"SELECT SUM(desconto) AS d, SUM(total) AS v FROM operations WHERE id_operacao IN ({placeholders})",
                op_list,
            ).fetchone()
            day_alert_discount = round(float(row_fin["d"] or 0.0), 2)
            day_alert_value = round(float(row_fin["v"] or 0.0), 2)

    # Saude por posto
    postos_saude: list[dict[str, Any]] = []
    postos_zerados_dia: list[dict[str, Any]] = []
    postos_zerados_7d: list[dict[str, Any]] = []
    for pid, nome in sorted(stations_map.items()):
        d_info = day_ops_map.get(pid, {})
        w_info = week_ops_map.get(pid, {})
        ops_dia = int(d_info.get("ops") or 0)
        ops_7d = int(w_info.get("ops_7d") or 0)
        ultimo = last_seen_map.get(pid)
        item = {
            "id_posto": pid,
            "posto_nome": nome,
            "ops_dia": ops_dia,
            "total_dia_rs": float(d_info.get("total_rs") or 0.0),
            "desconto_dia_rs": float(d_info.get("desconto_rs") or 0.0),
            "ops_7d": ops_7d,
            "ultimo_movimento": ultimo,
            "status_operacional": "sem_movimento_7d" if ops_7d == 0 else ("sem_movimento_dia" if ops_dia == 0 else "ativo"),
        }
        postos_saude.append(item)
        if ops_dia == 0:
            postos_zerados_dia.append(item)
        if ops_7d == 0:
            postos_zerados_7d.append(item)

    # Dashboards consolidados dos 2 motores + fila de casos IA
    audit_dash = AuditEngine(store).get_dashboard(id_posto=id_posto)
    comm_dash = CommercialEngine(store).get_dashboard(reference_date=target_date, id_posto=id_posto)
    ai_status = AuditAIOrchestrator(store).get_status()

    # Impacto financeiro do mes corrente por posto
    mes_financeiro = [
        r for r in audit_dash.get("impacto_financeiro_por_posto_mes", []) if r.get("mes") == month_prefix
    ]
    desconto_mes_atual = round(sum(float(r["total_desconto_rs"]) for r in mes_financeiro), 2)

    day_rajadas = [a for a in day_alerts if a["rule_code"] == "RAJADA_FECHAMENTO_TURNO"]
    day_high = [a for a in day_alerts if a["severity"] == "alta"]

    return {
        "gerado_em": utc_now_iso(),
        "data_referencia": day_str,
        "mes_referencia": month_prefix,
        "filtros": {
            "id_posto": id_posto,
            "posto_nome": all_stations_map.get(id_posto) if id_posto is not None else None,
        },
        "postos_catalogo": [
            {"id_posto": pid, "posto_nome": nome} for pid, nome in sorted(all_stations_map.items())
        ],
        "operacao_rede": {
            "total_postos_esperados": len(stations_map),
            "postos_ativos_no_dia": len(stations_map) - len(postos_zerados_dia),
            "ops_totais_no_dia": sum(p["ops_dia"] for p in postos_saude),
            "faturamento_dia_rs": round(sum(p["total_dia_rs"] for p in postos_saude), 2),
            "postos_zerados_no_dia": postos_zerados_dia,
            "postos_zerados_7d": postos_zerados_7d,
            "por_posto": postos_saude,
        },
        "auditoria": {
            "alertas_no_dia": len(day_alerts),
            "alertas_alta_no_dia": len(day_high),
            "rajadas_turno_no_dia": len(day_rajadas),
            "desconto_alertas_dia_rs": day_alert_discount,
            "valor_alertas_dia_rs": day_alert_value,
            "alertas_7d": int(week_alerts_row["total_7d"] or 0),
            "alertas_alta_7d": int(week_alerts_row["alta_7d"] or 0),
            "rajadas_turno_7d": int(week_alerts_row["rajadas_7d"] or 0),
            "desconto_alertas_mes_rs": desconto_mes_atual,
            "desconto_alertas_acumulado_rs": audit_dash["resumo_financeiro"]["total_desconto_rs"],
            "alertas_pendentes_total": audit_dash["alertas_pendentes"],
            "cobertura_cpf_frentista_pct": audit_dash["cobertura_cpf_frentista_pct"],
            "top_postos_mes": mes_financeiro[:9],
            "destaques_do_dia": [
                {
                    "id": a["id"],
                    "id_posto": a["id_posto"],
                    "posto_nome": a["posto_nome"],
                    "rule_code": a["rule_code"],
                    "severity": a["severity"],
                    "id_tx_pessoa": a["id_tx_pessoa"],
                    "summary": a["summary"],
                }
                for a in day_alerts[:30]
            ],
        },
        "auditoria_ia": {
            "ia_configurada": bool((ai_status.get("ia") or {}).get("configurado")),
            "model": (ai_status.get("ia") or {}).get("model"),
            "casos_abertos": ai_status.get("casos_abertos", 0),
            "reducao_fila_pct": ai_status.get("reducao_fila_pct", 0.0),
            "casos_analisados_pendentes_aprovacao": ai_status.get("casos_analisados_pendentes_aprovacao", 0),
            "sugestoes_por_veredito": ai_status.get("sugestoes_por_veredito") or {},
            "narrativa_ia": ai_narrative,
        },
        "comercial": {
            "clientes_elegiveis": comm_dash["total_clientes"],
            "contas_excluidas_anomalia": comm_dash["contas_excluidas_anomalia"],
            "vips_reais_total": comm_dash["clientes_vip_total"],
            "vips_reais_em_risco": comm_dash["clientes_vip_em_risco"],
            "faturamento_mensal_vips_em_risco_rs": comm_dash["faturamento_mensal_vips_em_risco"],
            "inativos_30d_mais": comm_dash["clientes_inativos_30d_mais"],
            "ciclo_ultrapassado": comm_dash["clientes_ciclo_ultrapassado"],
            "queda_frequencia": comm_dash["clientes_queda_frequencia"],
            "migrando_posto": comm_dash["clientes_migrando_posto"],
            "campanhas_pendentes": comm_dash["campanhas"]["por_status"].get("pendente_aprovacao", 0),
            "campanhas_bloqueadas_auditoria": comm_dash["campanhas"]["por_status"].get("bloqueada_auditoria", 0),
            "clientes_recuperados": comm_dash["campanhas"]["clientes_recuperados"],
            "receita_recuperada_rs": comm_dash["campanhas"]["receita_gerada_pos_campanha"],
        },
    }


def render_whatsapp_text(b: dict[str, Any]) -> str:
    """Gera resumo curto e pronto para colar no WhatsApp da diretoria."""
    op = b["operacao_rede"]
    au = b["auditoria"]
    cm = b["comercial"]

    filtros = b.get("filtros") or {}
    escopo = (
        f"POSTO {filtros['id_posto']} ({filtros.get('posto_nome') or filtros['id_posto']})"
        if filtros.get("id_posto") is not None
        else "REDE LISBOA"
    )
    secao_ops = (
        f"⛽ *1. SAÚDE OPERACIONAL ({escopo})*"
        if filtros.get("id_posto") is not None
        else f"⛽ *1. SAÚDE OPERACIONAL ({op['total_postos_esperados']} POSTOS)*"
    )

    lines = [
        f"📋 *RESUMO EXECUTIVO MATINAL — {escopo} ({b['data_referencia']})*",
        "",
        secao_ops,
        f"• Postos ativos no dia: *{op['postos_ativos_no_dia']}/{op['total_postos_esperados']}* ({_fmt_int(op['ops_totais_no_dia'])} ops | {_fmt_brl(op['faturamento_dia_rs'])})",
    ]
    if op["postos_zerados_7d"]:
        nomes = ", ".join(f"{p['id_posto']} ({p['posto_nome']})" for p in op["postos_zerados_7d"])
        lines.append(f"• 🚨 *ALERTA ZERADOS (7 dias):* {nomes}")
    elif op["postos_zerados_no_dia"]:
        nomes = ", ".join(f"{p['id_posto']} ({p['posto_nome']})" for p in op["postos_zerados_no_dia"])
        lines.append(f"• ⚠️ Sem movimento no dia: {nomes}")
    else:
        lines.append(
            "• ✅ Posto registrou movimento normalmente."
            if filtros.get("id_posto") is not None
            else f"• ✅ Todos os {op['total_postos_esperados']} postos registraram movimento normalmente."
        )

    lines.extend(
        [
            "",
            "🛡️ *2. AUDITORIA & PREVENÇÃO DE PERDAS*",
            f"• Dia {b['data_referencia']}: *{au['alertas_no_dia']} alertas* ({au['alertas_alta_no_dia']} alta | {au['rajadas_turno_no_dia']} rajadas de turno) → *{_fmt_brl(au['desconto_alertas_dia_rs'])}* em descontos",
            f"• Últimos 7 dias: {au['alertas_7d']} alertas ({au['rajadas_turno_7d']} rajadas de turno)",
            f"• Mês {b['mes_referencia']}: *{_fmt_brl(au['desconto_alertas_mes_rs'])}* em descontos concentrados em alertas",
            f"• Cobertura de frentistas (WebPosto API): *{au['cobertura_cpf_frentista_pct']}%*",
        ]
    )
    if au["top_postos_mes"]:
        top1 = au["top_postos_mes"][0]
        lines.append(
            f"• 🎯 Maior foco no mês: *{top1['id_posto']} {top1['posto_nome']}* ({_fmt_brl(top1['total_desconto_rs'])} em {top1['qtd_alertas']} alertas)"
        )

    ai_sec = b.get("auditoria_ia") or {}
    if ai_sec.get("casos_abertos"):
        lines.append(
            f"• 🤖 Casos consolidados IA: *{_fmt_int(ai_sec['casos_abertos'])} casos* "
            f"(prontos p/ 1 clique: {_fmt_int(ai_sec.get('casos_analisados_pendentes_aprovacao', 0))})"
        )

    narr = ai_sec.get("narrativa_ia")
    if isinstance(narr, dict) and (narr.get("resumo_whatsapp") or narr.get("manchete")):
        lines.extend(["", "🤖 *PARECER INVESTIGATIVO DA IA (GEMINI)*"])
        if narr.get("manchete"):
            lines.append(f"• *{narr['manchete']}*")
        if narr.get("resumo_whatsapp"):
            lines.append(narr["resumo_whatsapp"].strip())
        elif narr.get("top_acoes_hoje"):
            for ac in narr["top_acoes_hoje"][:3]:
                lines.append(f"• 👉 {ac}")

    lines.extend(
        [
            "",
            "📈 *3. COMERCIAL & RECUPERAÇÃO (CARTEIRA BLINDADA)*",
            f"• ⭐ VIPs reais em risco: *{cm['vips_reais_em_risco']}/{cm['vips_reais_total']}* ({_fmt_brl(cm['faturamento_mensal_vips_em_risco_rs'])}/mês)",
            f"• Sinais: {cm['ciclo_ultrapassado']} ciclo ultrapassado | {cm['queda_frequencia']} queda freq. | {_fmt_int(cm['inativos_30d_mais'])} inativos 30d+",
            f"• 💬 Fila WhatsApp pendente: *{_fmt_int(cm['campanhas_pendentes'])}* (excluídas por anomalia: {cm['contas_excluidas_anomalia']} contas)",
            f"• 💰 ROI recuperado: *{_fmt_brl(cm['receita_recuperada_rs'])}* ({cm['clientes_recuperados']} clientes)",
        ]
    )
    return "\n".join(lines)


def render_markdown(b: dict[str, Any]) -> str:
    """Gera relatorio executivo completo em Markdown."""
    op = b["operacao_rede"]
    au = b["auditoria"]
    cm = b["comercial"]

    filtros = b.get("filtros") or {}
    escopo = (
        f"Posto {filtros['id_posto']} ({filtros.get('posto_nome') or filtros['id_posto']})"
        if filtros.get("id_posto") is not None
        else "Rede Lisboa"
    )

    lines = [
        f"# Resumo Executivo Matinal — {escopo} ({b['data_referencia']})",
        "",
        f"Gerado em `{b['gerado_em']}` | Mês de referência: `{b['mes_referencia']}`",
        "",
        f"## 1. Saúde Operacional ({op['total_postos_esperados']} {'Posto' if op['total_postos_esperados'] == 1 else 'Postos'})",
        "",
        f"- **Postos ativos no dia**: {op['postos_ativos_no_dia']}/{op['total_postos_esperados']}",
        f"- **Abastecimentos GAS4YOU no dia**: {_fmt_int(op['ops_totais_no_dia'])} ({_fmt_brl(op['faturamento_dia_rs'])})",
    ]
    if op["postos_zerados_7d"]:
        zerados = ", ".join(f"**{p['id_posto']} ({p['posto_nome']})**" for p in op["postos_zerados_7d"])
        lines.append(f"- **ALERTA — Postos zerados há 7+ dias**: {zerados}")

    lines.extend(
        [
            "",
            "| Posto | Unidade | Ops no Dia | Faturamento Dia | Ops 7d | Último Movimento | Status |",
            "|---|---|---:|---:|---:|---|---|",
        ]
    )
    for p in op["por_posto"]:
        lines.append(
            f"| {p['id_posto']} | {p['posto_nome']} | {p['ops_dia']} | {_fmt_brl(p['total_dia_rs'])} | "
            f"{p['ops_7d']} | {p['ultimo_movimento'] or '—'} | `{p['status_operacional']}` |"
        )

    lines.extend(
        [
            "",
            "## 2. Auditoria & Prevenção de Perdas",
            "",
            f"- **Alertas no dia `{b['data_referencia']}`**: {au['alertas_no_dia']} ({au['alertas_alta_no_dia']} alta prioridade | {au['rajadas_turno_no_dia']} `RAJADA_FECHAMENTO_TURNO`)",
            f"- **Descontos em alertas no dia**: {_fmt_brl(au['desconto_alertas_dia_rs'])} (sobre {_fmt_brl(au['valor_alertas_dia_rs'])})",
            f"- **Descontos em alertas no mês `{b['mes_referencia']}`**: {_fmt_brl(au['desconto_alertas_mes_rs'])}",
            f"- **Descontos em alertas acumulados**: {_fmt_brl(au['desconto_alertas_acumulado_rs'])} | **Pendentes**: {_fmt_int(au['alertas_pendentes_total'])}",
            f"- **Cobertura `cpf_frentista`**: {au['cobertura_cpf_frentista_pct']}%",
            "",
        ]
    )

    if au["top_postos_mes"]:
        lines.extend(
            [
                f"### Top Postos por Desconto em Alerta ({b['mes_referencia']})",
                "",
                "| Posto | Unidade | Alertas | Ops Únicas | Desconto em Alerta | Valor Total |",
                "|---|---|---:|---:|---:|---:|",
            ]
        )
        for r in au["top_postos_mes"]:
            lines.append(
                f"| {r['id_posto']} | {r['posto_nome']} | {r['qtd_alertas']} | {r['operacoes_unicas']} | "
                f"{_fmt_brl(r['total_desconto_rs'])} | {_fmt_brl(r['total_valor_rs'])} |"
            )
        lines.append("")

    if au["destaques_do_dia"]:
        lines.append(f"### Destaques de Auditoria em `{b['data_referencia']}`")
        lines.append("")
        for a in au["destaques_do_dia"]:
            lines.append(f"- **#{a['id']} [{a['severity'].upper()}] `{a['rule_code']}`** (Posto `{a['id_posto']}`): {a['summary']}")
        lines.append("")

    narr_md = (b.get("auditoria_ia") or {}).get("narrativa_ia")
    if isinstance(narr_md, dict) and narr_md.get("manchete"):
        lines.extend(
            [
                "### 🤖 Parecer Investigativo da IA (Gemini)",
                "",
                f"**{narr_md['manchete']}**",
                "",
            ]
        )
        if narr_md.get("diagnostico_executivo"):
            lines.append(narr_md["diagnostico_executivo"])
            lines.append("")
        if narr_md.get("top_acoes_hoje"):
            lines.append("**Ações prioritárias para hoje:**")
            lines.append("")
            for ac in narr_md["top_acoes_hoje"]:
                lines.append(f"- {ac}")
            lines.append("")

    lines.extend(
        [
            "## 3. Inteligência Comercial & Recuperação (Carteira Blindada)",
            "",
            f"- **Clientes elegíveis**: {_fmt_int(cm['clientes_elegiveis'])} *(contas excluídas por anomalia: {cm['contas_excluidas_anomalia']})*",
            f"- **VIPs reais em risco**: **{cm['vips_reais_em_risco']}/{cm['vips_reais_total']}** ({_fmt_brl(cm['faturamento_mensal_vips_em_risco_rs'])}/mês em risco)",
            f"- **Sinais de retenção**: {cm['ciclo_ultrapassado']} ciclo ultrapassado | {cm['queda_frequencia']} queda ≥50% | {cm['migrando_posto']} migrando de posto | {_fmt_int(cm['inativos_30d_mais'])} inativos 30d+",
            f"- **Campanhas WhatsApp**: {_fmt_int(cm['campanhas_pendentes'])} pendentes de aprovação | {cm['campanhas_bloqueadas_auditoria']} bloqueadas por auditoria",
            f"- **ROI medido**: {_fmt_brl(cm['receita_recuperada_rs'])} recuperados ({cm['clientes_recuperados']} clientes)",
        ]
    )
    return "\n".join(lines)


def save_briefing_files(briefing: dict[str, Any], output_dir: Path) -> dict[str, str]:
    """Salva briefing em JSON, Markdown e TXT WhatsApp (datado + ponteiro latest)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    day_tag = briefing["data_referencia"]

    json_str = json.dumps(briefing, ensure_ascii=False, indent=2)
    md_str = render_markdown(briefing)
    wa_str = render_whatsapp_text(briefing)

    paths = {
        "json": output_dir / f"briefing_{day_tag}.json",
        "markdown": output_dir / f"briefing_{day_tag}.md",
        "whatsapp_txt": output_dir / f"briefing_{day_tag}_whatsapp.txt",
        "latest_json": output_dir / "latest_briefing.json",
        "latest_md": output_dir / "latest_briefing.md",
        "latest_wa": output_dir / "latest_briefing_whatsapp.txt",
    }
    paths["json"].write_text(json_str, encoding="utf-8")
    paths["markdown"].write_text(md_str, encoding="utf-8")
    paths["whatsapp_txt"].write_text(wa_str, encoding="utf-8")
    paths["latest_json"].write_text(json_str, encoding="utf-8")
    paths["latest_md"].write_text(md_str, encoding="utf-8")
    paths["latest_wa"].write_text(wa_str, encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}
