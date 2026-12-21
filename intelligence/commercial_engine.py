"""
Motor de Inteligencia Comercial e Recuperacao de Clientes (Modulo 2 — Isolado da Auditoria).

Nunca acessa alertas de fraude/auditoria nem dados de frentistas.
Foca em retencao, ciclo individual, clientes VIP, queda de frequencia,
migracao entre unidades, fila de campanhas WhatsApp com travas LGPD/cooldown
e medicao automatica de conversao/receita recuperada.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any, Optional

from intelligence.config import CommercialThresholds, mask_phone
from intelligence.storage import IntelligenceStore


@dataclass
class CustomerProfile:
    id_tx_pessoa: str
    nome: str
    primeiro_nome: str
    telefone: Optional[str]
    data_nascimento: Optional[str]
    is_frota: bool
    opt_out: bool
    bloqueado_anomalia: bool
    total_visitas: int
    dias_distintos: int
    semanas_distintas: int
    total_gasto: float
    total_litros: float
    ticket_medio: float
    receita_mensal_estimada: float
    primeiro_abastecimento: date
    ultimo_abastecimento: date
    dias_sem_abastecer: int
    segmento: str
    acao_recomendada: str
    ciclo_habitual_dias: Optional[float]
    ciclo_ultrapassado: bool
    is_vip: bool
    visitas_30d: int
    visitas_60d_anteriores: int
    queda_frequencia: bool
    queda_pct: float
    posto_principal_id: int
    posto_principal_nome: str
    postos_visitados: list[str]
    migrou_de_posto: bool
    posto_anterior_nome: Optional[str]


def _classify_segment(days: int, cfg: CommercialThresholds) -> tuple[str, str]:
    if days <= cfg.active_max_days:
        return ("ativo", "Fidelizacao")
    if days <= cfg.attention_max_days:
        return ("atencao", "Incentivo ao retorno")
    if days <= cfg.inactive_max_days:
        return ("inativo", "Campanha de recuperacao")
    if days <= cfg.high_risk_max_days:
        return ("risco_elevado", "Oferta personalizada")
    return ("perdido", "Campanha especial")


def _first_name(full_name: str) -> str:
    clean = (full_name or "").strip()
    if not clean:
        return "cliente"
    first = clean.split()[0]
    return first.capitalize()


def _clean_station_name(raw_name: str) -> str:
    """Remove notas tecnicas e sufixos de cidade para uso bonito em mensagens ao cliente."""
    name = (raw_name or "").strip()
    if not name:
        return "nosso posto"
    # Remove parenteses de observacoes tecnicas (ex.: "(antigo Posto Real Recife; ...)")
    if "(" in name:
        name = name.split("(", 1)[0].strip()
    # Remove sufixo de cidade/UF apos " - " (ex.: " - Olinda/PE", " - Abreu e Lima/ PE")
    if " - " in name:
        name = name.split(" - ", 1)[0].strip()
    return name or "nosso posto"


class CommercialEngine:
    """Analisa comportamento de clientes e gera fila de campanhas com governanca LGPD."""

    def __init__(
        self,
        store: IntelligenceStore,
        thresholds: Optional[CommercialThresholds] = None,
    ) -> None:
        self.store = store
        self.cfg = thresholds or CommercialThresholds()

    def build_customer_profiles(self, *, reference_date: Optional[date] = None) -> tuple[date, list[CustomerProfile]]:
        """Calcula o perfil comportamental completo de todos os clientes no banco."""
        with self.store.connect() as conn:
            if reference_date is None:
                row_max = conn.execute("SELECT MAX(data_dia) AS max_d FROM operations").fetchone()
                reference_date = date.fromisoformat(row_max["max_d"]) if row_max and row_max["max_d"] else date.today()

            opt_out_ids = {
                str(r["id_tx_pessoa"])
                for r in conn.execute("SELECT id_tx_pessoa FROM customer_privacy WHERE marketing_opt_out = 1").fetchall()
            }
            # Blindagem anti-contaminacao: le apenas o sinal booleano minimo (IDs com alerta
            # de alta prioridade aberto/em_analise/confirmado), sem expor detalhes de auditoria.
            anomaly_blocked_ids = {
                str(r["id_tx_pessoa"])
                for r in conn.execute(
                    """
                    SELECT DISTINCT id_tx_pessoa
                    FROM audit_alerts
                    WHERE id_tx_pessoa IS NOT NULL
                      AND severity = 'alta'
                      AND status IN ('aberta', 'em_analise', 'confirmada')
                    """
                ).fetchall()
            }
            customers_map = {
                str(r["id_tx_pessoa"]): dict(r)
                for r in conn.execute("SELECT * FROM customers").fetchall()
            }
            ops = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id_operacao, id_tx_pessoa, cliente_nome, id_posto, posto_nome,
                           data_dia, total, litros
                    FROM operations
                    WHERE operacao_tipo = 'CONSUMO' AND data_dia <= ?
                    ORDER BY data_dia ASC, id_operacao ASC
                    """,
                    (reference_date.isoformat(),),
                ).fetchall()
            ]

        ops_by_cust: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for op in ops:
            ops_by_cust[str(op["id_tx_pessoa"])].append(op)

        profiles: list[CustomerProfile] = []
        d_30 = reference_date - timedelta(days=30)
        d_90 = reference_date - timedelta(days=90)

        for cid, grp in ops_by_cust.items():
            cinfo = customers_map.get(cid, {})
            nome = (cinfo.get("nome") or grp[-1].get("cliente_nome") or "").strip()
            visit_dates = [date.fromisoformat(g["data_dia"]) for g in grp]
            first_d = visit_dates[0]
            last_d = visit_dates[-1]
            dias_sem = max(0, (reference_date - last_d).days)

            total_gasto = sum(float(g["total"]) for g in grp)
            total_litros = sum(float(g["litros"]) for g in grp)
            total_visitas = len(grp)
            ticket_medio = total_gasto / total_visitas if total_visitas else 0.0

            # Recorrencia real (dias, semanas ISO e meses distintos)
            unique_days = sorted(set(visit_dates))
            dias_distintos = len(unique_days)
            semanas_distintas = len({(d.isocalendar()[0], d.isocalendar()[1]) for d in unique_days})
            meses_distintos = len({(d.year, d.month) for d in unique_days})

            # Receita mensal estimada conservadora:
            # - Clientes recorrentes (>= 2 semanas/meses): media mensal do periodo ativo (min 30d)
            # - Clientes esporadicos (1 unica semana/dia): amortizado ate data de referencia,
            #   nunca extrapolando acima do gasto real.
            if semanas_distintas >= self.cfg.vip_min_distinct_weeks or meses_distintos >= 2:
                span_days = max(30, (last_d - first_d).days + 1)
                receita_mensal = (total_gasto / span_days) * 30.0
            else:
                span_days = max(30, (reference_date - first_d).days + 1)
                receita_mensal = min(total_gasto, (total_gasto / span_days) * 30.0)

            # Ciclo individual: mediana de intervalos entre dias distintos de abastecimento
            ciclo_dias: Optional[float] = None
            ciclo_ultrapassado = False
            if dias_distintos >= self.cfg.cycle_min_visits:
                gaps = [(b - a).days for a, b in zip(unique_days, unique_days[1:]) if (b - a).days > 0]
                if gaps:
                    ciclo_dias = round(float(statistics.median(gaps)), 1)
                    limite_ciclo = max(self.cfg.cycle_min_days_overdue, ciclo_dias * self.cfg.cycle_overdue_multiplier)
                    if dias_sem >= limite_ciclo and dias_sem <= self.cfg.high_risk_max_days:
                        ciclo_ultrapassado = True

            # Frequencia: ultimos 30d vs 60d anteriores ([d-90, d-31])
            visitas_30d = sum(1 for d in visit_dates if d > d_30)
            visitas_60d_prev = sum(1 for d in visit_dates if d_90 < d <= d_30)
            baseline_mensal = visitas_60d_prev / 2.0
            queda_pct = 0.0
            queda_freq = False
            if baseline_mensal >= self.cfg.drop_min_baseline_monthly_visits:
                queda_pct = round(max(0.0, (baseline_mensal - visitas_30d) / baseline_mensal) * 100.0, 1)
                if visitas_30d > 0 and (1.0 - (visitas_30d / baseline_mensal)) >= self.cfg.drop_ratio_threshold:
                    queda_freq = True

            # Blindagem + VIP refinado:
            # Exige conta sem anomalia de alta prioridade + >= 3 dias distintos em >= 2 semanas/meses
            bloqueado_anomalia = cid in anomaly_blocked_ids
            visitas_90d = visitas_30d + visitas_60d_prev
            is_vip = (
                not bloqueado_anomalia
                and dias_distintos >= self.cfg.vip_min_distinct_days
                and (semanas_distintas >= self.cfg.vip_min_distinct_weeks or meses_distintos >= 2)
                and receita_mensal >= self.cfg.vip_min_monthly_spend
                and (visitas_90d >= self.cfg.vip_min_visits_90d or total_visitas >= self.cfg.vip_min_visits_90d)
            )

            # Posto principal e migracao entre unidades
            posto_counter = Counter((int(g["id_posto"]), g["posto_nome"] or str(g["id_posto"])) for g in grp)
            (posto_id, posto_nome), _ = posto_counter.most_common(1)[0]
            postos_visitados = sorted({g["posto_nome"] or str(g["id_posto"]) for g in grp})

            recent_ops = [g for g, d in zip(grp, visit_dates) if d > d_30]
            older_ops = [g for g, d in zip(grp, visit_dates) if d <= d_30]
            migrou = False
            posto_anterior_nome: Optional[str] = None
            if len(older_ops) >= self.cfg.migration_min_prev_visits and len(recent_ops) >= self.cfg.migration_min_new_visits:
                prev_top = Counter((int(g["id_posto"]), g["posto_nome"]) for g in older_ops).most_common(1)[0]
                curr_top = Counter((int(g["id_posto"]), g["posto_nome"]) for g in recent_ops).most_common(1)[0]
                if prev_top[0][0] != curr_top[0][0] and curr_top[1] >= self.cfg.migration_min_new_visits:
                    migrou = True
                    posto_anterior_nome = prev_top[0][1]

            seg, acao = _classify_segment(dias_sem, self.cfg)
            profiles.append(
                CustomerProfile(
                    id_tx_pessoa=cid,
                    nome=nome,
                    primeiro_nome=_first_name(nome),
                    telefone=cinfo.get("telefone"),
                    data_nascimento=cinfo.get("data_nascimento"),
                    is_frota=bool(cinfo.get("is_frota")),
                    opt_out=cid in opt_out_ids,
                    bloqueado_anomalia=bloqueado_anomalia,
                    total_visitas=total_visitas,
                    dias_distintos=dias_distintos,
                    semanas_distintas=semanas_distintas,
                    total_gasto=round(total_gasto, 2),
                    total_litros=round(total_litros, 2),
                    ticket_medio=round(ticket_medio, 2),
                    receita_mensal_estimada=round(receita_mensal, 2),
                    primeiro_abastecimento=first_d,
                    ultimo_abastecimento=last_d,
                    dias_sem_abastecer=dias_sem,
                    segmento=seg,
                    acao_recomendada=acao,
                    ciclo_habitual_dias=ciclo_dias,
                    ciclo_ultrapassado=ciclo_ultrapassado,
                    is_vip=is_vip,
                    visitas_30d=visitas_30d,
                    visitas_60d_anteriores=visitas_60d_prev,
                    queda_frequencia=queda_freq,
                    queda_pct=queda_pct,
                    posto_principal_id=posto_id,
                    posto_principal_nome=posto_nome,
                    postos_visitados=postos_visitados,
                    migrou_de_posto=migrou,
                    posto_anterior_nome=posto_anterior_nome,
                )
            )

        return reference_date, profiles

    def run(
        self,
        *,
        reference_date: Optional[date] = None,
        require_phone: bool = True,
    ) -> dict[str, Any]:
        """
        Executa classificacao comercial, rastreia conversoes de campanhas ja enviadas
        e gera novas sugestoes na fila de campanhas WhatsApp respeitando LGPD e cooldown.
        """
        ref_date, profiles = self.build_customer_profiles(reference_date=reference_date)
        conversions = self.track_conversions()

        # Bloqueia automaticamente campanhas pendentes/aprovadas de contas com anomalia alta
        anomaly_ids = [p.id_tx_pessoa for p in profiles if p.bloqueado_anomalia]
        blocked_existing_campaigns = 0
        if anomaly_ids:
            with self.store.connect() as conn:
                for i in range(0, len(anomaly_ids), 500):
                    chunk = anomaly_ids[i : i + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    cur = conn.execute(
                        f"""
                        UPDATE commercial_campaigns
                        SET status = 'bloqueada_auditoria'
                        WHERE status IN ('pendente_aprovacao', 'aprovada')
                          AND id_tx_pessoa IN ({placeholders})
                        """,
                        chunk,
                    )
                    blocked_existing_campaigns += cur.rowcount

        # Clientes em cooldown (ja tem campanha recente nos ultimos N dias)
        cooldown_cutoff = (
            datetime.combine(ref_date, datetime.min.time()) - timedelta(days=self.cfg.campaign_cooldown_days)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.store.connect() as conn:
            recent_rows = conn.execute(
                """
                SELECT DISTINCT id_tx_pessoa FROM commercial_campaigns
                WHERE status IN ('pendente_aprovacao', 'aprovada', 'enviada')
                  AND created_at >= ?
                """,
                (cooldown_cutoff,),
            ).fetchall()
        in_cooldown = {str(r["id_tx_pessoa"]) for r in recent_rows}

        skipped_opt_out = 0
        skipped_anomaly = 0
        skipped_cooldown = 0
        skipped_no_phone = 0
        to_insert: list[dict[str, Any]] = []

        # Ordena por maior receita mensal em risco primeiro
        for prof in sorted(profiles, key=lambda p: p.receita_mensal_estimada, reverse=True):
            if prof.bloqueado_anomalia:
                skipped_anomaly += 1
                continue

            candidate = self._choose_campaign(prof, ref_date)
            if candidate is None:
                continue

            if prof.opt_out:
                skipped_opt_out += 1
                continue
            if require_phone and not prof.telefone:
                skipped_no_phone += 1
                continue
            if prof.id_tx_pessoa in in_cooldown:
                skipped_cooldown += 1
                continue

            camp_type, msg = candidate
            dedup_month = ref_date.strftime("%Y-%m")
            to_insert.append(
                {
                    "dedup_key": f"{camp_type}:{prof.id_tx_pessoa}:{dedup_month}",
                    "campaign_type": camp_type,
                    "id_tx_pessoa": prof.id_tx_pessoa,
                    "id_posto_principal": prof.posto_principal_id,
                    "posto_principal_nome": prof.posto_principal_nome,
                    "segment": prof.segmento,
                    "priority_score": round(prof.receita_mensal_estimada * (1.5 if prof.is_vip else 1.0), 2),
                    "receita_mensal_estimada": prof.receita_mensal_estimada,
                    "dias_sem_abastecer": prof.dias_sem_abastecer,
                    "ciclo_habitual_dias": prof.ciclo_habitual_dias,
                    "message_text": msg,
                    "channel": "whatsapp",
                    "status": "pendente_aprovacao",
                    "metadata": {
                        "is_vip": prof.is_vip,
                        "ticket_medio": prof.ticket_medio,
                        "queda_pct": prof.queda_pct,
                        "postos_visitados": prof.postos_visitados,
                    },
                }
            )
            in_cooldown.add(prof.id_tx_pessoa)

        created = self.store.upsert_campaigns_batch(to_insert)
        by_type: Counter[str] = Counter(c["campaign_type"] for c in to_insert[:created]) if created == len(to_insert) else Counter()
        if created != len(to_insert) and created > 0:
            # Reconta tipos efetivamente inseridos se parte ja existia por dedup_key
            with self.store.connect() as conn:
                rows = conn.execute(
                    "SELECT campaign_type, COUNT(*) AS n FROM commercial_campaigns GROUP BY campaign_type"
                ).fetchall()
            by_type = Counter({r["campaign_type"]: int(r["n"]) for r in rows})

        return {
            "data_referencia": ref_date.isoformat(),
            "clientes_analisados": len(profiles),
            "clientes_elegiveis": len(profiles) - skipped_anomaly,
            "campanhas_enfileiradas": created,
            "campanhas_bloqueadas_anomalia": blocked_existing_campaigns,
            "por_tipo": dict(by_type),
            "ignorados_anomalia_auditoria": skipped_anomaly,
            "ignorados_opt_out_lgpd": skipped_opt_out,
            "ignorados_cooldown": skipped_cooldown,
            "ignorados_sem_telefone": skipped_no_phone,
            "conversoes_rastreadas": conversions,
        }

    def _choose_campaign(self, prof: CustomerProfile, ref_date: date) -> Optional[tuple[str, str]]:
        """Escolhe a campanha de maior impacto para o cliente (no maximo 1 por ciclo)."""
        opt_out_footer = "\n\n_Caso não deseje mais receber nossas novidades, responda SAIR._"
        posto = _clean_station_name(prof.posto_principal_nome)
        nome = prof.primeiro_nome

        # Aniversariante do dia (quando data_nascimento estiver disponivel)
        if prof.data_nascimento and len(prof.data_nascimento) >= 10:
            if prof.data_nascimento[5:10] == ref_date.strftime("%m-%d"):
                msg = (
                    f"🎂 Parabéns, *{nome}*! Feliz aniversário! 🎉\n\n"
                    f"A equipe da *Rede Lisboa* deseja um ano incrível para você. "
                    f"Preparamos uma condição especial pelo app no *{posto}* para comemorar o seu dia!\n\n"
                    f"Passe por aqui e aproveite. ⛽✨"
                    + opt_out_footer
                )
                return ("ANIVERSARIO", msg)

        # 1) VIP em risco (prioridade maxima de receita)
        if prof.is_vip and (prof.dias_sem_abastecer >= 25 or prof.ciclo_ultrapassado):
            msg = (
                f"Olá, *{nome}*! 👋 Tudo bem?\n\n"
                f"Notamos que já faz *{prof.dias_sem_abastecer} dias* desde o seu último abastecimento no *{posto}*. "
                f"Como você é um *Cliente VIP da Rede Lisboa*, reservamos uma condição exclusiva no app esperando pelo seu retorno! ⭐⛽\n\n"
                f"Venha aproveitar na sua próxima parada com a gente."
                + opt_out_footer
            )
            return ("VIP_EM_RISCO", msg)

        # 2) Ultrapassou o proprio ciclo habitual antes dos 30 dias
        if prof.ciclo_ultrapassado and prof.dias_sem_abastecer < 30:
            msg = (
                f"Olá, *{nome}*! 👋\n\n"
                f"Sentimos sua falta no *{posto}*! Como você costuma abastecer conosco com frequência, "
                f"preparamos um *desconto especial pelo app* para a sua próxima parada. ⛽✨\n\n"
                f"Esperamos você por aqui!"
                + opt_out_footer
            )
            return ("CICLO_ULTRAPASSADO", msg)

        # 3) Inativo 30 a 44 dias
        if prof.segmento == "inativo":
            msg = (
                f"Olá, *{nome}*! 👋 Sentimos sua falta por aqui!\n\n"
                f"Faz *{prof.dias_sem_abastecer} dias* que não te vemos no *{posto}*. "
                f"Preparamos uma *condição especial de retorno* no app da Rede Lisboa para você voltar a abastecer com a gente. ⛽🎁\n\n"
                f"Aproveite na sua próxima parada!"
                + opt_out_footer
            )
            return ("INATIVO_30D", msg)

        # 4) Risco elevado (45 a 60 dias) ou Perdido (> 60 dias, ate 120 dias)
        if prof.segmento == "risco_elevado" or (prof.segmento == "perdido" and prof.dias_sem_abastecer <= 120):
            msg = (
                f"Olá, *{nome}*! 👋 Quanto tempo!\n\n"
                f"A *Rede Lisboa* preparou uma *oferta especial de boas-vindas de volta* no *{posto}* pelo app — "
                f"queremos muito te receber novamente por aqui! ⛽💚\n\n"
                f"Passe no posto e aproveite sua vantagem."
                + opt_out_footer
            )
            return ("REATIVACAO_60D", msg)

        # 5) Cliente ativo que reduziu a frequencia >= 50%
        if prof.queda_frequencia:
            msg = (
                f"Olá, *{nome}*! 👋 Que bom continuar te vendo na *Rede Lisboa*!\n\n"
                f"Preparamos uma *vantagem exclusiva no app* para os seus próximos abastecimentos no *{posto}*. ⛽⭐\n\n"
                f"Aproveite na sua próxima visita!"
                + opt_out_footer
            )
            return ("QUEDA_FREQUENCIA", msg)

        return None

    def refresh_pending_messages(self, *, reference_date: Optional[date] = None) -> int:
        """Atualiza o texto das campanhas ainda pendentes para o padrao mais recente."""
        ref_date, profiles = self.build_customer_profiles(reference_date=reference_date)
        prof_map = {p.id_tx_pessoa: p for p in profiles}
        updated = 0
        with self.store.connect() as conn:
            pending = conn.execute(
                "SELECT id, id_tx_pessoa, campaign_type FROM commercial_campaigns WHERE status = 'pendente_aprovacao'"
            ).fetchall()
            for row in pending:
                prof = prof_map.get(str(row["id_tx_pessoa"]))
                if not prof:
                    continue
                chosen = self._choose_campaign(prof, ref_date)
                if not chosen:
                    continue
                _, new_msg = chosen
                clean_posto = _clean_station_name(prof.posto_principal_nome)
                conn.execute(
                    "UPDATE commercial_campaigns SET message_text = ?, posto_principal_nome = ? WHERE id = ?",
                    (new_msg, clean_posto, row["id"]),
                )
                updated += 1
        return updated

    def track_conversions(self) -> dict[str, Any]:
        """Verifica se clientes com campanha 'enviada' voltaram dentro da janela de conversao."""
        converted_count = 0
        total_recovered = 0.0

        with self.store.connect() as conn:
            sent_rows = conn.execute(
                "SELECT * FROM commercial_campaigns WHERE status = 'enviada' AND sent_at IS NOT NULL"
            ).fetchall()

            for camp in sent_rows:
                sent_day = camp["sent_at"][:10]
                sent_dt = date.fromisoformat(sent_day)
                limit_day = (sent_dt + timedelta(days=self.cfg.conversion_window_days)).isoformat()

                ret_ops = conn.execute(
                    """
                    SELECT data_dia, total FROM operations
                    WHERE id_tx_pessoa = ? AND operacao_tipo = 'CONSUMO'
                      AND data_dia >= ? AND data_dia <= ?
                    ORDER BY data_dia ASC
                    """,
                    (camp["id_tx_pessoa"], sent_day, limit_day),
                ).fetchall()

                if ret_ops:
                    recovered = round(sum(float(r["total"]) for r in ret_ops), 2)
                    conv_at = ret_ops[0]["data_dia"]
                    conn.execute(
                        """
                        UPDATE commercial_campaigns
                        SET status = 'convertida', converted_at = ?, recovered_revenue = ?
                        WHERE id = ?
                        """,
                        (conv_at, recovered, camp["id"]),
                    )
                    converted_count += 1
                    total_recovered += recovered

        return {"novas_conversoes": converted_count, "receita_recuperada": round(total_recovered, 2)}

    # -- Painel e Consultas Comerciais -----------------------------------------

    def get_dashboard(
        self,
        *,
        reference_date: Optional[date] = None,
        id_posto: Optional[int] = None,
    ) -> dict[str, Any]:
        ref_date, raw_profiles = self.build_customer_profiles(reference_date=reference_date)

        # Catalogo de postos sempre completo (para popular selects mesmo quando filtrado)
        postos_counter: dict[int, tuple[str, int]] = {}
        for p in raw_profiles:
            nome_atual, cnt = postos_counter.get(p.posto_principal_id, (p.posto_principal_nome, 0))
            postos_counter[p.posto_principal_id] = (nome_atual or p.posto_principal_nome, cnt + 1)
        postos_disponiveis = [
            {"id_posto": pid, "posto_nome": info[0], "total_clientes": info[1]}
            for pid, info in sorted(postos_counter.items())
        ]

        all_profiles = (
            [p for p in raw_profiles if p.posto_principal_id == id_posto]
            if id_posto is not None
            else raw_profiles
        )
        anomalies = [p for p in all_profiles if p.bloqueado_anomalia]
        profiles = [p for p in all_profiles if not p.bloqueado_anomalia]
        seg_counts = Counter(p.segmento for p in profiles)

        inativos_30_plus = [p for p in profiles if p.dias_sem_abastecer >= 30]
        inativos_60_plus = [p for p in profiles if p.dias_sem_abastecer > 60]
        vips = [p for p in profiles if p.is_vip]
        vips_em_risco = [p for p in vips if p.dias_sem_abastecer >= 25 or p.ciclo_ultrapassado]
        ciclo_ultrapassado = [p for p in profiles if p.ciclo_ultrapassado]
        queda_freq = [p for p in profiles if p.queda_frequencia]
        migrando = [p for p in profiles if p.migrou_de_posto]

        with self.store.connect() as conn:
            camp_where = "WHERE id_posto_principal = ?" if id_posto is not None else ""
            camp_params: tuple[Any, ...] = (id_posto,) if id_posto is not None else ()
            camp_rows = conn.execute(
                f"""
                SELECT status, COUNT(*) AS n, SUM(recovered_revenue) AS receita
                FROM commercial_campaigns
                {camp_where}
                GROUP BY status
                """,
                camp_params,
            ).fetchall()

        camp_by_status = {r["status"]: int(r["n"]) for r in camp_rows}
        enviadas = camp_by_status.get("enviada", 0) + camp_by_status.get("convertida", 0)
        convertidas = camp_by_status.get("convertida", 0)
        receita_recuperada = round(sum(float(r["receita"] or 0.0) for r in camp_rows), 2)

        return {
            "data_referencia": ref_date.isoformat(),
            "filtros": {"id_posto": id_posto},
            "postos_disponiveis": postos_disponiveis,
            "total_clientes": len(profiles),
            "total_clientes_bruto": len(all_profiles),
            "contas_excluidas_anomalia": len(anomalies),
            "clientes_com_telefone": sum(1 for p in profiles if p.telefone),
            "clientes_sem_telefone": sum(1 for p in profiles if not p.telefone),
            "clientes_com_nascimento": sum(1 for p in profiles if p.data_nascimento),
            "clientes_opt_out_lgpd": sum(1 for p in profiles if p.opt_out),
            "por_segmento": {
                "ativo_0_15d": seg_counts.get("ativo", 0),
                "atencao_16_29d": seg_counts.get("atencao", 0),
                "inativo_30_44d": seg_counts.get("inativo", 0),
                "risco_elevado_45_60d": seg_counts.get("risco_elevado", 0),
                "perdido_60d_mais": seg_counts.get("perdido", 0),
            },
            "clientes_inativos_30d_mais": len(inativos_30_plus),
            "clientes_inativos_60d_mais": len(inativos_60_plus),
            "faturamento_mensal_em_risco_inativos_30d": round(
                sum(p.receita_mensal_estimada for p in inativos_30_plus), 2
            ),
            "faturamento_historico_inativos_30d": round(sum(p.total_gasto for p in inativos_30_plus), 2),
            "clientes_ciclo_ultrapassado": len(ciclo_ultrapassado),
            "clientes_vip_total": len(vips),
            "clientes_vip_em_risco": len(vips_em_risco),
            "faturamento_mensal_vips_em_risco": round(
                sum(p.receita_mensal_estimada for p in vips_em_risco), 2
            ),
            "clientes_queda_frequencia": len(queda_freq),
            "clientes_migrando_posto": len(migrando),
            "campanhas": {
                "por_status": camp_by_status,
                "enviadas_total": enviadas,
                "clientes_recuperados": convertidas,
                "taxa_conversao_pct": round((convertidas / enviadas) * 100.0, 2) if enviadas else 0.0,
                "receita_gerada_pos_campanha": receita_recuperada,
            },
        }

    def list_priority_customers(
        self,
        *,
        segment: Optional[str] = None,
        id_posto: Optional[int] = None,
        has_phone: Optional[bool] = None,
        opt_out: Optional[bool] = None,
        min_days: Optional[int] = None,
        max_days: Optional[int] = None,
        min_spend: Optional[float] = None,
        search: Optional[str] = None,
        only_vip: bool = False,
        only_cycle_overdue: bool = False,
        only_frequency_drop: bool = False,
        only_station_migration: bool = False,
        include_anomalies: bool = False,
        only_anomalies: bool = False,
        reference_date: Optional[date] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        _, profiles = self.build_customer_profiles(reference_date=reference_date)
        search_norm = search.strip().lower() if search and search.strip() else ""
        filtered = []
        for p in profiles:
            if only_anomalies:
                if not p.bloqueado_anomalia:
                    continue
            elif not include_anomalies and p.bloqueado_anomalia:
                continue
            if segment and p.segmento != segment:
                continue
            if id_posto is not None and p.posto_principal_id != id_posto:
                continue
            if has_phone is True and not p.telefone:
                continue
            if has_phone is False and p.telefone:
                continue
            if opt_out is True and not p.opt_out:
                continue
            if opt_out is False and p.opt_out:
                continue
            if min_days is not None and p.dias_sem_abastecer < min_days:
                continue
            if max_days is not None and p.dias_sem_abastecer > max_days:
                continue
            if min_spend is not None and p.total_gasto < min_spend:
                continue
            if only_vip and not p.is_vip:
                continue
            if only_cycle_overdue and not p.ciclo_ultrapassado:
                continue
            if only_frequency_drop and not p.queda_frequencia:
                continue
            if only_station_migration and not p.migrou_de_posto:
                continue
            if search_norm:
                haystack = f"{p.id_tx_pessoa} {p.nome} {p.posto_principal_nome}".lower()
                if search_norm not in haystack:
                    continue
            filtered.append(p)

        filtered.sort(key=lambda x: (x.is_vip, x.receita_mensal_estimada, x.total_gasto), reverse=True)
        return [
            {
                "id_tx_pessoa": p.id_tx_pessoa,
                "primeiro_nome": p.primeiro_nome,
                "telefone_mascarado": mask_phone(p.telefone),
                "tem_telefone": bool(p.telefone),
                "opt_out_lgpd": p.opt_out,
                "bloqueado_anomalia": p.bloqueado_anomalia,
                "segmento": p.segmento,
                "acao_recomendada": "Excluida por anomalia (nao elegivel)" if p.bloqueado_anomalia else p.acao_recomendada,
                "is_vip": p.is_vip,
                "dias_sem_abastecer": p.dias_sem_abastecer,
                "ciclo_habitual_dias": p.ciclo_habitual_dias,
                "ciclo_ultrapassado": p.ciclo_ultrapassado,
                "queda_frequencia": p.queda_frequencia,
                "queda_pct": p.queda_pct,
                "total_visitas": p.total_visitas,
                "dias_distintos": p.dias_distintos,
                "semanas_distintas": p.semanas_distintas,
                "ticket_medio": p.ticket_medio,
                "receita_mensal_estimada": p.receita_mensal_estimada,
                "total_gasto": p.total_gasto,
                "id_posto_principal": p.posto_principal_id,
                "posto_principal": p.posto_principal_nome,
                "migrou_de_posto": p.migrou_de_posto,
                "posto_anterior": p.posto_anterior_nome,
            }
            for p in filtered[:limit]
        ]

    def list_campaigns(
        self,
        *,
        status: Optional[str] = None,
        campaign_type: Optional[str] = None,
        id_posto: Optional[int] = None,
        segment: Optional[str] = None,
        min_receita: Optional[float] = None,
        search: Optional[str] = None,
        limit: int = 50,
        include_phone: bool = False,
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if status:
            clauses.append("c.status = ?")
            params.append(status)
        if campaign_type:
            clauses.append("c.campaign_type = ?")
            params.append(campaign_type)
        if id_posto is not None:
            clauses.append("c.id_posto_principal = ?")
            params.append(id_posto)
        if segment:
            clauses.append("c.segment = ?")
            params.append(segment)
        if min_receita is not None:
            clauses.append("c.receita_mensal_estimada >= ?")
            params.append(min_receita)
        if search and search.strip():
            like = f"%{search.strip().lower()}%"
            clauses.append(
                "(LOWER(c.id_tx_pessoa) LIKE ? OR LOWER(COALESCE(cu.nome, '')) LIKE ? "
                "OR LOWER(COALESCE(c.posto_principal_nome, '')) LIKE ? OR LOWER(COALESCE(c.message_text, '')) LIKE ?)"
            )
            params.extend([like, like, like, like])

        sql = f"""
        SELECT c.*, cu.telefone AS cliente_telefone, cu.nome AS cliente_nome
        FROM commercial_campaigns c
        LEFT JOIN customers cu ON cu.id_tx_pessoa = c.id_tx_pessoa
        WHERE {' AND '.join(clauses)}
        ORDER BY c.priority_score DESC, c.id DESC
        LIMIT ?
        """
        params.append(limit)
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        result = []
        for r in rows:
            item = dict(r)
            tel = item.pop("cliente_telefone", None)
            nome = item.pop("cliente_nome", "") or ""
            item["primeiro_nome"] = _first_name(nome)
            item["telefone_mascarado"] = mask_phone(tel)
            if include_phone:
                item["telefone_e164"] = tel
            item["metadata"] = json.loads(item.pop("metadata_json"))
            result.append(item)
        return result

    def get_customer_xray(
        self,
        id_tx_pessoa: str,
        *,
        reference_date: Optional[date] = None,
    ) -> Optional[dict[str, Any]]:
        """
        Retorna ficha Raio-X 360 comercial de um cliente (SEM vazar detalhes de auditoria ou frentistas).
        """
        cid = str(id_tx_pessoa).strip()
        ref_date, profiles = self.build_customer_profiles(reference_date=reference_date)
        prof = next((p for p in profiles if p.id_tx_pessoa == cid), None)
        if prof is None:
            return None

        with self.store.connect() as conn:
            ops = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id_operacao, id_posto, posto_nome, data_hora, data_dia,
                           produto, litros, total
                    FROM operations
                    WHERE id_tx_pessoa = ? AND operacao_tipo = 'CONSUMO' AND data_dia <= ?
                    ORDER BY data_hora DESC, id_operacao DESC
                    """,
                    (cid, ref_date.isoformat()),
                ).fetchall()
            ]
            camps = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, campaign_type, status, created_at, sent_at, converted_at,
                           recovered_revenue, message_text
                    FROM commercial_campaigns
                    WHERE id_tx_pessoa = ?
                    ORDER BY id DESC
                    LIMIT 15
                    """,
                    (cid,),
                ).fetchall()
            ]

        prod_cnt = Counter(str(o.get("produto") or "Combustível") for o in ops)
        posto_cnt = Counter((int(o["id_posto"]), _clean_station_name(o["posto_nome"] or str(o["id_posto"]))) for o in ops)
        gasto_mes: dict[str, float] = defaultdict(float)
        for o in ops:
            gasto_mes[str(o["data_dia"])[:7]] += float(o["total"] or 0.0)
        evolucao_mensal = [{"mes": m, "total_rs": round(gasto_mes[m], 2)} for m in sorted(gasto_mes.keys())[-12:]]

        return {
            "id_tx_pessoa": prof.id_tx_pessoa,
            "primeiro_nome": prof.primeiro_nome,
            "telefone_mascarado": mask_phone(prof.telefone),
            "tem_telefone": bool(prof.telefone),
            "opt_out_lgpd": prof.opt_out,
            "bloqueado_anomalia": prof.bloqueado_anomalia,
            "is_vip": prof.is_vip,
            "segmento": prof.segmento,
            "acao_recomendada": prof.acao_recomendada,
            "dias_sem_abastecer": prof.dias_sem_abastecer,
            "ciclo_habitual_dias": prof.ciclo_habitual_dias,
            "ciclo_ultrapassado": prof.ciclo_ultrapassado,
            "queda_frequencia": prof.queda_frequencia,
            "queda_pct": prof.queda_pct,
            "total_visitas": prof.total_visitas,
            "dias_distintos": prof.dias_distintos,
            "semanas_distintas": prof.semanas_distintas,
            "ticket_medio": prof.ticket_medio,
            "receita_mensal_estimada": prof.receita_mensal_estimada,
            "total_gasto": prof.total_gasto,
            "total_litros": prof.total_litros,
            "primeiro_abastecimento": prof.primeiro_abastecimento.isoformat(),
            "ultimo_abastecimento": prof.ultimo_abastecimento.isoformat(),
            "posto_principal": _clean_station_name(prof.posto_principal_nome),
            "migrou_de_posto": prof.migrou_de_posto,
            "posto_anterior": _clean_station_name(prof.posto_anterior_nome) if prof.posto_anterior_nome else None,
            "produtos_preferidos": [{"produto": p, "qtd": q} for p, q in prod_cnt.most_common(5)],
            "postos_visitados": [{"id_posto": pid, "posto_nome": nm, "qtd": q} for (pid, nm), q in posto_cnt.most_common()],
            "evolucao_mensal": evolucao_mensal,
            "campanhas": camps,
            "ultimos_abastecimentos": [
                {
                    "id_operacao": o["id_operacao"],
                    "data": str(o["data_hora"] or "")[:10],
                    "hora": str(o["data_hora"] or "")[11:19],
                    "posto_nome": _clean_station_name(o["posto_nome"] or str(o["id_posto"])),
                    "produto": o["produto"],
                    "litros": round(float(o["litros"] or 0), 2),
                    "total": round(float(o["total"] or 0), 2),
                }
                for o in ops[:25]
            ],
        }
