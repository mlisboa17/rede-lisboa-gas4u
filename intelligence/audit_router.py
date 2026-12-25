"""
Router FastAPI do Modulo de Auditoria e Prevencao de Perdas (/audit/...).

Completamente separado do modulo Comercial, com autenticacao propria
(`AUDIT_API_KEY` via header `X-Audit-Key`) e minimizacao de PII por padrao.
"""

from __future__ import annotations

import asyncio
import csv
import io
import os
import re
import secrets
from datetime import date
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from intelligence.ai_auditor import AuditAIOrchestrator, GeminiAuditClient, GeminiAuditError
from intelligence.audit_engine import AuditEngine
from intelligence.auth import get_session_user, is_login_configured, role_can_access_audit
from intelligence.config import clean_digits
from intelligence.dossier_pdf import build_attendant_network_dossier_pdf, build_case_dossier_pdf
from intelligence.run_daily import run_daily_pipeline
from intelligence.scheduler import backup_sqlite_db
from intelligence.storage import IntelligenceStore, utc_now_iso
from intelligence.webposto_api_client import WebPostoApiConfig, WebPostoApiError
from intelligence.webposto_bridge import (
    enrich_from_webposto_records,
    parse_csv_text,
    sync_attendants_from_webposto_api,
)


def get_audit_store() -> IntelligenceStore:
    return IntelligenceStore()


def get_gemini_client() -> GeminiAuditClient:
    return GeminiAuditClient()


def require_audit_access(
    request: Request,
    x_audit_key: Optional[str] = Header(default=None, alias="X-Audit-Key"),
) -> None:
    user = get_session_user(request)
    if user is not None and role_can_access_audit(user.get("role")):
        return
    expected = os.getenv("AUDIT_API_KEY")
    if expected and x_audit_key and secrets.compare_digest(x_audit_key, expected):
        return
    if not expected and not is_login_configured():
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Acesso negado ao modulo de Auditoria. Faca login em /login ou informe um X-Audit-Key valido.",
    )


audit_router = APIRouter(
    prefix="/audit",
    tags=["Auditoria & Prevencao de Perdas"],
    dependencies=[Depends(require_audit_access)],
)


class ResolveAlertRequest(BaseModel):
    status: Literal["aberta", "em_analise", "justificada_frota", "justificada_outro", "confirmada"]
    actor: str = Field(..., min_length=2, description="Nome ou login do auditor responsavel.")
    note: Optional[str] = Field(default=None, description="Justificativa ou parecer da verificacao.")
    mark_customer_as_fleet: bool = Field(
        default=False,
        description="Se true, marca o cliente como frota para reduzir falsos positivos futuros.",
    )


class BulkResolveAlertsRequest(BaseModel):
    alert_ids: list[int] = Field(..., min_length=1, max_length=500)
    status: Literal["aberta", "em_analise", "justificada_frota", "justificada_outro", "confirmada"]
    actor: str = Field(..., min_length=2)
    note: Optional[str] = None
    mark_customer_as_fleet: bool = False


class FleetFlagRequest(BaseModel):
    is_frota: bool


class AttendantEnrichmentItem(BaseModel):
    id_operacao: int = Field(..., ge=1)
    cpf_frentista: Optional[str] = None
    nome_frentista: Optional[str] = None
    cpf_caixa: Optional[str] = None


class EnrichAttendantsRequest(BaseModel):
    operacoes: list[AttendantEnrichmentItem] = Field(..., min_length=1, max_length=5000)


class UploadWebPostoCsvRequest(BaseModel):
    csv_content: str = Field(..., min_length=1, description="Conteudo texto do CSV exportado do WebPosto.")
    default_posto: Optional[int] = Field(default=None, ge=1, description="Posto padrao se o CSV nao tiver coluna posto.")
    window_minutes: float = Field(default=5.0, ge=0.5, le=60.0)
    rerun_audit: bool = Field(default=True, description="Re-executa o motor de auditoria apos enriquecer.")
    lookback_days: int = Field(default=90, ge=1, le=365)


class SyncWebPostoApiRequest(BaseModel):
    data_inicial: Optional[date] = Field(default=None, description="Data inicial YYYY-MM-DD (padrao: 7 dias atras).")
    data_final: Optional[date] = Field(default=None, description="Data final YYYY-MM-DD (padrao: ultimo dia no banco).")
    id_posto: Optional[int] = Field(default=None, ge=1, description="Filtra sincronizacao para um posto especifico.")
    window_minutes: float = Field(default=5.0, ge=0.5, le=60.0)
    rerun_audit: bool = Field(default=True)
    lookback_days: int = Field(default=90, ge=1, le=365)


class RunAuditRequest(BaseModel):
    data_inicio: Optional[date] = None
    data_fim: Optional[date] = None
    lookback_days: int = Field(default=30, ge=1, le=365)


class AiTriageRequest(BaseModel):
    limit: int = Field(default=20, ge=1, le=100, description="Quantidade maxima de casos consolidados para triagem IA.")
    id_posto: Optional[int] = Field(default=None, ge=1, description="Opcional: restringe triagem a um posto.")
    case_keys: Optional[list[str]] = Field(default=None, description="Opcional: lista especifica de case_keys para analisar.")
    only_pending: bool = Field(default=True, description="Se true, pula casos ja analisados pela IA com mesmo fingerprint.")
    force_reanalyze: bool = Field(default=False, description="Se true, reanalisa casos ja triados.")
    min_alerts: int = Field(default=1, ge=1, le=100)
    batch_size: int = Field(default=5, ge=1, le=10, description="Casos agrupados por requisicao ao Gemini.")


class ApplyAiCaseRequest(BaseModel):
    actor: str = Field(default="auditor_web", min_length=2, description="Nome ou login do auditor que aprova.")
    status_override: Optional[Literal["em_analise", "justificada_frota", "justificada_outro", "confirmada"]] = None
    note_override: Optional[str] = None
    mark_as_fleet_override: Optional[bool] = None


class BulkApplyAiCasesRequest(BaseModel):
    case_keys: list[str] = Field(..., min_length=1, max_length=200)
    actor: str = Field(default="auditor_web", min_length=2)
    status_override: Optional[Literal["em_analise", "justificada_frota", "justificada_outro", "confirmada"]] = None
    note_override: Optional[str] = None


class RejectAiCaseRequest(BaseModel):
    actor: str = Field(default="auditor_web", min_length=2)


class AiChatMessage(BaseModel):
    role: Literal["user", "assistant", "model"] = "user"
    text: str = Field(..., min_length=1, max_length=2000)


class AiChatRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1500, description="Pergunta em portugues para o Copiloto IA.")
    id_posto: Optional[int] = Field(default=None, ge=1, description="Opcional: restringe contexto a um posto.")
    history: list[AiChatMessage] = Field(default_factory=list, max_length=12)


@audit_router.get("/dashboard")
def audit_dashboard(
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    id_posto: Optional[int] = Query(default=None, ge=1),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Painel consolidado de auditoria, impacto R$ por posto/mes e ranking (filtraveis)."""
    return AuditEngine(store).get_dashboard(
        data_inicio=data_inicio,
        data_fim=data_fim,
        id_posto=id_posto,
    )


@audit_router.get("/alerts")
def list_audit_alerts(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[Literal["atencao", "investigar", "alta"]] = Query(default=None),
    id_posto: Optional[int] = Query(default=None, ge=1),
    rule_code: Optional[str] = Query(default=None),
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Lista ocorrencias de auditoria ordenadas por score de risco."""
    items = AuditEngine(store).list_alerts(
        status=status_filter,
        severity=severity,
        id_posto=id_posto,
        rule_code=rule_code,
        data_inicio=data_inicio,
        data_fim=data_fim,
        search=search,
        limit=limit,
    )
    return {"total": len(items), "alertas": items}


@audit_router.get("/alerts/export.csv")
def export_audit_alerts_csv(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[Literal["atencao", "investigar", "alta"]] = Query(default=None),
    id_posto: Optional[int] = Query(default=None, ge=1),
    rule_code: Optional[str] = Query(default=None),
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=5000),
    store: IntelligenceStore = Depends(get_audit_store),
) -> Response:
    """Exporta ocorrencias de auditoria em CSV UTF-8 (delimitador ';' para Excel PT-BR)."""
    items = AuditEngine(store).list_alerts(
        status=status_filter,
        severity=severity,
        id_posto=id_posto,
        rule_code=rule_code,
        data_inicio=data_inicio,
        data_fim=data_fim,
        search=search,
        limit=limit,
    )
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(
        [
            "id_alerta",
            "data_referencia",
            "id_posto",
            "posto_nome",
            "regra",
            "severidade",
            "score_risco",
            "status",
            "id_tx_pessoa",
            "cliente_nome",
            "nome_frentista",
            "frentista_mascarado",
            "resumo",
            "id_operacoes",
            "resolvido_por",
            "observacao",
        ]
    )
    for item in items:
        ev = item.get("evidence") or {}
        op_ids: list[str] = []
        if "operacoes" in ev and isinstance(ev["operacoes"], list):
            op_ids = [str(o.get("id_operacao")) for o in ev["operacoes"] if o.get("id_operacao")]
        elif "operacao" in ev and isinstance(ev["operacao"], dict):
            op_ids = [str(ev["operacao"].get("id_operacao", ""))]
        elif "operacao_1" in ev and "operacao_2" in ev:
            op_ids = [str(ev["operacao_1"].get("id_operacao", "")), str(ev["operacao_2"].get("id_operacao", ""))]
        elif "id_operacoes" in ev and isinstance(ev["id_operacoes"], list):
            op_ids = [str(x) for x in ev["id_operacoes"]]

        writer.writerow(
            [
                item["id"],
                item["data_referencia"],
                item.get("id_posto") or "",
                item.get("posto_nome") or "",
                item["rule_code"],
                item["severity"],
                item["risk_score"],
                item["status"],
                item.get("id_tx_pessoa") or "",
                item.get("cliente_nome") or "",
                item.get("nome_frentista") or "",
                item.get("cpf_frentista_mascarado") or "",
                item["summary"],
                ",".join(x for x in op_ids if x),
                item.get("resolved_by") or "",
                item.get("resolution_note") or "",
            ]
        )

    content = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="auditoria_ocorrencias.csv"'},
    )


@audit_router.get("/ranking/attendants")
def attendant_ranking(
    id_posto: Optional[int] = Query(default=None, ge=1),
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    priority: Optional[Literal["alta", "media", "baixa"]] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Ranking de prioridade de verificacao por frentista (filtravel por posto, periodo, prioridade e busca)."""
    items = AuditEngine(store).get_attendant_ranking(
        limit=limit,
        id_posto=id_posto,
        data_inicio=data_inicio,
        data_fim=data_fim,
        priority=priority,
        search=search,
    )
    return {
        "aviso": "Ranking indica volume de ocorrencias para verificacao, nao culpa.",
        "total": len(items),
        "ranking": items,
    }


@audit_router.post("/alerts/{alert_id}/resolve")
def resolve_audit_alert(
    alert_id: int,
    payload: ResolveAlertRequest,
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Registra decisao do auditor no workflow da ocorrencia e grava trilha historica."""
    try:
        updated = store.transition_audit_alert(
            alert_id,
            payload.status,
            actor=payload.actor,
            note=payload.note,
            mark_customer_as_fleet=payload.mark_customer_as_fleet,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"status": "ok", "alerta_id": updated["id"], "novo_status": updated["status"]}


@audit_router.post("/alerts/bulk-resolve")
def bulk_resolve_audit_alerts(
    payload: BulkResolveAlertsRequest,
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Resolve varias ocorrencias de auditoria selecionadas de uma vez (com registro no historico)."""
    try:
        updated = store.bulk_transition_audit_alerts(
            payload.alert_ids,
            payload.status,
            actor=payload.actor,
            note=payload.note,
            mark_customer_as_fleet=payload.mark_customer_as_fleet,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"status": "ok", "atualizadas": updated, "novo_status": payload.status}


@audit_router.get("/analytics")
def audit_analytics(
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    id_posto: Optional[int] = Query(default=None, ge=1),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Retorna serie mensal de descontos em alerta, mapa de calor (Dia x Hora) e historico de auditorias."""
    return AuditEngine(store).get_analytics(
        data_inicio=data_inicio,
        data_fim=data_fim,
        id_posto=id_posto,
    )


@audit_router.get("/xray/attendant")
def audit_attendant_xray(
    nome: Optional[str] = Query(default=None),
    cpf_mascarado: Optional[str] = Query(default=None),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Ficha Raio-X 360 de um frentista (operacoes, horarios, top clientes e alertas)."""
    data = AuditEngine(store).get_attendant_xray(nome=nome, cpf_mascarado=cpf_mascarado)
    if data is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Frentista nao encontrado.")
    return data


@audit_router.get("/xray/customer/{id_tx_pessoa}")
def audit_customer_xray(
    id_tx_pessoa: str,
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Ficha Raio-X 360 de auditoria de um cliente/conta."""
    data = AuditEngine(store).get_customer_xray_audit(id_tx_pessoa)
    if data is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conta nao encontrada.")
    return data


@audit_router.post("/customers/{id_tx_pessoa}/fleet")
def set_fleet_flag(
    id_tx_pessoa: str,
    payload: FleetFlagRequest,
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Marca ou desmarca cliente como frota/motorista cadastrado."""
    store.set_customer_fleet_flag(id_tx_pessoa, payload.is_frota)
    return {"status": "ok", "id_tx_pessoa": id_tx_pessoa, "is_frota": payload.is_frota}


@audit_router.post("/attendants/enrich")
def enrich_attendants(
    payload: EnrichAttendantsRequest,
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Recebe vinculo operacao -> frentista/caixa vindo do WebPosto_API."""
    rows = [
        {
            "id_operacao": item.id_operacao,
            "cpf_frentista": clean_digits(item.cpf_frentista),
            "nome_frentista": (item.nome_frentista or "").strip() or None,
            "cpf_caixa": clean_digits(item.cpf_caixa),
        }
        for item in payload.operacoes
    ]
    updated = store.enrich_operation_attendants(rows)
    return {"status": "ok", "recebidos": len(rows), "operacoes_atualizadas": updated}


@audit_router.post("/attendants/upload-csv")
def upload_webposto_csv(
    payload: UploadWebPostoCsvRequest,
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """
    Recebe CSV exportado do WebPosto direto da tela /audit/ui, cruza frentistas
    por id_operacao ou (posto + horario +/- window_minutes + valor/litros) e
    atualiza imediatamente alertas e Ranking de Frentistas.
    """
    records = parse_csv_text(payload.csv_content)
    if not records:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV vazio ou sem cabecalho valido.",
        )
    result = enrich_from_webposto_records(
        store,
        records,
        default_posto=payload.default_posto,
        window_minutes=payload.window_minutes,
    )
    if payload.rerun_audit:
        result["audit_rerun"] = AuditEngine(store).run(lookback_days=payload.lookback_days)
    return {"status": "ok", **result}


@audit_router.get("/attendants/webposto-status")
def webposto_api_status() -> dict[str, Any]:
    """Retorna se a integracao com a API de Abastecimentos do WebPosto esta configurada (sem expor chaves)."""
    return WebPostoApiConfig.from_env().public_status()


@audit_router.post("/attendants/sync-webposto")
async def sync_attendants_from_webposto(
    payload: SyncWebPostoApiRequest = SyncWebPostoApiRequest(),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """
    Consulta a API de Abastecimentos do WebPosto (`/INTEGRACAO/V1/ABASTECIMENTOS`),
    cruza automaticamente o nome/CPF do frentista com as operacoes GAS4YOU e
    atualiza o Ranking de Frentistas e alertas.
    """
    d_fim = payload.data_final
    if d_fim is None:
        with store.connect() as conn:
            row_max = conn.execute("SELECT MAX(data_dia) AS max_d FROM operations").fetchone()
            d_fim = date.fromisoformat(row_max["max_d"]) if row_max and row_max["max_d"] else date.today()
    try:
        result = await sync_attendants_from_webposto_api(
            store,
            data_inicial=payload.data_inicial,
            data_final=d_fim,
            id_posto=payload.id_posto,
            window_minutes=payload.window_minutes,
            rerun_audit=payload.rerun_audit,
            lookback_days=payload.lookback_days,
        )
    except WebPostoApiError as exc:
        http_code = status.HTTP_400_BAD_REQUEST if exc.status_code is None else status.HTTP_502_BAD_GATEWAY
        raise HTTPException(status_code=http_code, detail=str(exc)) from exc
    return {"status": "ok", **result}


@audit_router.post("/run")
def run_audit_now(
    payload: RunAuditRequest = RunAuditRequest(),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Executa o motor de auditoria sob demanda na janela informada e atualiza casos consolidados."""
    res = AuditEngine(store).run(
        data_inicio=payload.data_inicio,
        data_fim=payload.data_fim,
        lookback_days=payload.lookback_days,
    )
    res["casos_consolidados"] = AuditAIOrchestrator(store).consolidate_cases()
    return res


# -- Copiloto de Auditoria IA (Google Gemini + Consolidacao em Casos) ---------


@audit_router.get("/ai/status")
def audit_ai_status(
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> dict[str, Any]:
    """Retorna status da integracao Gemini (sem expor chave) e resumo da fila de casos."""
    return AuditAIOrchestrator(store, gemini_client=gemini).get_status()


@audit_router.post("/ai/consolidate")
def consolidate_audit_cases(
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Agrupa todos os alertas abertos em Casos/Dossies unicos (sem gastar tokens de IA)."""
    return {"status": "ok", **AuditAIOrchestrator(store).consolidate_cases()}


@audit_router.get("/ai/cases")
def list_audit_ai_cases(
    id_posto: Optional[int] = Query(default=None, ge=1),
    triage_status: Optional[Literal["pendente_ia", "analisado", "aprovado", "rejeitado"]] = Query(default=None),
    ai_verdict: Optional[Literal["confirmada", "justificada_frota", "justificada_outro", "em_analise"]] = Query(default=None),
    ai_priority: Optional[Literal["critica", "alta", "media", "baixa"]] = Query(default=None),
    min_confidence: Optional[int] = Query(default=None, ge=0, le=100),
    search: Optional[str] = Query(default=None),
    only_open_alerts: bool = Query(default=True),
    sort_by: Literal["impact", "alerts", "risk", "confidence", "priority", "recent"] = Query(default="impact"),
    limit: int = Query(default=100, ge=1, le=500),
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> dict[str, Any]:
    """Lista Casos/Dossies consolidados com parecer da IA e metricas de reducao da fila."""
    return AuditAIOrchestrator(store, gemini_client=gemini).list_cases(
        id_posto=id_posto,
        triage_status=triage_status,
        ai_verdict=ai_verdict,
        ai_priority=ai_priority,
        min_confidence=min_confidence,
        search=search,
        only_open_alerts=only_open_alerts,
        sort_by=sort_by,
        limit=limit,
    )


@audit_router.get("/ai/cases/{case_key}")
def get_audit_ai_case_detail(
    case_key: str,
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> dict[str, Any]:
    """Retorna dossie completo de um caso (parecer IA + perfil 360 + alertas vinculados)."""
    detail = AuditAIOrchestrator(store, gemini_client=gemini).get_case_detail(case_key)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Caso de auditoria IA nao encontrado.")
    return detail


@audit_router.post("/ai/triage")
async def run_audit_ai_triage(
    payload: AiTriageRequest = AiTriageRequest(),
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> dict[str, Any]:
    """Consolida alertas abertos e executa triagem em lote com Google Gemini API."""
    try:
        return await AuditAIOrchestrator(store, gemini_client=gemini).triage_cases(
            limit=payload.limit,
            id_posto=payload.id_posto,
            case_keys=payload.case_keys,
            only_pending=payload.only_pending,
            force_reanalyze=payload.force_reanalyze,
            min_alerts=payload.min_alerts,
            batch_size=payload.batch_size,
        )
    except GeminiAuditError as exc:
        http_code = status.HTTP_400_BAD_REQUEST if exc.status_code is None else (
            status.HTTP_429_TOO_MANY_REQUESTS if exc.status_code == 429 else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(status_code=http_code, detail=str(exc)) from exc


@audit_router.post("/ai/cases/bulk-apply")
def bulk_apply_ai_cases(
    payload: BulkApplyAiCasesRequest,
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Aprova em 1 clique varios casos selecionados, resolvendo todos os alertas vinculados."""
    return AuditAIOrchestrator(store).bulk_apply_cases(
        payload.case_keys,
        actor=payload.actor,
        status_override=payload.status_override,
        note_override=payload.note_override,
    )


@audit_router.post("/ai/cases/{case_key}/apply")
def apply_ai_case_decision(
    case_key: str,
    payload: ApplyAiCaseRequest = ApplyAiCaseRequest(),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Aprova em 1 clique a decisao sugerida pela IA (ou ajuste manual) para todos os alertas do caso."""
    try:
        return AuditAIOrchestrator(store).apply_case_decision(
            case_key,
            actor=payload.actor,
            status_override=payload.status_override,
            note_override=payload.note_override,
            mark_as_fleet_override=payload.mark_as_fleet_override,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@audit_router.post("/ai/cases/{case_key}/reject")
def reject_ai_case(
    case_key: str,
    payload: RejectAiCaseRequest = RejectAiCaseRequest(),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Rejeita a sugestao da IA e mantem os alertas abertos para revisao manual."""
    try:
        return AuditAIOrchestrator(store).reject_case_suggestion(case_key, actor=payload.actor)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@audit_router.post("/ai/chat")
async def chat_with_audit_copilot(
    payload: AiChatRequest,
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> dict[str, Any]:
    """Chat Copiloto de Auditoria com contexto real sanitizado (LGPD) via Google Gemini."""
    try:
        return await AuditAIOrchestrator(store, gemini_client=gemini).ask_copilot(
            payload.question,
            history=[m.model_dump() for m in payload.history],
            id_posto=payload.id_posto,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except GeminiAuditError as exc:
        http_code = status.HTTP_400_BAD_REQUEST if exc.status_code is None else (
            status.HTTP_429_TOO_MANY_REQUESTS if exc.status_code == 429 else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(status_code=http_code, detail=str(exc)) from exc


# -- Dossie "Rede do Frentista" (Grafo Frentista <-> Multiplas Contas) --------


@audit_router.get("/attendants/networks")
def list_attendant_networks(
    id_posto: Optional[int] = Query(default=None, ge=1),
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    min_accounts: int = Query(default=1, ge=1, le=50),
    risk_level: Optional[Literal["critico", "alto", "moderado", "baixo"]] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Lista redes de contas concentradas por frentista, somando R$ de descontos e risco consolidado."""
    return AuditEngine(store).get_attendant_networks(
        id_posto=id_posto,
        data_inicio=data_inicio,
        data_fim=data_fim,
        min_accounts=min_accounts,
        risk_level=risk_level,
        search=search,
        limit=limit,
    )


@audit_router.get("/attendants/networks/{attendant_key}")
def get_attendant_network_detail(
    attendant_key: str,
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Retorna o Dossie completo da Rede de um Frentista (contas vinculadas, timeline e parecer IA)."""
    detail = AuditEngine(store).get_attendant_network_detail(
        attendant_key,
        data_inicio=data_inicio,
        data_fim=data_fim,
    )
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rede de frentista nao encontrada.")
    return detail


@audit_router.post("/ai/attendant-network/{attendant_key}/analyze")
async def analyze_attendant_network_with_ai(
    attendant_key: str,
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> dict[str, Any]:
    """Executa analise forense da Rede do Frentista com Google Gemini e grava parecer + roteiro CFTV."""
    try:
        return await AuditAIOrchestrator(store, gemini_client=gemini).analyze_attendant_network_by_key(attendant_key)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except GeminiAuditError as exc:
        http_code = status.HTTP_400_BAD_REQUEST if exc.status_code is None else (
            status.HTTP_429_TOO_MANY_REQUESTS if exc.status_code == 429 else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(status_code=http_code, detail=str(exc)) from exc


class SyncNowRequest(BaseModel):
    sync_days: int = Field(default=2, ge=1, le=30, description="Quantidade de dias para puxar do GAS4YOU + WebPosto.")
    lookback_days: int = Field(default=30, ge=1, le=180, description="Janela do motor de auditoria.")
    ai_triage_limit: int = Field(default=0, ge=0, le=30, description="Opcional: triar Top N casos com Gemini.")
    ai_briefing: bool = Field(default=False, description="Opcional: atualizar parecer IA do Briefing Matinal.")
    run_backup: bool = Field(default=True, description="Executa backup online SQLite antes/apos a sincronizacao.")
    skip_sync: bool = Field(default=False, description="Se true, apenas reprocessa motores locais sem chamar APIs.")


_SYNC_LOCK = asyncio.Lock()
_SYNC_STATE: dict[str, Any] = {
    "running": False,
    "started_at": None,
    "actor": None,
}


def _safe_pdf_filename(prefix: str, key: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(key or "item")).strip("_")[:48] or "item"
    return f"{prefix}_{slug}.pdf"


@audit_router.get("/system/status")
def get_system_operational_status(
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> dict[str, Any]:
    """Painel de saude operacional: base sincronizada, agendador, backup SQLite, integracoes e historico."""
    health = store.get_system_health_summary()
    sched_enabled = os.getenv("ENABLE_DAILY_SCHEDULER", "false").strip().lower() in ("1", "true", "yes", "on", "sim")
    hour = int(os.getenv("DAILY_RUN_HOUR", "7"))
    minute = int(os.getenv("DAILY_RUN_MINUTE", "0"))
    wp_cfg = WebPostoApiConfig.from_env()

    postos_path_env = os.getenv("POSTOS_GASFORYOU_PATH", "").strip()
    postos_ok = bool(os.getenv("POSTOS_GASFORYOU_JSON", "").strip()) or (
        bool(postos_path_env) and os.path.exists(postos_path_env)
    ) or (store.db_path.parent / "postos_gasforyou.json").exists()

    return {
        **health,
        "sync_em_andamento": bool(_SYNC_STATE["running"]),
        "sync_iniciado_em": _SYNC_STATE["started_at"],
        "sync_solicitado_por": _SYNC_STATE["actor"],
        "agendador": {
            "ativo": sched_enabled,
            "horario": f"{hour:02d}:{minute:02d}",
            "timezone": os.getenv("TZ", "America/Recife"),
            "sync_days": int(os.getenv("DAILY_SYNC_DAYS", "2")),
            "lookback_days": int(os.getenv("DAILY_LOOKBACK_DAYS", "30")),
        },
        "integracoes": {
            "gasforyou_configurado": bool(os.getenv("GASFORYOU_APP_ID", "").strip()) and postos_ok,
            "webposto_configurado": wp_cfg.is_configured,
            "gemini_configurado": gemini.config.is_configured,
            "gemini_model": gemini.config.model,
        },
    }


@audit_router.post("/system/sync-now")
async def trigger_manual_sync_now(
    request: Request,
    payload: SyncNowRequest = SyncNowRequest(),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Executa em 1 clique a sincronizacao GAS4YOU + WebPosto + Auditoria + Comercial + Briefing + Backup."""
    if _SYNC_LOCK.locked():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Ja existe uma sincronizacao em andamento. Aguarde alguns segundos e atualize.",
        )

    user = get_session_user(request)
    actor_name = (user.get("name") if user else None) or "Operador API"
    started_at = utc_now_iso()

    async with _SYNC_LOCK:
        _SYNC_STATE["running"] = True
        _SYNC_STATE["started_at"] = started_at
        _SYNC_STATE["actor"] = actor_name
        try:
            backup_file: Optional[str] = None
            if payload.run_backup:
                bkp = backup_sqlite_db(store.db_path, retain_days=int(os.getenv("BACKUP_RETAIN_DAYS", "14")))
                backup_file = bkp.name if bkp else None

            report = await run_daily_pipeline(
                db_path=store.db_path,
                skip_sync=payload.skip_sync,
                sync_days=payload.sync_days,
                lookback_days=payload.lookback_days,
                ai_triage_limit=payload.ai_triage_limit,
                ai_briefing=payload.ai_briefing,
                trigger="manual_ui",
                actor=actor_name,
            )
            sync_sec = report.get("sync") if isinstance(report.get("sync"), dict) else {}
            wp_sec = report.get("webposto_attendants_sync") if isinstance(report.get("webposto_attendants_sync"), dict) else {}
            audit_sec = report.get("audit_run") if isinstance(report.get("audit_run"), dict) else {}
            cases_sec = report.get("audit_cases_consolidated") if isinstance(report.get("audit_cases_consolidated"), dict) else {}
            return {
                "status": "ok",
                "started_at": started_at,
                "finished_at": utc_now_iso(),
                "actor": actor_name,
                "backup_arquivo": backup_file,
                "resumo": {
                    "ops_sincronizadas": sync_sec.get("operacoes_salvas") or sync_sec.get("total_operacoes") or 0,
                    "postos_ok": sync_sec.get("postos_ok"),
                    "postos_erro": sync_sec.get("postos_com_erro") or sync_sec.get("postos_erro") or 0,
                    "webposto_enriquecidas": wp_sec.get("enriquecidas") or wp_sec.get("operacoes_enriquecidas") or 0,
                    "alertas_gerados": audit_sec.get("alertas_criados") or audit_sec.get("novos_alertas") or 0,
                    "casos_consolidados": cases_sec.get("casos_consolidados") or 0,
                },
            }
        except Exception as exc:
            store.record_pipeline_run(
                run_type="manual_all",
                status="erro",
                summary={"trigger": "manual_ui", "actor": actor_name, "sync_days": payload.sync_days, "erro": str(exc)},
                started_at=started_at,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Falha na sincronizacao manual: {exc}",
            ) from exc
        finally:
            _SYNC_STATE["running"] = False
            _SYNC_STATE["started_at"] = None
            _SYNC_STATE["actor"] = None


@audit_router.get("/ai/cases/{case_key}/dossier.pdf")
def download_case_dossier_pdf(
    case_key: str,
    request: Request,
    download: bool = Query(default=True, description="True para baixar como anexo, False para abrir no navegador."),
    store: IntelligenceStore = Depends(get_audit_store),
    gemini: GeminiAuditClient = Depends(get_gemini_client),
) -> Response:
    """Gera e retorna o Dossie Forense em PDF (pronto para CFTV, RH e Juridico) de um Caso Consolidado."""
    detail = AuditAIOrchestrator(store, gemini_client=gemini).get_case_detail(case_key)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Caso de auditoria IA nao encontrado.")
    user = get_session_user(request)
    actor_name = (user.get("name") if user else None) or "Auditoria Rede Lisboa"
    pdf_bytes = build_case_dossier_pdf(detail, generated_by=actor_name)
    fname = _safe_pdf_filename("dossie_caso", case_key)
    disp = "attachment" if download else "inline"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disp}; filename="{fname}"'},
    )


@audit_router.get("/attendants/networks/{attendant_key}/dossier.pdf")
def download_attendant_network_dossier_pdf(
    attendant_key: str,
    request: Request,
    data_inicio: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    download: bool = Query(default=True, description="True para baixar como anexo, False para abrir no navegador."),
    store: IntelligenceStore = Depends(get_audit_store),
) -> Response:
    """Gera e retorna o Dossie Forense em PDF da Rede do Frentista (com roteiro de CFTV e contas vinculadas)."""
    detail = AuditEngine(store).get_attendant_network_detail(
        attendant_key,
        data_inicio=data_inicio,
        data_fim=data_fim,
    )
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rede de frentista nao encontrada.")
    user = get_session_user(request)
    actor_name = (user.get("name") if user else None) or "Auditoria Rede Lisboa"
    pdf_bytes = build_attendant_network_dossier_pdf(detail, generated_by=actor_name)
    fname = _safe_pdf_filename("dossie_rede_frentista", detail.get("nome_frentista") or attendant_key)
    disp = "attachment" if download else "inline"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disp}; filename="{fname}"'},
    )


def create_audit_app() -> FastAPI:
    app = FastAPI(title="Rede Lisboa - Modulo de Auditoria", version="1.0.0")
    app.include_router(audit_router)
    return app
