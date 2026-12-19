"""
Router FastAPI do Modulo de Auditoria e Prevencao de Perdas (/audit/...).

Completamente separado do modulo Comercial, com autenticacao propria
(`AUDIT_API_KEY` via header `X-Audit-Key`) e minimizacao de PII por padrao.
"""

from __future__ import annotations

import csv
import io
import os
import secrets
from datetime import date
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from intelligence.audit_engine import AuditEngine
from intelligence.config import clean_digits
from intelligence.storage import IntelligenceStore
from intelligence.webposto_api_client import WebPostoApiConfig, WebPostoApiError
from intelligence.webposto_bridge import (
    enrich_from_webposto_records,
    parse_csv_text,
    sync_attendants_from_webposto_api,
)


def get_audit_store() -> IntelligenceStore:
    return IntelligenceStore()


def require_audit_access(x_audit_key: Optional[str] = Header(default=None, alias="X-Audit-Key")) -> None:
    expected = os.getenv("AUDIT_API_KEY")
    if not expected:
        return
    if not x_audit_key or not secrets.compare_digest(x_audit_key, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acesso negado ao modulo de Auditoria. Informe um X-Audit-Key valido.",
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
    """Executa o motor de auditoria sob demanda na janela informada."""
    return AuditEngine(store).run(
        data_inicio=payload.data_inicio,
        data_fim=payload.data_fim,
        lookback_days=payload.lookback_days,
    )


def create_audit_app() -> FastAPI:
    app = FastAPI(title="Rede Lisboa - Modulo de Auditoria", version="1.0.0")
    app.include_router(audit_router)
    return app
