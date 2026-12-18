"""
Router FastAPI do Modulo de Auditoria e Prevencao de Perdas (/audit/...).

Completamente separado do modulo Comercial, com autenticacao propria
(`AUDIT_API_KEY` via header `X-Audit-Key`) e minimizacao de PII por padrao.
"""

from __future__ import annotations

import os
import secrets
from datetime import date
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, Field

from intelligence.audit_engine import AuditEngine
from intelligence.config import clean_digits
from intelligence.storage import IntelligenceStore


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


class RunAuditRequest(BaseModel):
    data_inicio: Optional[date] = None
    data_fim: Optional[date] = None
    lookback_days: int = Field(default=30, ge=1, le=365)


@audit_router.get("/dashboard")
def audit_dashboard(store: IntelligenceStore = Depends(get_audit_store)) -> dict[str, Any]:
    """Painel consolidado de auditoria, alertas por posto e ranking de frentistas."""
    return AuditEngine(store).get_dashboard()


@audit_router.get("/alerts")
def list_audit_alerts(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[Literal["atencao", "investigar", "alta"]] = Query(default=None),
    id_posto: Optional[int] = Query(default=None, ge=1),
    rule_code: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Lista ocorrencias de auditoria ordenadas por score de risco."""
    items = AuditEngine(store).list_alerts(
        status=status_filter,
        severity=severity,
        id_posto=id_posto,
        rule_code=rule_code,
        limit=limit,
    )
    return {"total": len(items), "alertas": items}


@audit_router.get("/ranking/attendants")
def attendant_ranking(
    limit: int = Query(default=20, ge=1, le=200),
    store: IntelligenceStore = Depends(get_audit_store),
) -> dict[str, Any]:
    """Ranking de prioridade de verificacao por frentista (nao constitui culpa)."""
    items = AuditEngine(store).get_attendant_ranking(limit=limit)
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
