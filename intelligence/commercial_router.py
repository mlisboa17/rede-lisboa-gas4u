"""
Router FastAPI do Modulo Comercial e Recuperacao de Clientes (/commercial/...).

Completamente separado do modulo de Auditoria, com autenticacao propria
(`COMMERCIAL_API_KEY` via header `X-Commercial-Key`) e controles LGPD
(oposicao/opt-out, minimizacao de telefone por padrao e cooldown).
"""

from __future__ import annotations

import os
import secrets
from datetime import date
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, Field

from intelligence.commercial_engine import CommercialEngine
from intelligence.storage import IntelligenceStore


def get_commercial_store() -> IntelligenceStore:
    return IntelligenceStore()


def require_commercial_access(
    x_commercial_key: Optional[str] = Header(default=None, alias="X-Commercial-Key"),
) -> None:
    expected = os.getenv("COMMERCIAL_API_KEY")
    if not expected:
        return
    if not x_commercial_key or not secrets.compare_digest(x_commercial_key, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acesso negado ao modulo Comercial. Informe um X-Commercial-Key valido.",
        )


commercial_router = APIRouter(
    prefix="/commercial",
    tags=["Inteligencia Comercial & Recuperacao"],
    dependencies=[Depends(require_commercial_access)],
)


class CampaignStatusRequest(BaseModel):
    status: Literal["pendente_aprovacao", "aprovada", "enviada", "convertida", "cancelada", "bloqueada_lgpd"]
    sent_at: Optional[str] = Field(default=None, description="Data/hora ISO do envio, se aplicavel.")


class PrivacyOptOutRequest(BaseModel):
    opt_out: bool = Field(..., description="True para registrar oposicao a campanhas de marketing (LGPD).")
    reason: Optional[str] = Field(default=None, description="Motivo ou canal da solicitacao (ex.: 'Respondeu SAIR').")
    actor: str = Field(default="operator", min_length=2)
    legal_basis: Optional[str] = Field(default=None)


class RunCommercialRequest(BaseModel):
    reference_date: Optional[date] = None
    require_phone: bool = True


@commercial_router.get("/dashboard")
def commercial_dashboard(
    reference_date: Optional[date] = Query(default=None),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Painel de retencao, inativos, VIPs em risco e ROI das campanhas."""
    return CommercialEngine(store).get_dashboard(reference_date=reference_date)


@commercial_router.get("/customers")
def list_commercial_customers(
    segment: Optional[Literal["ativo", "atencao", "inativo", "risco_elevado", "perdido"]] = Query(default=None),
    only_vip: bool = Query(default=False),
    only_cycle_overdue: bool = Query(default=False),
    only_frequency_drop: bool = Query(default=False),
    only_station_migration: bool = Query(default=False),
    reference_date: Optional[date] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Lista clientes priorizados por receita mensal em risco (sem expor telefone cru)."""
    items = CommercialEngine(store).list_priority_customers(
        segment=segment,
        only_vip=only_vip,
        only_cycle_overdue=only_cycle_overdue,
        only_frequency_drop=only_frequency_drop,
        only_station_migration=only_station_migration,
        reference_date=reference_date,
        limit=limit,
    )
    return {"total": len(items), "clientes": items}


@commercial_router.get("/campaigns")
def list_campaigns(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    campaign_type: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Consulta a fila de campanhas WhatsApp com mensagens prontas para revisao/envio."""
    items = CommercialEngine(store).list_campaigns(
        status=status_filter,
        campaign_type=campaign_type,
        limit=limit,
        include_phone=False,
    )
    return {"total": len(items), "campanhas": items}


@commercial_router.post("/campaigns/{campaign_id}/status")
def update_campaign_status(
    campaign_id: int,
    payload: CampaignStatusRequest,
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Aprova, marca como enviada ou cancela uma campanha da fila."""
    try:
        updated = store.update_campaign_status(campaign_id, payload.status, sent_at=payload.sent_at)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"status": "ok", "campaign_id": updated["id"], "novo_status": updated["status"]}


@commercial_router.post("/privacy/{id_tx_pessoa}/opt-out")
def register_lgpd_opt_out(
    id_tx_pessoa: str,
    payload: PrivacyOptOutRequest,
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Registra direito de oposicao LGPD e bloqueia campanhas pendentes do titular."""
    store.set_marketing_opt_out(
        id_tx_pessoa,
        payload.opt_out,
        reason=payload.reason,
        actor=payload.actor,
        legal_basis=payload.legal_basis,
    )
    blocked = 0
    if payload.opt_out:
        with store.connect() as conn:
            cur = conn.execute(
                """
                UPDATE commercial_campaigns
                SET status = 'bloqueada_lgpd'
                WHERE id_tx_pessoa = ? AND status IN ('pendente_aprovacao', 'aprovada')
                """,
                (str(id_tx_pessoa),),
            )
            blocked = cur.rowcount
    return {
        "status": "ok",
        "id_tx_pessoa": id_tx_pessoa,
        "marketing_opt_out": payload.opt_out,
        "campanhas_pendentes_bloqueadas": blocked,
    }


@commercial_router.post("/run")
def run_commercial_now(
    payload: RunCommercialRequest = RunCommercialRequest(),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Executa segmentacao, conversoes e fila de campanhas sob demanda."""
    return CommercialEngine(store).run(
        reference_date=payload.reference_date,
        require_phone=payload.require_phone,
    )


def create_commercial_app() -> FastAPI:
    app = FastAPI(title="Rede Lisboa - Modulo Comercial & Recuperacao", version="1.0.0")
    app.include_router(commercial_router)
    return app
