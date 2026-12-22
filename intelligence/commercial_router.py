"""
Router FastAPI do Modulo Comercial e Recuperacao de Clientes (/commercial/...).

Completamente separado do modulo de Auditoria, com autenticacao propria
(`COMMERCIAL_API_KEY` via header `X-Commercial-Key`) e controles LGPD
(oposicao/opt-out, minimizacao de telefone por padrao e cooldown).
"""

from __future__ import annotations

import csv
import io
import os
import secrets
from datetime import date
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from intelligence.auth import get_session_user, is_login_configured, role_can_access_commercial
from intelligence.commercial_engine import CommercialEngine
from intelligence.customer_enrichment import enrich_customers_from_csv_text, sync_customers_from_webposto_api
from intelligence.storage import IntelligenceStore
from intelligence.webposto_api_client import WebPostoApiError


def get_commercial_store() -> IntelligenceStore:
    return IntelligenceStore()


def require_commercial_access(
    request: Request,
    x_commercial_key: Optional[str] = Header(default=None, alias="X-Commercial-Key"),
) -> None:
    user = get_session_user(request)
    if user is not None and role_can_access_commercial(user.get("role")):
        return
    expected = os.getenv("COMMERCIAL_API_KEY")
    if expected and x_commercial_key and secrets.compare_digest(x_commercial_key, expected):
        return
    if not expected and not is_login_configured():
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Acesso negado ao modulo Comercial. Faca login em /login ou informe um X-Commercial-Key valido.",
    )


commercial_router = APIRouter(
    prefix="/commercial",
    tags=["Inteligencia Comercial & Recuperacao"],
    dependencies=[Depends(require_commercial_access)],
)


class CampaignStatusRequest(BaseModel):
    status: Literal[
        "pendente_aprovacao",
        "aprovada",
        "enviada",
        "convertida",
        "cancelada",
        "bloqueada_lgpd",
        "bloqueada_auditoria",
    ]
    sent_at: Optional[str] = Field(default=None, description="Data/hora ISO do envio, se aplicavel.")


class CampaignMessageUpdateRequest(BaseModel):
    message_text: str = Field(..., min_length=5, max_length=2000, description="Novo texto da mensagem WhatsApp.")


class BulkCampaignStatusRequest(BaseModel):
    campaign_ids: list[int] = Field(..., min_length=1, max_length=500)
    status: Literal["pendente_aprovacao", "aprovada", "enviada", "cancelada"]


class PrivacyOptOutRequest(BaseModel):
    opt_out: bool = Field(..., description="True para registrar oposicao a campanhas de marketing (LGPD).")
    reason: Optional[str] = Field(default=None, description="Motivo ou canal da solicitacao (ex.: 'Respondeu SAIR').")
    actor: str = Field(default="operator", min_length=2)
    legal_basis: Optional[str] = Field(default=None)


class RunCommercialRequest(BaseModel):
    reference_date: Optional[date] = None
    require_phone: bool = True


class UploadCustomersCsvRequest(BaseModel):
    csv_content: str = Field(..., min_length=1, description="Conteudo CSV com telefone, CPF e/ou data de nascimento.")
    default_ddd: str = Field(default="81", min_length=2, max_length=2)
    rerun_commercial: bool = Field(default=True, description="Re-executa o motor comercial para destravar campanhas.")
    reference_date: Optional[date] = None


@commercial_router.get("/dashboard")
def commercial_dashboard(
    reference_date: Optional[date] = Query(default=None),
    id_posto: Optional[int] = Query(default=None, description="Filtra o painel comercial por posto principal."),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Painel de retencao, inativos, VIPs em risco e ROI das campanhas."""
    return CommercialEngine(store).get_dashboard(reference_date=reference_date, id_posto=id_posto)


@commercial_router.get("/customers")
def list_commercial_customers(
    segment: Optional[Literal["ativo", "atencao", "inativo", "risco_elevado", "perdido"]] = Query(default=None),
    id_posto: Optional[int] = Query(default=None),
    has_phone: Optional[bool] = Query(default=None),
    opt_out: Optional[bool] = Query(default=None),
    min_days: Optional[int] = Query(default=None, ge=0),
    max_days: Optional[int] = Query(default=None, ge=0),
    min_spend: Optional[float] = Query(default=None, ge=0),
    search: Optional[str] = Query(default=None),
    only_vip: bool = Query(default=False),
    only_cycle_overdue: bool = Query(default=False),
    only_frequency_drop: bool = Query(default=False),
    only_station_migration: bool = Query(default=False),
    include_anomalies: bool = Query(default=False, description="Se true, inclui contas sinalizadas por anomalia."),
    only_anomalies: bool = Query(default=False, description="Lista separadamente apenas contas bloqueadas por anomalia."),
    reference_date: Optional[date] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Lista clientes priorizados por receita mensal em risco (exclui anomalias por padrao)."""
    items = CommercialEngine(store).list_priority_customers(
        segment=segment,
        id_posto=id_posto,
        has_phone=has_phone,
        opt_out=opt_out,
        min_days=min_days,
        max_days=max_days,
        min_spend=min_spend,
        search=search,
        only_vip=only_vip,
        only_cycle_overdue=only_cycle_overdue,
        only_frequency_drop=only_frequency_drop,
        only_station_migration=only_station_migration,
        include_anomalies=include_anomalies,
        only_anomalies=only_anomalies,
        reference_date=reference_date,
        limit=limit,
    )
    return {"total": len(items), "clientes": items}


@commercial_router.get("/campaigns")
def list_campaigns(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    campaign_type: Optional[str] = Query(default=None),
    id_posto: Optional[int] = Query(default=None),
    segment: Optional[str] = Query(default=None),
    min_receita: Optional[float] = Query(default=None, ge=0),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Consulta a fila de campanhas WhatsApp com mensagens prontas para revisao/envio."""
    items = CommercialEngine(store).list_campaigns(
        status=status_filter,
        campaign_type=campaign_type,
        id_posto=id_posto,
        segment=segment,
        min_receita=min_receita,
        search=search,
        limit=limit,
        include_phone=False,
    )
    return {"total": len(items), "campanhas": items}


@commercial_router.get("/campaigns/export.csv")
def export_campaigns_csv(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    campaign_type: Optional[str] = Query(default=None),
    id_posto: Optional[int] = Query(default=None),
    segment: Optional[str] = Query(default=None),
    min_receita: Optional[float] = Query(default=None, ge=0),
    search: Optional[str] = Query(default=None),
    include_phone: bool = Query(default=False, description="Inclui telefone E.164 para disparo autorizado (LGPD)."),
    limit: int = Query(default=1000, ge=1, le=5000),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> Response:
    """Exporta fila de campanhas WhatsApp em CSV UTF-8 (delimitador ';' para Excel PT-BR)."""
    items = CommercialEngine(store).list_campaigns(
        status=status_filter,
        campaign_type=campaign_type,
        id_posto=id_posto,
        segment=segment,
        min_receita=min_receita,
        search=search,
        limit=limit,
        include_phone=include_phone,
    )
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    headers = [
        "id_campanha",
        "tipo",
        "status",
        "id_tx_pessoa",
        "primeiro_nome",
        "telefone_e164" if include_phone else "telefone_mascarado",
        "posto_principal",
        "segmento",
        "dias_sem_abastecer",
        "ciclo_habitual_dias",
        "receita_mensal_estimada",
        "prioridade",
        "mensagem_whatsapp",
    ]
    writer.writerow(headers)
    for item in items:
        writer.writerow(
            [
                item["id"],
                item["campaign_type"],
                item["status"],
                item["id_tx_pessoa"],
                item.get("primeiro_nome") or "",
                (item.get("telefone_e164") if include_phone else item.get("telefone_mascarado")) or "",
                item.get("posto_principal_nome") or "",
                item["segment"],
                item["dias_sem_abastecer"],
                item.get("ciclo_habitual_dias") or "",
                f"{float(item.get('receita_mensal_estimada') or 0):.2f}",
                f"{float(item.get('priority_score') or 0):.2f}",
                (item.get("message_text") or "").replace("\n", " "),
            ]
        )
    content = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="comercial_campanhas.csv"'},
    )


@commercial_router.get("/customers/export.csv")
def export_customers_csv(
    segment: Optional[Literal["ativo", "atencao", "inativo", "risco_elevado", "perdido"]] = Query(default=None),
    id_posto: Optional[int] = Query(default=None),
    has_phone: Optional[bool] = Query(default=None),
    opt_out: Optional[bool] = Query(default=None),
    min_days: Optional[int] = Query(default=None, ge=0),
    max_days: Optional[int] = Query(default=None, ge=0),
    min_spend: Optional[float] = Query(default=None, ge=0),
    search: Optional[str] = Query(default=None),
    only_vip: bool = Query(default=False),
    only_cycle_overdue: bool = Query(default=False),
    only_frequency_drop: bool = Query(default=False),
    only_station_migration: bool = Query(default=False),
    only_anomalies: bool = Query(default=False),
    reference_date: Optional[date] = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=5000),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> Response:
    """Exporta clientes priorizados em CSV UTF-8 (delimitador ';' para Excel PT-BR)."""
    items = CommercialEngine(store).list_priority_customers(
        segment=segment,
        id_posto=id_posto,
        has_phone=has_phone,
        opt_out=opt_out,
        min_days=min_days,
        max_days=max_days,
        min_spend=min_spend,
        search=search,
        only_vip=only_vip,
        only_cycle_overdue=only_cycle_overdue,
        only_frequency_drop=only_frequency_drop,
        only_station_migration=only_station_migration,
        only_anomalies=only_anomalies,
        reference_date=reference_date,
        limit=limit,
    )
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(
        [
            "id_tx_pessoa",
            "primeiro_nome",
            "telefone_mascarado",
            "segmento",
            "acao_recomendada",
            "vip",
            "dias_sem_abastecer",
            "ciclo_habitual_dias",
            "ciclo_ultrapassado",
            "queda_frequencia",
            "queda_pct",
            "total_visitas",
            "ticket_medio",
            "receita_mensal_estimada",
            "total_gasto",
            "posto_principal",
            "migrou_de_posto",
            "posto_anterior",
        ]
    )
    for item in items:
        writer.writerow(
            [
                item["id_tx_pessoa"],
                item["primeiro_nome"],
                item.get("telefone_mascarado") or "",
                item["segmento"],
                item["acao_recomendada"],
                "SIM" if item["is_vip"] else "NAO",
                item["dias_sem_abastecer"],
                item.get("ciclo_habitual_dias") or "",
                "SIM" if item["ciclo_ultrapassado"] else "NAO",
                "SIM" if item["queda_frequencia"] else "NAO",
                item["queda_pct"],
                item["total_visitas"],
                f"{item['ticket_medio']:.2f}",
                f"{item['receita_mensal_estimada']:.2f}",
                f"{item['total_gasto']:.2f}",
                item["posto_principal"],
                "SIM" if item["migrou_de_posto"] else "NAO",
                item.get("posto_anterior") or "",
            ]
        )
    content = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="comercial_clientes.csv"'},
    )


@commercial_router.get("/customers/missing-phone/export.csv")
def export_missing_phone_template_csv(
    id_posto: Optional[int] = Query(default=None),
    reference_date: Optional[date] = Query(default=None),
    limit: int = Query(default=2000, ge=1, le=5000),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> Response:
    """
    Exporta planilha modelo (Excel PT-BR) apenas com clientes elegiveis
    ainda sem telefone cadastrado, pronta para preencher/cruzar e reimportar.
    """
    _, all_profiles = CommercialEngine(store).build_customer_profiles(reference_date=reference_date)
    missing = [
        p
        for p in all_profiles
        if not p.bloqueado_anomalia
        and not p.opt_out
        and not p.telefone
        and (id_posto is None or p.posto_principal_id == id_posto)
    ]
    missing.sort(key=lambda x: (x.is_vip, x.receita_mensal_estimada, x.total_gasto), reverse=True)

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(
        [
            "id_tx_pessoa",
            "nome_cadastro",
            "posto_principal",
            "segmento",
            "vip",
            "total_visitas",
            "total_gasto",
            "cpf_preencher",
            "telefone_preencher",
            "data_nascimento_preencher",
        ]
    )
    for p in missing[:limit]:
        writer.writerow(
            [
                p.id_tx_pessoa,
                p.nome,
                p.posto_principal_nome,
                p.segmento,
                "SIM" if p.is_vip else "NAO",
                p.total_visitas,
                f"{p.total_gasto:.2f}",
                "",
                "",
                p.data_nascimento or "",
            ]
        )

    content = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="clientes_sem_telefone_modelo.csv"'},
    )


@commercial_router.post("/customers/upload-csv")
def upload_customers_enrichment_csv(
    payload: UploadCustomersCsvRequest,
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """
    Recebe CSV de cadastro (WebPosto / GAS4YOU / CRM), enriquece telefones E.164,
    CPFs e datas de nascimento e re-executa o motor comercial para destravar campanhas.
    """
    result = enrich_customers_from_csv_text(
        store,
        payload.csv_content,
        default_ddd=payload.default_ddd,
    )
    if result["registros_recebidos"] == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV vazio ou sem cabecalho valido.",
        )
    if payload.rerun_commercial:
        result["commercial_rerun"] = CommercialEngine(store).run(reference_date=payload.reference_date)
    return {"status": "ok", **result}


@commercial_router.post("/customers/sync-webposto")
async def sync_customers_webposto(
    default_ddd: str = Query(default="81", min_length=2, max_length=2),
    rerun_commercial: bool = Query(default=True),
    reference_date: Optional[date] = Query(default=None),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Puxa cadastro de clientes via `/INTEGRACAO/V1/CLIENTES` do WebPosto para enriquecer telefones/CPFs."""
    try:
        res = await sync_customers_from_webposto_api(
            store,
            default_ddd=default_ddd,
            rerun_commercial=rerun_commercial,
            reference_date=reference_date,
        )
    except WebPostoApiError as exc:
        http_code = status.HTTP_400_BAD_REQUEST if exc.status_code is None else status.HTTP_502_BAD_GATEWAY
        raise HTTPException(status_code=http_code, detail=str(exc)) from exc
    return {"status": "ok", **res}


@commercial_router.get("/xray/customer/{id_tx_pessoa}")
def commercial_customer_xray(
    id_tx_pessoa: str,
    reference_date: Optional[date] = Query(default=None),
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Ficha Raio-X 360 comercial do cliente (sem vazar dados de auditoria ou frentistas)."""
    data = CommercialEngine(store).get_customer_xray(id_tx_pessoa, reference_date=reference_date)
    if data is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cliente nao encontrado.")
    return data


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


@commercial_router.patch("/campaigns/{campaign_id}/message")
def update_campaign_message(
    campaign_id: int,
    payload: CampaignMessageUpdateRequest,
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Edita o texto de uma mensagem WhatsApp antes da aprovacao/envio."""
    try:
        updated = store.update_campaign_message(campaign_id, payload.message_text)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"status": "ok", "campaign_id": updated["id"], "message_text": updated["message_text"]}


@commercial_router.post("/campaigns/bulk-status")
def bulk_update_campaigns(
    payload: BulkCampaignStatusRequest,
    store: IntelligenceStore = Depends(get_commercial_store),
) -> dict[str, Any]:
    """Aprova, marca como enviada ou cancela varias campanhas selecionadas de uma vez."""
    try:
        count = store.bulk_update_campaign_status(payload.campaign_ids, payload.status)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"status": "ok", "atualizadas": count, "novo_status": payload.status}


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
