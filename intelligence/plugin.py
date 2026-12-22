"""
Ponto unico de integracao (plug-in) para montar todo o pacote GAS4YOU +
Inteligencia Comercial e Auditoria dentro de um app FastAPI existente
(como o `WebPosto_API`).

Exemplo minimo no `WebPosto_API`:

    from fastapi import FastAPI
    from intelligence.plugin import mount_gas4u

    app = FastAPI()
    mount_gas4u(app)

Tambem e possivel montar apenas modulos especificos (ex.: separar servidores ou
desligar telas HTML em ambiente headless):

    mount_gas4u(app, include_ui=False, db_path="/var/lib/webposto/gas4u.db")
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any, Optional

from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from gasforyou_router import router as gasforyou_router
from intelligence.ai_auditor import AuditAIOrchestrator, GeminiAuditClient, GeminiAuditError
from intelligence.audit_router import audit_router, get_audit_store, get_gemini_client, require_audit_access
from intelligence.auth import (
    auth_router,
    default_home_for_role,
    get_session_user,
    is_login_configured,
    role_can_access_audit,
    role_can_access_commercial,
)
from intelligence.briefing import build_daily_briefing, render_markdown, render_whatsapp_text
from intelligence.commercial_router import commercial_router, get_commercial_store
from intelligence.storage import IntelligenceStore

UI_DIR = Path(__file__).resolve().parent / "ui"


def _read_ui(filename: str) -> HTMLResponse:
    return HTMLResponse(content=(UI_DIR / filename).read_text(encoding="utf-8"))


def mount_gas4u(
    app: FastAPI,
    *,
    include_gasforyou_api: bool = True,
    include_audit: bool = True,
    include_commercial: bool = True,
    include_briefing: bool = True,
    include_ui: bool = True,
    include_portal_root: bool = False,
    db_path: Optional[Path | str] = None,
) -> FastAPI:
    """
    Pluga os routers GAS4YOU, Auditoria, Comercial, Briefing e UI no app FastAPI alvo.

    Por padrao `include_portal_root=False` para NAO sobrescrever a rota `/` do
    `WebPosto_API`; o portal fica sempre acessivel em `/gas4u/ui` (e tambem em `/`
    quando `include_portal_root=True`, usado pelo servidor standalone).
    """
    if db_path is not None:
        shared_store = IntelligenceStore(db_path)
        app.dependency_overrides[get_audit_store] = lambda: shared_store
        app.dependency_overrides[get_commercial_store] = lambda: shared_store

    app.include_router(auth_router)

    if include_gasforyou_api:
        app.include_router(gasforyou_router)

    @app.get("/health", tags=["Operacao"], include_in_schema=False)
    def gas4u_health(store: IntelligenceStore = Depends(get_audit_store)) -> dict[str, Any]:
        """Healthcheck publico sem PII para EasyPanel / Coolify / Docker / load balancers."""
        db_ok = False
        try:
            with store.connect() as conn:
                conn.execute("SELECT 1").fetchone()
            db_ok = True
        except Exception:
            db_ok = False
        return {"status": "ok" if db_ok else "degraded", "service": "gas4u", "db_ok": db_ok}

    if include_audit:
        app.include_router(audit_router)

    if include_commercial:
        app.include_router(commercial_router)

    if include_briefing:

        @app.get(
            "/briefing/latest",
            tags=["Resumo Executivo Matinal"],
            dependencies=[Depends(require_audit_access)],
        )
        def briefing_latest(
            target_date: Optional[date] = Query(
                default=None, description="Data YYYY-MM-DD (padrao: ultimo dia no banco)."
            ),
            id_posto: Optional[int] = Query(
                default=None, description="Filtra o briefing para um unico posto (ex.: 425)."
            ),
            store: IntelligenceStore = Depends(get_audit_store),
        ) -> dict[str, Any]:
            briefing = build_daily_briefing(store, target_date=target_date, id_posto=id_posto)
            return {
                "briefing": briefing,
                "whatsapp_text": render_whatsapp_text(briefing),
                "markdown": render_markdown(briefing),
            }

        @app.post(
            "/briefing/ai-summary",
            tags=["Resumo Executivo Matinal"],
            dependencies=[Depends(require_audit_access)],
        )
        async def briefing_ai_summary(
            target_date: Optional[date] = Query(
                default=None, description="Data YYYY-MM-DD (padrao: ultimo dia no banco)."
            ),
            id_posto: Optional[int] = Query(
                default=None, description="Filtra o briefing para um unico posto (ex.: 425)."
            ),
            store: IntelligenceStore = Depends(get_audit_store),
            gemini: GeminiAuditClient = Depends(get_gemini_client),
        ) -> dict[str, Any]:
            """Gera o Parecer Investigativo Matinal com Google Gemini e devolve briefing + WhatsApp atualizados."""
            base_briefing = build_daily_briefing(store, target_date=target_date, id_posto=id_posto)
            try:
                narrative = await AuditAIOrchestrator(store, gemini_client=gemini).generate_briefing_ai_narrative(
                    base_briefing,
                    id_posto=id_posto,
                )
            except GeminiAuditError as exc:
                http_code = status.HTTP_400_BAD_REQUEST if exc.status_code is None else (
                    status.HTTP_429_TOO_MANY_REQUESTS if exc.status_code == 429 else status.HTTP_502_BAD_GATEWAY
                )
                raise HTTPException(status_code=http_code, detail=str(exc)) from exc

            full_briefing = build_daily_briefing(
                store,
                target_date=target_date,
                id_posto=id_posto,
                ai_narrative=narrative,
            )
            return {
                "status": "ok",
                "narrativa_ia": narrative,
                "briefing": full_briefing,
                "whatsapp_text": render_whatsapp_text(full_briefing),
                "markdown": render_markdown(full_briefing),
            }

    def _guard_ui_page(request: Request, filename: str, *, required_area: Optional[str] = None) -> Response:
        if is_login_configured():
            user = get_session_user(request)
            if user is None:
                nxt = quote(request.url.path, safe="/")
                return RedirectResponse(url=f"/login?next={nxt}", status_code=status.HTTP_303_SEE_OTHER)
            role = user.get("role")
            if required_area == "audit" and not role_can_access_audit(role):
                return RedirectResponse(url=default_home_for_role(role or ""), status_code=status.HTTP_303_SEE_OTHER)
            if required_area == "commercial" and not role_can_access_commercial(role):
                return RedirectResponse(url=default_home_for_role(role or ""), status_code=status.HTTP_303_SEE_OTHER)
        return _read_ui(filename)

    if include_ui:

        @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
        def login_ui(request: Request) -> Response:
            user = get_session_user(request)
            if user is not None:
                return RedirectResponse(url=default_home_for_role(user.get("role") or ""), status_code=status.HTTP_303_SEE_OTHER)
            return _read_ui("login.html")

        if include_portal_root:

            @app.get("/", response_class=HTMLResponse, include_in_schema=False)
            def portal_home_root(request: Request) -> Response:
                return _guard_ui_page(request, "index.html")

        @app.get("/gas4u/ui", response_class=HTMLResponse, include_in_schema=False)
        def portal_home_gas4u(request: Request) -> Response:
            return _guard_ui_page(request, "index.html")

        if include_audit:

            @app.get("/audit/ui", response_class=HTMLResponse, include_in_schema=False)
            def audit_ui(request: Request) -> Response:
                return _guard_ui_page(request, "audit.html", required_area="audit")

        if include_commercial:

            @app.get("/commercial/ui", response_class=HTMLResponse, include_in_schema=False)
            def commercial_ui(request: Request) -> Response:
                return _guard_ui_page(request, "commercial.html", required_area="commercial")

        if include_briefing:

            @app.get("/briefing/ui", response_class=HTMLResponse, include_in_schema=False)
            def briefing_ui(request: Request) -> Response:
                return _guard_ui_page(request, "briefing.html", required_area="audit")

    return app
