r"""
Servidor FastAPI principal do Sistema de Inteligencia Comercial e Auditoria.

Expoe os modulos estritamente separados:
- Portal inicial:         GET /
- Painel Auditoria (UI):  GET /audit/ui        + API /audit/...       (X-Audit-Key)
- Painel Comercial (UI):  GET /commercial/ui   + API /commercial/...  (X-Commercial-Key)
- Integracao GAS4YOU:     /integrations/gasforyou/...

Uso:
    .\.venv\Scripts\python.exe -m intelligence.server
    .\.venv\Scripts\python.exe -m intelligence.server --host 127.0.0.1 --port 8085
"""

from __future__ import annotations

import argparse
from datetime import date
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, Query
from fastapi.responses import HTMLResponse

from gasforyou_router import router as gasforyou_router
from intelligence.audit_router import audit_router, get_audit_store, require_audit_access
from intelligence.briefing import build_daily_briefing, render_markdown, render_whatsapp_text
from intelligence.commercial_router import commercial_router
from intelligence.storage import IntelligenceStore

UI_DIR = Path(__file__).resolve().parent / "ui"


def _read_ui(filename: str) -> HTMLResponse:
    html = (UI_DIR / filename).read_text(encoding="utf-8")
    return HTMLResponse(content=html)


def create_app() -> FastAPI:
    app = FastAPI(
        title="Rede Lisboa — Inteligencia Comercial & Auditoria (GAS4YOU)",
        version="1.0.0",
        description="Modulos independentes de Prevencao de Perdas (Auditoria) e Recuperacao de Clientes (Comercial).",
    )

    app.include_router(audit_router)
    app.include_router(commercial_router)
    app.include_router(gasforyou_router)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def portal_home() -> HTMLResponse:
        return _read_ui("index.html")

    @app.get("/audit/ui", response_class=HTMLResponse, include_in_schema=False)
    def audit_ui() -> HTMLResponse:
        return _read_ui("audit.html")

    @app.get("/commercial/ui", response_class=HTMLResponse, include_in_schema=False)
    def commercial_ui() -> HTMLResponse:
        return _read_ui("commercial.html")

    @app.get("/briefing/ui", response_class=HTMLResponse, include_in_schema=False)
    def briefing_ui() -> HTMLResponse:
        return _read_ui("briefing.html")

    @app.get(
        "/briefing/latest",
        tags=["Resumo Executivo Matinal"],
        dependencies=[Depends(require_audit_access)],
    )
    def briefing_latest(
        target_date: Optional[date] = Query(default=None, description="Data YYYY-MM-DD (padrao: ultimo dia no banco)."),
        store: IntelligenceStore = Depends(get_audit_store),
    ) -> dict[str, Any]:
        briefing = build_daily_briefing(store, target_date=target_date)
        return {
            "briefing": briefing,
            "whatsapp_text": render_whatsapp_text(briefing),
            "markdown": render_markdown(briefing),
        }

    return app


app = create_app()


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="Servidor web do Sistema de Inteligencia e Auditoria.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8085)
    args = parser.parse_args()
    uvicorn.run("intelligence.server:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
