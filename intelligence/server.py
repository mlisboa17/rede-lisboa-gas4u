r"""
Servidor FastAPI standalone do Sistema de Inteligencia Comercial e Auditoria.

Usa o mesmo ponto unico de montagem `mount_gas4u` usado para plugar no `WebPosto_API`:
- Portal inicial:         GET / e GET /gas4u/ui
- Painel Auditoria (UI):  GET /audit/ui        + API /audit/...       (X-Audit-Key)
- Painel Comercial (UI):  GET /commercial/ui   + API /commercial/...  (X-Commercial-Key)
- Resumo Matinal (UI):    GET /briefing/ui     + API /briefing/latest (X-Audit-Key)
- Integracao GAS4YOU:     /integrations/gasforyou/...

Uso:
    .\.venv\Scripts\python.exe -m intelligence.server
    .\.venv\Scripts\python.exe -m intelligence.server --host 127.0.0.1 --port 8085
"""

from __future__ import annotations

import argparse

from fastapi import FastAPI

from intelligence.plugin import mount_gas4u


def create_app() -> FastAPI:
    app = FastAPI(
        title="Rede Lisboa — Inteligencia Comercial & Auditoria (GAS4YOU)",
        version="1.0.0",
        description="Modulos independentes de Prevencao de Perdas (Auditoria) e Recuperacao de Clientes (Comercial).",
    )
    return mount_gas4u(app, include_portal_root=True)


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
