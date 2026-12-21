"""
Entrypoint oficial para producao em container (Hostinger VPS / EasyPanel / Coolify).

1. Materializa `postos_gasforyou.json` se `POSTOS_GASFORYOU_JSON` estiver nas env vars.
2. Garante inicializacao do banco SQLite persistente (`INTELLIGENCE_DB_PATH`).
3. Ativa o agendador diario das 07:00 + backup online SQLite (`ENABLE_DAILY_SCHEDULER=true`).
4. Inicia o servidor FastAPI via Uvicorn com suporte a proxy reverso HTTPS (`--proxy-headers`).
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import uvicorn

from intelligence.config import DEFAULT_DB_PATH
from intelligence.scheduler import (
    bootstrap_postos_credentials_from_env,
    start_daily_scheduler_if_enabled,
)
from intelligence.storage import IntelligenceStore


def main() -> None:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("gas4u.entrypoint")

    try:
        bootstrap_postos_credentials_from_env()
    except Exception:
        logger.exception("Erro ao inicializar POSTOS_GASFORYOU_JSON; verifique a variavel de ambiente.")
        raise

    db_path = Path(os.getenv("INTELLIGENCE_DB_PATH", str(DEFAULT_DB_PATH)))
    IntelligenceStore(db_path)
    logger.info("Banco SQLite pronto em %s", db_path)

    if not os.getenv("AUDIT_API_KEY") or not os.getenv("COMMERCIAL_API_KEY"):
        logger.warning(
            "ATENCAO DE SEGURANCA: AUDIT_API_KEY e/ou COMMERCIAL_API_KEY estao vazias! "
            "Defina chaves fortes nas variaveis de ambiente do EasyPanel/Coolify."
        )

    start_daily_scheduler_if_enabled(db_path)

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8085"))
    logger.info("Subindo Gas4U Intelligence em http://%s:%d", host, port)

    uvicorn.run(
        "intelligence.server:app",
        host=host,
        port=port,
        workers=1,
        proxy_headers=True,
        forwarded_allow_ips="*",
    )


if __name__ == "__main__":
    main()
