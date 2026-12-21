"""
Utilitarios de producao em nuvem (Hostinger VPS / EasyPanel / Coolify):
1. Bootstrap seguro de `postos_gasforyou.json` via variavel de ambiente `POSTOS_GASFORYOU_JSON`
   (aceita JSON puro ou Base64) sem precisar subir arquivo manual por SSH.
2. Backup online diario do banco SQLite (seguro em modo WAL via `sqlite3.Connection.backup`),
   com retencao automatica dos ultimos N dias.
3. Agendador interno leve (sem cron externo) para rodar backup + rotina diaria das 07:00
   quando `ENABLE_DAILY_SCHEDULER=true`.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from intelligence.config import DEFAULT_DB_PATH, ROOT_DIR
from intelligence.run_daily import run_daily_pipeline

logger = logging.getLogger("gas4u.scheduler")


def bootstrap_postos_credentials_from_env(
    target_path: Optional[Path] = None,
) -> Optional[Path]:
    """
    Se `POSTOS_GASFORYOU_JSON` estiver definida (JSON puro ou Base64), grava o arquivo
    de credenciais dos postos no volume persistente (com permissao 0600 em Linux) e
    aponta `POSTOS_GASFORYOU_PATH` para ele.
    """
    raw = os.getenv("POSTOS_GASFORYOU_JSON", "").strip()
    if not raw:
        return None

    decoded_text = raw
    if not raw.lstrip().startswith("{"):
        try:
            decoded_text = base64.b64decode(raw).decode("utf-8")
        except Exception as exc:
            raise ValueError("POSTOS_GASFORYOU_JSON invalida (esperado JSON ou Base64 valido).") from exc

    parsed = json.loads(decoded_text)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("postos"), list):
        raise ValueError("POSTOS_GASFORYOU_JSON deve conter um objeto JSON com chave 'postos' (lista).")

    dest = target_path or Path(
        os.getenv("POSTOS_GASFORYOU_PATH") or str(DEFAULT_DB_PATH.parent / "postos_gasforyou.json")
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    os.environ["POSTOS_GASFORYOU_PATH"] = str(dest)
    logger.info("Credenciais postos_gasforyou.json inicializadas em %s (%d postos).", dest, len(parsed["postos"]))
    return dest


def backup_sqlite_db(
    db_path: Path = DEFAULT_DB_PATH,
    *,
    backup_dir: Optional[Path] = None,
    retain_days: int = 14,
) -> Optional[Path]:
    """Executa backup online consistente do SQLite (WAL-safe) e limpa backups antigos."""
    src_path = Path(db_path)
    if not src_path.exists():
        return None

    out_dir = backup_dir or (src_path.parent / "backups")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d")
    dest_path = out_dir / f"intelligence_{stamp}.db"

    src_conn = sqlite3.connect(str(src_path), timeout=30.0)
    dst_conn = sqlite3.connect(str(dest_path), timeout=30.0)
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    # Limpeza de retencao (mantem ultimos `retain_days` backups)
    cutoff = datetime.now() - timedelta(days=max(1, retain_days))
    for old_file in out_dir.glob("intelligence_*.db"):
        try:
            mtime = datetime.fromtimestamp(old_file.stat().st_mtime)
            if mtime < cutoff and old_file != dest_path:
                old_file.unlink()
        except OSError:
            pass

    logger.info("Backup SQLite criado com sucesso: %s", dest_path)
    return dest_path


def _seconds_until_next_run(hour: int, minute: int, now: Optional[datetime] = None) -> float:
    cur = now or datetime.now()
    target = cur.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= cur:
        target += timedelta(days=1)
    return max(1.0, (target - cur).total_seconds())


def start_daily_scheduler_if_enabled(db_path: Path = DEFAULT_DB_PATH) -> Optional[threading.Thread]:
    """Inicia thread daemon diaria (07:00 por padrao) se `ENABLE_DAILY_SCHEDULER=true`."""
    flag = os.getenv("ENABLE_DAILY_SCHEDULER", "false").strip().lower()
    if flag not in ("1", "true", "yes", "on", "sim"):
        return None

    hour = int(os.getenv("DAILY_RUN_HOUR", "7"))
    minute = int(os.getenv("DAILY_RUN_MINUTE", "0"))
    sync_days = int(os.getenv("DAILY_SYNC_DAYS", "2"))
    lookback_days = int(os.getenv("DAILY_LOOKBACK_DAYS", "30"))
    ai_triage_limit = int(os.getenv("DAILY_AI_TRIAGE_LIMIT", "15"))
    ai_briefing = os.getenv("DAILY_AI_BRIEFING", "true").strip().lower() in ("1", "true", "yes", "on", "sim")
    retain_days = int(os.getenv("BACKUP_RETAIN_DAYS", "14"))

    def _loop() -> None:
        logger.info(
            "Agendador diario ativo: rodara todos os dias as %02d:%02d (sync=%dd, lookback=%dd, ai_triage=%d, ai_briefing=%s).",
            hour,
            minute,
            sync_days,
            lookback_days,
            ai_triage_limit,
            ai_briefing,
        )
        while True:
            wait_s = _seconds_until_next_run(hour, minute)
            time.sleep(wait_s)
            try:
                backup_sqlite_db(db_path, retain_days=retain_days)
            except Exception:
                logger.exception("Falha ao realizar backup diario do SQLite.")
            try:
                asyncio.run(
                    run_daily_pipeline(
                        db_path=db_path,
                        sync_days=sync_days,
                        lookback_days=lookback_days,
                        ai_triage_limit=ai_triage_limit,
                        ai_briefing=ai_briefing,
                    )
                )
                logger.info("Rotina diaria concluida com sucesso.")
            except Exception:
                logger.exception("Falha ao executar rotina diaria automatica.")
            # Evita dupla execucao no mesmo minuto
            time.sleep(65.0)

    t = threading.Thread(target=_loop, name="gas4u-daily-scheduler", daemon=True)
    t.start()
    return t
