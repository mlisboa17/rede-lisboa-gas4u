"""
Rotina diaria automatizada (3 etapas):
1. Identificar (sincronizar operacoes GAS4YOU / bootstrap local)
2. Classificar (executar Motor de Auditoria + Motor Comercial)
3. Agir (gravar ocorrencias de auditoria, enfileirar campanhas WhatsApp com travas LGPD
   e emitir relatorio consolidado sem PII).

Uso:
    # Bootstrap com os dados locais ja baixados (sem rede):
    python -m intelligence.run_daily --bootstrap-local --skip-sync

    # Execucao diaria em producao (puxa ultimos 7 dias dos 9 postos + roda os 2 motores):
    $env:GASFORYOU_APP_ID = "46"
    python -m intelligence.run_daily --sync-days 7

    # Executar apenas um dos modulos:
    python -m intelligence.run_daily --skip-sync --only audit
    python -m intelligence.run_daily --skip-sync --only commercial
"""

from __future__ import annotations

import argparse
import asyncio
import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Optional

from gasforyou_client import GasForYouClient
from intelligence.ai_auditor import AuditAIOrchestrator, GeminiAuditError
from intelligence.audit_engine import AuditEngine
from intelligence.briefing import build_daily_briefing, render_whatsapp_text, save_briefing_files
from intelligence.commercial_engine import CommercialEngine
from intelligence.config import DEFAULT_DB_PATH
from intelligence.storage import IntelligenceStore, utc_now_iso
from intelligence.sync import import_local_seed, sync_from_gasforyou
from intelligence.webposto_api_client import WebPostoApiConfig, WebPostoApiError
from intelligence.webposto_bridge import sync_attendants_from_webposto_api


async def run_daily_pipeline(
    *,
    db_path: Path = DEFAULT_DB_PATH,
    bootstrap_local: bool = False,
    skip_sync: bool = False,
    sync_days: int = 7,
    lookback_days: int = 30,
    reference_date: Optional[date] = None,
    only: str = "all",
    include_movimento: bool = True,
    briefing_dir: Optional[Path] = None,
    ai_triage_limit: int = 0,
    ai_briefing: bool = False,
    trigger: str = "automatica",
    actor: Optional[str] = None,
) -> dict[str, Any]:
    started_at = utc_now_iso()
    store = IntelligenceStore(db_path)
    report: dict[str, Any] = {
        "started_at": started_at,
        "db_path": str(db_path),
        "trigger": trigger,
        "actor": actor,
        "sync_days": sync_days,
    }

    if bootstrap_local:
        report["bootstrap_local"] = import_local_seed(store)

    if not skip_sync and only != "briefing":
        hoje = reference_date or date.today()
        inicio = hoje - timedelta(days=sync_days)
        async with GasForYouClient() as client:
            report["sync"] = await sync_from_gasforyou(
                store,
                client,
                data_inicial=inicio,
                data_final=hoje,
                include_movimento=include_movimento,
            )
        wp_cfg = WebPostoApiConfig.from_env()
        if wp_cfg.is_configured:
            try:
                report["webposto_attendants_sync"] = await sync_attendants_from_webposto_api(
                    store,
                    data_inicial=inicio,
                    data_final=hoje,
                    rerun_audit=False,
                    config=wp_cfg,
                )
            except WebPostoApiError as exc:
                report["webposto_attendants_sync"] = {"status": "erro", "detail": str(exc)}

    if only in ("all", "audit"):
        audit_engine = AuditEngine(store)
        report["audit_run"] = audit_engine.run(data_fim=reference_date, lookback_days=lookback_days)
        ai_orch = AuditAIOrchestrator(store)
        report["audit_cases_consolidated"] = ai_orch.consolidate_cases()
        if ai_triage_limit > 0 and ai_orch.gemini.config.is_configured:
            try:
                report["audit_ai_triage"] = await ai_orch.triage_cases(limit=ai_triage_limit)
            except GeminiAuditError as exc:
                report["audit_ai_triage"] = {"status": "erro", "detail": str(exc)}
        report["audit_dashboard"] = audit_engine.get_dashboard()

    if only in ("all", "commercial"):
        commercial_engine = CommercialEngine(store)
        report["commercial_run"] = commercial_engine.run(reference_date=reference_date)
        report["commercial_dashboard"] = commercial_engine.get_dashboard(reference_date=reference_date)

    if only in ("all", "briefing"):
        briefing = build_daily_briefing(store, target_date=reference_date)
        if ai_briefing:
            ai_orch_b = AuditAIOrchestrator(store)
            if ai_orch_b.gemini.config.is_configured:
                try:
                    narr = await ai_orch_b.generate_briefing_ai_narrative(briefing)
                    briefing = build_daily_briefing(store, target_date=reference_date, ai_narrative=narr)
                except GeminiAuditError as exc:
                    report["briefing_ai_error"] = str(exc)
        out_dir = briefing_dir or (db_path.parent / "briefings")
        report["briefing_files"] = save_briefing_files(briefing, out_dir)
        report["briefing"] = briefing

    run_type = f"manual_{only}" if trigger == "manual_ui" else f"daily_{only}"
    store.record_pipeline_run(run_type=run_type, status="ok", summary=report, started_at=started_at)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Rotina diaria de Auditoria e Inteligencia Comercial (GAS4YOU).")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="Caminho do banco SQLite.")
    parser.add_argument("--bootstrap-local", action="store_true", help="Importa raw JSON e CSV enriquecido locais.")
    parser.add_argument("--skip-sync", action="store_true", help="Nao chama a API GAS4YOU; usa apenas o banco local.")
    parser.add_argument("--sync-days", type=int, default=7, help="Quantos dias sincronizar da API GAS4YOU.")
    parser.add_argument("--lookback-days", type=int, default=30, help="Janela de dias para o motor de auditoria.")
    parser.add_argument("--reference-date", type=str, default=None, help="Data de referencia YYYY-MM-DD.")
    parser.add_argument("--only", choices=("all", "audit", "commercial", "briefing"), default="all")
    parser.add_argument("--no-movimento", action="store_true", help="Nao sincroniza endpoint /movimento.")
    parser.add_argument("--briefing-dir", type=Path, default=None, help="Pasta para salvar os arquivos de briefing.")
    parser.add_argument("--print-whatsapp", action="store_true", help="Imprime apenas o resumo matinal pronto para WhatsApp.")
    parser.add_argument("--ai-triage-limit", type=int, default=0, help="Se > 0 e GEMINI_API_KEY configurada, roda triagem IA nos top N casos.")
    parser.add_argument("--ai-briefing", action="store_true", help="Gera parecer investigativo da IA no Resumo Matinal (quando GEMINI_API_KEY estiver configurada).")
    parser.add_argument("--json-report", type=Path, default=None, help="Salva relatorio consolidado em JSON.")
    args = parser.parse_args()

    ref_date = date.fromisoformat(args.reference_date) if args.reference_date else None
    report = asyncio.run(
        run_daily_pipeline(
            db_path=args.db,
            bootstrap_local=args.bootstrap_local,
            skip_sync=args.skip_sync,
            sync_days=args.sync_days,
            lookback_days=args.lookback_days,
            reference_date=ref_date,
            only=args.only,
            include_movimento=not args.no_movimento,
            briefing_dir=args.briefing_dir,
            ai_triage_limit=args.ai_triage_limit,
            ai_briefing=args.ai_briefing,
        )
    )

    if args.json_report:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    if args.print_whatsapp and "briefing" in report:
        print(render_whatsapp_text(report["briefing"]))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
