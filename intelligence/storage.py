"""
Camada de persistencia SQLite para o Sistema de Inteligencia Comercial e Auditoria.

Armazena operacoes normalizadas, perfis de clientes, preferencias LGPD,
ocorrencias de auditoria (com workflow/historico) e fila de campanhas comerciais
com rastreamento de conversao.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from intelligence.config import DEFAULT_DB_PATH

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS operations (
    id_operacao INTEGER PRIMARY KEY,
    id_posto INTEGER NOT NULL,
    posto_nome TEXT NOT NULL DEFAULT '',
    id_tx_pessoa TEXT NOT NULL,
    cliente_nome TEXT NOT NULL DEFAULT '',
    cliente_cpf TEXT,
    cpf_frentista TEXT,
    nome_frentista TEXT,
    cpf_caixa TEXT,
    data_hora TEXT NOT NULL,
    data_dia TEXT NOT NULL,
    hora INTEGER NOT NULL,
    id_produto INTEGER NOT NULL DEFAULT 0,
    produto TEXT NOT NULL DEFAULT '',
    litros REAL NOT NULL DEFAULT 0,
    unitario REAL NOT NULL DEFAULT 0,
    unitario_sem_desconto REAL NOT NULL DEFAULT 0,
    total REAL NOT NULL DEFAULT 0,
    total_sem_desconto REAL NOT NULL DEFAULT 0,
    desconto REAL NOT NULL DEFAULT 0,
    perc_desconto REAL NOT NULL DEFAULT 0,
    valor_pago REAL NOT NULL DEFAULT 0,
    placa TEXT,
    canal TEXT NOT NULL DEFAULT 'caixa',
    fraude_nativa INTEGER NOT NULL DEFAULT 0,
    operacao_tipo TEXT NOT NULL DEFAULT 'CONSUMO',
    operacao_contrapartida_id INTEGER NOT NULL DEFAULT 0,
    manual INTEGER NOT NULL DEFAULT 0,
    origem TEXT NOT NULL DEFAULT 'faturamento_app',
    synced_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ops_data_dia ON operations(data_dia);
CREATE INDEX IF NOT EXISTS idx_ops_pessoa_data ON operations(id_tx_pessoa, data_hora);
CREATE INDEX IF NOT EXISTS idx_ops_posto_dia ON operations(id_posto, data_dia);
CREATE INDEX IF NOT EXISTS idx_ops_frentista_dia ON operations(cpf_frentista, data_dia);

CREATE TABLE IF NOT EXISTS customers (
    id_tx_pessoa TEXT PRIMARY KEY,
    cpf TEXT,
    nome TEXT NOT NULL DEFAULT '',
    telefone TEXT,
    data_nascimento TEXT,
    is_frota INTEGER NOT NULL DEFAULT 0,
    situacao_cadastro TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS customer_privacy (
    id_tx_pessoa TEXT PRIMARY KEY,
    marketing_opt_out INTEGER NOT NULL DEFAULT 0,
    opt_out_at TEXT,
    opt_out_reason TEXT,
    legal_basis TEXT NOT NULL DEFAULT 'legitimo_interesse_pendente_revisao',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT UNIQUE NOT NULL,
    rule_code TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    id_posto INTEGER,
    posto_nome TEXT,
    data_referencia TEXT NOT NULL,
    id_tx_pessoa TEXT,
    cpf_frentista TEXT,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'aberta',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_by TEXT,
    resolution_note TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_sev ON audit_alerts(status, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_posto ON audit_alerts(id_posto, data_referencia);
CREATE INDEX IF NOT EXISTS idx_alerts_frentista ON audit_alerts(cpf_frentista);

CREATE TABLE IF NOT EXISTS audit_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES audit_alerts(id) ON DELETE CASCADE,
    previous_status TEXT,
    new_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    note TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commercial_campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT UNIQUE NOT NULL,
    campaign_type TEXT NOT NULL,
    id_tx_pessoa TEXT NOT NULL,
    id_posto_principal INTEGER,
    posto_principal_nome TEXT,
    segment TEXT NOT NULL,
    priority_score REAL NOT NULL,
    receita_mensal_estimada REAL NOT NULL DEFAULT 0,
    dias_sem_abastecer INTEGER NOT NULL DEFAULT 0,
    ciclo_habitual_dias REAL,
    message_text TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'whatsapp',
    status TEXT NOT NULL DEFAULT 'pendente_aprovacao',
    created_at TEXT NOT NULL,
    sent_at TEXT,
    converted_at TEXT,
    recovered_revenue REAL NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_campaigns_status ON commercial_campaigns(status, campaign_type);
CREATE INDEX IF NOT EXISTS idx_campaigns_pessoa ON commercial_campaigns(id_tx_pessoa, created_at);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_type TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS audit_ai_cases (
    case_key TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    entity_label TEXT NOT NULL DEFAULT '',
    id_posto INTEGER,
    posto_nome TEXT,
    alert_ids_json TEXT NOT NULL DEFAULT '[]',
    alert_count INTEGER NOT NULL DEFAULT 0,
    rules_json TEXT NOT NULL DEFAULT '[]',
    max_risk_score INTEGER NOT NULL DEFAULT 0,
    total_desconto_rs REAL NOT NULL DEFAULT 0,
    total_valor_rs REAL NOT NULL DEFAULT 0,
    operacoes_unicas INTEGER NOT NULL DEFAULT 0,
    first_date TEXT,
    last_date TEXT,
    fingerprint TEXT NOT NULL,
    triage_status TEXT NOT NULL DEFAULT 'pendente_ia',
    ai_provider TEXT,
    ai_model TEXT,
    ai_verdict TEXT,
    ai_hypothesis TEXT,
    ai_confidence INTEGER,
    ai_priority TEXT,
    ai_summary TEXT,
    ai_rationale TEXT,
    ai_recommended_action TEXT,
    ai_suggested_note TEXT,
    ai_mark_as_fleet INTEGER NOT NULL DEFAULT 0,
    ai_evidence_highlights_json TEXT NOT NULL DEFAULT '[]',
    analyzed_at TEXT,
    reviewed_by TEXT,
    reviewed_at TEXT,
    review_decision TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_cases_triage ON audit_ai_cases(triage_status, total_desconto_rs DESC);
CREATE INDEX IF NOT EXISTS idx_ai_cases_posto ON audit_ai_cases(id_posto, total_desconto_rs DESC);

CREATE TABLE IF NOT EXISTS audit_attendant_network_ai (
    attendant_key TEXT PRIMARY KEY,
    nome_frentista TEXT NOT NULL DEFAULT '',
    cpf_mascarado TEXT NOT NULL DEFAULT '',
    id_posto INTEGER,
    posto_nome TEXT,
    contas_concentradas_qtd INTEGER NOT NULL DEFAULT 0,
    desconto_rede_rs REAL NOT NULL DEFAULT 0,
    indice_risco_rede INTEGER NOT NULL DEFAULT 0,
    ai_provider TEXT,
    ai_model TEXT,
    ai_verdict TEXT,
    ai_confidence INTEGER,
    ai_summary TEXT,
    ai_pattern TEXT,
    ai_top_accounts_json TEXT NOT NULL DEFAULT '[]',
    ai_cftv_script_json TEXT NOT NULL DEFAULT '[]',
    ai_whatsapp_text TEXT,
    analyzed_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class IntelligenceStore:
    """Repositorio SQLite leve, idempotente e thread-safe por conexao curta."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            self._ensure_schema_migrations(conn)

    @staticmethod
    def _ensure_schema_migrations(conn: sqlite3.Connection) -> None:
        """Adiciona colunas novas de conciliacao WebPosto sem perder dados existentes."""
        op_cols = {r["name"] for r in conn.execute("PRAGMA table_info(operations)").fetchall()}
        migrations = (
            ("webposto_confirmado", "INTEGER NOT NULL DEFAULT 0"),
            ("webposto_valor", "REAL"),
            ("webposto_litros", "REAL"),
            ("webposto_desconto", "REAL"),
            ("webposto_divergencia_rs", "REAL"),
        )
        for col, col_def in migrations:
            if col not in op_cols:
                conn.execute(f"ALTER TABLE operations ADD COLUMN {col} {col_def}")

    # -- Operacoes -------------------------------------------------------------

    def upsert_operations(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        now = utc_now_iso()
        sql = """
        INSERT INTO operations (
            id_operacao, id_posto, posto_nome, id_tx_pessoa, cliente_nome,
            cliente_cpf, cpf_frentista, nome_frentista, cpf_caixa,
            data_hora, data_dia, hora, id_produto, produto,
            litros, unitario, unitario_sem_desconto, total, total_sem_desconto,
            desconto, perc_desconto, valor_pago, placa, canal,
            fraude_nativa, operacao_tipo, operacao_contrapartida_id, manual,
            origem, synced_at
        ) VALUES (
            :id_operacao, :id_posto, :posto_nome, :id_tx_pessoa, :cliente_nome,
            :cliente_cpf, :cpf_frentista, :nome_frentista, :cpf_caixa,
            :data_hora, :data_dia, :hora, :id_produto, :produto,
            :litros, :unitario, :unitario_sem_desconto, :total, :total_sem_desconto,
            :desconto, :perc_desconto, :valor_pago, :placa, :canal,
            :fraude_nativa, :operacao_tipo, :operacao_contrapartida_id, :manual,
            :origem, :synced_at
        )
        ON CONFLICT(id_operacao) DO UPDATE SET
            posto_nome = COALESCE(NULLIF(excluded.posto_nome, ''), operations.posto_nome),
            cliente_nome = COALESCE(NULLIF(excluded.cliente_nome, ''), operations.cliente_nome),
            cliente_cpf = COALESCE(excluded.cliente_cpf, operations.cliente_cpf),
            cpf_frentista = COALESCE(excluded.cpf_frentista, operations.cpf_frentista),
            nome_frentista = COALESCE(excluded.nome_frentista, operations.nome_frentista),
            cpf_caixa = COALESCE(excluded.cpf_caixa, operations.cpf_caixa),
            placa = COALESCE(excluded.placa, operations.placa),
            fraude_nativa = MAX(operations.fraude_nativa, excluded.fraude_nativa),
            operacao_tipo = CASE
                WHEN excluded.operacao_tipo != 'CONSUMO' THEN excluded.operacao_tipo
                ELSE operations.operacao_tipo
            END,
            operacao_contrapartida_id = CASE
                WHEN excluded.operacao_contrapartida_id != 0 THEN excluded.operacao_contrapartida_id
                ELSE operations.operacao_contrapartida_id
            END,
            manual = MAX(operations.manual, excluded.manual),
            synced_at = excluded.synced_at
        """
        prepared = [{**r, "synced_at": r.get("synced_at") or now} for r in rows]
        with self.connect() as conn:
            conn.executemany(sql, prepared)
        return len(prepared)

    def upsert_customers(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        now = utc_now_iso()
        sql = """
        INSERT INTO customers (
            id_tx_pessoa, cpf, nome, telefone, data_nascimento,
            is_frota, situacao_cadastro, updated_at
        ) VALUES (
            :id_tx_pessoa, :cpf, :nome, :telefone, :data_nascimento,
            :is_frota, :situacao_cadastro, :updated_at
        )
        ON CONFLICT(id_tx_pessoa) DO UPDATE SET
            cpf = COALESCE(excluded.cpf, customers.cpf),
            nome = COALESCE(NULLIF(excluded.nome, ''), customers.nome),
            telefone = COALESCE(excluded.telefone, customers.telefone),
            data_nascimento = COALESCE(excluded.data_nascimento, customers.data_nascimento),
            is_frota = MAX(customers.is_frota, excluded.is_frota),
            situacao_cadastro = COALESCE(excluded.situacao_cadastro, customers.situacao_cadastro),
            updated_at = excluded.updated_at
        """
        prepared = [
            {
                "id_tx_pessoa": str(r["id_tx_pessoa"]),
                "cpf": r.get("cpf"),
                "nome": r.get("nome") or "",
                "telefone": r.get("telefone"),
                "data_nascimento": r.get("data_nascimento"),
                "is_frota": int(bool(r.get("is_frota", False))),
                "situacao_cadastro": r.get("situacao_cadastro"),
                "updated_at": now,
            }
            for r in rows
        ]
        with self.connect() as conn:
            conn.executemany(sql, prepared)
        return len(prepared)

    def enrich_operation_attendants(self, mappings: list[dict[str, Any]]) -> int:
        """
        Permite injetar cpf_frentista / nome_frentista / cpf_caixa e dados de
        conciliacao financeira vindos do WebPosto em operacoes ja sincronizadas.
        """
        if not mappings:
            return 0
        prepared = [
            {
                "id_operacao": m["id_operacao"],
                "cpf_frentista": m.get("cpf_frentista"),
                "nome_frentista": m.get("nome_frentista"),
                "cpf_caixa": m.get("cpf_caixa"),
                "webposto_confirmado": int(m.get("webposto_confirmado", 1)),
                "webposto_valor": m.get("webposto_valor"),
                "webposto_litros": m.get("webposto_litros"),
                "webposto_desconto": m.get("webposto_desconto"),
                "webposto_divergencia_rs": m.get("webposto_divergencia_rs"),
            }
            for m in mappings
        ]
        sql = """
        UPDATE operations
        SET cpf_frentista = COALESCE(:cpf_frentista, cpf_frentista),
            nome_frentista = COALESCE(:nome_frentista, nome_frentista),
            cpf_caixa = COALESCE(:cpf_caixa, cpf_caixa),
            webposto_confirmado = MAX(webposto_confirmado, :webposto_confirmado),
            webposto_valor = COALESCE(:webposto_valor, webposto_valor),
            webposto_litros = COALESCE(:webposto_litros, webposto_litros),
            webposto_desconto = COALESCE(:webposto_desconto, webposto_desconto),
            webposto_divergencia_rs = COALESCE(:webposto_divergencia_rs, webposto_divergencia_rs)
        WHERE id_operacao = :id_operacao
        """
        with self.connect() as conn:
            cur = conn.executemany(sql, prepared)
            return cur.rowcount

    def set_customer_fleet_flag(self, id_tx_pessoa: str, is_frota: bool) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO customers (id_tx_pessoa, is_frota, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(id_tx_pessoa) DO UPDATE SET
                    is_frota = excluded.is_frota,
                    updated_at = excluded.updated_at
                """,
                (str(id_tx_pessoa), int(is_frota), now),
            )

    # -- LGPD / Privacidade ----------------------------------------------------

    def set_marketing_opt_out(
        self,
        id_tx_pessoa: str,
        opt_out: bool,
        *,
        reason: Optional[str] = None,
        actor: str = "system",
        legal_basis: Optional[str] = None,
    ) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO customer_privacy (
                    id_tx_pessoa, marketing_opt_out, opt_out_at, opt_out_reason,
                    legal_basis, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id_tx_pessoa) DO UPDATE SET
                    marketing_opt_out = excluded.marketing_opt_out,
                    opt_out_at = CASE WHEN excluded.marketing_opt_out = 1 THEN excluded.opt_out_at ELSE NULL END,
                    opt_out_reason = excluded.opt_out_reason,
                    legal_basis = COALESCE(?, customer_privacy.legal_basis),
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (
                    str(id_tx_pessoa),
                    int(opt_out),
                    now if opt_out else None,
                    reason,
                    legal_basis or "oposicao_titular_lgpd" if opt_out else (legal_basis or "legitimo_interesse"),
                    actor,
                    now,
                    legal_basis,
                ),
            )

    def get_opt_out_ids(self) -> set[str]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id_tx_pessoa FROM customer_privacy WHERE marketing_opt_out = 1"
            ).fetchall()
        return {str(r["id_tx_pessoa"]) for r in rows}

    # -- Auditoria: ocorrencias e workflow -------------------------------------

    def upsert_audit_alert(self, alert: dict[str, Any]) -> tuple[int, bool]:
        """Insere ou atualiza alerta por dedup_key; preserva status ja tratado pelo auditor."""
        now = utc_now_iso()
        evidence_str = json.dumps(alert["evidence"], ensure_ascii=False)
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id, status FROM audit_alerts WHERE dedup_key = ?",
                (alert["dedup_key"],),
            ).fetchone()
            if existing is None:
                cur = conn.execute(
                    """
                    INSERT INTO audit_alerts (
                        dedup_key, rule_code, severity, risk_score,
                        id_posto, posto_nome, data_referencia,
                        id_tx_pessoa, cpf_frentista, summary, evidence_json,
                        status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'aberta', ?, ?)
                    """,
                    (
                        alert["dedup_key"],
                        alert["rule_code"],
                        alert["severity"],
                        int(alert["risk_score"]),
                        alert.get("id_posto"),
                        alert.get("posto_nome"),
                        alert["data_referencia"],
                        alert.get("id_tx_pessoa"),
                        alert.get("cpf_frentista"),
                        alert["summary"],
                        evidence_str,
                        now,
                        now,
                    ),
                )
                return int(cur.lastrowid), True

            conn.execute(
                """
                UPDATE audit_alerts
                SET severity = ?, risk_score = ?, summary = ?, evidence_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    alert["severity"],
                    int(alert["risk_score"]),
                    alert["summary"],
                    evidence_str,
                    now,
                    existing["id"],
                ),
            )
            return int(existing["id"]), False

    def upsert_audit_alerts_batch(self, alerts: list[dict[str, Any]]) -> tuple[int, int]:
        """Persiste um lote inteiro de alertas em uma unica transacao SQLite."""
        if not alerts:
            return (0, 0)
        now = utc_now_iso()
        created = 0
        updated = 0
        with self.connect() as conn:
            existing_map = {
                r["dedup_key"]: r["id"]
                for r in conn.execute("SELECT id, dedup_key FROM audit_alerts").fetchall()
            }
            for alert in alerts:
                dedup = alert["dedup_key"]
                evidence_str = json.dumps(alert["evidence"], ensure_ascii=False)
                if dedup not in existing_map:
                    cur = conn.execute(
                        """
                        INSERT INTO audit_alerts (
                            dedup_key, rule_code, severity, risk_score,
                            id_posto, posto_nome, data_referencia,
                            id_tx_pessoa, cpf_frentista, summary, evidence_json,
                            status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'aberta', ?, ?)
                        """,
                        (
                            dedup,
                            alert["rule_code"],
                            alert["severity"],
                            int(alert["risk_score"]),
                            alert.get("id_posto"),
                            alert.get("posto_nome"),
                            alert["data_referencia"],
                            alert.get("id_tx_pessoa"),
                            alert.get("cpf_frentista"),
                            alert["summary"],
                            evidence_str,
                            now,
                            now,
                        ),
                    )
                    existing_map[dedup] = int(cur.lastrowid)
                    created += 1
                else:
                    conn.execute(
                        """
                        UPDATE audit_alerts
                        SET severity = ?, risk_score = ?, summary = ?, evidence_json = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            alert["severity"],
                            int(alert["risk_score"]),
                            alert["summary"],
                            evidence_str,
                            now,
                            existing_map[dedup],
                        ),
                    )
                    updated += 1
        return (created, updated)

    def transition_audit_alert(
        self,
        alert_id: int,
        new_status: str,
        *,
        actor: str,
        note: Optional[str] = None,
        mark_customer_as_fleet: bool = False,
    ) -> dict[str, Any]:
        valid = {"aberta", "em_analise", "justificada_frota", "justificada_outro", "confirmada"}
        if new_status not in valid:
            raise ValueError(f"Status invalido: {new_status}. Use um de {sorted(valid)}.")

        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM audit_alerts WHERE id = ?", (alert_id,)).fetchone()
            if row is None:
                raise KeyError(f"Ocorrencia de auditoria {alert_id} nao encontrada.")

            prev_status = row["status"]
            conn.execute(
                """
                UPDATE audit_alerts
                SET status = ?, resolved_by = ?, resolution_note = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_status, actor, note, now, alert_id),
            )
            conn.execute(
                """
                INSERT INTO audit_history (alert_id, previous_status, new_status, actor, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (alert_id, prev_status, new_status, actor, note, now),
            )
            if (mark_customer_as_fleet or new_status == "justificada_frota") and row["id_tx_pessoa"]:
                conn.execute(
                    """
                    INSERT INTO customers (id_tx_pessoa, is_frota, updated_at)
                    VALUES (?, 1, ?)
                    ON CONFLICT(id_tx_pessoa) DO UPDATE SET is_frota = 1, updated_at = excluded.updated_at
                    """,
                    (str(row["id_tx_pessoa"]), now),
                )
            updated = conn.execute("SELECT * FROM audit_alerts WHERE id = ?", (alert_id,)).fetchone()
            return dict(updated)

    def bulk_transition_audit_alerts(
        self,
        alert_ids: list[int],
        new_status: str,
        *,
        actor: str,
        note: Optional[str] = None,
        mark_customer_as_fleet: bool = False,
    ) -> int:
        valid = {"aberta", "em_analise", "justificada_frota", "justificada_outro", "confirmada"}
        if new_status not in valid:
            raise ValueError(f"Status invalido: {new_status}. Use um de {sorted(valid)}.")
        if not alert_ids:
            return 0

        now = utc_now_iso()
        updated_count = 0
        with self.connect() as conn:
            for aid in alert_ids:
                row = conn.execute("SELECT id, status, id_tx_pessoa FROM audit_alerts WHERE id = ?", (int(aid),)).fetchone()
                if row is None:
                    continue
                prev_status = row["status"]
                conn.execute(
                    """
                    UPDATE audit_alerts
                    SET status = ?, resolved_by = ?, resolution_note = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (new_status, actor, note, now, int(aid)),
                )
                conn.execute(
                    """
                    INSERT INTO audit_history (alert_id, previous_status, new_status, actor, note, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (int(aid), prev_status, new_status, actor, note, now),
                )
                if (mark_customer_as_fleet or new_status == "justificada_frota") and row["id_tx_pessoa"]:
                    conn.execute(
                        """
                        INSERT INTO customers (id_tx_pessoa, is_frota, updated_at)
                        VALUES (?, 1, ?)
                        ON CONFLICT(id_tx_pessoa) DO UPDATE SET is_frota = 1, updated_at = excluded.updated_at
                        """,
                        (str(row["id_tx_pessoa"]), now),
                    )
                updated_count += 1
        return updated_count

    # -- Comercial: fila de campanhas e rastreamento de conversao --------------

    def upsert_campaign(self, campaign: dict[str, Any]) -> tuple[int, bool]:
        now = utc_now_iso()
        meta_str = json.dumps(campaign.get("metadata") or {}, ensure_ascii=False)
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM commercial_campaigns WHERE dedup_key = ?",
                (campaign["dedup_key"],),
            ).fetchone()
            if existing is not None:
                return int(existing["id"]), False

            cur = conn.execute(
                """
                INSERT INTO commercial_campaigns (
                    dedup_key, campaign_type, id_tx_pessoa, id_posto_principal,
                    posto_principal_nome, segment, priority_score,
                    receita_mensal_estimada, dias_sem_abastecer, ciclo_habitual_dias,
                    message_text, channel, status, created_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    campaign["dedup_key"],
                    campaign["campaign_type"],
                    str(campaign["id_tx_pessoa"]),
                    campaign.get("id_posto_principal"),
                    campaign.get("posto_principal_nome"),
                    campaign["segment"],
                    float(campaign["priority_score"]),
                    float(campaign.get("receita_mensal_estimada") or 0.0),
                    int(campaign.get("dias_sem_abastecer") or 0),
                    campaign.get("ciclo_habitual_dias"),
                    campaign["message_text"],
                    campaign.get("channel") or "whatsapp",
                    campaign.get("status") or "pendente_aprovacao",
                    now,
                    meta_str,
                ),
            )
            return int(cur.lastrowid), True

    def upsert_campaigns_batch(self, campaigns: list[dict[str, Any]]) -> int:
        """Persiste um lote de campanhas em uma unica transacao SQLite (idempotente)."""
        if not campaigns:
            return 0
        now = utc_now_iso()
        created = 0
        with self.connect() as conn:
            existing_keys = {
                r["dedup_key"]
                for r in conn.execute("SELECT dedup_key FROM commercial_campaigns").fetchall()
            }
            for campaign in campaigns:
                dedup = campaign["dedup_key"]
                if dedup in existing_keys:
                    continue
                meta_str = json.dumps(campaign.get("metadata") or {}, ensure_ascii=False)
                conn.execute(
                    """
                    INSERT INTO commercial_campaigns (
                        dedup_key, campaign_type, id_tx_pessoa, id_posto_principal,
                        posto_principal_nome, segment, priority_score,
                        receita_mensal_estimada, dias_sem_abastecer, ciclo_habitual_dias,
                        message_text, channel, status, created_at, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dedup,
                        campaign["campaign_type"],
                        str(campaign["id_tx_pessoa"]),
                        campaign.get("id_posto_principal"),
                        campaign.get("posto_principal_nome"),
                        campaign["segment"],
                        float(campaign["priority_score"]),
                        float(campaign.get("receita_mensal_estimada") or 0.0),
                        int(campaign.get("dias_sem_abastecer") or 0),
                        campaign.get("ciclo_habitual_dias"),
                        campaign["message_text"],
                        campaign.get("channel") or "whatsapp",
                        campaign.get("status") or "pendente_aprovacao",
                        now,
                        meta_str,
                    ),
                )
                existing_keys.add(dedup)
                created += 1
        return created

    def update_campaign_status(
        self,
        campaign_id: int,
        new_status: str,
        *,
        sent_at: Optional[str] = None,
    ) -> dict[str, Any]:
        valid = {
            "pendente_aprovacao",
            "aprovada",
            "enviada",
            "convertida",
            "cancelada",
            "bloqueada_lgpd",
            "bloqueada_auditoria",
        }
        if new_status not in valid:
            raise ValueError(f"Status de campanha invalido: {new_status}")
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM commercial_campaigns WHERE id = ?", (campaign_id,)).fetchone()
            if row is None:
                raise KeyError(f"Campanha {campaign_id} nao encontrada.")
            effective_sent_at = sent_at or (now if new_status == "enviada" else row["sent_at"])
            conn.execute(
                "UPDATE commercial_campaigns SET status = ?, sent_at = ? WHERE id = ?",
                (new_status, effective_sent_at, campaign_id),
            )
            updated = conn.execute("SELECT * FROM commercial_campaigns WHERE id = ?", (campaign_id,)).fetchone()
            return dict(updated)

    def update_campaign_message(self, campaign_id: int, message_text: str) -> dict[str, Any]:
        clean_msg = (message_text or "").strip()
        if not clean_msg:
            raise ValueError("Texto da mensagem nao pode ficar vazio.")
        with self.connect() as conn:
            row = conn.execute("SELECT id FROM commercial_campaigns WHERE id = ?", (campaign_id,)).fetchone()
            if row is None:
                raise KeyError(f"Campanha {campaign_id} nao encontrada.")
            conn.execute(
                "UPDATE commercial_campaigns SET message_text = ? WHERE id = ?",
                (clean_msg, campaign_id),
            )
            updated = conn.execute("SELECT * FROM commercial_campaigns WHERE id = ?", (campaign_id,)).fetchone()
            return dict(updated)

    def bulk_update_campaign_status(self, campaign_ids: list[int], new_status: str) -> int:
        valid = {
            "pendente_aprovacao",
            "aprovada",
            "enviada",
            "convertida",
            "cancelada",
            "bloqueada_lgpd",
            "bloqueada_auditoria",
        }
        if new_status not in valid:
            raise ValueError(f"Status de campanha invalido: {new_status}")
        if not campaign_ids:
            return 0
        now = utc_now_iso()
        updated_total = 0
        with self.connect() as conn:
            for i in range(0, len(campaign_ids), 500):
                chunk = [int(x) for x in campaign_ids[i : i + 500]]
                placeholders = ",".join("?" for _ in chunk)
                if new_status == "enviada":
                    cur = conn.execute(
                        f"UPDATE commercial_campaigns SET status = ?, sent_at = COALESCE(sent_at, ?) WHERE id IN ({placeholders})",
                        [new_status, now, *chunk],
                    )
                else:
                    cur = conn.execute(
                        f"UPDATE commercial_campaigns SET status = ? WHERE id IN ({placeholders})",
                        [new_status, *chunk],
                    )
                updated_total += cur.rowcount
        return updated_total

    def record_pipeline_run(self, run_type: str, status: str, summary: dict[str, Any], started_at: str) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO pipeline_runs (run_type, started_at, finished_at, status, summary_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_type, started_at, utc_now_iso(), status, json.dumps(summary, ensure_ascii=False)),
            )
            return int(cur.lastrowid)

    def list_pipeline_runs(self, limit: int = 12) -> list[dict[str, Any]]:
        """Retorna as ultimas execucoes de rotinas (diaria, sync manual, etc.) com resumo compacto."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, run_type, started_at, finished_at, status, summary_json
                FROM pipeline_runs
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 100)),),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                raw_sum = json.loads(d.pop("summary_json", "{}") or "{}")
            except (TypeError, ValueError):
                raw_sum = {}

            # Calcula duracao em segundos quando disponivel
            duracao_s: Optional[float] = None
            try:
                if d.get("started_at") and d.get("finished_at"):
                    t0 = datetime.fromisoformat(str(d["started_at"]).replace("Z", "+00:00"))
                    t1 = datetime.fromisoformat(str(d["finished_at"]).replace("Z", "+00:00"))
                    duracao_s = round(max(0.0, (t1 - t0).total_seconds()), 1)
            except ValueError:
                duracao_s = None

            sync_sec = raw_sum.get("sync") if isinstance(raw_sum.get("sync"), dict) else {}
            wp_sec = raw_sum.get("webposto_attendants_sync") if isinstance(raw_sum.get("webposto_attendants_sync"), dict) else {}
            audit_sec = raw_sum.get("audit_run") if isinstance(raw_sum.get("audit_run"), dict) else {}
            cases_sec = raw_sum.get("audit_cases_consolidated") if isinstance(raw_sum.get("audit_cases_consolidated"), dict) else {}

            d["duracao_s"] = duracao_s
            d["resumo"] = {
                "trigger": raw_sum.get("trigger") or ("automatica" if str(d["run_type"]).startswith("daily") else "manual"),
                "actor": raw_sum.get("actor"),
                "sync_days": raw_sum.get("sync_days"),
                "ops_sincronizadas": sync_sec.get("operacoes_salvas") or sync_sec.get("total_operacoes") or sync_sec.get("operacoes_importadas"),
                "postos_ok": sync_sec.get("postos_ok"),
                "postos_erro": sync_sec.get("postos_com_erro") or sync_sec.get("postos_erro"),
                "webposto_status": wp_sec.get("status") or ("ok" if wp_sec.get("enriquecidas") is not None else None),
                "webposto_enriquecidas": wp_sec.get("enriquecidas") or wp_sec.get("operacoes_enriquecidas"),
                "alertas_gerados": audit_sec.get("alertas_criados") or audit_sec.get("novos_alertas"),
                "casos_consolidados": cases_sec.get("casos_consolidados"),
                "erro": raw_sum.get("erro"),
            }
            out.append(d)
        return out

    def get_system_health_summary(self) -> dict[str, Any]:
        """Resumo operacional do banco, backups SQLite e ultimas execucoes de rotina."""
        with self.connect() as conn:
            op_row = conn.execute(
                """
                SELECT COUNT(*) AS total_ops,
                       MAX(data_dia) AS max_dia,
                       MAX(data_hora) AS max_hora,
                       MIN(data_dia) AS min_dia
                FROM operations
                """
            ).fetchone()
            max_dia = op_row["max_dia"]
            postos_ultimo_dia = 0
            if max_dia:
                postos_ultimo_dia = int(
                    conn.execute(
                        "SELECT COUNT(DISTINCT id_posto) AS n FROM operations WHERE data_dia = ?",
                        (max_dia,),
                    ).fetchone()["n"]
                )
            postos_total = int(conn.execute("SELECT COUNT(DISTINCT id_posto) AS n FROM operations").fetchone()["n"])
            clientes_total = int(conn.execute("SELECT COUNT(*) AS n FROM customers").fetchone()["n"])
            alertas_abertos = int(
                conn.execute("SELECT COUNT(*) AS n FROM audit_alerts WHERE status IN ('aberta', 'em_analise')").fetchone()["n"]
            )
            casos_abertos = int(
                conn.execute("SELECT COUNT(*) AS n FROM audit_ai_cases WHERE alert_count > 0").fetchone()["n"]
            )

        db_size_mb = round(self.db_path.stat().st_size / (1024 * 1024), 2) if self.db_path.exists() else 0.0

        # Verifica pasta de backups online SQLite
        backup_dir = self.db_path.parent / "backups"
        backups = sorted(backup_dir.glob("intelligence_*.db"), key=lambda p: p.stat().st_mtime, reverse=True) if backup_dir.exists() else []
        ultimo_backup = None
        if backups:
            latest = backups[0]
            st = latest.stat()
            ultimo_backup = {
                "arquivo": latest.name,
                "atualizado_em": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tamanho_mb": round(st.st_size / (1024 * 1024), 2),
                "total_backups_retidos": len(backups),
            }

        runs = self.list_pipeline_runs(limit=12)
        return {
            "banco": {
                "total_operacoes": int(op_row["total_ops"] or 0),
                "total_clientes": clientes_total,
                "postos_mapeados_no_banco": postos_total,
                "postos_ativos_ultimo_dia": postos_ultimo_dia,
                "primeira_data": op_row["min_dia"],
                "ultima_data": max_dia,
                "ultima_operacao_em": op_row["max_hora"],
                "alertas_abertos": alertas_abertos,
                "casos_ia_abertos": casos_abertos,
                "tamanho_mb": db_size_mb,
            },
            "ultimo_backup": ultimo_backup,
            "ultima_execucao": runs[0] if runs else None,
            "ultimas_execucoes": runs,
        }

    # -- Auditoria IA: casos consolidados e pareceres --------------------------

    def upsert_ai_cases_batch(self, cases: list[dict[str, Any]]) -> dict[str, int]:
        """
        Persiste casos consolidados de auditoria preservando pareceres da IA
        enquanto o `fingerprint` do caso nao mudar. Se novos alertas entrarem no caso,
        reabre o caso para nova analise da IA.
        """
        now = utc_now_iso()
        created = 0
        updated = 0
        reopened = 0
        with self.connect() as conn:
            existing_rows = {
                r["case_key"]: dict(r)
                for r in conn.execute(
                    "SELECT case_key, fingerprint, triage_status FROM audit_ai_cases"
                ).fetchall()
            }
            for c in cases:
                ck = str(c["case_key"])
                alert_ids_str = json.dumps(c.get("alert_ids") or [], ensure_ascii=False)
                rules_str = json.dumps(c.get("rules") or [], ensure_ascii=False)
                fp = str(c["fingerprint"])
                prev = existing_rows.get(ck)

                if prev is None:
                    conn.execute(
                        """
                        INSERT INTO audit_ai_cases (
                            case_key, entity_type, entity_id, entity_label,
                            id_posto, posto_nome, alert_ids_json, alert_count,
                            rules_json, max_risk_score, total_desconto_rs, total_valor_rs,
                            operacoes_unicas, first_date, last_date, fingerprint,
                            triage_status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pendente_ia', ?, ?)
                        """,
                        (
                            ck,
                            c["entity_type"],
                            str(c["entity_id"]),
                            c.get("entity_label") or "",
                            c.get("id_posto"),
                            c.get("posto_nome"),
                            alert_ids_str,
                            int(c.get("alert_count") or 0),
                            rules_str,
                            int(c.get("max_risk_score") or 0),
                            float(c.get("total_desconto_rs") or 0.0),
                            float(c.get("total_valor_rs") or 0.0),
                            int(c.get("operacoes_unicas") or 0),
                            c.get("first_date"),
                            c.get("last_date"),
                            fp,
                            now,
                            now,
                        ),
                    )
                    created += 1
                else:
                    changed = prev["fingerprint"] != fp
                    new_triage = prev["triage_status"]
                    if changed and prev["triage_status"] in ("analisado", "aprovado", "rejeitado"):
                        new_triage = "pendente_ia"
                        reopened += 1
                    conn.execute(
                        """
                        UPDATE audit_ai_cases
                        SET entity_label = ?,
                            id_posto = ?,
                            posto_nome = ?,
                            alert_ids_json = ?,
                            alert_count = ?,
                            rules_json = ?,
                            max_risk_score = ?,
                            total_desconto_rs = ?,
                            total_valor_rs = ?,
                            operacoes_unicas = ?,
                            first_date = ?,
                            last_date = ?,
                            fingerprint = ?,
                            triage_status = ?,
                            updated_at = ?
                        WHERE case_key = ?
                        """,
                        (
                            c.get("entity_label") or "",
                            c.get("id_posto"),
                            c.get("posto_nome"),
                            alert_ids_str,
                            int(c.get("alert_count") or 0),
                            rules_str,
                            int(c.get("max_risk_score") or 0),
                            float(c.get("total_desconto_rs") or 0.0),
                            float(c.get("total_valor_rs") or 0.0),
                            int(c.get("operacoes_unicas") or 0),
                            c.get("first_date"),
                            c.get("last_date"),
                            fp,
                            new_triage,
                            now,
                            ck,
                        ),
                    )
                    updated += 1

            # Casos cujos alertas abertos foram todos resolvidos fora da aba IA
            active_keys = {str(c["case_key"]) for c in cases}
            stale_keys = [
                ck
                for ck, prev in existing_rows.items()
                if ck not in active_keys and prev["triage_status"] in ("pendente_ia", "analisado")
            ]
            closed_empty = 0
            for ck in stale_keys:
                conn.execute(
                    """
                    UPDATE audit_ai_cases
                    SET alert_ids_json = '[]',
                        alert_count = 0,
                        triage_status = 'aprovado',
                        review_decision = COALESCE(review_decision, 'resolvido_manual'),
                        updated_at = ?
                    WHERE case_key = ?
                    """,
                    (now, ck),
                )
                closed_empty += 1

        return {
            "criados": created,
            "atualizados": updated,
            "reabertos_por_novos_alertas": reopened,
            "fechados_sem_pendencia": closed_empty,
        }

    def save_ai_case_analysis(
        self,
        case_key: str,
        *,
        provider: str,
        model: str,
        verdict: str,
        hypothesis: str,
        confidence: int,
        priority: str,
        summary: str,
        rationale: str,
        recommended_action: str,
        suggested_note: str,
        mark_as_fleet: bool,
        evidence_highlights: list[str],
    ) -> dict[str, Any]:
        now = utc_now_iso()
        highlights_str = json.dumps(evidence_highlights or [], ensure_ascii=False)
        with self.connect() as conn:
            row = conn.execute("SELECT case_key FROM audit_ai_cases WHERE case_key = ?", (case_key,)).fetchone()
            if row is None:
                raise KeyError(f"Caso de auditoria IA '{case_key}' nao encontrado.")
            conn.execute(
                """
                UPDATE audit_ai_cases
                SET triage_status = 'analisado',
                    ai_provider = ?,
                    ai_model = ?,
                    ai_verdict = ?,
                    ai_hypothesis = ?,
                    ai_confidence = ?,
                    ai_priority = ?,
                    ai_summary = ?,
                    ai_rationale = ?,
                    ai_recommended_action = ?,
                    ai_suggested_note = ?,
                    ai_mark_as_fleet = ?,
                    ai_evidence_highlights_json = ?,
                    analyzed_at = ?,
                    updated_at = ?
                WHERE case_key = ?
                """,
                (
                    provider,
                    model,
                    verdict,
                    hypothesis,
                    int(max(0, min(100, confidence))),
                    priority,
                    summary,
                    rationale,
                    recommended_action,
                    suggested_note,
                    int(bool(mark_as_fleet)),
                    highlights_str,
                    now,
                    now,
                    case_key,
                ),
            )
            updated = conn.execute("SELECT * FROM audit_ai_cases WHERE case_key = ?", (case_key,)).fetchone()
            return dict(updated)

    def mark_ai_case_reviewed(
        self,
        case_key: str,
        *,
        triage_status: str,
        actor: str,
        decision: str,
        remaining_alert_ids: Optional[list[int]] = None,
    ) -> dict[str, Any]:
        valid = {"aprovado", "rejeitado", "analisado", "pendente_ia"}
        if triage_status not in valid:
            raise ValueError(f"Status de triagem invalido: {triage_status}")
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM audit_ai_cases WHERE case_key = ?", (case_key,)).fetchone()
            if row is None:
                raise KeyError(f"Caso de auditoria IA '{case_key}' nao encontrado.")
            if remaining_alert_ids is not None:
                conn.execute(
                    """
                    UPDATE audit_ai_cases
                    SET triage_status = ?,
                        reviewed_by = ?,
                        reviewed_at = ?,
                        review_decision = ?,
                        alert_ids_json = ?,
                        alert_count = ?,
                        updated_at = ?
                    WHERE case_key = ?
                    """,
                    (
                        triage_status,
                        actor,
                        now,
                        decision,
                        json.dumps(remaining_alert_ids, ensure_ascii=False),
                        len(remaining_alert_ids),
                        now,
                        case_key,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE audit_ai_cases
                    SET triage_status = ?,
                        reviewed_by = ?,
                        reviewed_at = ?,
                        review_decision = ?,
                        updated_at = ?
                    WHERE case_key = ?
                    """,
                    (triage_status, actor, now, decision, now, case_key),
                )
            updated = conn.execute("SELECT * FROM audit_ai_cases WHERE case_key = ?", (case_key,)).fetchone()
            return dict(updated)

    # -- Auditoria IA: Dossie Rede do Frentista --------------------------------

    def save_attendant_network_ai(
        self,
        attendant_key: str,
        *,
        nome_frentista: str,
        cpf_mascarado: str,
        id_posto: Optional[int],
        posto_nome: Optional[str],
        contas_concentradas_qtd: int,
        desconto_rede_rs: float,
        indice_risco_rede: int,
        provider: str,
        model: str,
        verdict: str,
        confidence: int,
        summary: str,
        pattern: str,
        top_accounts: list[str],
        cftv_script: list[str],
        whatsapp_text: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_attendant_network_ai (
                    attendant_key, nome_frentista, cpf_mascarado, id_posto, posto_nome,
                    contas_concentradas_qtd, desconto_rede_rs, indice_risco_rede,
                    ai_provider, ai_model, ai_verdict, ai_confidence,
                    ai_summary, ai_pattern, ai_top_accounts_json, ai_cftv_script_json,
                    ai_whatsapp_text, analyzed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(attendant_key) DO UPDATE SET
                    nome_frentista = excluded.nome_frentista,
                    cpf_mascarado = excluded.cpf_mascarado,
                    id_posto = excluded.id_posto,
                    posto_nome = excluded.posto_nome,
                    contas_concentradas_qtd = excluded.contas_concentradas_qtd,
                    desconto_rede_rs = excluded.desconto_rede_rs,
                    indice_risco_rede = excluded.indice_risco_rede,
                    ai_provider = excluded.ai_provider,
                    ai_model = excluded.ai_model,
                    ai_verdict = excluded.ai_verdict,
                    ai_confidence = excluded.ai_confidence,
                    ai_summary = excluded.ai_summary,
                    ai_pattern = excluded.ai_pattern,
                    ai_top_accounts_json = excluded.ai_top_accounts_json,
                    ai_cftv_script_json = excluded.ai_cftv_script_json,
                    ai_whatsapp_text = excluded.ai_whatsapp_text,
                    analyzed_at = excluded.analyzed_at,
                    updated_at = excluded.updated_at
                """,
                (
                    attendant_key,
                    nome_frentista,
                    cpf_mascarado,
                    id_posto,
                    posto_nome,
                    int(contas_concentradas_qtd),
                    round(float(desconto_rede_rs), 2),
                    int(indice_risco_rede),
                    provider,
                    model,
                    verdict,
                    int(max(0, min(100, confidence))),
                    summary,
                    pattern,
                    json.dumps(top_accounts or [], ensure_ascii=False),
                    json.dumps(cftv_script or [], ensure_ascii=False),
                    whatsapp_text,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM audit_attendant_network_ai WHERE attendant_key = ?", (attendant_key,)
            ).fetchone()
            return dict(row)

    def get_attendant_network_ai_map(self) -> dict[str, dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM audit_attendant_network_ai").fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            d = dict(r)
            try:
                d["ai_top_accounts"] = json.loads(d.pop("ai_top_accounts_json", "[]") or "[]")
            except ValueError:
                d["ai_top_accounts"] = []
            try:
                d["ai_cftv_script"] = json.loads(d.pop("ai_cftv_script_json", "[]") or "[]")
            except ValueError:
                d["ai_cftv_script"] = []
            out[str(d["attendant_key"])] = d
        return out
