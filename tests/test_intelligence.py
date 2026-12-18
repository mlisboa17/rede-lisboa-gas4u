"""
Testes automatizados para o Sistema de Inteligencia Comercial e Auditoria:
- Regras de auditoria (repeticao, intervalo curto, viagem impossivel, concentracao
  e exclusividade de frentista, volume, desconto, madrugada, estornos, fraude nativa)
- Workflow de auditoria + supressao de frota + idempotencia
- Motor comercial (ciclo individual, segmentacao, VIP em risco, queda de frequencia,
  migracao de posto, fila WhatsApp com LGPD opt-out + cooldown, conversao/ROI)
- Isolamento estrito de permissoes entre Audit Router e Commercial Router
"""

from __future__ import annotations

from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from intelligence.audit_engine import AuditEngine
from intelligence.audit_router import create_audit_app, get_audit_store
from intelligence.commercial_engine import CommercialEngine
from intelligence.commercial_router import create_commercial_app, get_commercial_store
from intelligence.config import AuditThresholds, CommercialThresholds
from intelligence.storage import IntelligenceStore


def _make_op(
    op_id: int,
    *,
    posto: int = 424,
    posto_nome: str = "Posto Casa Caiada",
    pessoa: str = "1001",
    cliente_nome: str = "Maria Silva",
    cpf_frentista: str | None = None,
    nome_frentista: str | None = None,
    data_hora: str = "2026-12-15 10:00:00",
    id_produto: int = 1,
    produto: str = "Gasolina Comum",
    litros: float = 20.0,
    total: float = 130.0,
    desconto: float = 4.0,
    perc_desconto: float = 3.0,
    fraude_nativa: int = 0,
    operacao_tipo: str = "CONSUMO",
    operacao_contrapartida_id: int = 0,
    manual: int = 0,
) -> dict[str, Any]:
    return {
        "id_operacao": op_id,
        "id_posto": posto,
        "posto_nome": posto_nome,
        "id_tx_pessoa": pessoa,
        "cliente_nome": cliente_nome,
        "cliente_cpf": None,
        "cpf_frentista": cpf_frentista,
        "nome_frentista": nome_frentista,
        "cpf_caixa": None,
        "data_hora": data_hora,
        "data_dia": data_hora[:10],
        "hora": int(data_hora[11:13]),
        "id_produto": id_produto,
        "produto": produto,
        "litros": litros,
        "unitario": round(total / litros, 2) if litros else 0.0,
        "unitario_sem_desconto": round((total + desconto) / litros, 2) if litros else 0.0,
        "total": total,
        "total_sem_desconto": round(total + desconto, 2),
        "desconto": desconto,
        "perc_desconto": perc_desconto,
        "valor_pago": total,
        "placa": None,
        "canal": "caixa",
        "fraude_nativa": fraude_nativa,
        "operacao_tipo": operacao_tipo,
        "operacao_contrapartida_id": operacao_contrapartida_id,
        "manual": manual,
        "origem": "test",
    }


def test_auditoria_repeticao_intervalo_curto_viagem_impossivel_e_idempotencia(tmp_path: Path) -> None:
    store = IntelligenceStore(tmp_path / "audit.db")
    ops = [
        # Cliente 1001: 5 abastecimentos no mesmo dia + 2 com 5 min de diferenca
        _make_op(1, pessoa="1001", cpf_frentista="11122233344", nome_frentista="Joao", data_hora="2026-12-15 08:00:00"),
        _make_op(2, pessoa="1001", cpf_frentista="11122233344", nome_frentista="Joao", data_hora="2026-12-15 08:05:00"),
        _make_op(3, pessoa="1001", cpf_frentista="11122233344", nome_frentista="Joao", data_hora="2026-12-15 11:00:00"),
        _make_op(4, pessoa="1001", cpf_frentista="11122233344", nome_frentista="Joao", data_hora="2026-12-15 14:00:00"),
        _make_op(5, pessoa="1001", cpf_frentista="11122233344", nome_frentista="Joao", data_hora="2026-12-15 17:00:00"),
        # Cliente 2002: viagem impossivel entre posto 424 e 426 em 8 minutos
        _make_op(6, posto=424, posto_nome="Casa Caiada", pessoa="2002", data_hora="2026-12-15 09:00:00"),
        _make_op(7, posto=426, posto_nome="Doze Filial", pessoa="2002", data_hora="2026-12-15 09:08:00"),
        # Cliente 3003: desconto fora do padrao + volume acima do tanque + fraude nativa
        _make_op(8, pessoa="3003", litros=120.0, perc_desconto=15.0, fraude_nativa=1, data_hora="2026-12-15 02:10:00"),
        _make_op(9, pessoa="3003", litros=20.0, data_hora="2026-12-15 03:30:00"),
    ]
    store.upsert_operations(ops)

    engine = AuditEngine(store)
    res1 = engine.run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 16))
    assert res1["alertas_gerados_novos"] >= 7
    assert "CPF_REPETIDO_DIA" in res1["por_regra"]
    assert "CPF_REPETIDO_FRENTISTA_DIA" in res1["por_regra"]
    assert "INTERVALO_CURTO" in res1["por_regra"]
    assert "VIAGEM_IMPOSSIVEL" in res1["por_regra"]
    assert "VOLUME_ATIPICO" in res1["por_regra"]
    assert "DESCONTO_FORA_PADRAO" in res1["por_regra"]
    assert "HORARIO_ATIPICO" in res1["por_regra"]
    assert "FRAUDE_NATIVA_GAS4YOU" in res1["por_regra"]

    # Re-execucao deve ser 100% idempotente (zero alertas duplicados)
    res2 = engine.run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 16))
    assert res2["alertas_gerados_novos"] == 0
    assert res2["alertas_atualizados"] == res1["alertas_gerados_novos"]


def test_auditoria_concentracao_exclusividade_frentista_e_workflow_frota(tmp_path: Path) -> None:
    store = IntelligenceStore(tmp_path / "frentista.db")
    ops = []
    op_id = 1
    base = datetime(2026, 12, 1, 8, 0, 0)

    # Frentista Joao: 36 ops, 15 delas concentradas em 3 clientes (41.7% > 35% -> alta)
    # Cliente 9001 aparece 8 vezes exclusivamente com Joao
    for i in range(8):
        dt = (base + timedelta(days=i, hours=1)).strftime("%Y-%m-%d %H:%M:%S")
        ops.append(_make_op(op_id, pessoa="9001", cpf_frentista="11111111111", nome_frentista="Joao", data_hora=dt))
        op_id += 1
    for i in range(4):
        dt = (base + timedelta(days=i, hours=2)).strftime("%Y-%m-%d %H:%M:%S")
        ops.append(_make_op(op_id, pessoa="9002", cpf_frentista="11111111111", nome_frentista="Joao", data_hora=dt))
        op_id += 1
    for i in range(3):
        dt = (base + timedelta(days=i, hours=3)).strftime("%Y-%m-%d %H:%M:%S")
        ops.append(_make_op(op_id, pessoa="9003", cpf_frentista="11111111111", nome_frentista="Joao", data_hora=dt))
        op_id += 1
    for i in range(21):
        dt = (base + timedelta(days=i % 15, hours=4)).strftime("%Y-%m-%d %H:%M:%S")
        ops.append(_make_op(op_id, pessoa=f"5{i:03d}", cpf_frentista="11111111111", nome_frentista="Joao", data_hora=dt))
        op_id += 1

    # Segundo frentista no mesmo posto (Pedro) para habilitar regra de exclusividade
    for i in range(10):
        dt = (base + timedelta(days=i, hours=6)).strftime("%Y-%m-%d %H:%M:%S")
        ops.append(_make_op(op_id, pessoa=f"6{i:03d}", cpf_frentista="22222222222", nome_frentista="Pedro", data_hora=dt))
        op_id += 1

    store.upsert_operations(ops)

    engine = AuditEngine(store, thresholds=AuditThresholds(attendant_min_ops=30))
    res = engine.run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))
    assert "CONCENTRACAO_FRENTISTA" in res["por_regra"]
    assert "EXCLUSIVIDADE_CPF_FRENTISTA" in res["por_regra"]

    ranking = engine.get_attendant_ranking()
    assert len(ranking) == 2
    assert ranking[0]["nome_frentista"] == "Joao"
    assert ranking[0]["frentista_mascarado"] == "***.111.111-**"
    assert ranking[0]["alertas_pendentes"] >= 2

    # Workflow: auditor marca exclusividade do 9001 como frota -> marca is_frota=1
    excl_alert = engine.list_alerts(rule_code="EXCLUSIVIDADE_CPF_FRENTISTA")[0]
    store.transition_audit_alert(
        excl_alert["id"],
        "justificada_frota",
        actor="auditor_marcio",
        note="Frota cadastrada da empresa parceira",
    )
    with store.connect() as conn:
        cust = conn.execute("SELECT is_frota FROM customers WHERE id_tx_pessoa = '9001'").fetchone()
        hist = conn.execute("SELECT * FROM audit_history WHERE alert_id = ?", (excl_alert["id"],)).fetchall()
    assert cust["is_frota"] == 1
    assert len(hist) == 1
    assert hist[0]["new_status"] == "justificada_frota"


def test_comercial_ciclo_individual_vip_queda_migracao_lgpd_e_conversao(tmp_path: Path) -> None:
    store = IntelligenceStore(tmp_path / "commercial.db")
    ref_date = date(2026, 12, 18)

    customers = [
        {"id_tx_pessoa": "C_CICLO", "nome": "Maria Souza", "telefone": "+5581999990001"},
        {"id_tx_pessoa": "C_VIP", "nome": "Carlos VIP", "telefone": "+5581999990002"},
        {"id_tx_pessoa": "C_QUEDA", "nome": "Ana Queda", "telefone": "+5581999990003"},
        {"id_tx_pessoa": "C_OPTOUT", "nome": "Pedro OptOut", "telefone": "+5581999990004"},
        {"id_tx_pessoa": "C_MIGRA", "nome": "Lucas Migra", "telefone": "+5581999990005"},
    ]
    store.upsert_customers(customers)
    store.set_marketing_opt_out("C_OPTOUT", True, reason="Respondeu SAIR", actor="whatsapp_bot")

    ops = []
    op_id = 100

    # C_CICLO: abastece a cada 7 dias (nao-VIP, ~R$ 400/mes), mas esta ha 15 dias sem aparecer -> CICLO_ULTRAPASSADO antes de 30d!
    for days_ago in (43, 36, 29, 22, 15):
        dt = (ref_date - timedelta(days=days_ago)).isoformat() + " 10:00:00"
        ops.append(_make_op(op_id, pessoa="C_CICLO", cliente_nome="Maria Souza", total=80.0, data_hora=dt))
        op_id += 1

    # C_VIP: gastava ~R$ 1.200/mes e esta ha 35 dias sem abastecer -> VIP_EM_RISCO
    for days_ago in (80, 72, 64, 56, 48, 40, 35):
        dt = (ref_date - timedelta(days=days_ago)).isoformat() + " 11:00:00"
        ops.append(_make_op(op_id, pessoa="C_VIP", cliente_nome="Carlos VIP", total=300.0, data_hora=dt))
        op_id += 1

    # C_QUEDA: 8 visitas nos 60d anteriores (4/mes) e apenas 1 visita nos ultimos 30d -> QUEDA_FREQUENCIA
    for days_ago in (85, 78, 70, 62, 55, 48, 41, 34, 10):
        dt = (ref_date - timedelta(days=days_ago)).isoformat() + " 14:00:00"
        ops.append(_make_op(op_id, pessoa="C_QUEDA", cliente_nome="Ana Queda", total=80.0, data_hora=dt))
        op_id += 1

    # C_OPTOUT: inativo ha 35 dias, mas com opt-out LGPD -> NAO pode gerar campanha
    ops.append(_make_op(op_id, pessoa="C_OPTOUT", cliente_nome="Pedro OptOut", total=150.0, data_hora="2026-11-13 10:00:00"))
    op_id += 1

    # C_MIGRA: abastecia no 424 antes e migrou para o 426 nos ultimos 30d
    for days_ago in (70, 55, 40):
        dt = (ref_date - timedelta(days=days_ago)).isoformat() + " 09:00:00"
        ops.append(_make_op(op_id, posto=424, posto_nome="Casa Caiada", pessoa="C_MIGRA", cliente_nome="Lucas Migra", data_hora=dt))
        op_id += 1
    for days_ago in (12, 5):
        dt = (ref_date - timedelta(days=days_ago)).isoformat() + " 09:00:00"
        ops.append(_make_op(op_id, posto=426, posto_nome="Doze Filial", pessoa="C_MIGRA", cliente_nome="Lucas Migra", data_hora=dt))
        op_id += 1

    store.upsert_operations(ops)

    engine = CommercialEngine(store, thresholds=CommercialThresholds())
    res = engine.run(reference_date=ref_date)

    assert res["clientes_analisados"] == 5
    assert res["ignorados_opt_out_lgpd"] == 1
    assert res["por_tipo"].get("VIP_EM_RISCO") == 1
    assert res["por_tipo"].get("CICLO_ULTRAPASSADO") == 1
    assert res["por_tipo"].get("QUEDA_FREQUENCIA") == 1

    # Verifica migracao no painel e listagem
    dash = engine.get_dashboard(reference_date=ref_date)
    assert dash["clientes_migrando_posto"] == 1
    assert dash["clientes_opt_out_lgpd"] == 1
    assert dash["clientes_vip_em_risco"] == 1

    # Re-execucao imediata deve respeitar cooldown (zero novas campanhas)
    res_cooldown = engine.run(reference_date=ref_date)
    assert res_cooldown["campanhas_enfileiradas"] == 0
    assert res_cooldown["ignorados_cooldown"] == 3

    # Simula envio da campanha para C_VIP e retorno dele 3 dias depois -> conversao + ROI!
    camp_vip = engine.list_campaigns(campaign_type="VIP_EM_RISCO")[0]
    store.update_campaign_status(camp_vip["id"], "enviada", sent_at="2026-12-18T12:00:00Z")
    store.upsert_operations(
        [_make_op(999, pessoa="C_VIP", cliente_nome="Carlos VIP", total=280.0, data_hora="2026-12-21 15:00:00")]
    )
    conv = engine.track_conversions()
    assert conv["novas_conversoes"] == 1
    assert conv["receita_recuperada"] == 280.0


def test_routers_separados_com_chaves_de_acesso_independentes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = IntelligenceStore(tmp_path / "rbac.db")
    store.upsert_operations([_make_op(500, pessoa="P1", total=100.0, data_hora="2026-12-15 10:00:00")])

    monkeypatch.setenv("AUDIT_API_KEY", "segredo-auditoria")
    monkeypatch.setenv("COMMERCIAL_API_KEY", "segredo-comercial")

    audit_app = create_audit_app()
    audit_app.dependency_overrides[get_audit_store] = lambda: store
    audit_client = TestClient(audit_app)

    comm_app = create_commercial_app()
    comm_app.dependency_overrides[get_commercial_store] = lambda: store
    comm_client = TestClient(comm_app)

    # Sem chave ou com a chave do outro modulo -> 403
    assert audit_client.get("/audit/dashboard").status_code == 403
    assert audit_client.get("/audit/dashboard", headers={"X-Audit-Key": "segredo-comercial"}).status_code == 403
    assert audit_client.get("/audit/dashboard", headers={"X-Audit-Key": "segredo-auditoria"}).status_code == 200

    assert comm_client.get("/commercial/dashboard").status_code == 403
    assert comm_client.get("/commercial/dashboard", headers={"X-Commercial-Key": "segredo-auditoria"}).status_code == 403
    assert comm_client.get("/commercial/dashboard", headers={"X-Commercial-Key": "segredo-comercial"}).status_code == 200

    # Enriquecimento de frentista via endpoint de auditoria
    enrich_resp = audit_client.post(
        "/audit/attendants/enrich",
        headers={"X-Audit-Key": "segredo-auditoria"},
        json={"operacoes": [{"id_operacao": 500, "cpf_frentista": "123.456.789-01", "nome_frentista": "Carlos"}]},
    )
    assert enrich_resp.status_code == 200
    assert enrich_resp.json()["operacoes_atualizadas"] == 1

    # Opt-out LGPD via endpoint comercial
    opt_resp = comm_client.post(
        "/commercial/privacy/P1/opt-out",
        headers={"X-Commercial-Key": "segredo-comercial"},
        json={"opt_out": True, "reason": "Pedido no WhatsApp", "actor": "atendente"},
    )
    assert opt_resp.status_code == 200
    assert opt_resp.json()["marketing_opt_out"] is True


def test_ui_html_e_exportacao_csv_excel(tmp_path: Path) -> None:
    from intelligence.server import create_app

    store = IntelligenceStore(tmp_path / "ui.db")
    store.upsert_customers([{"id_tx_pessoa": "U1", "nome": "Joao Teste", "telefone": "+5581999991111"}])
    store.upsert_operations(
        [
            _make_op(701, posto=425, posto_nome="Posto Enseada do Norte", pessoa="U1", data_hora="2026-11-01 10:00:00", total=250.0),
            _make_op(702, posto=425, posto_nome="Posto Enseada do Norte", pessoa="U1", data_hora="2026-11-01 10:03:00", total=250.0),
        ]
    )
    AuditEngine(store).run(data_inicio=date(2026, 10, 1), data_fim=date(2026, 12, 18))
    CommercialEngine(store).run(reference_date=date(2026, 12, 18))

    app = create_app()
    app.dependency_overrides[get_audit_store] = lambda: store
    app.dependency_overrides[get_commercial_store] = lambda: store
    client = TestClient(app)

    # Paginas HTML
    assert client.get("/").status_code == 200
    audit_html = client.get("/audit/ui")
    assert audit_html.status_code == 200
    assert "Painel de Auditoria" in audit_html.text

    comm_html = client.get("/commercial/ui")
    assert comm_html.status_code == 200
    assert "Painel Comercial" in comm_html.text

    # Exportacoes CSV com BOM UTF-8 e separador ';'
    csv_audit = client.get("/audit/alerts/export.csv")
    assert csv_audit.status_code == 200
    assert csv_audit.content.startswith(b"\xef\xbb\xbf")
    assert "INTERVALO_CURTO" in csv_audit.content.decode("utf-8-sig")

    csv_camp = client.get("/commercial/campaigns/export.csv")
    assert csv_camp.status_code == 200
    assert "id_campanha;tipo;status" in csv_camp.content.decode("utf-8-sig")

    csv_cust = client.get("/commercial/customers/export.csv")
    assert csv_cust.status_code == 200
    assert "id_tx_pessoa;primeiro_nome" in csv_cust.content.decode("utf-8-sig")


def test_webposto_bridge_cruza_frentista_por_horario_e_valor(tmp_path: Path) -> None:
    from intelligence.webposto_bridge import enrich_from_webposto_records

    store = IntelligenceStore(tmp_path / "bridge.db")
    store.upsert_operations(
        [
            _make_op(
                801,
                posto=425,
                posto_nome="Posto Enseada do Norte",
                pessoa="181541",
                data_hora="2026-12-17 21:44:48",
                litros=86.65,
                total=571.89,
                desconto=13.0,
            )
        ]
    )

    res = enrich_from_webposto_records(
        store,
        [
            {
                "data_hora": "17/12/2026 21:45:10",
                "valor": "584,89",
                "litros": "86,65",
                "cpf_frentista": "333.444.555-66",
                "nome_frentista": "Joao Frentista",
            }
        ],
        default_posto=425,
    )
    assert res["matches_por_horario_valor"] == 1
    assert res["operacoes_atualizadas"] == 1

    with store.connect() as conn:
        op = conn.execute("SELECT cpf_frentista, nome_frentista FROM operations WHERE id_operacao = 801").fetchone()
    assert op["cpf_frentista"] == "33344455566"
    assert op["nome_frentista"] == "Joao Frentista"
