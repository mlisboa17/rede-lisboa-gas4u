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


def test_rajada_fechamento_turno_impacto_financeiro_deduplicado_e_blindagem_vip(tmp_path: Path) -> None:
    store = IntelligenceStore(tmp_path / "frentes12.db")
    ref_date = date(2026, 12, 18)
    store.upsert_customers(
        [
            {"id_tx_pessoa": "NOVA_425", "nome": "Conta Rajada", "telefone": "+5581999991001"},
            {"id_tx_pessoa": "ANTIGA_425", "nome": "Cliente Antigo", "telefone": "+5581999991002"},
            {"id_tx_pessoa": "VIP_FALSO", "nome": "Compra Unica", "telefone": "+5581999991003"},
            {"id_tx_pessoa": "VIP_REAL", "nome": "Cliente Fiel", "telefone": "+5581999991004"},
        ]
    )

    ops = [
        # 1) Conta nova (1o uso em 17/12) fazendo rajada de 3 combustiveis distintos em < 3 min na virada 21:44
        _make_op(
            901, posto=425, posto_nome="Posto Enseada do Norte", pessoa="NOVA_425",
            data_hora="2026-12-17 21:44:10", id_produto=1, produto="Gasolina Comum",
            litros=90.0, total=590.0, desconto=13.0,
        ),
        _make_op(
            902, posto=425, posto_nome="Posto Enseada do Norte", pessoa="NOVA_425",
            data_hora="2026-12-17 21:45:05", id_produto=10, produto="Etanol Adit",
            litros=110.0, total=530.0, desconto=11.0,
        ),
        _make_op(
            903, posto=425, posto_nome="Posto Enseada do Norte", pessoa="NOVA_425",
            data_hora="2026-12-17 21:46:15", id_produto=4, produto="Gasolina Premium Adit",
            litros=40.0, total=390.0, desconto=6.0,
        ),
        # 2) Conta antiga (>15d de historico) fazendo 2 ops rapidas -> NAO deve disparar RAJADA_FECHAMENTO_TURNO
        _make_op(910, posto=425, pessoa="ANTIGA_425", data_hora="2026-10-01 10:00:00", id_produto=1, total=100.0, desconto=2.0),
        _make_op(911, posto=425, pessoa="ANTIGA_425", data_hora="2026-12-17 17:30:00", id_produto=1, total=100.0, desconto=2.0),
        _make_op(912, posto=425, pessoa="ANTIGA_425", data_hora="2026-12-17 17:31:00", id_produto=10, total=100.0, desconto=2.0),
        # 3) VIP_FALSO: gastou R$ 900 em 3 visitas na MESMA semana (dias 1, 2, 3 de nov) -> NAO e VIP
        _make_op(920, posto=424, pessoa="VIP_FALSO", data_hora="2026-11-02 10:00:00", total=300.0, desconto=5.0),
        _make_op(921, posto=424, pessoa="VIP_FALSO", data_hora="2026-11-03 10:00:00", total=300.0, desconto=5.0),
        _make_op(922, posto=424, pessoa="VIP_FALSO", data_hora="2026-11-04 10:00:00", total=300.0, desconto=5.0),
        # 4) VIP_REAL: gastou R$ 900 em 3 dias distintos em 3 semanas diferentes -> VIP real em risco!
        _make_op(930, posto=424, pessoa="VIP_REAL", data_hora="2026-10-15 10:00:00", total=300.0, desconto=5.0),
        _make_op(931, posto=424, pessoa="VIP_REAL", data_hora="2026-10-28 10:00:00", total=300.0, desconto=5.0),
        _make_op(932, posto=424, pessoa="VIP_REAL", data_hora="2026-11-12 10:00:00", total=300.0, desconto=5.0),
    ]
    store.upsert_operations(ops)

    # 1) Regra RAJADA_FECHAMENTO_TURNO
    audit = AuditEngine(store)
    ares = audit.run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))
    assert ares["por_regra"].get("RAJADA_FECHAMENTO_TURNO") == 1

    rajada = audit.list_alerts(rule_code="RAJADA_FECHAMENTO_TURNO")[0]
    assert rajada["severity"] == "alta"
    assert rajada["risk_score"] == 96
    assert rajada["id_tx_pessoa"] == "NOVA_425"

    # 3) Impacto financeiro em R$ deduplicado por id_operacao, por posto e mes
    adash = audit.get_dashboard()
    fin = adash["resumo_financeiro"]
    # Ops unicas em alertas em dez/2026: 901 (13) + 902 (11) + 903 (6) + 911 (2) + 912 (2) = R$ 34.00 exatos!
    assert fin["total_desconto_rs"] == 34.0
    assert fin["operacoes_unicas"] == 5
    mes_425 = next(r for r in adash["impacto_financeiro_por_posto_mes"] if r["id_posto"] == 425 and r["mes"] == "2026-12")
    assert mes_425["total_desconto_rs"] == 34.0

    # 2 & 4) Blindagem comercial + refinamento VIP
    # Pre-insere campanha antiga da conta NOVA_425 para validar bloqueio automatico
    store.upsert_campaign(
        {
            "dedup_key": "OLD:NOVA_425:2026-12",
            "campaign_type": "VIP_EM_RISCO",
            "id_tx_pessoa": "NOVA_425",
            "id_posto_principal": 425,
            "posto_principal_nome": "Posto Enseada do Norte",
            "segment": "ativo",
            "priority_score": 1500.0,
            "receita_mensal_estimada": 1500.0,
            "dias_sem_abastecer": 1,
            "message_text": "msg antiga",
        }
    )

    comm = CommercialEngine(store)
    cres = comm.run(reference_date=ref_date)
    assert cres["ignorados_anomalia_auditoria"] >= 1
    assert cres["campanhas_bloqueadas_anomalia"] == 1

    cdash = comm.get_dashboard(reference_date=ref_date)
    assert cdash["contas_excluidas_anomalia"] == 2  # NOVA_425 e ANTIGA_425 (ambas tiveram alerta alta)
    assert cdash["clientes_vip_total"] == 1  # Apenas VIP_REAL (VIP_FALSO barrado por recorrencia semanal!)
    assert cdash["clientes_vip_em_risco"] == 1

    eligibles = {c["id_tx_pessoa"]: c for c in comm.list_priority_customers(reference_date=ref_date)}
    assert "NOVA_425" not in eligibles
    assert eligibles["VIP_REAL"]["is_vip"] is True
    assert eligibles["VIP_FALSO"]["is_vip"] is False

    only_anom = {c["id_tx_pessoa"] for c in comm.list_priority_customers(only_anomalies=True, reference_date=ref_date)}
    assert "NOVA_425" in only_anom


def test_upload_csv_webposto_via_endpoint_atualiza_ranking(tmp_path: Path) -> None:
    from intelligence.server import create_app

    store = IntelligenceStore(tmp_path / "upload.db")
    store.upsert_operations(
        [
            _make_op(
                950, posto=425, posto_nome="Posto Enseada do Norte", pessoa="181541",
                data_hora="2026-12-17 21:44:48", litros=86.65, total=571.89, desconto=13.0,
            )
        ]
    )

    app = create_app()
    app.dependency_overrides[get_audit_store] = lambda: store
    client = TestClient(app)

    csv_body = (
        "data_hora;valor;litros;cpf_frentista;nome_frentista\n"
        "17/12/2026 21:45:02;584,89;86,65;555.666.777-88;Marcos Silva\n"
    )
    resp = client.post(
        "/audit/attendants/upload-csv",
        json={"csv_content": csv_body, "default_posto": 425, "rerun_audit": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["operacoes_atualizadas"] == 1
    assert body["matches_por_horario_valor"] == 1

    ranking_resp = client.get("/audit/ranking/attendants")
    assert ranking_resp.status_code == 200
    ranking = ranking_resp.json()["ranking"]
    assert len(ranking) == 1
    assert ranking[0]["nome_frentista"] == "Marcos Silva"
    assert ranking[0]["frentista_mascarado"] == "***.666.777-**"


def test_resumo_executivo_matinal_postos_zerados_e_endpoints_briefing(tmp_path: Path) -> None:
    from intelligence.briefing import build_daily_briefing, render_markdown, render_whatsapp_text, save_briefing_files
    from intelligence.server import create_app

    store = IntelligenceStore(tmp_path / "brief.db")
    store.upsert_customers(
        [
            {"id_tx_pessoa": "B_NOVA", "nome": "Rajada Dia", "telefone": "+5581999992001"},
            {"id_tx_pessoa": "B_VIP", "nome": "Cliente Fiel", "telefone": "+5581999992002"},
        ]
    )
    store.upsert_operations(
        [
            # Posto 425 ativo no dia com rajada de turno (<3 min, 2 combustiveis)
            _make_op(
                980, posto=425, posto_nome="Posto Enseada do Norte", pessoa="B_NOVA",
                data_hora="2026-12-18 05:55:10", id_produto=1, produto="Gasolina Comum",
                litros=60.0, total=400.0, desconto=9.0,
            ),
            _make_op(
                981, posto=425, posto_nome="Posto Enseada do Norte", pessoa="B_NOVA",
                data_hora="2026-12-18 05:56:00", id_produto=10, produto="Etanol Adit",
                litros=50.0, total=240.0, desconto=5.0,
            ),
            # VIP real em risco no posto 424 (3 dias distintos em 3 semanas, ultimo ha 30d)
            _make_op(982, posto=424, posto_nome="Casa Caiada", pessoa="B_VIP", data_hora="2026-10-20 10:00:00", total=300.0),
            _make_op(983, posto=424, posto_nome="Casa Caiada", pessoa="B_VIP", data_hora="2026-11-05 10:00:00", total=300.0),
            _make_op(984, posto=424, posto_nome="Casa Caiada", pessoa="B_VIP", data_hora="2026-11-18 10:00:00", total=300.0),
        ]
    )
    AuditEngine(store).run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))
    CommercialEngine(store).run(reference_date=date(2026, 12, 18))

    stations = {424: "Casa Caiada", 425: "Enseada do Norte", 462: "Doze Matriz"}
    brief = build_daily_briefing(store, target_date=date(2026, 12, 18), expected_stations=stations)

    assert brief["data_referencia"] == "2026-12-18"
    assert brief["operacao_rede"]["postos_ativos_no_dia"] == 1
    zerados_7d_ids = [p["id_posto"] for p in brief["operacao_rede"]["postos_zerados_7d"]]
    assert 462 in zerados_7d_ids
    assert brief["auditoria"]["rajadas_turno_no_dia"] == 1
    assert brief["auditoria"]["desconto_alertas_dia_rs"] == 14.0
    assert brief["comercial"]["vips_reais_em_risco"] == 1
    assert brief["comercial"]["contas_excluidas_anomalia"] == 1

    wa = render_whatsapp_text(brief)
    assert "ALERTA ZERADOS (7 dias)" in wa
    assert "462" in wa
    md = render_markdown(brief)
    assert "# Resumo Executivo Matinal" in md

    saved = save_briefing_files(brief, tmp_path / "briefings")
    assert Path(saved["latest_md"]).exists()
    assert Path(saved["latest_wa"]).exists()

    # Endpoints HTTP /briefing/ui e /briefing/latest
    app = create_app()
    app.dependency_overrides[get_audit_store] = lambda: store
    client = TestClient(app)
    assert client.get("/briefing/ui").status_code == 200
    api_resp = client.get("/briefing/latest", params={"target_date": "2026-12-18"})
    assert api_resp.status_code == 200
    assert api_resp.json()["briefing"]["auditoria"]["rajadas_turno_no_dia"] == 1


def test_enriquecimento_clientes_csv_destrava_campanhas_e_aniversariante(tmp_path: Path) -> None:
    from intelligence.server import create_app

    store = IntelligenceStore(tmp_path / "enrich_cust.db")
    ref_date = date(2026, 12, 18)

    # 4 clientes sem telefone: 1 por ID (inativo 35d), 1 por CPF (aniversariante hoje!),
    # 1 por nome unico, e 2 homonimos que devem ser ignorados por seguranca.
    store.upsert_customers(
        [
            {"id_tx_pessoa": "E_ID", "nome": "Joao Sem Tel"},
            {"id_tx_pessoa": "E_CPF", "cpf": "12345678901", "nome": "Ana Aniversario"},
            {"id_tx_pessoa": "E_NOME", "nome": "Beatriz Unica"},
            {"id_tx_pessoa": "E_HOM1", "nome": "Carlos Silva"},
            {"id_tx_pessoa": "E_HOM2", "nome": "Carlos Silva"},
        ]
    )
    store.upsert_operations(
        [
            _make_op(990, pessoa="E_ID", cliente_nome="Joao Sem Tel", data_hora="2026-11-13 10:00:00", total=120.0),
            _make_op(991, pessoa="E_CPF", cliente_nome="Ana Aniversario", data_hora="2026-12-10 10:00:00", total=100.0),
            _make_op(992, pessoa="E_NOME", cliente_nome="Beatriz Unica", data_hora="2026-11-10 10:00:00", total=90.0),
            _make_op(993, pessoa="E_HOM1", cliente_nome="Carlos Silva", data_hora="2026-11-10 10:00:00", total=90.0),
            _make_op(994, pessoa="E_HOM2", cliente_nome="Carlos Silva", data_hora="2026-11-10 10:00:00", total=90.0),
        ]
    )

    app = create_app()
    app.dependency_overrides[get_commercial_store] = lambda: store
    client = TestClient(app)

    # 1) Template de clientes sem telefone lista os 5
    tmpl = client.get("/commercial/customers/missing-phone/export.csv", params={"reference_date": "2026-12-18"})
    assert tmpl.status_code == 200
    tmpl_txt = tmpl.content.decode("utf-8-sig")
    assert "E_ID;Joao Sem Tel" in tmpl_txt
    assert "telefone_preencher;data_nascimento_preencher" in tmpl_txt

    # 2) Upload CSV enriquece por ID, CPF, nome unico, e recusa nome ambiguo
    csv_body = (
        "id_tx_pessoa;cpf;nome;telefone;data_nascimento\n"
        "E_ID;;Joao Sem Tel;(81) 99999-1111;\n"
        ";123.456.789-01;;81988882222;18/12/1990\n"
        ";;BEATRIZ ÚNICA;997773333;\n"
        ";;Carlos Silva;81966664444;\n"
    )
    up = client.post(
        "/commercial/customers/upload-csv",
        json={
            "csv_content": csv_body,
            "default_ddd": "81",
            "rerun_commercial": True,
            "reference_date": "2026-12-18",
        },
    )
    assert up.status_code == 200
    res = up.json()
    assert res["matches_por_id"] == 1
    assert res["matches_por_cpf"] == 1
    assert res["matches_por_nome_unico"] == 1
    assert res["ignorados_nome_ambiguo"] == 1
    assert res["telefones_atualizados"] == 3
    assert res["nascimentos_atualizados"] == 1

    # Campanhas destravadas automaticamente: E_ID (INATIVO_30D), E_NOME (INATIVO_30D), E_CPF (ANIVERSARIO)!
    rerun = res["commercial_rerun"]
    assert rerun["campanhas_enfileiradas"] == 3
    assert rerun["por_tipo"].get("ANIVERSARIO") == 1
    assert rerun["por_tipo"].get("INATIVO_30D") == 2


def test_plugin_mount_gas4u_preserva_rota_raiz_do_webposto_api(tmp_path: Path) -> None:
    from fastapi import FastAPI
    from intelligence.plugin import mount_gas4u

    host_app = FastAPI(title="Fake WebPosto_API")

    @host_app.get("/")
    def webposto_root() -> dict[str, str]:
        return {"service": "WebPosto_API"}

    mount_gas4u(host_app, db_path=tmp_path / "plugin.db")
    client = TestClient(host_app)

    # Nao sobrescreve a rota raiz do WebPosto_API
    assert client.get("/").json() == {"service": "WebPosto_API"}

    # Portal e telas disponiveis nos endpoints dedicados
    assert client.get("/gas4u/ui").status_code == 200
    assert client.get("/audit/ui").status_code == 200
    assert client.get("/commercial/ui").status_code == 200
    assert client.get("/briefing/ui").status_code == 200
    assert client.get("/audit/dashboard").status_code == 200
    assert client.get("/commercial/dashboard").status_code == 200
    assert client.get("/briefing/latest").status_code == 200


def test_filtros_completos_em_auditoria_comercial_e_briefing(tmp_path: Path) -> None:
    from fastapi import FastAPI
    from intelligence.plugin import mount_gas4u

    db_path = tmp_path / "filters.db"
    store = IntelligenceStore(db_path)

    # Cenario multi-posto e multi-data:
    # - Posto 425 em 2026-12-10: rajada com 2 combustiveis em 1 min (gera RAJADA_FECHAMENTO_TURNO + INTERVALO_CURTO)
    #   e frentista F_ALTA com 3 ops repetidas no mesmo CPF
    # - Posto 424 em 2026-12-15: cliente VIP real recorrente (com telefone) + cliente inativo sem telefone
    store.upsert_customers(
        [
            {"id_tx_pessoa": "ANOM_425", "nome": "Conta Rajada 425", "telefone": "+5581988880001"},
            {"id_tx_pessoa": "VIP_424", "nome": "Maria VIP", "telefone": "+5581999991111"},
            {"id_tx_pessoa": "SEM_TEL_424", "nome": "Carlos SemTel", "telefone": None},
        ]
    )
    ops = [
        # Rajada fechamento de turno no Posto 425 em 2026-12-10
        _make_op(
            1,
            posto=425,
            posto_nome="Posto Enseada do Norte",
            pessoa="ANOM_425",
            cliente_nome="Conta Rajada 425",
            data_hora="2026-12-10 06:55:00",
            id_produto=1,
            produto="GASOLINA COMUM",
            total=100.0,
            desconto=20.0,
            cpf_frentista="11122233344",
            nome_frentista="Joao Frentista",
        ),
        _make_op(
            2,
            posto=425,
            posto_nome="Posto Enseada do Norte",
            pessoa="ANOM_425",
            cliente_nome="Conta Rajada 425",
            data_hora="2026-12-10 06:56:00",
            id_produto=9,
            produto="ETANOL COMUM",
            total=120.0,
            desconto=25.0,
            cpf_frentista="11122233344",
            nome_frentista="Joao Frentista",
        ),
        _make_op(
            3,
            posto=425,
            posto_nome="Posto Enseada do Norte",
            pessoa="ANOM_425",
            cliente_nome="Conta Rajada 425",
            data_hora="2026-12-10 06:57:00",
            id_produto=5,
            produto="DIESEL S10 COMUM",
            total=150.0,
            desconto=30.0,
            cpf_frentista="11122233344",
            nome_frentista="Joao Frentista",
        ),
        # VIP recorrente no Posto 424 (3 dias distintos em semanas diferentes, ultimo ha 35 dias de 2026-12-15)
        _make_op(
            10,
            posto=424,
            posto_nome="Posto Casa Caiada",
            pessoa="VIP_424",
            cliente_nome="Maria VIP",
            data_hora="2026-10-01 09:00:00",
            total=400.0,
            cpf_frentista="55566677788",
            nome_frentista="Pedro Caixa",
        ),
        _make_op(
            11,
            posto=424,
            posto_nome="Posto Casa Caiada",
            pessoa="VIP_424",
            cliente_nome="Maria VIP",
            data_hora="2026-10-20 09:00:00",
            total=450.0,
            cpf_frentista="55566677788",
            nome_frentista="Pedro Caixa",
        ),
        _make_op(
            12,
            posto=424,
            posto_nome="Posto Casa Caiada",
            pessoa="VIP_424",
            cliente_nome="Maria VIP",
            data_hora="2026-11-10 09:00:00",
            total=500.0,
            cpf_frentista="55566677788",
            nome_frentista="Pedro Caixa",
        ),
        # Cliente sem telefone no Posto 424 em 2026-12-15 (ativo)
        _make_op(
            13,
            posto=424,
            posto_nome="Posto Casa Caiada",
            pessoa="SEM_TEL_424",
            cliente_nome="Carlos SemTel",
            data_hora="2026-12-15 11:00:00",
            total=150.0,
            cpf_frentista="55566677788",
            nome_frentista="Pedro Caixa",
        ),
    ]
    store.upsert_operations(ops)

    AuditEngine(store).run(lookback_days=120)
    CommercialEngine(store).run(reference_date=date(2026, 12, 15))

    app = FastAPI()
    mount_gas4u(app, db_path=db_path)
    client = TestClient(app)

    # 1) Filtros Auditoria: dashboard por data e posto + postos_disponiveis completos
    r_dash_425 = client.get("/audit/dashboard", params={"id_posto": 425, "data_inicio": "2026-12-01", "data_fim": "2026-12-12"})
    assert r_dash_425.status_code == 200
    d425 = r_dash_425.json()
    assert d425["total_abastecimentos_analisados"] == 3
    assert d425["resumo_financeiro"]["total_desconto_rs"] == 75.0
    assert {p["id_posto"] for p in d425["postos_disponiveis"]} == {424, 425}

    r_dash_424 = client.get("/audit/dashboard", params={"id_posto": 424})
    assert r_dash_424.json()["alertas_pendentes"] == 0

    # 2) Filtros Auditoria: alertas por data e busca textual (inclusive por nome do cliente) + hidratacao das evidencias
    r_al_search = client.get("/audit/alerts", params={"data_inicio": "2026-12-10", "data_fim": "2026-12-10", "search": "Conta Rajada 425"})
    assert r_al_search.status_code == 200
    assert r_al_search.json()["total"] >= 1
    first_al = r_al_search.json()["alertas"][0]
    assert first_al["cliente_nome"] == "Conta Rajada 425"
    assert first_al["nome_frentista"] == "Joao Frentista"
    ev_ops = first_al["evidence"].get("operacoes") or [first_al["evidence"].get("operacao_1")]
    assert ev_ops and ev_ops[0]["posto_nome"] == "Posto Enseada do Norte"
    assert ev_ops[0]["cliente_nome"] == "Conta Rajada 425"
    assert ev_ops[0]["nome_frentista"] == "Joao Frentista"
    assert ev_ops[0]["data"] == "2026-12-10"
    assert ev_ops[0]["hora"] in ("06:55:00", "06:56:00", "06:57:00")

    r_al_miss = client.get("/audit/alerts", params={"data_inicio": "2026-12-14", "data_fim": "2026-12-15"})
    assert r_al_miss.json()["total"] == 0

    # 3) Filtros Auditoria: ranking de frentistas por posto, prioridade e busca
    r_rank_joao = client.get("/audit/ranking/attendants", params={"id_posto": 425, "search": "Joao"})
    assert r_rank_joao.status_code == 200
    assert r_rank_joao.json()["total"] == 1
    assert r_rank_joao.json()["ranking"][0]["nome_frentista"] == "Joao Frentista"

    r_rank_pedro = client.get("/audit/ranking/attendants", params={"id_posto": 424, "priority": "baixa"})
    assert r_rank_pedro.status_code == 200
    assert r_rank_pedro.json()["total"] == 1
    assert r_rank_pedro.json()["ranking"][0]["nome_frentista"] == "Pedro Caixa"

    # 4) Filtros Comercial: dashboard por posto + catalogo completo
    r_cdash_424 = client.get("/commercial/dashboard", params={"id_posto": 424, "reference_date": "2026-12-15"})
    assert r_cdash_424.status_code == 200
    cd424 = r_cdash_424.json()
    assert cd424["total_clientes"] == 2
    assert cd424["contas_excluidas_anomalia"] == 0
    assert {p["id_posto"] for p in cd424["postos_disponiveis"]} == {424, 425}

    # 5) Filtros Comercial: clientes por telefone, dias sem ir, busca e anomalias por posto
    r_no_phone = client.get("/commercial/customers", params={"id_posto": 424, "has_phone": "false", "reference_date": "2026-12-15"})
    assert r_no_phone.status_code == 200
    assert [c["id_tx_pessoa"] for c in r_no_phone.json()["clientes"]] == ["SEM_TEL_424"]

    r_days = client.get("/commercial/customers", params={"min_days": 20, "max_days": 50, "search": "Maria", "reference_date": "2026-12-15"})
    assert r_days.status_code == 200
    assert [c["id_tx_pessoa"] for c in r_days.json()["clientes"]] == ["VIP_424"]

    r_anom_425 = client.get("/commercial/customers", params={"only_anomalies": "true", "id_posto": 425, "min_spend": 300, "search": "ANOM_425"})
    assert r_anom_425.status_code == 200
    assert [c["id_tx_pessoa"] for c in r_anom_425.json()["clientes"]] == ["ANOM_425"]

    # 6) Filtros Comercial: campanhas por posto, receita minima e busca
    r_camp_ok = client.get("/commercial/campaigns", params={"id_posto": 424, "min_receita": 500, "search": "Maria"})
    assert r_camp_ok.status_code == 200
    assert r_camp_ok.json()["total"] == 1
    r_camp_empty = client.get("/commercial/campaigns", params={"id_posto": 425})
    assert r_camp_empty.json()["total"] == 0

    # 7) Filtro Briefing Matinal por posto
    r_brief_425 = client.get("/briefing/latest", params={"target_date": "2026-12-10", "id_posto": 425})
    assert r_brief_425.status_code == 200
    b_payload = r_brief_425.json()
    assert b_payload["briefing"]["operacao_rede"]["total_postos_esperados"] == 1
    assert b_payload["briefing"]["operacao_rede"]["ops_totais_no_dia"] == 3
    assert b_payload["briefing"]["auditoria"]["alertas_no_dia"] >= 1
    assert "POSTO 425" in b_payload["whatsapp_text"]


def test_webposto_api_abastecimentos_sincroniza_nome_frentista_e_pagina(tmp_path: Path) -> None:
    import asyncio
    import httpx
    from intelligence.webposto_api_client import WebPostoApiClient, WebPostoApiConfig
    from intelligence.webposto_bridge import sync_attendants_from_webposto_api

    store = IntelligenceStore(tmp_path / "wp_api.db")
    # Operacoes GAS4YOU originalmente SEM frentista
    store.upsert_operations(
        [
            _make_op(
                2481148,
                posto=461,
                posto_nome="Posto Avenida",
                pessoa="9001",
                cliente_nome="Roberto Souza",
                data_hora="2026-09-09 01:34:32",
                produto="Etanol Adit",
                litros=27.14,
                total=127.31,
                desconto=2.73,
            ),
            _make_op(
                2481157,
                posto=424,
                posto_nome="Posto Casa Caiada",
                pessoa="9001",
                cliente_nome="Roberto Souza",
                data_hora="2026-09-09 01:53:45",
                produto="Etanol Adit",
                litros=6.26,
                total=29.37,
                desconto=0.63,
            ),
        ]
    )

    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        assert request.headers.get("x-api-key") == "TOKEN_TESTE"
        assert request.url.params.get("chave") == "TOKEN_TESTE"
        path = request.url.path
        ultimo = request.url.params.get("ultimoCodigo")

        if path.endswith("/EMPRESAS"):
            return httpx.Response(
                200,
                json={
                    "ultimoCodigo": 74014,
                    "resultados": [
                        {"empresaCodigo": 74014, "cnpj": "11.111.111/0001-11", "fantasia": "POSTO AVENIDA"},
                        {"empresaCodigo": 74015, "cnpj": "22.222.222/0001-22", "fantasia": "POSTO CASA CAIADA"},
                    ],
                },
            )
        if path.endswith("/FUNCIONARIOS"):
            return httpx.Response(
                200,
                json={
                    "ultimoCodigo": 302037,
                    "resultados": [
                        {"empresaCodigo": 74014, "funcionarioCodigo": 302036, "nome": "JOSE CARLOS", "cpf": "123.456.789-01"},
                        {"empresaCodigo": 74015, "funcionarioCodigo": 302037, "nome": "ANA PAULA", "cpf": "987.654.321-00"},
                    ],
                },
            )
        if ultimo is None:
            # Pagina 1 (tamanho == page_limit=1 para testar paginacao por ultimoCodigo)
            return httpx.Response(
                200,
                json={
                    "ultimoCodigo": 5001,
                    "resultados": [
                        {
                            "codigo": 5001,
                            "empresaCodigo": 74014,
                            "dataHoraAbastecimento": "2026-09-09T01:35:00-03:00",
                            "dataFiscal": "2026-09-09",
                            "horaFiscal": "01:35:30",
                            "quantidade": 27.14,
                            "valorTotal": 127.31,
                            "codigoFrentista": 302036,
                        }
                    ],
                },
            )
        if ultimo == "5001":
            # Pagina 2 (segundo posto resolvido via empresaCodigo -> CNPJ)
            return httpx.Response(
                200,
                json={
                    "ultimoCodigo": 5002,
                    "resultados": [
                        {
                            "codigo": 5002,
                            "empresaCodigo": 74015,
                            "dataFiscal": "2026-09-09",
                            "horaFiscal": "01:54:00",
                            "quantidade": 6.26,
                            "valorTotal": 29.37,
                            "codigoFrentista": 302037,
                        }
                    ],
                },
            )
        return httpx.Response(200, json={"ultimoCodigo": 5002, "resultados": []})

    cfg = WebPostoApiConfig(
        base_url="https://webposto.mock.local",
        api_key="TOKEN_TESTE",
        abastecimentos_path="/INTEGRACAO/V1/ABASTECIMENTOS",
        auth_mode="both",
        page_limit=1,
        cnpj_to_posto={"11111111000111": 461, "22222222000122": 424},
        empresa_to_posto={1: 424, 6: 461},
        posto_to_empresa={424: 1, 461: 6},
    )
    transport = httpx.MockTransport(handler)
    client = WebPostoApiClient(cfg, transport=transport)

    res = asyncio.run(
        sync_attendants_from_webposto_api(
            store,
            data_inicial=date(2026, 9, 9),
            data_final=date(2026, 9, 9),
            rerun_audit=True,
            lookback_days=30,
            client=client,
        )
    )

    abast_reqs = [r for r in seen_requests if r.url.path.endswith("/ABASTECIMENTOS")]
    assert len(abast_reqs) == 3  # pag 1 -> pag 2 (ultimoCodigo=5001) -> pag 3 vazia (ultimoCodigo=5002)
    assert res["funcionarios_carregados"] == 2
    assert len(res["empresas_descobertas"]) == 2
    assert res["registros_recebidos"] == 2
    assert res["matches_por_horario_valor"] == 2
    assert res["operacoes_atualizadas"] == 2

    # Alertas hidratados ja exibem nome do posto, nome do cliente, hora e nome do frentista da API WebPosto!
    alerts = AuditEngine(store).list_alerts(rule_code="VIAGEM_IMPOSSIVEL")
    assert len(alerts) == 1
    al = alerts[0]
    assert al["cliente_nome"] == "Roberto Souza"
    assert al["evidence"]["operacao_1"]["posto_nome"] == "Posto Avenida"
    assert al["evidence"]["operacao_1"]["nome_frentista"] == "JOSE CARLOS"
    assert al["evidence"]["operacao_1"]["hora"] == "01:34:32"
    assert al["evidence"]["operacao_2"]["posto_nome"] == "Posto Casa Caiada"
    assert al["evidence"]["operacao_2"]["nome_frentista"] == "ANA PAULA"
    assert al["evidence"]["operacao_2"]["hora"] == "01:53:45"

    # Public status nunca expoe a chave secreta
    pub = cfg.public_status()
    assert pub["configurado"] is True
    assert pub["tem_chave"] is True
    assert "TOKEN_TESTE" not in str(pub)


def test_edicao_mensagem_whatsapp_lote_e_limpeza_nome_posto(tmp_path: Path) -> None:
    store = IntelligenceStore(tmp_path / "msg_ux.db")
    store.upsert_customers(
        [
            {"id_tx_pessoa": "M1", "nome": "ANA SILVA", "telefone": "+5581999990001"},
            {"id_tx_pessoa": "M2", "nome": "BRUNO COSTA", "telefone": "+5581999990002"},
        ]
    )
    store.upsert_operations(
        [
            _make_op(
                901,
                posto=426,
                posto_nome="Posto Doze Filial (antigo Posto Real Recife; exibido como 'POSTO DOZE FILIAL II' no WebPosto)",
                pessoa="M1",
                cliente_nome="ANA SILVA",
                data_hora="2026-11-10 10:00:00",
                total=200.0,
            ),
            _make_op(
                902,
                posto=424,
                posto_nome="Posto Casa Caiada - Olinda/PE",
                pessoa="M2",
                cliente_nome="BRUNO COSTA",
                data_hora="2026-11-12 10:00:00",
                total=180.0,
            ),
        ]
    )
    CommercialEngine(store).run(reference_date=date(2026, 12, 18))

    app = create_commercial_app()
    app.dependency_overrides[get_commercial_store] = lambda: store
    client = TestClient(app)

    camps = client.get("/commercial/campaigns").json()["campanhas"]
    assert len(camps) == 2
    # Nome tecnico de posto limpo e texto acentuado
    m1_camp = next(c for c in camps if c["id_tx_pessoa"] == "M1")
    assert "Posto Doze Filial" in m1_camp["message_text"]
    assert "antigo Posto Real" not in m1_camp["message_text"]
    assert "Olá, *Ana*!" in m1_camp["message_text"]

    # Edicao de mensagem via PATCH
    r_patch = client.patch(
        f"/commercial/campaigns/{m1_camp['id']}/message",
        json={"message_text": "Olá Ana! Oferta personalizada da Rede Lisboa. Responda SAIR para sair."},
    )
    assert r_patch.status_code == 200
    assert "Oferta personalizada" in r_patch.json()["message_text"]

    # Aprovacao em lote via POST /commercial/campaigns/bulk-status
    ids = [c["id"] for c in camps]
    r_bulk = client.post(
        "/commercial/campaigns/bulk-status",
        json={"campaign_ids": ids, "status": "aprovada"},
    )
    assert r_bulk.status_code == 200
    assert r_bulk.json()["atualizadas"] == 2
    assert len(client.get("/commercial/campaigns", params={"status": "aprovada"}).json()["campanhas"]) == 2


def test_analytics_lote_auditoria_e_raiox_360_sem_vazamento(tmp_path: Path) -> None:
    from fastapi import FastAPI
    from intelligence.plugin import mount_gas4u

    db_path = tmp_path / "analytics_xray.db"
    store = IntelligenceStore(db_path)
    store.upsert_customers(
        [{"id_tx_pessoa": "X1", "nome": "Pedro RaioX", "telefone": "+5581999998888"}]
    )
    store.upsert_operations(
        [
            _make_op(
                1001, posto=425, posto_nome="Posto Enseada do Norte", pessoa="X1",
                cliente_nome="Pedro RaioX", data_hora="2026-12-10 05:55:00",
                id_produto=1, produto="Gasolina Comum", litros=30.0, total=180.0, desconto=18.0,
                cpf_frentista="11122233344", nome_frentista="Marcos Frentista",
            ),
            _make_op(
                1002, posto=425, posto_nome="Posto Enseada do Norte", pessoa="X1",
                cliente_nome="Pedro RaioX", data_hora="2026-12-10 05:56:00",
                id_produto=9, produto="Etanol Comum", litros=25.0, total=120.0, desconto=12.0,
                cpf_frentista="11122233344", nome_frentista="Marcos Frentista",
            ),
        ]
    )
    AuditEngine(store).run(lookback_days=30)

    app = FastAPI()
    mount_gas4u(app, db_path=db_path)
    client = TestClient(app)

    # 1) Analytics: evolucao mensal + mapa de calor (hora 05h)
    r_an = client.get("/audit/analytics", params={"id_posto": 425})
    assert r_an.status_code == 200
    an = r_an.json()
    assert len(an["evolucao_mensal"]) == 1
    assert an["evolucao_mensal"][0]["mes"] == "2026-12"
    assert an["evolucao_mensal"][0]["total_desconto_rs"] == 30.0
    assert an["mapa_calor"]["pico_hora"] == 5

    # 2) Raio-X 360 Frentista & Cliente (Auditoria)
    r_xf = client.get("/audit/xray/attendant", params={"nome": "Marcos Frentista"})
    assert r_xf.status_code == 200
    xf = r_xf.json()
    assert xf["total_abastecimentos"] == 2
    assert xf["total_desconto_rs"] == 30.0
    assert xf["por_hora"][5] == 2

    r_xc = client.get("/audit/xray/customer/X1")
    assert r_xc.status_code == 200
    assert r_xc.json()["cliente_nome"] == "Pedro RaioX"
    assert len(r_xc.json()["alertas"]) >= 1

    # 3) Raio-X 360 Comercial (NAO pode vazar dados de frentista ou lista de alertas de fraude)
    r_comm_x = client.get("/commercial/xray/customer/X1", params={"reference_date": "2026-12-18"})
    assert r_comm_x.status_code == 200
    cx = r_comm_x.json()
    assert cx["total_visitas"] == 2
    assert "alertas" not in cx
    assert "frentistas" not in cx

    # 4) Resolucao em lote -> atualiza historico de auditorias concluidas e marca frota
    al_ids = [a["id"] for a in client.get("/audit/alerts").json()["alertas"]]
    assert len(al_ids) >= 2
    r_bulk = client.post(
        "/audit/alerts/bulk-resolve",
        json={"alert_ids": al_ids, "status": "justificada_frota", "actor": "Marcio", "note": "Frota verificada", "mark_customer_as_fleet": True},
    )
    assert r_bulk.status_code == 200
    assert r_bulk.json()["atualizadas"] == len(al_ids)

    an2 = client.get("/audit/analytics").json()
    assert an2["historico_resumo"]["justificadas_frota"] == len(al_ids)
    assert an2["historico_resumo"]["desconto_justificado_rs"] == 30.0
    assert client.get("/audit/xray/customer/X1").json()["is_frota"] is True


def test_copiloto_ia_consolidacao_triagem_gemini_lgpd_e_aprovacao_1_clique(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as _json
    import httpx
    from intelligence.ai_auditor import GeminiAuditClient, GeminiConfig
    from intelligence.audit_router import get_gemini_client

    store = IntelligenceStore(tmp_path / "ai_audit.db")
    store.upsert_customers(
        [
            {"id_tx_pessoa": "AI_RAJADA", "cpf": "99988877766", "nome": "Conta Suspeita", "telefone": "+5581987654321"},
            {"id_tx_pessoa": "AI_GNV", "cpf": "12312312399", "nome": "Motorista App", "telefone": "+5581911112222"},
        ]
    )
    store.upsert_operations(
        [
            # Caso 1: conta nova em rajada de fechamento de turno (gera RAJADA + INTERVALO_CURTO + CPF_REPETIDO)
            _make_op(
                2001, posto=425, posto_nome="Posto Enseada do Norte", pessoa="AI_RAJADA",
                cliente_nome="Conta Suspeita", data_hora="2026-12-17 21:44:00",
                id_produto=1, produto="Gasolina Comum", litros=60.0, total=380.0, desconto=15.0,
                cpf_frentista="44455566677", nome_frentista="Carlos Operador",
            ),
            _make_op(
                2002, posto=425, posto_nome="Posto Enseada do Norte", pessoa="AI_RAJADA",
                cliente_nome="Conta Suspeita", data_hora="2026-12-17 21:44:50",
                id_produto=10, produto="Etanol Aditivado", litros=55.0, total=260.0, desconto=12.0,
                cpf_frentista="44455566677", nome_frentista="Carlos Operador",
            ),
            _make_op(
                2003, posto=425, posto_nome="Posto Enseada do Norte", pessoa="AI_RAJADA",
                cliente_nome="Conta Suspeita", data_hora="2026-12-17 21:45:40",
                id_produto=5, produto="Diesel S10", litros=70.0, total=420.0, desconto=18.0,
                cpf_frentista="44455566677", nome_frentista="Carlos Operador",
            ),
            # Caso 2: motorista de app abastecendo GNV + Gasolina em 2 minutos (falso positivo classico)
            _make_op(
                2010, posto=426, posto_nome="Posto Doze Filial", pessoa="AI_GNV",
                cliente_nome="Motorista App", data_hora="2026-12-17 10:10:00",
                id_produto=11, produto="GNV", litros=15.0, total=70.0, desconto=2.0,
                cpf_frentista="88877766655", nome_frentista="Ana Pista",
            ),
            _make_op(
                2011, posto=426, posto_nome="Posto Doze Filial", pessoa="AI_GNV",
                cliente_nome="Motorista App", data_hora="2026-12-17 10:12:00",
                id_produto=1, produto="Gasolina Comum", litros=10.0, total=62.0, desconto=1.5,
                cpf_frentista="88877766655", nome_frentista="Ana Pista",
            ),
        ]
    )

    AuditEngine(store).run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))

    gemini_calls: list[dict[str, Any]] = []

    def mock_gemini_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-goog-api-key") == "fake-gemini-key"
        body = _json.loads(request.content.decode("utf-8"))
        prompt_str = body["contents"][0]["parts"][0]["text"]
        # LGPD: nenhum CPF bruto ou telefone pode vazar para a API Gemini!
        for secret_pii in ("99988877766", "12312312399", "44455566677", "88877766655", "987654321", "911112222"):
            assert secret_pii not in prompt_str
        gemini_calls.append(body)

        ai_payload = {
            "cases": [
                {
                    "case_key": "cliente:AI_RAJADA",
                    "verdict": "confirmada",
                    "hypothesis": "fraude_rajada_turno",
                    "confidence": 94,
                    "priority": "critica",
                    "summary": "Forte indicio de rajada de fechamento de turno com 3 combustiveis distintos em 100s.",
                    "rationale": "Conta nova com Gasolina, Etanol e Diesel lancados em sequencia as 21:44 no Posto 425.",
                    "recommended_action": "Conferir CFTV da pista do Posto 425 em 2026-12-17 entre 21:43 e 21:47.",
                    "suggested_note": "Rajada de fechamento de turno confirmada apos revisao (Posto 425, 21:44-21:45).",
                    "mark_as_fleet": False,
                    "evidence_highlights": ["3 combustiveis incompativeis em < 2 min", "Desconto total R$ 45,00"],
                },
                {
                    "case_key": "cliente:AI_GNV",
                    "verdict": "justificada_frota",
                    "hypothesis": "abastecimento_combinado_gnv",
                    "confidence": 91,
                    "priority": "baixa",
                    "summary": "Padrao compativel com abastecimento combinado de GNV + Gasolina em horario comercial.",
                    "rationale": "Operacoes de GNV e Gasolina com 2 min de diferenca as 10:10, baixo impacto (R$ 3,50).",
                    "recommended_action": "Aprovar como frota/motorista de app para evitar falsos positivos.",
                    "suggested_note": "Abastecimento combinado GNV + Gasolina (motorista app/frota).",
                    "mark_as_fleet": True,
                    "evidence_highlights": ["GNV + Gasolina em horario comercial", "Impacto R$ 3,50"],
                },
            ]
        }
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": _json.dumps(ai_payload)}]}}]},
        )

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_gemini_handler))
    mock_gemini = GeminiAuditClient(
        config=GeminiConfig(api_key="fake-gemini-key", model="gemini-2.5-flash"),
        http_client=mock_http,
    )

    app = create_audit_app()
    app.dependency_overrides[get_audit_store] = lambda: store
    app.dependency_overrides[get_gemini_client] = lambda: mock_gemini
    client = TestClient(app)

    # 1) Consolidacao gratuita agrupa todos os alertas em 2 casos (com desconto deduplicado exato)
    r_cons = client.post("/audit/ai/consolidate")
    assert r_cons.status_code == 200
    cons = r_cons.json()
    assert cons["alertas_abertos_total"] >= 5
    assert cons["casos_consolidados"] == 2
    assert cons["desconto_total_rs"] == 48.5  # 15+12+18 + 2+1.5
    assert cons["reducao_fila_pct"] > 0

    # 2) Triagem em lote via Gemini -> grava pareceres SEM alterar status dos alertas originais!
    r_tri = client.post("/audit/ai/triage", json={"limit": 10, "batch_size": 5})
    assert r_tri.status_code == 200
    tri = r_tri.json()
    assert tri["casos_analisados"] == 2
    assert len(gemini_calls) == 1
    assert tri["por_veredito"]["confirmada"] == 1
    assert tri["por_veredito"]["justificada_frota"] == 1

    # Todos os alertas continuam abertos ate o humano clicar em Aprovar!
    open_before = client.get("/audit/alerts", params={"status": "aberta"}).json()["total"]
    assert open_before == cons["alertas_abertos_total"]

    # 3) Idempotencia: rodar triagem novamente com only_pending=True nao chama Gemini de novo!
    r_tri2 = client.post("/audit/ai/triage", json={"limit": 10, "only_pending": True})
    assert r_tri2.status_code == 200
    assert r_tri2.json()["casos_analisados"] == 0
    assert len(gemini_calls) == 1

    # 4) Detalhe do dossie inclui perfil comportamental e operacoes
    r_det = client.get("/audit/ai/cases/cliente:AI_RAJADA")
    assert r_det.status_code == 200
    det = r_det.json()
    assert det["ai_verdict"] == "confirmada"
    assert det["ai_confidence"] == 94
    assert det["total_desconto_rs"] == 45.0
    assert len(det["operacoes_amostra"]) == 3

    # 5) Aprovacao em 1 clique no caso AI_GNV -> fecha alertas + marca is_frota=1
    r_app = client.post("/audit/ai/cases/cliente:AI_GNV/apply", json={"actor": "Marcio"})
    assert r_app.status_code == 200
    assert r_app.json()["novo_status_alertas"] == "justificada_frota"
    assert r_app.json()["alertas_atualizados"] >= 1
    assert r_app.json()["marcado_como_frota"] is True
    with store.connect() as conn:
        assert conn.execute("SELECT is_frota FROM customers WHERE id_tx_pessoa = 'AI_GNV'").fetchone()["is_frota"] == 1

    # 6) Aprovacao em lote no caso AI_RAJADA -> confirma TODOS os alertas da rajada de uma vez!
    r_bulk = client.post(
        "/audit/ai/cases/bulk-apply",
        json={"case_keys": ["cliente:AI_RAJADA"], "actor": "Marcio"},
    )
    assert r_bulk.status_code == 200
    assert r_bulk.json()["casos_aprovados"] == 1
    assert r_bulk.json()["alertas_atualizados"] >= 4
    assert client.get("/audit/alerts", params={"status": "aberta"}).json()["total"] == 0

    # Verifica trilha historica oficial em audit_history
    with store.connect() as conn:
        hist = conn.execute("SELECT actor, new_status, note FROM audit_history").fetchall()
    assert len(hist) == cons["alertas_abertos_total"]
    assert any("[IA gemini-2.5-flash]" in (h["note"] or "") for h in hist)


def test_copiloto_ia_sem_chave_gemini_retorna_erro_claro_mas_consolidacao_funciona(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from intelligence.ai_auditor import GeminiAuditClient, GeminiConfig
    from intelligence.audit_router import get_gemini_client

    store = IntelligenceStore(tmp_path / "ai_nokey.db")
    store.upsert_operations(
        [
            _make_op(3001, posto=425, pessoa="NOKEY1", data_hora="2026-12-17 10:00:00", desconto=5.0),
            _make_op(3002, posto=425, pessoa="NOKEY1", data_hora="2026-12-17 10:02:00", desconto=5.0),
        ]
    )
    AuditEngine(store).run(lookback_days=30)

    app = create_audit_app()
    app.dependency_overrides[get_audit_store] = lambda: store
    app.dependency_overrides[get_gemini_client] = lambda: GeminiAuditClient(config=GeminiConfig(api_key=""))
    client = TestClient(app)

    st = client.get("/audit/ai/status").json()
    assert st["ia"]["configurado"] is False

    # Consolidacao e listagem continuam funcionando mesmo sem chave Gemini
    cases = client.get("/audit/ai/cases").json()
    assert cases["total"] == 1
    assert cases["casos"][0]["case_key"] == "cliente:NOKEY1"

    # Rodar triagem sem chave retorna 400 claro instruindo a configurar GEMINI_API_KEY
    r_tri = client.post("/audit/ai/triage", json={"limit": 5})
    assert r_tri.status_code == 400
    assert "GEMINI_API_KEY" in r_tri.json()["detail"]


def test_chat_copiloto_e_parecer_ia_no_briefing_matinal(tmp_path: Path) -> None:
    import json as _json
    import httpx
    from intelligence.ai_auditor import GeminiAuditClient, GeminiConfig
    from intelligence.audit_router import get_gemini_client
    from intelligence.server import create_app

    store = IntelligenceStore(tmp_path / "ai_chat_brief.db")
    store.upsert_customers(
        [{"id_tx_pessoa": "554433", "cpf": "77788899900", "nome": "Cliente Critico", "telefone": "+5581977776666"}]
    )
    store.upsert_operations(
        [
            _make_op(
                4001, posto=425, posto_nome="Posto Enseada do Norte", pessoa="554433",
                cliente_nome="Cliente Critico", data_hora="2026-12-18 21:44:10",
                id_produto=1, produto="Gasolina Comum", litros=50.0, total=310.0, desconto=14.0,
                cpf_frentista="12345678909", nome_frentista="Joao Pista",
            ),
            _make_op(
                4002, posto=425, posto_nome="Posto Enseada do Norte", pessoa="554433",
                cliente_nome="Cliente Critico", data_hora="2026-12-18 21:45:00",
                id_produto=10, produto="Etanol Adit", litros=45.0, total=220.0, desconto=11.0,
                cpf_frentista="12345678909", nome_frentista="Joao Pista",
            ),
        ]
    )
    AuditEngine(store).run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))

    def mock_handler(request: httpx.Request) -> httpx.Response:
        body = _json.loads(request.content.decode("utf-8"))
        user_txt = body["contents"][-1]["parts"][0]["text"]
        # LGPD: nenhum CPF ou telefone bruto pode aparecer no prompt
        for pii in ("77788899900", "12345678909", "977776666"):
            assert pii not in user_txt

        # Se for chamada com responseSchema (briefing), devolve JSON estruturado; senao texto de chat
        gen_cfg = body.get("generationConfig") or {}
        if gen_cfg.get("responseMimeType") == "application/json":
            brief_ai = {
                "manchete": "Posto 425 concentra rajada de turno de R$ 25,00 para conferência prioritária.",
                "diagnostico_executivo": "Houve rajada de 2 combustíveis distintos em 50s no fechamento da noite.",
                "top_acoes_hoje": ["Conferir CFTV do Posto 425 em 2026-12-18 às 21:44 (cliente:554433)."],
                "resumo_whatsapp": "• 🎯 Prioridade 1: Posto 425 — conferir rajada às 21:44 (R$ 25,00 em desconto).",
            }
            return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": _json.dumps(brief_ai)}]}}]})

        # Confirma que mencionar o ID 554433 injetou o dossie especifico no contexto
        assert "dossies_citados_na_pergunta" in user_txt
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": (
                                        "O caso `cliente:554433` no Posto 425 soma **R$ 25,00** em descontos "
                                        "em rajada às 21:44. Recomenda-se conferir CFTV."
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        )

    mock_gemini = GeminiAuditClient(
        config=GeminiConfig(api_key="fake-gemini-key", model="gemini-2.5-flash"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)),
    )

    app = create_app()
    app.dependency_overrides[get_audit_store] = lambda: store
    app.dependency_overrides[get_gemini_client] = lambda: mock_gemini
    client = TestClient(app)

    # 1) Chat Copiloto com enriquecimento automatico por ID citado
    r_chat = client.post(
        "/audit/ai/chat",
        json={"question": "Me explica o caso 554433 no Posto 425", "id_posto": 425},
    )
    assert r_chat.status_code == 200
    chat = r_chat.json()
    assert "cliente:554433" in chat["resposta"]
    assert "cliente:554433" in chat["casos_referenciados"]

    # 2) Parecer Investigativo IA no Briefing Matinal + injecao no WhatsApp e Markdown
    r_brief = client.post("/briefing/ai-summary", params={"target_date": "2026-12-18"})
    assert r_brief.status_code == 200
    br = r_brief.json()
    assert "Posto 425" in br["narrativa_ia"]["manchete"]
    assert "PARECER INVESTIGATIVO DA IA" in br["whatsapp_text"]
    assert "Parecer Investigativo da IA" in br["markdown"]
    assert br["briefing"]["auditoria_ia"]["narrativa_ia"]["manchete"] == br["narrativa_ia"]["manchete"]


def test_travas_antifraude_webposto_mesmos_frentistas_e_divergencia(tmp_path: Path) -> None:
    import json as _json
    import httpx
    from intelligence.ai_auditor import AuditAIOrchestrator, GeminiAuditClient, GeminiConfig
    from intelligence.webposto_bridge import enrich_from_webposto_records

    store = IntelligenceStore(tmp_path / "guardrails.db")
    ops = [
        # 3 frentistas diferentes no posto 426 para habilitar regra de concentracao
        _make_op(5001, posto=426, pessoa="OUTRO1", data_hora="2026-12-10 09:00:00", cpf_frentista="11111111111", nome_frentista="Frentista A"),
        _make_op(5002, posto=426, pessoa="OUTRO2", data_hora="2026-12-10 10:00:00", cpf_frentista="22222222222", nome_frentista="Frentista B"),
        _make_op(5003, posto=426, pessoa="OUTRO3", data_hora="2026-12-10 11:00:00", cpf_frentista="33333333333", nome_frentista="Frentista C"),
        # Caso A: SEM comprovacao WebPosto (Posto 425 sem frentista)
        _make_op(5010, posto=425, pessoa="SEM_WP", data_hora="2026-12-15 10:00:00", litros=20.0, total=130.0, desconto=4.0),
        _make_op(5011, posto=425, pessoa="SEM_WP", data_hora="2026-12-15 10:02:00", litros=22.0, total=140.0, desconto=4.5),
        # Caso B: MESMO frentista (100% com Frentista A em posto com 3 frentistas!) -> NAO pode virar frota!
        _make_op(5020, posto=426, pessoa="MESMO_FRENT", data_hora="2026-12-15 12:00:00", litros=25.0, total=150.0, desconto=5.0, cpf_frentista="11111111111", nome_frentista="Frentista A"),
        _make_op(5021, posto=426, pessoa="MESMO_FRENT", data_hora="2026-12-15 12:03:00", litros=25.0, total=150.0, desconto=5.0, cpf_frentista="11111111111", nome_frentista="Frentista A"),
        _make_op(5022, posto=426, pessoa="MESMO_FRENT", data_hora="2026-12-16 14:00:00", litros=25.0, total=150.0, desconto=5.0, cpf_frentista="11111111111", nome_frentista="Frentista A"),
        # Caso C: Divergencia financeira GAS4YOU (desconto R$ 20) x WebPosto (desconto R$ 0)
        _make_op(5030, posto=426, pessoa="DIV_WP", data_hora="2026-12-16 15:00:00", litros=50.0, total=300.0, desconto=20.0),
    ]
    store.upsert_operations(ops)

    # Cruza Caso C com WebPosto com mesmos litros (50L) mas desconto = 0 no WebPosto -> divergencia R$ 20!
    enrich_from_webposto_records(
        store,
        [
            {
                "data_hora": "16/12/2026 15:00:20",
                "valor": "320,00",
                "litros": "50,00",
                "desconto": "0,00",
                "cpf_frentista": "222.222.222-22",
                "nome_frentista": "Frentista B",
            }
        ],
        default_posto=426,
    )

    ares = AuditEngine(store).run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))
    assert ares["por_regra"].get("DIVERGENCIA_WEBPOSTO") == 1

    # Mock do Gemini tentando ingenuamente classificar TODOS os 3 casos como `justificada_frota`!
    def naive_gemini_handler(request: httpx.Request) -> httpx.Response:
        body = _json.loads(request.content.decode("utf-8"))
        user_txt = body["contents"][0]["parts"][0]["text"]
        # Confirma que o dossie enviado ja contem analise_convergencia e conciliacao_webposto
        assert "analise_convergencia" in user_txt
        assert "conciliacao_webposto" in user_txt
        payload = {
            "cases": [
                {
                    "case_key": ck,
                    "verdict": "justificada_frota",
                    "hypothesis": "frota_ou_app_legitimo",
                    "confidence": 90,
                    "priority": "baixa",
                    "summary": "Parece frota.",
                    "rationale": "Parece frota.",
                    "recommended_action": "Aprovar frota.",
                    "suggested_note": "Frota.",
                    "mark_as_fleet": True,
                    "evidence_highlights": ["Teste"],
                }
                for ck in ("cliente:SEM_WP", "cliente:MESMO_FRENT", "cliente:DIV_WP")
            ]
        }
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": _json.dumps(payload)}]}}]})

    mock_gemini = GeminiAuditClient(
        config=GeminiConfig(api_key="fake-key", model="gemini-3.5-flash-lite"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(naive_gemini_handler)),
    )

    import asyncio

    orch = AuditAIOrchestrator(store, gemini_client=mock_gemini)
    res = asyncio.run(orch.triage_cases(limit=10, batch_size=5))
    by_key = {c["case_key"]: c for c in res["casos"]}

    # TODOS os 3 foram bloqueados pelas travas deterministicas — NENHUM pode virar frota!
    assert by_key["cliente:SEM_WP"]["ai_verdict"] == "em_analise"
    assert by_key["cliente:SEM_WP"]["ai_mark_as_fleet"] is False

    assert by_key["cliente:MESMO_FRENT"]["ai_verdict"] in ("em_analise", "confirmada")
    assert by_key["cliente:MESMO_FRENT"]["ai_mark_as_fleet"] is False
    assert by_key["cliente:MESMO_FRENT"]["ai_hypothesis"] == "frentista_cpf_proprio"

    assert by_key["cliente:DIV_WP"]["ai_verdict"] in ("em_analise", "confirmada")
    assert by_key["cliente:DIV_WP"]["ai_mark_as_fleet"] is False
    assert by_key["cliente:DIV_WP"]["ai_priority"] == "critica"


def test_novas_regras_rigidas_conluio_lastro_rajada_antiga_acumulo_e_zero_litros(tmp_path: Path) -> None:
    store = IntelligenceStore(tmp_path / "strict_rules.db")
    ops = [
        # 3 frentistas ativos no Posto 426 em 2026-12-15 (dia sincronizado no WebPosto!)
        _make_op(6001, posto=426, pessoa="OK1", data_hora="2026-12-15 08:00:00", cpf_frentista="11111111111", nome_frentista="F1"),
        _make_op(6002, posto=426, pessoa="OK2", data_hora="2026-12-15 09:00:00", cpf_frentista="22222222222", nome_frentista="F2"),
        _make_op(6003, posto=426, pessoa="OK3", data_hora="2026-12-15 10:00:00", cpf_frentista="33333333333", nome_frentista="F3"),
        # 1) SEM_LASTRO_WEBPOSTO: operacao no mesmo posto 426 e dia 2026-12-15 SEM frentista/WebPosto
        _make_op(6004, posto=426, pessoa="FANTASMA", data_hora="2026-12-15 11:00:00", litros=30.0, total=190.0, desconto=6.0),
        # 2) CONLUIO_FRENTISTA_CONTA: 4 ops, 3 delas (75%) com F1 em posto com 3 frentistas + ACUMULO_DESCONTO_MENSAL (>= R$ 80)
        _make_op(6010, posto=426, pessoa="CONLUIO1", data_hora="2026-12-10 08:00:00", cpf_frentista="11111111111", nome_frentista="F1", desconto=25.0),
        _make_op(6011, posto=426, pessoa="CONLUIO1", data_hora="2026-12-11 08:00:00", cpf_frentista="11111111111", nome_frentista="F1", desconto=25.0),
        _make_op(6012, posto=426, pessoa="CONLUIO1", data_hora="2026-12-12 08:00:00", cpf_frentista="11111111111", nome_frentista="F1", desconto=25.0),
        _make_op(6013, posto=426, pessoa="CONLUIO1", data_hora="2026-12-13 08:00:00", cpf_frentista="22222222222", nome_frentista="F2", desconto=25.0),
        # 3) RAJADA_CONTA_ANTIGA: conta antiga (>15d) com 2 combustiveis incompativeis (sem GNV) em 2 min
        _make_op(6020, posto=425, pessoa="ANTIGA_R", data_hora="2026-11-01 10:00:00", id_produto=1, produto="Gasolina Comum"),
        _make_op(6021, posto=425, pessoa="ANTIGA_R", data_hora="2026-12-15 14:00:00", id_produto=1, produto="Gasolina Comum"),
        _make_op(6022, posto=425, pessoa="ANTIGA_R", data_hora="2026-12-15 14:02:00", id_produto=5, produto="Diesel S10"),
        # 4) OPERACAO_SEM_LITROS: litros=0 com total R$ 200
        _make_op(6030, posto=425, pessoa="ZERO_L", data_hora="2026-12-15 16:00:00", produto="", litros=0.0, total=200.0, desconto=0.0),
    ]
    store.upsert_operations(ops)

    res = AuditEngine(store).run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))
    regras = res["por_regra"]
    assert regras.get("SEM_LASTRO_WEBPOSTO") == 1
    assert regras.get("CONLUIO_FRENTISTA_CONTA") == 1
    assert regras.get("ACUMULO_DESCONTO_MENSAL") == 1
    assert regras.get("RAJADA_CONTA_ANTIGA") == 1
    assert regras.get("OPERACAO_SEM_LITROS") == 1


def test_dossie_rede_do_frentista_grafo_e_analise_gemini_lgpd(tmp_path: Path) -> None:
    import json as _json
    import httpx
    from intelligence.ai_auditor import GeminiAuditClient, GeminiConfig
    from intelligence.audit_router import get_gemini_client

    store = IntelligenceStore(tmp_path / "att_network.db")
    ops = [
        # 3 frentistas ativos no Posto 426
        _make_op(7001, posto=426, pessoa="BASE1", data_hora="2026-12-01 09:00:00", cpf_frentista="11122233344", nome_frentista="Operador Rede"),
        _make_op(7002, posto=426, pessoa="BASE2", data_hora="2026-12-01 10:00:00", cpf_frentista="22233344455", nome_frentista="Outro B"),
        _make_op(7003, posto=426, pessoa="BASE3", data_hora="2026-12-01 11:00:00", cpf_frentista="33344455566", nome_frentista="Outro C"),
        # 3 contas distintas concentradas (75% a 100%) no Operador Rede somando R$ 400 de desconto
        _make_op(7010, posto=426, pessoa="ACC_A", cliente_nome="Conta Alpha", data_hora="2026-12-10 21:10:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=60.0, total=400.0),
        _make_op(7011, posto=426, pessoa="ACC_A", cliente_nome="Conta Alpha", data_hora="2026-12-10 21:14:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=60.0, total=400.0),
        _make_op(7012, posto=426, pessoa="ACC_A", cliente_nome="Conta Alpha", data_hora="2026-12-11 21:20:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=60.0, total=400.0),
        _make_op(7020, posto=426, pessoa="ACC_B", cliente_nome="Conta Beta", data_hora="2026-12-12 21:30:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=50.0, total=350.0),
        _make_op(7021, posto=426, pessoa="ACC_B", cliente_nome="Conta Beta", data_hora="2026-12-12 21:35:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=50.0, total=350.0),
        _make_op(7022, posto=426, pessoa="ACC_B", cliente_nome="Conta Beta", data_hora="2026-12-13 21:40:00", cpf_frentista="22233344455", nome_frentista="Outro B", desconto=10.0, total=100.0),
        _make_op(7030, posto=426, pessoa="ACC_C", cliente_nome="Conta Gama", data_hora="2026-12-14 22:00:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=40.0, total=300.0),
        _make_op(7031, posto=426, pessoa="ACC_C", cliente_nome="Conta Gama", data_hora="2026-12-14 22:03:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=40.0, total=300.0),
        _make_op(7032, posto=426, pessoa="ACC_C", cliente_nome="Conta Gama", data_hora="2026-12-15 22:10:00", cpf_frentista="11122233344", nome_frentista="Operador Rede", desconto=40.0, total=300.0),
    ]
    store.upsert_operations(ops)
    AuditEngine(store).run(data_inicio=date(2026, 12, 1), data_fim=date(2026, 12, 18))

    def mock_net_gemini(request: httpx.Request) -> httpx.Response:
        body = _json.loads(request.content.decode("utf-8"))
        user_txt = body["contents"][0]["parts"][0]["text"]
        # LGPD: nenhum CPF bruto pode aparecer no prompt
        assert "11122233344" not in user_txt
        assert "22233344455" not in user_txt
        ai_out = {
            "veredito_rede": "investigacao_urgente",
            "confianca": 96,
            "resumo_executivo": "Operador concentra 3 contas distintas em virada de turno somando R$ 400,00 em descontos.",
            "padrao_identificado": "Repeticoes em menos de 5 min nas contas ACC_A, ACC_B e ACC_C entre 21h e 22h.",
            "contas_mais_suspeitas": ["ACC_A (100% com operador, R$ 180)", "ACC_C (100%, R$ 120)"],
            "roteiro_cftv_caixa": ["Conferir CFTV Posto 426 dia 2026-12-10 21:10-21:15", "Validar cupons no caixa WebPosto"],
            "dossie_whatsapp": "*REDE DO FRENTISTA — Posto 426*: 3 contas concentradas somando R$ 400,00.",
        }
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": _json.dumps(ai_out)}]}}]})

    mock_gemini = GeminiAuditClient(
        config=GeminiConfig(api_key="fake-key", model="gemini-3.5-flash-lite"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(mock_net_gemini)),
    )

    app = create_audit_app()
    app.dependency_overrides[get_audit_store] = lambda: store
    app.dependency_overrides[get_gemini_client] = lambda: mock_gemini
    client = TestClient(app)

    # 1) Listagem das redes de frentistas
    r_list = client.get("/audit/attendants/networks", params={"min_accounts": 2})
    assert r_list.status_code == 200
    body = r_list.json()
    assert body["resumo"]["frentistas_com_rede"] == 1
    net = body["redes"][0]
    assert net["nome_frentista"] == "Operador Rede"
    assert net["frentista_mascarado"] == "***.222.333-**"
    assert net["contas_concentradas_qtd"] == 3
    assert net["desconto_rede_concentrada_rs"] == 400.0
    assert net["repeticoes_rapidas_10m"] == 3
    assert net["nivel_risco"] == "critico"

    # 2) Detalhe da rede + Analise Gemini + persistencia em cache
    att_key = net["attendant_key"]
    assert "11122233344" not in att_key
    r_det = client.get(f"/audit/attendants/networks/{att_key}")
    assert r_det.status_code == 200
    assert len(r_det.json()["operacoes_rede"]) == 8

    r_ai = client.post(f"/audit/ai/attendant-network/{att_key}/analyze")
    assert r_ai.status_code == 200
    ai_net = r_ai.json()["rede"]
    assert ai_net["parecer_ia"]["ai_verdict"] == "investigacao_urgente"
    assert ai_net["parecer_ia"]["ai_confidence"] == 96
    assert len(ai_net["parecer_ia"]["ai_cftv_script"]) == 2

    # Re-consultar a listagem ja devolve o parecer IA em cache!
    r_list2 = client.get("/audit/attendants/networks", params={"min_accounts": 2})
    assert r_list2.json()["redes"][0]["parecer_ia"]["ai_verdict"] == "investigacao_urgente"


def test_producao_health_backup_sqlite_e_bootstrap_postos_base64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64
    import json as _json
    from fastapi import FastAPI
    from gasforyou_client import carregar_postos
    from intelligence.plugin import mount_gas4u
    from intelligence.scheduler import backup_sqlite_db, bootstrap_postos_credentials_from_env

    # 1) Endpoint /health publico (mesmo com AUDIT_API_KEY ativa)
    monkeypatch.setenv("AUDIT_API_KEY", "chave-prod-auditoria")
    db_path = tmp_path / "prod.db"
    app = FastAPI()
    mount_gas4u(app, db_path=db_path)
    client = TestClient(app)

    r_h = client.get("/health")
    assert r_h.status_code == 200
    assert r_h.json() == {"status": "ok", "service": "gas4u", "db_ok": True}

    # 2) Backup online SQLite cria copia valida e consistente
    bkp = backup_sqlite_db(db_path, backup_dir=tmp_path / "backups", retain_days=7)
    assert bkp is not None and bkp.exists() and bkp.stat().st_size > 0

    # 3) Bootstrap de postos_gasforyou.json via POSTOS_GASFORYOU_JSON em Base64
    sample_postos = {
        "postos": [
            {
                "id_posto_webposto": 424,
                "nome": "Posto Casa Caiada",
                "cnpj": "04284939000186",
                "identificador": "ID_SECRETO_TESTE",
            }
        ]
    }
    b64 = base64.b64encode(_json.dumps(sample_postos).encode("utf-8")).decode("ascii")
    monkeypatch.setenv("POSTOS_GASFORYOU_JSON", b64)
    dest = tmp_path / "data" / "postos_gasforyou.json"
    written = bootstrap_postos_credentials_from_env(target_path=dest)
    assert written == dest and dest.exists()

    loaded = carregar_postos()
    assert len(loaded) == 1
    assert loaded[0].id_posto_webposto == 424
    assert loaded[0].identificador == "ID_SECRETO_TESTE"


def test_login_por_usuario_senha_cookie_perfis_e_logout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi import FastAPI
    from intelligence.plugin import mount_gas4u

    monkeypatch.setenv("AUDIT_API_KEY", "api-key-audit-legado")
    monkeypatch.setenv("COMMERCIAL_API_KEY", "api-key-comm-legado")
    monkeypatch.setenv("AUTH_ADMIN_USER", "diretoria")
    monkeypatch.setenv("AUTH_ADMIN_PASSWORD", "SenhaDir@2026")
    monkeypatch.setenv("AUTH_AUDIT_USER", "auditoria")
    monkeypatch.setenv("AUTH_AUDIT_PASSWORD", "SenhaAud@2026")
    monkeypatch.setenv("AUTH_COMMERCIAL_USER", "comercial")
    monkeypatch.setenv("AUTH_COMMERCIAL_PASSWORD", "SenhaCom@2026")

    app = FastAPI()
    mount_gas4u(app, include_portal_root=True, db_path=tmp_path / "auth_login.db")
    client = TestClient(app)

    # 1) Sem login: paginas UI redirecionam para /login e APIs retornam 403
    r_ui = client.get("/audit/ui", follow_redirects=False)
    assert r_ui.status_code == 303
    assert r_ui.headers["location"] == "/login?next=/audit/ui"

    r_login_page = client.get("/login")
    assert r_login_page.status_code == 200
    assert "Rede Lisboa" in r_login_page.text

    assert client.get("/audit/dashboard").status_code == 403
    assert client.get("/commercial/dashboard").status_code == 403
    assert client.get("/auth/me").json() == {
        "login_enabled": True,
        "authenticated": False,
        "user": None,
    }

    # 2) Senha incorreta -> 401
    r_bad = client.post("/auth/login", json={"username": "auditoria", "password": "errada"})
    assert r_bad.status_code == 401

    # 3) Login perfil auditoria -> acessa Auditoria e Briefing, bloqueado no Comercial
    r_aud = client.post(
        "/auth/login",
        json={"username": "auditoria", "password": "SenhaAud@2026", "next": "/audit/ui"},
    )
    assert r_aud.status_code == 200
    assert r_aud.json()["user"]["role"] == "auditoria"
    assert r_aud.json()["redirect"] == "/audit/ui"
    assert client.get("/audit/ui", follow_redirects=False).status_code == 200
    assert client.get("/audit/dashboard").status_code == 200
    assert client.get("/briefing/latest").status_code == 200
    assert client.get("/commercial/dashboard").status_code == 403
    r_comm_ui = client.get("/commercial/ui", follow_redirects=False)
    assert r_comm_ui.status_code == 303
    assert r_comm_ui.headers["location"] == "/audit/ui"

    # 4) Logout limpa cookie e volta a bloquear
    assert client.post("/auth/logout").status_code == 200
    assert client.get("/audit/dashboard").status_code == 403

    # 5) Login perfil comercial -> acessa Comercial, bloqueado na Auditoria
    r_com = client.post(
        "/auth/login",
        json={"username": "comercial", "password": "SenhaCom@2026"},
    )
    assert r_com.status_code == 200
    assert r_com.json()["redirect"] == "/commercial/ui"
    assert client.get("/commercial/dashboard").status_code == 200
    assert client.get("/audit/dashboard").status_code == 403
    assert client.post("/auth/logout").status_code == 200

    # 6) Login perfil diretoria (admin) -> acessa tudo (Portal, Auditoria, Briefing e Comercial)
    r_dir = client.post(
        "/auth/login",
        json={"username": "diretoria", "password": "SenhaDir@2026"},
    )
    assert r_dir.status_code == 200
    assert r_dir.json()["user"]["role"] == "admin"
    assert client.get("/", follow_redirects=False).status_code == 200
    assert client.get("/audit/dashboard").status_code == 200
    assert client.get("/commercial/dashboard").status_code == 200
    assert client.get("/auth/me").json()["authenticated"] is True
    assert client.post("/auth/logout").status_code == 200

    # 7) Retrocompatibilidade com integracoes via header X-Audit-Key / X-Commercial-Key
    assert client.get("/audit/dashboard", headers={"X-Audit-Key": "api-key-audit-legado"}).status_code == 200
    assert client.get("/commercial/dashboard", headers={"X-Commercial-Key": "api-key-comm-legado"}).status_code == 200


def test_central_operacional_sync_now_e_dossies_forenses_pdf_lgpd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi import FastAPI
    from intelligence.plugin import mount_gas4u

    monkeypatch.setenv("ENABLE_DAILY_SCHEDULER", "true")
    monkeypatch.setenv("DAILY_RUN_HOUR", "7")
    monkeypatch.setenv("DAILY_RUN_MINUTE", "0")

    db_path = tmp_path / "ops_pdf.db"
    store = IntelligenceStore(db_path)
    raw_cpf_cliente = "98765432100"
    raw_cpf_frentista = "11122233344"

    store.upsert_customers(
        [
            {"id_tx_pessoa": "P_PDF_1", "cpf": raw_cpf_cliente, "nome": "Cliente Suspeito PDF", "telefone": "+5581999997777"},
            {"id_tx_pessoa": "P_PDF_2", "cpf": "55566677788", "nome": "Conta Rede 2", "telefone": "+5581988886666"},
        ]
    )
    store.upsert_operations(
        [
            _make_op(
                5001, posto=425, posto_nome="Posto Enseada do Norte", pessoa="P_PDF_1",
                cliente_nome="Cliente Suspeito PDF", data_hora="2026-12-20 21:44:00",
                id_produto=1, produto="Gasolina Comum", litros=50.0, total=310.0, desconto=25.0,
                cpf_frentista=raw_cpf_frentista, nome_frentista="Joao Operador",
            ),
            _make_op(
                5002, posto=425, posto_nome="Posto Enseada do Norte", pessoa="P_PDF_1",
                cliente_nome="Cliente Suspeito PDF", data_hora="2026-12-20 21:45:10",
                id_produto=9, produto="Etanol Comum", litros=45.0, total=210.0, desconto=20.0,
                cpf_frentista=raw_cpf_frentista, nome_frentista="Joao Operador",
            ),
            _make_op(
                5003, posto=425, posto_nome="Posto Enseada do Norte", pessoa="P_PDF_1",
                cliente_nome="Cliente Suspeito PDF", data_hora="2026-12-20 21:46:20",
                id_produto=5, produto="Diesel S10", litros=60.0, total=360.0, desconto=30.0,
                cpf_frentista=raw_cpf_frentista, nome_frentista="Joao Operador",
            ),
            _make_op(
                5004, posto=425, posto_nome="Posto Enseada do Norte", pessoa="P_PDF_2",
                cliente_nome="Conta Rede 2", data_hora="2026-12-20 21:47:00",
                id_produto=1, produto="Gasolina Comum", litros=40.0, total=248.0, desconto=18.0,
                cpf_frentista=raw_cpf_frentista, nome_frentista="Joao Operador",
            ),
            _make_op(
                5005, posto=425, posto_nome="Posto Enseada do Norte", pessoa="P_PDF_2",
                cliente_nome="Conta Rede 2", data_hora="2026-12-20 21:48:00",
                id_produto=1, produto="Gasolina Comum", litros=42.0, total=260.0, desconto=19.0,
                cpf_frentista=raw_cpf_frentista, nome_frentista="Joao Operador",
            ),
            _make_op(
                5006, posto=425, posto_nome="Posto Enseada do Norte", pessoa="P_PDF_2",
                cliente_nome="Conta Rede 2", data_hora="2026-12-20 21:49:00",
                id_produto=1, produto="Gasolina Comum", litros=38.0, total=235.0, desconto=17.0,
                cpf_frentista=raw_cpf_frentista, nome_frentista="Joao Operador",
            ),
        ]
    )

    app = FastAPI()
    mount_gas4u(app, include_portal_root=True, db_path=db_path)
    client = TestClient(app)

    # 1) Sync manual em 1 clique (skip_sync=True para rodar offline com backup + motores + casos IA)
    r_sync = client.post(
        "/audit/system/sync-now",
        json={"sync_days": 2, "lookback_days": 30, "run_backup": True, "skip_sync": True},
    )
    assert r_sync.status_code == 200
    sync_body = r_sync.json()
    assert sync_body["status"] == "ok"
    assert sync_body["backup_arquivo"] and sync_body["backup_arquivo"].startswith("intelligence_")
    assert sync_body["resumo"]["casos_consolidados"] >= 1

    # 2) Status operacional reflete banco, agendador, backup e historico de execucoes
    r_st = client.get("/audit/system/status")
    assert r_st.status_code == 200
    st = r_st.json()
    assert st["banco"]["total_operacoes"] == 6
    assert st["banco"]["ultima_data"] == "2026-12-20"
    assert st["agendador"]["ativo"] is True
    assert st["agendador"]["horario"] == "07:00"
    assert st["ultimo_backup"] is not None
    assert len(st["ultimas_execucoes"]) >= 1
    assert st["ultimas_execucoes"][0]["status"] == "ok"
    assert st["ultimas_execucoes"][0]["resumo"]["trigger"] == "manual_ui"

    # 3) Dossie Forense em PDF de Caso Consolidado (valido + LGPD-safe)
    r_pdf_case = client.get("/audit/ai/cases/cliente:P_PDF_1/dossier.pdf")
    assert r_pdf_case.status_code == 200
    assert r_pdf_case.headers["content-type"] == "application/pdf"
    assert "dossie_caso_cliente_P_PDF_1.pdf" in r_pdf_case.headers.get("content-disposition", "")
    pdf_bytes = r_pdf_case.content
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    assert b"DOSSIE FORENSE DE AUDITORIA" in pdf_bytes
    assert b"Cliente Suspeito PDF" in pdf_bytes
    assert raw_cpf_cliente.encode("ascii") not in pdf_bytes
    assert raw_cpf_frentista.encode("ascii") not in pdf_bytes

    # 4) Dossie Forense em PDF da Rede do Frentista (valido + roteiro CFTV + LGPD-safe)
    nets = client.get("/audit/attendants/networks", params={"min_accounts": 2}).json()["redes"]
    assert len(nets) == 1
    att_key = nets[0]["attendant_key"]
    r_pdf_net = client.get(f"/audit/attendants/networks/{att_key}/dossier.pdf")
    assert r_pdf_net.status_code == 200
    assert r_pdf_net.headers["content-type"] == "application/pdf"
    net_pdf = r_pdf_net.content
    assert net_pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in net_pdf
    assert b"REDE DO FRENTISTA" in net_pdf
    assert b"Joao Operador" in net_pdf
    assert b"***.222.333-**" in net_pdf
    assert raw_cpf_frentista.encode("ascii") not in net_pdf
    assert raw_cpf_cliente.encode("ascii") not in net_pdf












