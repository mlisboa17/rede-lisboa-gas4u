"""Testes automatizados do router FastAPI (gasforyou_router.py)."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from gasforyou_client import GasForYouError, PostoCredencial, ProdutoMap
from gasforyou_router import (
    create_app,
    get_gasforyou_client,
    get_postos_map,
    get_produtos_loader,
)


class FakeGasForYouClient:
    """Stub assincrono do GasForYouClient para testar rotas sem rede."""

    def __init__(self) -> None:
        self.last_base_url: str | None = "https://gas4us1.txfuel.com.br/api"
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_on_cnpj: dict[str, GasForYouError] = {}
        self.next_error: GasForYouError | None = None

    async def status_por_posto(self, posto: PostoCredencial) -> dict[str, Any]:
        self.calls.append(("status_por_posto", {"id_posto": posto.id_posto_webposto}))
        if posto.cnpj in self.fail_on_cnpj:
            raise self.fail_on_cnpj[posto.cnpj]
        return {"status": "ok"}

    async def venda_validar_ou_registrar(
        self, cnpj: str, identificador: str, *, token: str, acao: str | None = None, **campos: Any
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "venda_validar_ou_registrar",
                {"cnpj": cnpj, "identificador": identificador, "token": token, "acao": acao, **campos},
            )
        )
        if self.next_error:
            raise self.next_error
        return {"status": "ok", "acao": acao, "token": token, "desconto": 5.25}

    async def venda_consultar(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        self.calls.append(("venda_consultar", {"cnpj": cnpj, **filtros}))
        if self.next_error:
            raise self.next_error
        return {"status": "ok", "data": [{"id_operacao": 101}]}

    async def venda_cancelar(self, cnpj: str, identificador: str, *, id_operacao: int) -> dict[str, Any]:
        self.calls.append(("venda_cancelar", {"cnpj": cnpj, "id_operacao": id_operacao}))
        if self.next_error:
            raise self.next_error
        return {"status": "ok", "cancelado": id_operacao}

    async def faturamento_app(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        self.calls.append(("faturamento_app", {"cnpj": cnpj, **filtros}))
        if self.next_error:
            raise self.next_error
        return {"status": "ok", "resume": {"total": 100.0}, "data": []}

    async def preco_bomba(self, cnpj: str, identificador: str, *, id_comb: int = 0) -> dict[str, Any]:
        self.calls.append(("preco_bomba", {"cnpj": cnpj, "id_comb": id_comb}))
        if self.next_error:
            raise self.next_error
        return {"status": "ok", "precos": [{"id_comb": 1, "preco": 5.89}]}

    async def atualizar_preco_bomba(
        self, cnpj: str, identificador: str, *, id_comb: int, preco_bomba: float
    ) -> dict[str, Any]:
        self.calls.append(("atualizar_preco_bomba", {"cnpj": cnpj, "id_comb": id_comb, "preco_bomba": preco_bomba}))
        if self.next_error:
            raise self.next_error
        return {"status": "ok", "id_comb": id_comb, "preco_bomba": preco_bomba}


@pytest.fixture()
def fake_env() -> tuple[TestClient, FakeGasForYouClient]:
    fake_client = FakeGasForYouClient()
    postos = {
        424: PostoCredencial(
            id_posto_webposto=424,
            nome="Posto Casa Caiada",
            cnpj="04284939000186",
            identificador="ID_424",
            localidade="Olinda/PE",
        ),
        426: PostoCredencial(
            id_posto_webposto=426,
            nome="Posto Doze Filial",
            cnpj="52308604000284",
            identificador="ID_426",
            localidade="Abreu e Lima/PE",
        ),
    }
    produtos_por_posto: dict[int, dict[str, ProdutoMap]] = {
        424: {
            "000004": ProdutoMap("000004", "Gasolina Comum", 1, "Gasolina Comum"),
            "000002": ProdutoMap("000002", "Gasolina Aditivada Grid", 2, "Gasolina Aditivada"),
        }
    }

    def fake_produtos_loader(id_posto: int) -> dict[str, ProdutoMap]:
        if id_posto not in produtos_por_posto:
            raise KeyError(f"Posto {id_posto} sem mapeamento de produtos.")
        return produtos_por_posto[id_posto]

    app = create_app()
    app.dependency_overrides[get_gasforyou_client] = lambda: fake_client
    app.dependency_overrides[get_postos_map] = lambda: postos
    app.dependency_overrides[get_produtos_loader] = lambda: fake_produtos_loader

    return TestClient(app), fake_client


def test_health_todos_postos_ok(fake_env: tuple[TestClient, FakeGasForYouClient]) -> None:
    client, _ = fake_env
    resp = client.get("/integrations/gasforyou/health")

    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["total_postos"] == 2
    assert body["postos_ok"] == 2
    assert body["postos"][0]["base_url"] == "https://gas4us1.txfuel.com.br/api"


def test_health_falha_parcial_retorna_ok_false(fake_env: tuple[TestClient, FakeGasForYouClient]) -> None:
    client, fake_client = fake_env
    fake_client.fail_on_cnpj["52308604000284"] = GasForYouError("Nao autorizado", status_code=401)

    resp = client.get("/integrations/gasforyou/health")

    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is False
    assert body["total_postos"] == 2
    assert body["postos_ok"] == 1
    falha = next(p for p in body["postos"] if p["id_posto_webposto"] == 426)
    assert falha["ok"] is False
    assert falha["upstream_status"] == 401


def test_health_posto_inexistente_retorna_404(fake_env: tuple[TestClient, FakeGasForYouClient]) -> None:
    client, _ = fake_env
    resp = client.get("/integrations/gasforyou/health", params={"id_posto_webposto": 999})
    assert resp.status_code == 404


def test_validar_venda_traduz_codigo_webposto_e_normaliza_campos(
    fake_env: tuple[TestClient, FakeGasForYouClient],
) -> None:
    client, fake_client = fake_env
    resp = client.post(
        "/integrations/gasforyou/venda/validar",
        json={
            "id_posto_webposto": 424,
            "token": "ABC999",
            "recebimento": "caixa",
            "cpf_frentista": "123.456.789-01",
            "placa": "abc1d23",
            "itens": [{"codigo_produto_webposto": "000004", "total_abast": 100.0}],
        },
    )

    assert resp.status_code == 200
    body = resp.json()
    assert body["acao"] == "validar"
    assert body["resultado"]["status"] == "ok"

    metodo, args = fake_client.calls[-1]
    assert metodo == "venda_validar_ou_registrar"
    assert args["acao"] == "validar"
    assert args["token"] == "ABC999"
    assert args["cpf_frentista"] == "12345678901"
    assert args["placa"] == "ABC1D23"
    assert args["id_comb1"] == 1
    assert args["total_abast1"] == 100.0


def test_registrar_venda_multiplos_itens_e_flags(fake_env: tuple[TestClient, FakeGasForYouClient]) -> None:
    client, fake_client = fake_env
    resp = client.post(
        "/integrations/gasforyou/venda/registrar",
        json={
            "id_posto_webposto": 424,
            "token": "TOK_REG",
            "recebimento": "app",
            "gerar_cashback": True,
            "gerar_pontos": False,
            "itens": [
                {"codigo_produto_webposto": "000004", "total_abast": 80.5},
                {"id_comb": 2, "total_abast": 45.0},
            ],
        },
    )

    assert resp.status_code == 200
    _, args = fake_client.calls[-1]
    assert args["acao"] == "registrar"
    assert args["id_comb1"] == 1
    assert args["total_abast1"] == 80.5
    assert args["id_comb2"] == 2
    assert args["total_abast2"] == 45.0
    assert args["gerar_cashback"] is True
    assert args["gerar_pontos"] is False


def test_registrar_venda_sem_itens_nem_outros_falha_422(fake_env: tuple[TestClient, FakeGasForYouClient]) -> None:
    client, _ = fake_env
    resp = client.post(
        "/integrations/gasforyou/venda/registrar",
        json={"id_posto_webposto": 424, "token": "TOK_VAZIO"},
    )
    assert resp.status_code == 422


def test_registrar_venda_posto_sem_mapa_de_produto_retorna_422(
    fake_env: tuple[TestClient, FakeGasForYouClient],
) -> None:
    client, _ = fake_env
    resp = client.post(
        "/integrations/gasforyou/venda/registrar",
        json={
            "id_posto_webposto": 426,
            "token": "TOK_426",
            "itens": [{"codigo_produto_webposto": "000004", "total_abast": 50.0}],
        },
    )
    assert resp.status_code == 422
    assert "426" in resp.json()["detail"]


def test_consultar_e_cancelar_venda(fake_env: tuple[TestClient, FakeGasForYouClient]) -> None:
    client, fake_client = fake_env

    resp_get = client.get(
        "/integrations/gasforyou/venda",
        params={"id_posto_webposto": 424, "data_ini": "2026-12-01", "data_fim": "2026-12-13"},
    )
    assert resp_get.status_code == 200
    assert resp_get.json()["resultado"]["data"] == [{"id_operacao": 101}]

    resp_del = client.delete("/integrations/gasforyou/venda/101", params={"id_posto_webposto": 424})
    assert resp_del.status_code == 200
    assert resp_del.json()["resultado"]["cancelado"] == 101
    assert fake_client.calls[-1] == ("venda_cancelar", {"cnpj": "04284939000186", "id_operacao": 101})


def test_faturamento_e_preco_bomba(fake_env: tuple[TestClient, FakeGasForYouClient]) -> None:
    client, fake_client = fake_env

    resp_fat = client.get(
        "/integrations/gasforyou/faturamento",
        params={"id_posto_webposto": 424, "data_inicial": "2026-12-01", "page": 2, "size": 25},
    )
    assert resp_fat.status_code == 200
    _, fat_args = fake_client.calls[-1]
    assert fat_args["page"] == 2
    assert fat_args["size"] == 25

    resp_preco_get = client.get("/integrations/gasforyou/preco-bomba", params={"id_posto_webposto": 424})
    assert resp_preco_get.status_code == 200

    resp_preco_put = client.put(
        "/integrations/gasforyou/preco-bomba",
        json={
            "id_posto_webposto": 424,
            "codigo_produto_webposto": "000002",
            "preco_bomba": 6.19,
        },
    )
    assert resp_preco_put.status_code == 200
    assert resp_preco_put.json()["id_comb"] == 2
    assert fake_client.calls[-1] == (
        "atualizar_preco_bomba",
        {"cnpj": "04284939000186", "id_comb": 2, "preco_bomba": 6.19},
    )


@pytest.mark.parametrize(
    ("upstream_code", "expected_http"),
    [
        (400, 400),
        (429, 429),
        (503, 503),
        (401, 502),
        (500, 502),
    ],
)
def test_mapeamento_de_erros_upstream(
    fake_env: tuple[TestClient, FakeGasForYouClient],
    upstream_code: int,
    expected_http: int,
) -> None:
    client, fake_client = fake_env
    fake_client.next_error = GasForYouError("erro simulado", status_code=upstream_code, payload={"err": True})

    resp = client.delete("/integrations/gasforyou/venda/55", params={"id_posto_webposto": 424})
    assert resp.status_code == expected_http
    detail = resp.json()["detail"]
    assert detail["upstream_status"] == upstream_code
    assert detail["upstream_payload"] == {"err": True}
