"""Testes unitarios para gasforyou_client.py (sem chamadas reais de rede)."""

from __future__ import annotations

import asyncio
import hashlib
from datetime import date

import httpx
import pytest

from gasforyou_client import GasForYouClient, GasForYouError, carregar_produtos, gerar_senha_dia


def test_gerar_senha_dia_normaliza_cnpj_e_gera_md5_esperado() -> None:
    dia = date(2026, 12, 13)
    esperado = hashlib.md5(b"ID_TESTE2026-12-1304284939000186").hexdigest()

    assert gerar_senha_dia("ID_TESTE", "04.284.939/0001-86", dia=dia) == esperado
    assert gerar_senha_dia("ID_TESTE", "04284939000186", dia=dia) == esperado


def test_client_exige_app_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GASFORYOU_APP_ID", raising=False)
    monkeypatch.setattr("gasforyou_client.GASFORYOU_APP_ID", None)

    async def _run() -> None:
        async with GasForYouClient(app_id=None) as client:
            with pytest.raises(GasForYouError, match="GASFORYOU_APP_ID"):
                await client.status("04284939000186", "ID_TESTE")

    asyncio.run(_run())


def test_client_failover_entre_hosts_e_registra_last_base_url() -> None:
    chamadas: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        chamadas.append(str(request.url).split("?")[0])
        if request.url.host == "host1.example":
            raise httpx.ConnectError("host1 fora do ar", request=request)
        if request.url.host == "host2.example":
            return httpx.Response(503, json={"erro": "indisponivel"})
        return httpx.Response(200, json={"status": "ok"})

    async def _run() -> None:
        client = GasForYouClient(
            app_id=46,
            base_urls=[
                "https://host1.example/api",
                "https://host2.example/api",
                "https://host3.example/api",
            ],
        )
        await client.aclose()
        client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            res = await client.status("04284939000186", "ID_TESTE")
            assert res == {"status": "ok"}
            assert client.last_base_url == "https://host3.example/api"
        finally:
            await client.aclose()

    asyncio.run(_run())
    assert chamadas == [
        "https://host1.example/api/v1/terceiro/status",
        "https://host2.example/api/v1/terceiro/status",
        "https://host3.example/api/v1/terceiro/status",
    ]


def test_client_nao_faz_failover_em_401() -> None:
    chamadas: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        chamadas.append(request.url.host)
        return httpx.Response(401, json={"erro": "nao autorizado"})

    async def _run() -> None:
        client = GasForYouClient(
            app_id=46,
            base_urls=["https://host1.example/api", "https://host2.example/api"],
        )
        await client.aclose()
        client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            with pytest.raises(GasForYouError) as exc_info:
                await client.status("04284939000186", "ID_ERRADO")
            assert exc_info.value.status_code == 401
        finally:
            await client.aclose()

    asyncio.run(_run())
    assert chamadas == ["host1.example"]


def test_venda_envia_parametros_na_query_string_com_formatacao_correta() -> None:
    capturado: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        capturado["method"] = request.method
        capturado["path"] = request.url.path
        capturado["params"] = dict(request.url.params)
        capturado["body"] = request.content
        return httpx.Response(200, json={"status": "ok", "id_operacao": 98765})

    async def _run() -> None:
        client = GasForYouClient(app_id=46, base_urls=["https://gas4us1.txfuel.com.br/api"])
        await client.aclose()
        client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            res = await client.venda_validar_ou_registrar(
                "04.284.939/0001-86",
                "ID_TESTE",
                token="TOK123",
                acao="registrar",
                id_comb1=1,
                total_abast1=150.5,
                gerar_cashback=True,
                gerar_pontos=False,
                data_ref=date(2026, 12, 13),
                campo_nulo=None,
            )
            assert res["id_operacao"] == 98765
        finally:
            await client.aclose()

    asyncio.run(_run())
    assert capturado["method"] == "POST"
    assert capturado["path"] == "/api/v1/terceiro/venda"
    assert capturado["body"] == b""
    params = capturado["params"]
    assert isinstance(params, dict)
    assert params["CNPJ"] == "04284939000186"
    assert params["A"] == "46"
    assert params["token"] == "TOK123"
    assert params["acao"] == "registrar"
    assert params["id_comb1"] == "1"
    assert params["total_abast1"] == "150.5"
    assert params["gerar_cashback"] == "S"
    assert params["gerar_pontos"] == "N"
    assert params["data_ref"] == "2026-12-13"
    assert "campo_nulo" not in params


def test_carregar_produtos_cobre_todos_os_9_postos_e_mapeamento_n_para_1() -> None:
    postos_esperados = (424, 425, 426, 427, 460, 461, 462, 463, 466)
    for id_posto in postos_esperados:
        mapa = carregar_produtos(id_posto)
        assert "000004" in mapa
        assert mapa["000004"].codigo_gasforyou == 1

    # Produtos especificos confirmados por posto
    assert carregar_produtos(425)["000257"].codigo_gasforyou == 4
    assert carregar_produtos(426)["000191"].codigo_gasforyou == 11
    assert carregar_produtos(426)["000222"].codigo_gasforyou == 7
    assert carregar_produtos(427)["000106"].codigo_gasforyou == 5
    assert carregar_produtos(461)["000106"].codigo_gasforyou == 5
    assert carregar_produtos(461)["000222"].codigo_gasforyou == 7
    assert "000002" not in carregar_produtos(466)

    # Mapeamento N:1 (codigos A PRAZO) no Auto Posto Globo (463)
    mapa_463 = carregar_produtos(463)
    assert mapa_463["000129"].codigo_gasforyou == 1
    assert mapa_463["000130"].codigo_gasforyou == 9
    assert mapa_463["000132"].codigo_gasforyou == 2
