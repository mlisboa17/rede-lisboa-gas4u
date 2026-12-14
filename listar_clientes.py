"""
Extrai a base de clientes GAS4YOU a partir do historico de abastecimentos
com desconto (`faturamento_app`), pra todos os postos cadastrados em
postos_gasforyou.json.

Por que `faturamento_app` e nao `fidelidadeParceiro`: o retorno desse
endpoint ja veio confirmado na doc que voce colou (id_tx_pessoa, pessoa,
placa, dados_cartao, saldo, cartao, limite por operacao) — da pra montar a
base de clientes com dado real, um cliente por `id_tx_pessoa`, com a operacao
mais recente de cada um. O endpoint `fidelidadeParceiro` tambem existe no
cliente (`client.fidelidade_parceiro(...)`) mas o formato de retorno dele
nao foi confirmado ainda; se quiser, rodamos os dois e comparamos.

Uso:
    pip install httpx
    export GASFORYOU_APP_ID=46
    python listar_clientes.py                     # todos os 9 postos, tudo desde 1980
    python listar_clientes.py --desde 2025-01-01   # so abastecimentos a partir dessa data
    python listar_clientes.py --postos 424,426,427 # so os postos prioritarios

Saida: clientes_gasforyou.csv (um cliente por linha, com o(s) posto(s) onde
ele abasteceu) + clientes_gasforyou_raw.json (todas as operacoes cruas, caso
precise re-processar sem bater na API de novo).

IMPORTANTE: rode isto de uma maquina com acesso real a internet (seu PC ou o
servidor do WebPosto_API) — o ambiente onde eu gerei este script nao tem
saida de rede liberada para os dominios da GAS4YOU, entao nao consigo
executar por aqui.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
from datetime import date
from pathlib import Path

from gasforyou_client import GasForYouClient, GasForYouError, carregar_postos

SAIDA_CSV = Path(__file__).parent / "clientes_gasforyou.csv"
SAIDA_JSON = Path(__file__).parent / "clientes_gasforyou_raw.json"

MAX_PAGINAS_POR_POSTO = 500  # trava de seguranca contra loop infinito


async def buscar_operacoes_do_posto(
    client: GasForYouClient, posto, data_inicial: date | None, size: int = 50
) -> list[dict]:
    """Pagina faturamento_app ate acabar os registros para 1 posto."""
    operacoes: list[dict] = []
    page = 1
    while page <= MAX_PAGINAS_POR_POSTO:
        try:
            resultado = await client.faturamento_app(
                posto.cnpj,
                posto.identificador,
                data_inicial=data_inicial,
                page=page,
                size=size,
            )
        except GasForYouError as exc:
            print(f"  [{posto.nome}] ERRO pagina {page}: {exc.status_code} {exc}")
            break

        linhas = resultado.get("data") or []
        for linha in linhas:
            linha["_posto_webposto"] = posto.id_posto_webposto
            linha["_posto_nome"] = posto.nome
        operacoes.extend(linhas)

        param = resultado.get("param") or {}
        total_paginas = param.get("_pages")
        if total_paginas:
            if page >= total_paginas:
                break
        elif len(linhas) < size:
            # sem metadado de paginacao: paramos quando a pagina vier incompleta
            break

        page += 1

    return operacoes


def consolidar_clientes(operacoes: list[dict]) -> list[dict]:
    """
    Reduz a lista de operacoes a 1 linha por cliente (id_tx_pessoa), mantendo
    o registro mais recente (por data_hora_operacao) e a lista de postos onde
    ele abasteceu.
    """
    clientes: dict[str, dict] = {}
    for op in operacoes:
        id_pessoa = str(op.get("id_tx_pessoa") or "")
        if not id_pessoa or id_pessoa == "0":
            continue

        atual = clientes.setdefault(
            id_pessoa,
            {
                "id_tx_pessoa": id_pessoa,
                "pessoa": "",
                "placa": "",
                "dados_cartao": "",
                "_ultima_operacao": "",
                "_postos": set(),
            },
        )
        atual["_postos"].add(op.get("_posto_nome", ""))

        data_op = op.get("data_hora_operacao") or ""
        if data_op >= atual["_ultima_operacao"]:
            atual["pessoa"] = op.get("pessoa", "")
            atual["placa"] = (op.get("placa") or "").strip()
            atual["dados_cartao"] = op.get("dados_cartao", "")
            atual["_ultima_operacao"] = data_op

    linhas = []
    for c in clientes.values():
        c["postos"] = "; ".join(sorted(p for p in c["_postos"] if p))
        del c["_postos"]
        linhas.append(c)

    linhas.sort(key=lambda c: c["pessoa"] or "")
    return linhas


async def main(desde: date | None, postos_filtro: set[int] | None) -> None:
    postos = carregar_postos()
    if postos_filtro:
        postos = [p for p in postos if p.id_posto_webposto in postos_filtro]

    todas_operacoes: list[dict] = []
    async with GasForYouClient() as client:
        for posto in postos:
            print(f"Buscando {posto.nome} ({posto.id_posto_webposto})...")
            operacoes = await buscar_operacoes_do_posto(client, posto, desde)
            print(f"  -> {len(operacoes)} operacoes")
            todas_operacoes.extend(operacoes)

    SAIDA_JSON.write_text(json.dumps(todas_operacoes, ensure_ascii=False, indent=2), encoding="utf-8")

    clientes = consolidar_clientes(todas_operacoes)
    with SAIDA_CSV.open("w", newline="", encoding="utf-8-sig") as f:
        campos = ["id_tx_pessoa", "pessoa", "placa", "dados_cartao", "_ultima_operacao", "postos"]
        writer = csv.DictWriter(f, fieldnames=campos)
        writer.writeheader()
        writer.writerows(clientes)

    print(f"\n{len(clientes)} clientes unicos em {len(todas_operacoes)} operacoes.")
    print(f"CSV: {SAIDA_CSV}")
    print(f"JSON bruto: {SAIDA_JSON}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desde", type=str, default=None, help="data inicial aaaa-mm-dd (padrao: tudo)")
    parser.add_argument("--postos", type=str, default=None, help="lista de codigos separados por virgula, ex.: 424,426,427")
    args = parser.parse_args()

    desde = date.fromisoformat(args.desde) if args.desde else None
    postos_filtro = {int(p) for p in args.postos.split(",")} if args.postos else None

    asyncio.run(main(desde, postos_filtro))
