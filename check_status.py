"""
Testa a conectividade com a GAS4YOU para todos os postos cadastrados em
postos_gasforyou.json, usando o endpoint /v1/terceiro/status.

Uso:
    export GASFORYOU_APP_ID=<id do aplicativo fornecido pela GAS4YOU>
    python check_status.py

Ou, dentro do FastAPI (WebPosto_API), exponha isso como uma rota de
diagnostico, ex.: GET /integrations/gasforyou/health
"""

import asyncio
import os

from gasforyou_client import GasForYouClient, GasForYouError, carregar_postos


async def main() -> None:
    if not os.getenv("GASFORYOU_APP_ID"):
        print(
            "AVISO: variavel GASFORYOU_APP_ID nao definida. Todas as chamadas "
            "vao falhar com 401 ate que o 'A' (id do aplicativo) seja "
            "obtido junto ao usuario master do estabelecimento na GAS4YOU.\n"
        )

    postos = carregar_postos()
    base_urls_ativas: list[str] = []
    async with GasForYouClient() as client:
        for posto in postos:
            label = f"[{posto.id_posto_webposto:>3}] {posto.nome} ({posto.localidade})"
            try:
                resultado = await client.status(posto.cnpj, posto.identificador)
                base_url = client.last_base_url or "desconhecida"
                if base_url not in base_urls_ativas:
                    base_urls_ativas.append(base_url)
                print(f"{label} -> OK [{base_url}]: {resultado}")
            except GasForYouError as exc:
                print(f"{label} -> ERRO ({exc.status_code}): {exc}")

    if base_urls_ativas:
        print(f"\nBase URL(s) ativa(s): {', '.join(base_urls_ativas)}")


if __name__ == "__main__":
    asyncio.run(main())
