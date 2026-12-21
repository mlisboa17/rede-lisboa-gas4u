"""
Cliente assincrono para a API de Integracao de Terceiros da GAS4YOU (TxFuel).

Endpoints e parametros conferidos contra a Postman Collection oficial
("GAS4US", exportada por voce) — ver README.md deste pacote para o mapeamento
completo endpoint -> metodo -> parametros.

Uso tipico dentro do WebPosto_API (FastAPI + httpx + Pydantic v2):

    from gasforyou_client import GasForYouClient, GasForYouError

    client = GasForYouClient()
    try:
        resultado = await client.status(cnpj="04284939000186", identificador="...")
    except GasForYouError as exc:
        ...
    finally:
        await client.aclose()

Ou, para checar todos os postos cadastrados de uma vez, use `check_status.py`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Optional

import httpx

logger = logging.getLogger("gasforyou_client")

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

# A doc lista dois hosts de producao (txfuel.com.br); a Postman Collection
# oficial que voce exportou usa um terceiro (app.gas4us.com) como url_base
# padrao. Deixamos os tres — o cliente tenta em ordem e usa o primeiro que
# responder. Rode check_status.py pra ver qual(is) realmente estao no ar.
GASFORYOU_BASE_URLS = [
    "https://gas4us1.txfuel.com.br/api",
    "https://gas4us2.txfuel.com.br/api",
    "https://app.gas4us.com/ws/api",
]

# id do aplicativo (parametro "A"). Confirmado = 46 na tela Integracoes >
# Gas4Us do posto Casa Caiada (424) — ver README.md sobre confirmar nos
# demais postos.
GASFORYOU_APP_ID = os.getenv("GASFORYOU_APP_ID")

DEFAULT_CREDENTIALS_PATH = Path(__file__).parent / "postos_gasforyou.json"
DEFAULT_PRODUTOS_PATH = Path(__file__).parent / "produtos_gasforyou.json"

# Paths confirmados na Postman Collection oficial "GAS4US".
ENDPOINTS = {
    "status": "/v1/terceiro/status",
    "agenda_posto": "/v1/terceiro/agendaPosto",
    "credito": "/v1/terceiro/credito",
    "faturamento_app": "/v1/terceiro/faturamentoApp",
    "fidelidade_cupom": "/v1/terceiro/fidelidadeCupom",
    "fidelidade_extrato": "/v1/terceiro/fidelidadeExtrato",
    "fidelidade_parceiro": "/v1/terceiro/fidelidadeParceiro",
    "financeiro_saldo": "/v1/terceiro/financeiroRelatorioSaldo",
    "movimento": "/v1/terceiro/movimento",
    "preco_aplicativo": "/v1/terceiro/precoAplicativo",
    "preco_bomba": "/v1/terceiro/precoBomba",
    "tabelas": "/v1/terceiro/tabelas",
    "transferencia": "/v1/terceiro/transferencia",
    "transferencia_credito": "/v1/terceiro/transferenciaCredito",
    "venda": "/v1/terceiro/venda",
}

_RETURN_CODE_MESSAGES = {
    400: "Requisicao errada: parametro ausente ou em formato invalido.",
    401: "Nao autorizado: confira CNPJ, SENHA do dia e o A (id do aplicativo).",
    404: "Nao encontrado: endpoint incorreto.",
    405: "Metodo HTTP nao suportado para este endpoint.",
    429: "Limite de requisicoes ultrapassado. Aguarde alguns minutos.",
    500: "Erro interno da GAS4YOU. Acionar suporte se persistir.",
    503: "Servico da GAS4YOU indisponivel no momento.",
}


class GasForYouError(RuntimeError):
    """Erro ao chamar a API da GAS4YOU."""

    def __init__(self, message: str, status_code: Optional[int] = None, payload: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload


@dataclass
class PostoCredencial:
    """Credenciais de um posto/estabelecimento na GAS4YOU."""

    id_posto_webposto: int
    nome: str
    cnpj: str
    identificador: str
    codigo_interno_webposto: Optional[str] = None
    localidade: Optional[str] = None

    @property
    def cnpj_numerico(self) -> str:
        """CNPJ apenas com digitos, como a GAS4YOU espera."""
        return "".join(ch for ch in self.cnpj if ch.isdigit())


def resolve_postos_path(path: Path | str = DEFAULT_CREDENTIALS_PATH) -> Path:
    """Resolve caminho de postos_gasforyou.json aceitando POSTOS_GASFORYOU_PATH e volume /data."""
    p = Path(path)
    if p != DEFAULT_CREDENTIALS_PATH:
        return p
    env_path = os.getenv("POSTOS_GASFORYOU_PATH", "").strip()
    if env_path and Path(env_path).exists():
        return Path(env_path)
    if p.exists():
        return p
    data_fallback = Path(__file__).parent / "data" / "postos_gasforyou.json"
    if data_fallback.exists():
        return data_fallback
    return p


def carregar_postos(path: Path | str = DEFAULT_CREDENTIALS_PATH) -> list[PostoCredencial]:
    """Le postos_gasforyou.json e devolve a lista de credenciais por posto."""
    resolved = resolve_postos_path(path)
    data = json.loads(resolved.read_text(encoding="utf-8"))
    return [
        PostoCredencial(
            id_posto_webposto=p["id_posto_webposto"],
            nome=p["nome"],
            cnpj=p["cnpj"],
            identificador=p["identificador"],
            codigo_interno_webposto=p.get("codigo_interno_webposto"),
            localidade=p.get("localidade"),
        )
        for p in data["postos"]
    ]


@dataclass
class ProdutoMap:
    """Mapeamento entre um codigo de produto interno do WebPosto e o
    codigo/descricao equivalente no catalogo da GAS4YOU."""

    codigo_interno_webposto: str
    descricao_interna: str
    codigo_gasforyou: int
    descricao_gasforyou: str


def carregar_produtos(
    id_posto_webposto: int | str, path: Path | str = DEFAULT_PRODUTOS_PATH
) -> dict[str, ProdutoMap]:
    """
    Le produtos_gasforyou.json e devolve, PARA UM POSTO ESPECIFICO, um dict
    indexado pelo codigo interno do WebPosto (ex.: "000004") -> ProdutoMap.

    O catalogo NAO e igual em todos os postos (confirmado: Casa Caiada nao
    vende GNV nem diesel, Doze Filial vende) — por isso e obrigatorio
    informar o posto.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    posto = data["postos"].get(str(id_posto_webposto))
    if posto is None:
        raise KeyError(
            f"Posto {id_posto_webposto} nao tem mapeamento de produtos em {path}. "
            "Abra Integracoes > Gas4Us nesse posto no WebPosto e adicione."
        )
    return {
        p["codigo_interno_webposto"]: ProdutoMap(
            codigo_interno_webposto=p["codigo_interno_webposto"],
            descricao_interna=p["descricao_interna"],
            codigo_gasforyou=p["codigo_gasforyou"],
            descricao_gasforyou=p["descricao_gasforyou"],
        )
        for p in posto["produtos"]
    }


def gerar_senha_dia(identificador: str, cnpj: str, dia: Optional[date] = None) -> str:
    """
    Gera a SENHA do dia: md5(identificador || aaaa-mm-dd || CNPJ).

    Confere com o pre-request script (CryptoJS.MD5) da Postman Collection
    oficial e com o exemplo da documentacao.
    """
    dia = dia or date.today()
    cnpj_numerico = "".join(ch for ch in cnpj if ch.isdigit())
    texto = f"{identificador}{dia.isoformat()}{cnpj_numerico}"
    return hashlib.md5(texto.encode("utf-8")).hexdigest()


def _valor(v: Any) -> str:
    """Converte um valor de filtro para string no formato que a GAS4YOU espera."""
    if isinstance(v, date):
        return v.isoformat()
    if isinstance(v, bool):
        return "S" if v else "N"
    return str(v)


class GasForYouClient:
    """Cliente HTTP assincrono para os endpoints /v1/terceiro/... da GAS4YOU."""

    def __init__(
        self,
        app_id: Optional[int] = None,
        base_urls: Optional[list[str]] = None,
        timeout: float = 15.0,
    ):
        self.app_id = app_id if app_id is not None else (os.getenv("GASFORYOU_APP_ID") or GASFORYOU_APP_ID)
        self.base_urls = base_urls or GASFORYOU_BASE_URLS
        self.last_base_url: Optional[str] = None
        # trust_env=False evita que proxies de ambiente quebrem a chamada
        # (mesmo padrao ja usado no cliente webPosto do projeto).
        self._http = httpx.AsyncClient(timeout=timeout, trust_env=False)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "GasForYouClient":
        return self

    async def __aexit__(self, *exc_info) -> None:
        await self.aclose()

    # -- montagem de parametros -------------------------------------------------

    def _params_base(self, cnpj: str, identificador: str) -> dict[str, str]:
        if not self.app_id:
            raise GasForYouError(
                "GASFORYOU_APP_ID nao configurado. Solicite o 'A' (id do "
                "aplicativo) ao usuario master do estabelecimento na GAS4YOU "
                "e defina a variavel de ambiente GASFORYOU_APP_ID."
            )
        return {
            "CNPJ": "".join(ch for ch in cnpj if ch.isdigit()),
            "SENHA": gerar_senha_dia(identificador, cnpj),
            "A": str(self.app_id),
        }

    def _params(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, str]:
        """
        Base (CNPJ/SENHA/A) + qualquer filtro opcional cujo valor nao seja
        None. Use os nomes de campo exatamente como a Postman Collection /
        doc da GAS4YOU documenta (ex.: data_inicial, id_tx_pessoa, etc.).
        """
        params = self._params_base(cnpj, identificador)
        for chave, valor in filtros.items():
            if valor is not None:
                params[chave] = _valor(valor)
        return params

    # -- transporte ---------------------------------------------------------

    async def _request(self, method: str, endpoint: str, params: dict[str, str]) -> dict[str, Any]:
        """
        Faz a requisicao em `endpoint` tentando cada base_url em sequencia
        (failover). Todos os parametros vao via query string, inclusive em
        POST/PUT/DELETE — e assim que a Postman Collection oficial da
        GAS4YOU faz (corpo sempre vazio). Levanta GasForYouError com o
        status HTTP e a mensagem oficial da tabela de retornos em caso de
        erro.
        """
        ultimo_erro: Optional[Exception] = None
        for base_url in self.base_urls:
            url = f"{base_url}{endpoint}"
            try:
                resp = await self._http.request(method, url, params=params)
            except httpx.HTTPError as exc:
                logger.warning("Falha de rede em %s: %s", url, exc)
                ultimo_erro = exc
                continue

            if resp.status_code == 200:
                self.last_base_url = base_url
                return resp.json()

            mensagem = _RETURN_CODE_MESSAGES.get(
                resp.status_code, f"Erro HTTP {resp.status_code} nao mapeado."
            )
            # 400/401/404/405 nao adianta tentar o outro host — sao erros da
            # requisicao em si, nao de disponibilidade do host.
            if resp.status_code in (400, 401, 404, 405):
                raise GasForYouError(mensagem, status_code=resp.status_code, payload=_safe_json(resp))

            logger.warning("GAS4YOU respondeu %s em %s: %s", resp.status_code, url, mensagem)
            ultimo_erro = GasForYouError(mensagem, status_code=resp.status_code, payload=_safe_json(resp))

        if isinstance(ultimo_erro, GasForYouError):
            raise ultimo_erro
        raise GasForYouError(f"Nao foi possivel contatar nenhum host da GAS4YOU: {ultimo_erro}")

    async def get_paginado(
        self, endpoint: str, cnpj: str, identificador: str, page: int = 1, size: int = 50, **extra_params: Any
    ) -> dict[str, Any]:
        """
        Helper generico de paginacao (param `size` 1-50, retorno com objeto
        `param` contendo _size/_pages/_page/_count) para qualquer endpoint
        que suporte paginacao.
        """
        params = self._params(cnpj, identificador, page=page, size=size, **extra_params)
        return await self._request("GET", endpoint, params)

    # -- status ---------------------------------------------------------------

    async def status(self, cnpj: str, identificador: str) -> dict[str, Any]:
        """GET /v1/terceiro/status — tambem serve pra validar CNPJ + SENHA do dia."""
        params = self._params(cnpj, identificador)
        return await self._request("GET", ENDPOINTS["status"], params)

    async def status_por_posto(self, posto: PostoCredencial) -> dict[str, Any]:
        return await self.status(cnpj=posto.cnpj, identificador=posto.identificador)

    # -- agenda do posto (precos por dia/hora) --------------------------------

    async def agenda_posto(
        self, cnpj: str, identificador: str, *, id_posto: Optional[int] = None, id_produto: Optional[int] = None
    ) -> dict[str, Any]:
        """GET /v1/terceiro/agendaPosto"""
        params = self._params(cnpj, identificador, id_posto=id_posto, id_produto=id_produto)
        return await self._request("GET", ENDPOINTS["agenda_posto"], params)

    async def atualizar_agenda_posto(
        self,
        cnpj: str,
        identificador: str,
        *,
        dia_da_semana: Optional[int] = None,
        hora: Optional[str] = None,
        id_posto: Optional[int] = None,
        id_produto: Optional[int] = None,
        valor: Optional[float] = None,
    ) -> dict[str, Any]:
        """
        PUT /v1/terceiro/agendaPosto

        dia_da_semana: 0=domingo ... 6=sabado. hora: "00:00","04:00","08:00",
        "12:00","16:00","20:00".
        """
        params = self._params(
            cnpj,
            identificador,
            dia_da_semana=dia_da_semana,
            hora=hora,
            id_posto=id_posto,
            id_produto=id_produto,
            valor=valor,
        )
        return await self._request("PUT", ENDPOINTS["agenda_posto"], params)

    # -- credito ---------------------------------------------------------------

    async def credito(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/credito

        Filtros aceitos: data_operacao_inicial/final, data_situacao_inicial/
        final, faturamento, fraude, id_tx_pessoa, meio_pagamento, parcelado,
        tipo, valor_inicial/final.
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["credito"], params)

    # -- faturamento (abastecimentos com desconto) -----------------------------

    async def faturamento_app(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/faturamentoApp

        Relatorio de abastecimentos/faturamento com desconto de fidelidade —
        retorno no formato {"resume": {...}, "data": [...], "status": "ok"}.

        Filtros aceitos: caixa_app, data_inicial/final, fraude,
        id_posto_convenio, id_produto, id_tx_estabelecimento, id_tx_pessoa,
        id_tx_rede, valor_inicial/final.
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["faturamento_app"], params)

    # -- fidelidade: cupom, extrato, parceiro ----------------------------------

    async def fidelidade_cupom(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/fidelidadeCupom — consulta cupons de fidelidade.

        Filtros aceitos: ativo (S/N), data_consumo_inicial/final,
        data_troca_inicial/final, id_fidelidade_parceiro,
        limite_ano/mes/semana/dia/geral/pessoa_inicial/final,
        valor_custo_inicial/final, valor_troca_inicial/final.
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["fidelidade_cupom"], params)

    async def fidelidade_cupom_validar_ou_registrar(
        self,
        cnpj: str,
        identificador: str,
        *,
        id_tx_pessoa: int,
        token: str,
        acao: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        POST /v1/terceiro/fidelidadeCupom

        Valida ou registra o consumo de um cupom. `token` e gerado no
        aplicativo do cliente (GAS4YOU) na hora da compra. `acao`:
        "validar" (so checa, nao debita) ou "registrar" (efetiva o consumo).
        """
        params = self._params(cnpj, identificador, id_tx_pessoa=id_tx_pessoa, token=token, acao=acao)
        return await self._request("POST", ENDPOINTS["fidelidade_cupom"], params)

    async def fidelidade_extrato(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/fidelidadeExtrato

        Filtros aceitos: data_inicial/final, id_fidelidade_parceiro,
        id_tx_pessoa.
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["fidelidade_extrato"], params)

    async def fidelidade_parceiro(
        self, cnpj: str, identificador: str, *, ativo: Optional[str] = None, id_tx_pessoa: Optional[int] = None
    ) -> dict[str, Any]:
        """GET /v1/terceiro/fidelidadeParceiro"""
        params = self._params(cnpj, identificador, ativo=ativo, id_tx_pessoa=id_tx_pessoa)
        return await self._request("GET", ENDPOINTS["fidelidade_parceiro"], params)

    # -- financeiro / transferencias -------------------------------------------

    async def financeiro_saldo(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/financeiroRelatorioSaldo

        Filtros aceitos: id_tx_pessoa, saldo_inicial/final, situacao.
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["financeiro_saldo"], params)

    async def transferencia(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/transferencia

        Filtros aceitos: data_transferencia_inicial/final,
        id_tx_estabelecimento, situacao, valor_inicial/final.
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["transferencia"], params)

    async def transferencia_credito(
        self,
        cnpj: str,
        identificador: str,
        *,
        id_tx_estabelecimento: Optional[int] = None,
        meio_pagamento_id: Optional[int] = None,
    ) -> dict[str, Any]:
        """GET /v1/terceiro/transferenciaCredito"""
        params = self._params(
            cnpj, identificador, id_tx_estabelecimento=id_tx_estabelecimento, meio_pagamento_id=meio_pagamento_id
        )
        return await self._request("GET", ENDPOINTS["transferencia_credito"], params)

    # -- movimento (operacoes, filtro mais completo) ---------------------------

    async def movimento(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/movimento

        Filtros aceitos (todos opcionais): bandeira, caixa, cashback,
        data_operacao_inicial/final, data_situacao_inicial/final, fraude,
        id_meio_pagamento, id_operacao, id_posto_convenio, id_produto,
        id_tx_estabelecimento, id_tx_pessoa, id_tx_rede, limite,
        litros_inicial/final, manual, meio_pagamento_id,
        meio_pagamento_proprio, operacao, operacao_contrapartida_id, placa,
        valor_inicial/final.
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["movimento"], params)

    # -- precos e tabelas -------------------------------------------------------

    async def preco_aplicativo(self, cnpj: str, identificador: str, *, id_comb: int = 0) -> dict[str, Any]:
        """GET /v1/terceiro/precoAplicativo — id_comb=0 para todos os combustiveis."""
        params = self._params(cnpj, identificador, id_comb=id_comb)
        return await self._request("GET", ENDPOINTS["preco_aplicativo"], params)

    async def preco_bomba(self, cnpj: str, identificador: str, *, id_comb: int = 0) -> dict[str, Any]:
        """GET /v1/terceiro/precoBomba — id_comb=0 para todos os combustiveis."""
        params = self._params(cnpj, identificador, id_comb=id_comb)
        return await self._request("GET", ENDPOINTS["preco_bomba"], params)

    async def atualizar_preco_bomba(
        self, cnpj: str, identificador: str, *, id_comb: int, preco_bomba: float
    ) -> dict[str, Any]:
        """PUT /v1/terceiro/precoBomba — id_comb (tabela 1) e obrigatorio."""
        params = self._params(cnpj, identificador, id_comb=id_comb, preco_bomba=preco_bomba)
        return await self._request("PUT", ENDPOINTS["preco_bomba"], params)

    async def tabelas(self, cnpj: str, identificador: str, *, id_tabela: int) -> dict[str, Any]:
        """GET /v1/terceiro/tabelas — ex.: id_tabela=1 para o catalogo de combustiveis."""
        params = self._params(cnpj, identificador, id_tabela=id_tabela)
        return await self._request("GET", ENDPOINTS["tabelas"], params)

    # -- venda: o core da integracao de desconto no abastecimento --------------

    async def venda_consultar(self, cnpj: str, identificador: str, **filtros: Any) -> dict[str, Any]:
        """
        GET /v1/terceiro/venda

        Filtros aceitos: cpf_caixa, cpf_frentista (so numeros, ou em branco
        pra todos), data_ini/data_fim, id_comb, id_venda (0 = todas),
        recebimento ("caixa", "app" ou em branco pra todos).
        """
        params = self._params(cnpj, identificador, **filtros)
        return await self._request("GET", ENDPOINTS["venda"], params)

    async def venda_validar_ou_registrar(
        self,
        cnpj: str,
        identificador: str,
        *,
        token: str,
        acao: Optional[str] = None,
        **campos: Any,
    ) -> dict[str, Any]:
        """
        POST /v1/terceiro/venda

        `token` (gerado no app do cliente) e obrigatorio. `acao`: "validar"
        (so confere, nao efetiva) ou "registrar" (efetiva a venda/desconto).

        Campos opcionais aceitos em `campos`: cpf_caixa, cpf_frentista,
        gerar_cashback (S/N), gerar_pontos (S/N), gerar_sorte (S/N),
        id_comb1..id_comb5, placa, quilometragem, recebimento ("app" ou
        "caixa"), total_abast1..total_abast5 (sem desconto, em R$),
        total_outros (sem desconto, em R$).

        Ex.:
            await client.venda_validar_ou_registrar(
                cnpj, identificador, token=token_do_app, acao="registrar",
                recebimento="app", id_comb1=1, total_abast1=50.00,
            )
        """
        params = self._params(cnpj, identificador, token=token, acao=acao, **campos)
        return await self._request("POST", ENDPOINTS["venda"], params)

    async def venda_cancelar(self, cnpj: str, identificador: str, *, id_operacao: int) -> dict[str, Any]:
        """DELETE /v1/terceiro/venda — cancela a venda/operacao informada."""
        params = self._params(cnpj, identificador, id_operacao=id_operacao)
        return await self._request("DELETE", ENDPOINTS["venda"], params)


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return resp.text
