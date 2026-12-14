"""
Router FastAPI para integracao WebPosto_API <-> GAS4YOU (TxFuel).

Pronto para ser plugado no projeto `WebPosto_API`:

    from fastapi import FastAPI
    from gasforyou_router import router as gasforyou_router

    app = FastAPI()
    app.include_router(gasforyou_router)

Endpoints expostos:
    - GET    /integrations/gasforyou/health
    - POST   /integrations/gasforyou/venda/validar
    - POST   /integrations/gasforyou/venda/registrar
    - GET    /integrations/gasforyou/venda
    - DELETE /integrations/gasforyou/venda/{id_operacao}
    - GET    /integrations/gasforyou/faturamento
    - GET    /integrations/gasforyou/preco-bomba
    - PUT    /integrations/gasforyou/preco-bomba
"""

from __future__ import annotations

from datetime import date
from typing import Any, AsyncIterator, Callable, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel, Field, model_validator

from gasforyou_client import (
    GasForYouClient,
    GasForYouError,
    PostoCredencial,
    ProdutoMap,
    carregar_postos,
    carregar_produtos,
)

router = APIRouter(prefix="/integrations/gasforyou", tags=["GAS4YOU"])

ProdutosLoader = Callable[[int], dict[str, ProdutoMap]]
HTTP_422 = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)


# ---------------------------------------------------------------------------
# Dependencias injetaveis (facilitam integracao no WebPosto_API e testes)
# ---------------------------------------------------------------------------


async def get_gasforyou_client() -> AsyncIterator[GasForYouClient]:
    async with GasForYouClient() as client:
        yield client


def get_postos_map() -> dict[int, PostoCredencial]:
    return {posto.id_posto_webposto: posto for posto in carregar_postos()}


def get_produtos_loader() -> ProdutosLoader:
    return carregar_produtos


# ---------------------------------------------------------------------------
# Helpers internos
# ---------------------------------------------------------------------------


def _obter_posto(id_posto_webposto: int, postos: dict[int, PostoCredencial]) -> PostoCredencial:
    posto = postos.get(id_posto_webposto)
    if posto is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Posto WebPosto {id_posto_webposto} nao cadastrado nas credenciais GAS4YOU.",
        )
    return posto


def _resolver_id_comb(
    id_posto_webposto: int,
    id_comb: Optional[int],
    codigo_produto_webposto: Optional[str],
    produtos_loader: ProdutosLoader,
) -> int:
    if id_comb is not None:
        return id_comb

    if not codigo_produto_webposto:
        raise HTTPException(
            status_code=HTTP_422,
            detail="Informe 'id_comb' ou 'codigo_produto_webposto'.",
        )

    try:
        mapa = produtos_loader(id_posto_webposto)
    except (KeyError, FileNotFoundError) as exc:
        raise HTTPException(
            status_code=HTTP_422,
            detail=str(exc),
        ) from exc

    produto = mapa.get(codigo_produto_webposto)
    if produto is None:
        raise HTTPException(
            status_code=HTTP_422,
            detail=(
                f"Produto WebPosto '{codigo_produto_webposto}' nao mapeado para o posto "
                f"{id_posto_webposto} em produtos_gasforyou.json."
            ),
        )
    return produto.codigo_gasforyou


def _tratar_erro_gasforyou(exc: GasForYouError) -> HTTPException:
    if exc.status_code == 400:
        http_status = status.HTTP_400_BAD_REQUEST
    elif exc.status_code == 429:
        http_status = status.HTTP_429_TOO_MANY_REQUESTS
    elif exc.status_code == 503:
        http_status = status.HTTP_503_SERVICE_UNAVAILABLE
    else:
        http_status = status.HTTP_502_BAD_GATEWAY

    return HTTPException(
        status_code=http_status,
        detail={
            "message": str(exc),
            "upstream_status": exc.status_code,
            "upstream_payload": exc.payload,
        },
    )


def _limpar_digitos(valor: Optional[str]) -> Optional[str]:
    if valor is None:
        return None
    digitos = "".join(ch for ch in valor if ch.isdigit())
    return digitos or None


# ---------------------------------------------------------------------------
# Schemas Pydantic v2
# ---------------------------------------------------------------------------


class ItemAbastecimento(BaseModel):
    """Um item de combustivel no abastecimento (ate 5 itens por venda)."""

    id_comb: Optional[int] = Field(
        default=None,
        ge=1,
        description="Codigo do combustivel na GAS4YOU (tabela 1). Se omitido, usa codigo_produto_webposto.",
    )
    codigo_produto_webposto: Optional[str] = Field(
        default=None,
        min_length=1,
        description="Codigo interno do produto no WebPosto (ex.: '000004'), traduzido por posto.",
    )
    total_abast: float = Field(
        ...,
        gt=0,
        description="Valor bruto do abastecimento em R$ (sem desconto).",
    )

    @model_validator(mode="after")
    def validar_identificacao_combustivel(self) -> "ItemAbastecimento":
        if self.id_comb is None and not self.codigo_produto_webposto:
            raise ValueError("Informe 'id_comb' ou 'codigo_produto_webposto'.")
        return self


class VendaBaseRequest(BaseModel):
    id_posto_webposto: int = Field(..., ge=1, description="ID do posto no WebPosto (ex.: 424).")
    token: str = Field(..., min_length=1, description="Token gerado pelo cliente no app GAS4YOU.")
    recebimento: Optional[Literal["app", "caixa"]] = Field(
        default=None,
        description="Canal de recebimento ('app' ou 'caixa').",
    )
    cpf_caixa: Optional[str] = Field(default=None, description="CPF do operador de caixa (apenas digitos ou formatado).")
    cpf_frentista: Optional[str] = Field(default=None, description="CPF do frentista (apenas digitos ou formatado).")
    placa: Optional[str] = Field(default=None, description="Placa do veiculo.")
    quilometragem: Optional[int] = Field(default=None, ge=0, description="Quilometragem do veiculo.")
    itens: list[ItemAbastecimento] = Field(
        default_factory=list,
        max_length=5,
        description="Lista de ate 5 abastecimentos (convertidos em id_comb1..5 e total_abast1..5).",
    )
    total_outros: Optional[float] = Field(
        default=None,
        ge=0,
        description="Valor de outros produtos/conveniencia sem desconto (em R$).",
    )


class VendaValidarRequest(VendaBaseRequest):
    """Payload para POST /integrations/gasforyou/venda/validar (nao debita desconto)."""


class VendaRegistrarRequest(VendaBaseRequest):
    """Payload para POST /integrations/gasforyou/venda/registrar (efetiva a venda/desconto)."""

    gerar_cashback: Optional[bool] = None
    gerar_pontos: Optional[bool] = None
    gerar_sorte: Optional[bool] = None

    @model_validator(mode="after")
    def validar_itens_ou_outros(self) -> "VendaRegistrarRequest":
        if not self.itens and (self.total_outros is None or self.total_outros <= 0):
            raise ValueError("Para registrar uma venda, informe ao menos um item em 'itens' ou 'total_outros' > 0.")
        return self


class AtualizarPrecoBombaRequest(BaseModel):
    id_posto_webposto: int = Field(..., ge=1)
    id_comb: Optional[int] = Field(default=None, ge=1)
    codigo_produto_webposto: Optional[str] = Field(default=None, min_length=1)
    preco_bomba: float = Field(..., gt=0, description="Preco de bomba em R$.")

    @model_validator(mode="after")
    def validar_combustivel(self) -> "AtualizarPrecoBombaRequest":
        if self.id_comb is None and not self.codigo_produto_webposto:
            raise ValueError("Informe 'id_comb' ou 'codigo_produto_webposto'.")
        return self


class PostoHealthStatus(BaseModel):
    id_posto_webposto: int
    nome: str
    localidade: Optional[str] = None
    ok: bool
    base_url: Optional[str] = None
    upstream_status: Optional[int] = None
    detail: Any = None


class HealthResponse(BaseModel):
    ok: bool
    total_postos: int
    postos_ok: int
    postos: list[PostoHealthStatus]


def _montar_campos_venda(
    payload: VendaBaseRequest,
    produtos_loader: ProdutosLoader,
) -> dict[str, Any]:
    campos: dict[str, Any] = {}

    if payload.recebimento is not None:
        campos["recebimento"] = payload.recebimento
    if cpf_caixa := _limpar_digitos(payload.cpf_caixa):
        campos["cpf_caixa"] = cpf_caixa
    if cpf_frentista := _limpar_digitos(payload.cpf_frentista):
        campos["cpf_frentista"] = cpf_frentista
    if payload.placa:
        campos["placa"] = payload.placa.strip().upper()
    if payload.quilometragem is not None:
        campos["quilometragem"] = payload.quilometragem
    if payload.total_outros is not None:
        campos["total_outros"] = round(payload.total_outros, 2)

    for idx, item in enumerate(payload.itens, start=1):
        id_comb = _resolver_id_comb(
            payload.id_posto_webposto,
            item.id_comb,
            item.codigo_produto_webposto,
            produtos_loader,
        )
        campos[f"id_comb{idx}"] = id_comb
        campos[f"total_abast{idx}"] = round(item.total_abast, 2)

    if isinstance(payload, VendaRegistrarRequest):
        if payload.gerar_cashback is not None:
            campos["gerar_cashback"] = payload.gerar_cashback
        if payload.gerar_pontos is not None:
            campos["gerar_pontos"] = payload.gerar_pontos
        if payload.gerar_sorte is not None:
            campos["gerar_sorte"] = payload.gerar_sorte

    return campos


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/health", response_model=HealthResponse)
async def health_check(
    id_posto_webposto: Optional[int] = Query(
        default=None,
        ge=1,
        description="Se informado, testa apenas esse posto; caso contrario testa todos os cadastrados.",
    ),
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
) -> HealthResponse:
    alvo = [_obter_posto(id_posto_webposto, postos)] if id_posto_webposto is not None else list(postos.values())

    resultados: list[PostoHealthStatus] = []
    for posto in alvo:
        try:
            resp = await client.status_por_posto(posto)
            resultados.append(
                PostoHealthStatus(
                    id_posto_webposto=posto.id_posto_webposto,
                    nome=posto.nome,
                    localidade=posto.localidade,
                    ok=True,
                    base_url=client.last_base_url,
                    detail=resp,
                )
            )
        except GasForYouError as exc:
            resultados.append(
                PostoHealthStatus(
                    id_posto_webposto=posto.id_posto_webposto,
                    nome=posto.nome,
                    localidade=posto.localidade,
                    ok=False,
                    upstream_status=exc.status_code,
                    detail=str(exc),
                )
            )

    postos_ok = sum(1 for r in resultados if r.ok)
    return HealthResponse(
        ok=postos_ok == len(resultados) and len(resultados) > 0,
        total_postos=len(resultados),
        postos_ok=postos_ok,
        postos=resultados,
    )


@router.post("/venda/validar")
async def validar_venda(
    payload: VendaValidarRequest,
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
    produtos_loader: ProdutosLoader = Depends(get_produtos_loader),
) -> dict[str, Any]:
    """Valida um token de desconto GAS4YOU sem efetivar a venda."""
    posto = _obter_posto(payload.id_posto_webposto, postos)
    campos = _montar_campos_venda(payload, produtos_loader)
    try:
        resultado = await client.venda_validar_ou_registrar(
            posto.cnpj,
            posto.identificador,
            token=payload.token,
            acao="validar",
            **campos,
        )
    except GasForYouError as exc:
        raise _tratar_erro_gasforyou(exc) from exc

    return {
        "id_posto_webposto": posto.id_posto_webposto,
        "acao": "validar",
        "base_url": client.last_base_url,
        "resultado": resultado,
    }


@router.post("/venda/registrar")
async def registrar_venda(
    payload: VendaRegistrarRequest,
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
    produtos_loader: ProdutosLoader = Depends(get_produtos_loader),
) -> dict[str, Any]:
    """Registra e efetiva uma venda com desconto GAS4YOU."""
    posto = _obter_posto(payload.id_posto_webposto, postos)
    campos = _montar_campos_venda(payload, produtos_loader)
    try:
        resultado = await client.venda_validar_ou_registrar(
            posto.cnpj,
            posto.identificador,
            token=payload.token,
            acao="registrar",
            **campos,
        )
    except GasForYouError as exc:
        raise _tratar_erro_gasforyou(exc) from exc

    return {
        "id_posto_webposto": posto.id_posto_webposto,
        "acao": "registrar",
        "base_url": client.last_base_url,
        "resultado": resultado,
    }


@router.get("/venda")
async def consultar_vendas(
    id_posto_webposto: int = Query(..., ge=1),
    data_ini: Optional[date] = Query(default=None),
    data_fim: Optional[date] = Query(default=None),
    id_comb: Optional[int] = Query(default=None, ge=0),
    id_venda: Optional[int] = Query(default=None, ge=0),
    recebimento: Optional[Literal["app", "caixa"]] = Query(default=None),
    cpf_caixa: Optional[str] = Query(default=None),
    cpf_frentista: Optional[str] = Query(default=None),
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
) -> dict[str, Any]:
    """Consulta vendas registradas na GAS4YOU para o posto informado."""
    posto = _obter_posto(id_posto_webposto, postos)
    try:
        resultado = await client.venda_consultar(
            posto.cnpj,
            posto.identificador,
            data_ini=data_ini,
            data_fim=data_fim,
            id_comb=id_comb,
            id_venda=id_venda,
            recebimento=recebimento,
            cpf_caixa=_limpar_digitos(cpf_caixa),
            cpf_frentista=_limpar_digitos(cpf_frentista),
        )
    except GasForYouError as exc:
        raise _tratar_erro_gasforyou(exc) from exc

    return {
        "id_posto_webposto": posto.id_posto_webposto,
        "base_url": client.last_base_url,
        "resultado": resultado,
    }


@router.delete("/venda/{id_operacao}")
async def cancelar_venda(
    id_operacao: int,
    id_posto_webposto: int = Query(..., ge=1),
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
) -> dict[str, Any]:
    """Cancela uma venda/operacao GAS4YOU ja registrada."""
    posto = _obter_posto(id_posto_webposto, postos)
    try:
        resultado = await client.venda_cancelar(
            posto.cnpj,
            posto.identificador,
            id_operacao=id_operacao,
        )
    except GasForYouError as exc:
        raise _tratar_erro_gasforyou(exc) from exc

    return {
        "id_posto_webposto": posto.id_posto_webposto,
        "id_operacao": id_operacao,
        "base_url": client.last_base_url,
        "resultado": resultado,
    }


@router.get("/faturamento")
async def consultar_faturamento(
    id_posto_webposto: int = Query(..., ge=1),
    data_inicial: Optional[date] = Query(default=None),
    data_final: Optional[date] = Query(default=None),
    id_produto: Optional[int] = Query(default=None, ge=1),
    id_tx_pessoa: Optional[int] = Query(default=None, ge=1),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=50),
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
) -> dict[str, Any]:
    """Consulta relatorio de faturamento/abastecimentos com desconto (paginado)."""
    posto = _obter_posto(id_posto_webposto, postos)
    try:
        resultado = await client.faturamento_app(
            posto.cnpj,
            posto.identificador,
            data_inicial=data_inicial,
            data_final=data_final,
            id_produto=id_produto,
            id_tx_pessoa=id_tx_pessoa,
            page=page,
            size=size,
        )
    except GasForYouError as exc:
        raise _tratar_erro_gasforyou(exc) from exc

    return {
        "id_posto_webposto": posto.id_posto_webposto,
        "base_url": client.last_base_url,
        "resultado": resultado,
    }


@router.get("/preco-bomba")
async def consultar_preco_bomba(
    id_posto_webposto: int = Query(..., ge=1),
    id_comb: int = Query(default=0, ge=0, description="0 para todos os combustiveis."),
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
) -> dict[str, Any]:
    """Consulta precos de bomba cadastrados na GAS4YOU."""
    posto = _obter_posto(id_posto_webposto, postos)
    try:
        resultado = await client.preco_bomba(
            posto.cnpj,
            posto.identificador,
            id_comb=id_comb,
        )
    except GasForYouError as exc:
        raise _tratar_erro_gasforyou(exc) from exc

    return {
        "id_posto_webposto": posto.id_posto_webposto,
        "base_url": client.last_base_url,
        "resultado": resultado,
    }


@router.put("/preco-bomba")
async def atualizar_preco_bomba(
    payload: AtualizarPrecoBombaRequest,
    client: GasForYouClient = Depends(get_gasforyou_client),
    postos: dict[int, PostoCredencial] = Depends(get_postos_map),
    produtos_loader: ProdutosLoader = Depends(get_produtos_loader),
) -> dict[str, Any]:
    """Atualiza o preco de bomba de um combustivel na GAS4YOU."""
    posto = _obter_posto(payload.id_posto_webposto, postos)
    id_comb = _resolver_id_comb(
        payload.id_posto_webposto,
        payload.id_comb,
        payload.codigo_produto_webposto,
        produtos_loader,
    )
    try:
        resultado = await client.atualizar_preco_bomba(
            posto.cnpj,
            posto.identificador,
            id_comb=id_comb,
            preco_bomba=round(payload.preco_bomba, 4),
        )
    except GasForYouError as exc:
        raise _tratar_erro_gasforyou(exc) from exc

    return {
        "id_posto_webposto": posto.id_posto_webposto,
        "id_comb": id_comb,
        "base_url": client.last_base_url,
        "resultado": resultado,
    }


def create_app() -> FastAPI:
    """Factory opcional para executar ou testar o router isoladamente."""
    app = FastAPI(title="WebPosto <-> GAS4YOU Integration", version="1.0.0")
    app.include_router(router)
    return app
