"""
Cliente HTTP assincrono para a API de Abastecimentos do WebPosto (Quality Automacao
ou servidor intermediario `WebPosto_API`).

Busca abastecimentos por intervalo de datas (`/INTEGRACAO/V1/ABASTECIMENTOS` por
padrao, configuravel via `WEBPOSTO_ABASTECIMENTOS_PATH`), com paginacao automatica
por `ultimoCodigo`, resolucao de filial por CNPJ ou `empresaCodigo`, e entrega os
registros prontos para cruzar o nome/CPF do frentista com a tabela `operations`.

Variaveis de ambiente (.env):
    WEBPOSTO_API_BASE_URL       Ex.: https://web.qualityautomacao.com.br (ou URL do WebPosto_API)
    WEBPOSTO_API_KEY            Token/chave de integracao do WebPosto
    WEBPOSTO_ABASTECIMENTOS_PATH Padrao: /INTEGRACAO/V1/ABASTECIMENTOS
    WEBPOSTO_API_AUTH_MODE      both (padrao: header X-API-Key + query chave), header, query, bearer
    WEBPOSTO_API_LIMIT          Limite por pagina (padrao: 2000)
    WEBPOSTO_API_TIMEOUT        Timeout em segundos (padrao: 30)
    WEBPOSTO_EMPRESA_MAP        JSON opcional {"1": 424, "2": 425, ...}
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Optional

import httpx

from intelligence.config import ROOT_DIR, clean_digits


class WebPostoApiError(Exception):
    """Erro de configuracao, conectividade ou HTTP ao consultar a API do WebPosto."""

    def __init__(self, message: str, *, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _load_dotenv_if_needed(env_path: Path = ROOT_DIR / ".env") -> None:
    """Carrega variaveis WEBPOSTO_* do arquivo .env local se ainda nao estiverem no ambiente."""
    if not env_path.exists():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key.startswith("WEBPOSTO_") and key not in os.environ and val:
                os.environ[key] = val
    except OSError:
        pass


def load_station_lookup_maps(
    postos_path: Path = ROOT_DIR / "postos_gasforyou.json",
) -> tuple[dict[str, int], dict[int, int], dict[int, int]]:
    """
    Retorna 3 mapas a partir de `postos_gasforyou.json` (e `WEBPOSTO_EMPRESA_MAP`):
      - cnpj_to_posto: {"14digits": id_posto_webposto}
      - empresa_to_posto: {empresa_codigo: id_posto_webposto}
      - posto_to_empresa: {id_posto_webposto: empresa_codigo}
    """
    cnpj_to_posto: dict[str, int] = {}
    empresa_to_posto: dict[int, int] = {}
    posto_to_empresa: dict[int, int] = {}

    if postos_path.exists():
        try:
            data = json.loads(postos_path.read_text(encoding="utf-8"))
            postos = data.get("postos") if isinstance(data, dict) else data
            if isinstance(postos, list):
                for item in postos:
                    pid = item.get("id_posto_webposto")
                    if pid is None:
                        continue
                    pid_int = int(pid)
                    empresa_to_posto[pid_int] = pid_int
                    cnpj = clean_digits(item.get("cnpj"))
                    if cnpj:
                        cnpj_to_posto[cnpj] = pid_int
                    cod_int = str(item.get("codigo_interno_webposto") or "")
                    m = re.search(r"(\d+)", cod_int)
                    if m:
                        emp_num = int(m.group(1))
                        empresa_to_posto.setdefault(emp_num, pid_int)
                        posto_to_empresa.setdefault(pid_int, emp_num)
        except (OSError, ValueError, TypeError):
            pass

    custom_map_raw = os.getenv("WEBPOSTO_EMPRESA_MAP", "").strip()
    if custom_map_raw:
        try:
            parsed = json.loads(custom_map_raw)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    emp_k = int(k)
                    pid_v = int(v)
                    empresa_to_posto[emp_k] = pid_v
                    posto_to_empresa[pid_v] = emp_k
        except (ValueError, TypeError):
            pass

    return cnpj_to_posto, empresa_to_posto, posto_to_empresa


@dataclass
class WebPostoApiConfig:
    base_url: str = ""
    api_key: str = ""
    abastecimentos_path: str = "/INTEGRACAO/V1/ABASTECIMENTOS"
    auth_mode: str = "both"  # both | header | query | bearer
    page_limit: int = 2000
    timeout: float = 30.0
    cnpj_to_posto: dict[str, int] = field(default_factory=dict)
    empresa_to_posto: dict[int, int] = field(default_factory=dict)
    posto_to_empresa: dict[int, int] = field(default_factory=dict)

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url.strip())

    @classmethod
    def from_env(cls, *, postos_path: Path = ROOT_DIR / "postos_gasforyou.json") -> "WebPostoApiConfig":
        _load_dotenv_if_needed()
        base_url = (os.getenv("WEBPOSTO_API_BASE_URL") or "").strip().rstrip("/")
        api_key = (
            os.getenv("WEBPOSTO_API_KEY")
            or os.getenv("WEBPOSTO_CHAVE")
            or os.getenv("WEBPOSTO_TOKEN")
            or ""
        ).strip()
        path = (os.getenv("WEBPOSTO_ABASTECIMENTOS_PATH") or "/INTEGRACAO/V1/ABASTECIMENTOS").strip()
        if path and not path.startswith("/"):
            path = "/" + path
        auth_mode = (os.getenv("WEBPOSTO_API_AUTH_MODE") or "both").strip().lower()
        if auth_mode not in ("both", "header", "query", "bearer"):
            auth_mode = "both"
        try:
            page_limit = max(1, min(5000, int(os.getenv("WEBPOSTO_API_LIMIT", "2000"))))
        except ValueError:
            page_limit = 2000
        try:
            timeout = max(5.0, float(os.getenv("WEBPOSTO_API_TIMEOUT", "30")))
        except ValueError:
            timeout = 30.0

        cnpj_map, emp_map, posto_emp_map = load_station_lookup_maps(postos_path)
        return cls(
            base_url=base_url,
            api_key=api_key,
            abastecimentos_path=path,
            auth_mode=auth_mode,
            page_limit=page_limit,
            timeout=timeout,
            cnpj_to_posto=cnpj_map,
            empresa_to_posto=emp_map,
            posto_to_empresa=posto_emp_map,
        )

    def public_status(self) -> dict[str, Any]:
        """Resumo seguro de configuracao (nunca expoe a chave/token)."""
        return {
            "configurado": self.is_configured,
            "base_url": self.base_url or None,
            "abastecimentos_path": self.abastecimentos_path,
            "auth_mode": self.auth_mode,
            "tem_chave": bool(self.api_key),
            "page_limit": self.page_limit,
            "postos_mapeados": len(self.posto_to_empresa),
        }


def _extract_records_from_payload(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in ("resultados", "abastecimentos", "data", "items", "registros", "content", "lista"):
            val = payload.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


def _extract_record_code(rec: dict[str, Any]) -> Optional[int]:
    for key in ("codigo", "abastecimentoCodigo", "codigoAbastecimento", "id", "idAbastecimento", "sequencial"):
        val = rec.get(key)
        if val not in (None, ""):
            try:
                return int(val)
            except (TypeError, ValueError):
                continue
    return None


class WebPostoApiClient:
    """Cliente assincrono para consultar abastecimentos na API do WebPosto."""

    def __init__(
        self,
        config: Optional[WebPostoApiConfig] = None,
        *,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.config = config or WebPostoApiConfig.from_env()
        self._transport = transport
        self._client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self) -> "WebPostoApiClient":
        self._client = httpx.AsyncClient(
            timeout=self.config.timeout,
            transport=self._transport,
        )
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _build_auth(self) -> tuple[dict[str, str], dict[str, Any]]:
        headers: dict[str, str] = {"Accept": "application/json"}
        params: dict[str, Any] = {}
        key = self.config.api_key
        if not key:
            return headers, params

        mode = self.config.auth_mode
        if mode in ("both", "header"):
            headers["X-API-Key"] = key
        if mode in ("both", "query"):
            params["chave"] = key
        if mode == "bearer":
            headers["Authorization"] = f"Bearer {key}"
        return headers, params

    async def fetch_abastecimentos(
        self,
        *,
        data_inicial: date,
        data_final: date,
        empresa_codigo: Optional[int] = None,
        max_pages: int = 50,
    ) -> list[dict[str, Any]]:
        """
        Consulta todos os abastecimentos no periodo via paginacao `ultimoCodigo` + `limite`.
        """
        if not self.config.is_configured:
            raise WebPostoApiError(
                "API do WebPosto nao configurada. Defina WEBPOSTO_API_BASE_URL e WEBPOSTO_API_KEY no arquivo .env."
            )

        own_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=self.config.timeout, transport=self._transport)

        url = f"{self.config.base_url}{self.config.abastecimentos_path}"
        headers, base_auth_params = self._build_auth()
        all_records: list[dict[str, Any]] = []
        ultimo_codigo: Optional[int] = None

        try:
            for _ in range(max_pages):
                params: dict[str, Any] = {
                    **base_auth_params,
                    "dataInicial": data_inicial.isoformat(),
                    "dataFinal": data_final.isoformat(),
                    "limite": self.config.page_limit,
                }
                if empresa_codigo is not None:
                    params["empresaCodigo"] = empresa_codigo
                if ultimo_codigo is not None:
                    params["ultimoCodigo"] = ultimo_codigo

                try:
                    resp = await client.get(url, params=params, headers=headers)
                except httpx.HTTPError as exc:
                    raise WebPostoApiError(f"Falha de rede ao consultar WebPosto API ({url}): {exc}") from exc

                if resp.status_code >= 400:
                    snippet = resp.text[:240].strip()
                    raise WebPostoApiError(
                        f"WebPosto API retornou HTTP {resp.status_code}: {snippet}",
                        status_code=resp.status_code,
                    )

                try:
                    payload = resp.json()
                except ValueError as exc:
                    raise WebPostoApiError(f"Resposta nao-JSON da WebPosto API: {resp.text[:160]}") from exc

                batch = _extract_records_from_payload(payload)
                if not batch:
                    break

                all_records.extend(batch)

                if len(batch) < self.config.page_limit:
                    break

                codes = [c for c in (_extract_record_code(r) for r in batch) if c is not None]
                if not codes:
                    break
                next_code = max(codes)
                if ultimo_codigo is not None and next_code <= ultimo_codigo:
                    break
                ultimo_codigo = next_code
        finally:
            if own_client:
                await client.aclose()

        return all_records
