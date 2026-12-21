"""
Cliente HTTP assincrono para a API de Integracao do WebPosto (Quality Automacao:
`https://web.qualityautomacao.com.br`) ou servidor intermediario `WebPosto_API`.

Fluxo automatico por token configurado (suporta 1 token ou varios tokens da rede):
1. `GET /INTEGRACAO/V1/EMPRESAS` -> mapeia `empresaCodigo` -> `id_posto_webposto`
   automaticamente cruzando o `cnpj` com `postos_gasforyou.json`.
2. `GET /INTEGRACAO/V1/FUNCIONARIOS` -> carrega catalogo `funcionarioCodigo -> {nome, cpf}`.
3. `GET /INTEGRACAO/V1/ABASTECIMENTOS` -> pagina por `ultimoCodigo` + `limite`,
   enriquece cada abastecimento com `nome_frentista`, `cpf_frentista` e `id_posto`,
   pronto para cruzar com as operacoes da GAS4YOU no SQLite.

Variaveis de ambiente aceitas (.env):
    webposto_apiintegracao      Token UUID de um posto (ou varios: webposto_apiintegracao_425=...)
    WEBPOSTO_API_KEY            Alias padrao para token unico
    WEBPOSTO_API_KEYS           Lista de tokens separados por virgula/ponto-e-virgula
    WEBPOSTO_API_BASE_URL       Padrao: https://web.qualityautomacao.com.br
    WEBPOSTO_ABASTECIMENTOS_PATH Padrao: /INTEGRACAO/V1/ABASTECIMENTOS
    WEBPOSTO_API_AUTH_MODE      both (padrao: header X-API-Key + query chave), header, query, bearer
    WEBPOSTO_API_LIMIT          Limite por pagina (padrao: 2000)
    WEBPOSTO_API_TIMEOUT        Timeout em segundos (padrao: 30)
    WEBPOSTO_EMPRESA_MAP        JSON opcional {"74014": 426, ...}
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Optional

import httpx

from intelligence.config import ROOT_DIR, clean_digits

DEFAULT_WEBPOSTO_BASE_URL = "https://web.qualityautomacao.com.br"


class WebPostoApiError(Exception):
    """Erro de configuracao, conectividade ou HTTP ao consultar a API do WebPosto."""

    def __init__(self, message: str, *, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _read_dotenv_webposto_vars(env_path: Path = ROOT_DIR / ".env") -> dict[str, str]:
    """Le variaveis ligadas ao WebPosto do arquivo .env local sem sobrescrever os.environ."""
    found: dict[str, str] = {}
    if not env_path.exists():
        return found
    try:
        for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key.upper().startswith("WEBPOSTO_") and val:
                found[key] = val
    except OSError:
        pass
    return found


def _collect_api_keys(env_vars: dict[str, str]) -> list[str]:
    """Coleta todos os tokens WebPosto unicos configurados (unico, lista ou por posto)."""
    keys: list[str] = []

    def _add(raw_val: str) -> None:
        for part in re.split(r"[,;\s]+", raw_val.strip()):
            tok = part.strip()
            if tok and tok not in keys:
                keys.append(tok)

    # Prioriza os.environ e complementa com .env
    merged: dict[str, str] = dict(env_vars)
    for k, v in os.environ.items():
        if k.upper().startswith("WEBPOSTO_") and v.strip():
            merged[k] = v.strip()

    for k, v in sorted(merged.items()):
        ku = k.upper()
        if ku in (
            "WEBPOSTO_API_KEY",
            "WEBPOSTO_API_KEYS",
            "WEBPOSTO_CHAVE",
            "WEBPOSTO_TOKEN",
            "WEBPOSTO_APIINTEGRACAO",
        ) or ku.startswith("WEBPOSTO_APIINTEGRACAO_") or ku.startswith("WEBPOSTO_TOKEN_") or ku.startswith("WEBPOSTO_CHAVE_"):
            _add(v)

    return keys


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

    if not postos_path.exists():
        env_pp = os.getenv("POSTOS_GASFORYOU_PATH", "").strip()
        if env_pp and Path(env_pp).exists():
            postos_path = Path(env_pp)
        elif (ROOT_DIR / "data" / "postos_gasforyou.json").exists():
            postos_path = ROOT_DIR / "data" / "postos_gasforyou.json"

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
    base_url: str = DEFAULT_WEBPOSTO_BASE_URL
    api_key: str = ""
    api_keys: list[str] = field(default_factory=list)
    abastecimentos_path: str = "/INTEGRACAO/V1/ABASTECIMENTOS"
    funcionarios_path: str = "/INTEGRACAO/V1/FUNCIONARIOS"
    empresas_path: str = "/INTEGRACAO/V1/EMPRESAS"
    clientes_path: str = "/INTEGRACAO/V1/CLIENTES"
    auth_mode: str = "both"  # both | header | query | bearer
    page_limit: int = 2000
    timeout: float = 60.0
    cnpj_to_posto: dict[str, int] = field(default_factory=dict)
    empresa_to_posto: dict[int, int] = field(default_factory=dict)
    posto_to_empresa: dict[int, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.api_key and self.api_key not in self.api_keys:
            self.api_keys = [self.api_key, *self.api_keys]
        elif not self.api_key and self.api_keys:
            self.api_key = self.api_keys[0]

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url.strip()) and bool(self.api_keys)

    @classmethod
    def from_env(
        cls,
        *,
        postos_path: Path = ROOT_DIR / "postos_gasforyou.json",
        env_path: Path = ROOT_DIR / ".env",
    ) -> "WebPostoApiConfig":
        dotenv_vars = _read_dotenv_webposto_vars(env_path)
        api_keys = _collect_api_keys(dotenv_vars)

        def _get(name: str, default: str = "") -> str:
            return (os.getenv(name) or dotenv_vars.get(name) or default).strip()

        base_url = _get("WEBPOSTO_API_BASE_URL", DEFAULT_WEBPOSTO_BASE_URL if api_keys else "").rstrip("/")
        path = _get("WEBPOSTO_ABASTECIMENTOS_PATH", "/INTEGRACAO/V1/ABASTECIMENTOS")
        if path and not path.startswith("/"):
            path = "/" + path
        func_path = _get("WEBPOSTO_FUNCIONARIOS_PATH", "/INTEGRACAO/V1/FUNCIONARIOS")
        if func_path and not func_path.startswith("/"):
            func_path = "/" + func_path
        emp_path = _get("WEBPOSTO_EMPRESAS_PATH", "/INTEGRACAO/V1/EMPRESAS")
        if emp_path and not emp_path.startswith("/"):
            emp_path = "/" + emp_path

        auth_mode = _get("WEBPOSTO_API_AUTH_MODE", "both").lower()
        if auth_mode not in ("both", "header", "query", "bearer"):
            auth_mode = "both"
        try:
            page_limit = max(1, min(2000, int(_get("WEBPOSTO_API_LIMIT", "2000"))))
        except ValueError:
            page_limit = 2000
        try:
            timeout = max(5.0, float(_get("WEBPOSTO_API_TIMEOUT", "60")))
        except ValueError:
            timeout = 60.0

        cnpj_map, emp_map, posto_emp_map = load_station_lookup_maps(postos_path)
        return cls(
            base_url=base_url,
            api_key=api_keys[0] if api_keys else "",
            api_keys=api_keys,
            abastecimentos_path=path,
            funcionarios_path=func_path,
            empresas_path=emp_path,
            auth_mode=auth_mode,
            page_limit=page_limit,
            timeout=timeout,
            cnpj_to_posto=cnpj_map,
            empresa_to_posto=emp_map,
            posto_to_empresa=posto_emp_map,
        )

    def public_status(self) -> dict[str, Any]:
        """Resumo seguro de configuracao (nunca expoe as chaves/tokens)."""
        return {
            "configurado": self.is_configured,
            "base_url": self.base_url or None,
            "abastecimentos_path": self.abastecimentos_path,
            "auth_mode": self.auth_mode,
            "tem_chave": bool(self.api_keys),
            "qtd_tokens": len(self.api_keys),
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


def _extract_next_cursor(payload: Any, batch: list[dict[str, Any]]) -> Optional[int]:
    if isinstance(payload, dict) and payload.get("ultimoCodigo") not in (None, ""):
        try:
            return int(payload["ultimoCodigo"])
        except (TypeError, ValueError):
            pass
    codes: list[int] = []
    for rec in batch:
        for key in ("codigo", "abastecimentoCodigo", "funcionarioCodigo", "empresaCodigo", "id"):
            val = rec.get(key)
            if val not in (None, ""):
                try:
                    codes.append(int(val))
                    break
                except (TypeError, ValueError):
                    continue
    return max(codes) if codes else None


class WebPostoApiClient:
    """Cliente assincrono para consultar empresas, funcionarios e abastecimentos na API do WebPosto."""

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

    def _build_auth(self, key: str) -> tuple[dict[str, str], dict[str, Any]]:
        headers: dict[str, str] = {"Accept": "application/json"}
        params: dict[str, Any] = {}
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

    async def _paginated_get(
        self,
        client: httpx.AsyncClient,
        *,
        path: str,
        api_key: str,
        extra_params: Optional[dict[str, Any]] = None,
        limit: Optional[int] = None,
        max_pages: int = 80,
    ) -> list[dict[str, Any]]:
        url = f"{self.config.base_url}{path}"
        headers, base_auth_params = self._build_auth(api_key)
        page_limit = limit or self.config.page_limit
        all_records: list[dict[str, Any]] = []
        ultimo_codigo: Optional[int] = None

        for _ in range(max_pages):
            params: dict[str, Any] = {
                **base_auth_params,
                **(extra_params or {}),
                "limite": page_limit,
            }
            if ultimo_codigo is not None:
                params["ultimoCodigo"] = ultimo_codigo

            resp = None
            last_exc: Optional[Exception] = None
            for attempt in range(3):
                try:
                    resp = await client.get(url, params=params, headers=headers)
                    last_exc = None
                    break
                except httpx.HTTPError as exc:
                    last_exc = exc
                    if attempt < 2:
                        await asyncio.sleep(1.5 * (attempt + 1))
            if last_exc is not None or resp is None:
                raise WebPostoApiError(
                    f"Falha de rede ao consultar WebPosto API ({url}): {type(last_exc).__name__}: {last_exc}"
                ) from last_exc

            if resp.status_code >= 400:
                snippet = resp.text[:240].strip()
                raise WebPostoApiError(
                    f"WebPosto API retornou HTTP {resp.status_code} em {path}: {snippet}",
                    status_code=resp.status_code,
                )

            try:
                payload = resp.json()
            except ValueError as exc:
                raise WebPostoApiError(f"Resposta nao-JSON da WebPosto API em {path}: {resp.text[:160]}") from exc

            batch = _extract_records_from_payload(payload)
            if not batch:
                break

            all_records.extend(batch)
            if len(batch) < page_limit:
                break

            next_code = _extract_next_cursor(payload, batch)
            if next_code is None or (ultimo_codigo is not None and next_code <= ultimo_codigo):
                break
            ultimo_codigo = next_code

        return all_records

    async def fetch_enriched_abastecimentos(
        self,
        *,
        data_inicial: date,
        data_final: date,
        id_posto_filter: Optional[int] = None,
        max_pages: int = 100,
    ) -> dict[str, Any]:
        """
        Para cada token configurado no `.env`:
        - Consulta `/INTEGRACAO/V1/EMPRESAS` (mapeia `empresaCodigo` -> `id_posto` via CNPJ)
        - Consulta `/INTEGRACAO/V1/FUNCIONARIOS` (mapeia `funcionarioCodigo` -> `{nome, cpf}`)
        - Consulta `/INTEGRACAO/V1/ABASTECIMENTOS` no periodo e ja injeta `id_posto`,
          `nome_frentista` e `cpf_frentista` em cada registro retornado!
        """
        if not self.config.is_configured:
            raise WebPostoApiError(
                "API do WebPosto nao configurada. Defina webposto_apiintegracao (ou WEBPOSTO_API_KEY) no arquivo .env."
            )

        own_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=self.config.timeout, transport=self._transport)

        all_records: list[dict[str, Any]] = []
        empresas_descobertas: list[dict[str, Any]] = []
        seen_empresa_codes: set[int] = set()
        covered_mapped_empresas: set[int] = set()
        tokens_efetivos = 0
        total_funcionarios = 0

        try:
            for token in self.config.api_keys:
                emp_to_posto = dict(self.config.empresa_to_posto)
                token_empresa_codes: dict[int, Optional[int]] = {}

                # 1) Descobre empresas vinculadas ao token (opcional; tolera endpoint ausente em proxies customizados)
                try:
                    emps = await self._paginated_get(
                        client,
                        path=self.config.empresas_path,
                        api_key=token,
                        limit=200,
                        max_pages=5,
                    )
                    for e in emps:
                        ecod = e.get("empresaCodigo") or e.get("codigo")
                        if ecod is None:
                            continue
                        ecod_int = int(ecod)
                        cnpj_d = clean_digits(e.get("cnpj"))
                        pid = self.config.cnpj_to_posto.get(cnpj_d) if cnpj_d else None
                        if pid is not None:
                            emp_to_posto[ecod_int] = pid
                        token_empresa_codes[ecod_int] = pid
                        if ecod_int not in seen_empresa_codes:
                            seen_empresa_codes.add(ecod_int)
                            empresas_descobertas.append(
                                {
                                    "empresaCodigo": ecod_int,
                                    "fantasia": e.get("fantasia") or e.get("razao") or "",
                                    "id_posto_webposto": pid,
                                }
                            )
                except WebPostoApiError:
                    pass

                # Evita consultar duas vezes a mesma rede/empresa quando dois tokens enxergam os mesmos postos
                mapped_here = {ec for ec, pid in token_empresa_codes.items() if pid is not None}
                if mapped_here and mapped_here.issubset(covered_mapped_empresas):
                    continue

                # Se o usuario filtrou um posto especifico e este token so conhece empresas de OUTROS postos, pula
                target_emp_code: Optional[int] = None
                if id_posto_filter is not None:
                    matched_emps = [ec for ec, pid in token_empresa_codes.items() if pid == id_posto_filter]
                    if token_empresa_codes and not matched_emps:
                        continue
                    if len(matched_emps) == 1:
                        target_emp_code = matched_emps[0]

                covered_mapped_empresas.update(mapped_here)
                tokens_efetivos += 1

                # 2) Catalogo de funcionarios (codigo -> nome + cpf)
                func_map: dict[int, dict[str, Optional[str]]] = {}
                try:
                    funcs = await self._paginated_get(
                        client,
                        path=self.config.funcionarios_path,
                        api_key=token,
                        limit=500,
                        max_pages=20,
                    )
                    total_funcionarios += len(funcs)
                    for f in funcs:
                        fcod = f.get("funcionarioCodigo") or f.get("codigo")
                        if fcod is None:
                            continue
                        try:
                            fcod_int = int(fcod)
                        except (TypeError, ValueError):
                            continue
                        func_map[fcod_int] = {
                            "nome": str(f.get("nome") or "").strip() or None,
                            "cpf": clean_digits(f.get("cpf")),
                        }
                except WebPostoApiError:
                    pass

                # 3) Abastecimentos do periodo (fatiados em blocos de 15 dias para evitar ReadTimeout)
                abasts: list[dict[str, Any]] = []
                chunk_start = data_inicial
                while chunk_start <= data_final:
                    chunk_end = min(data_final, chunk_start + timedelta(days=14))
                    extra: dict[str, Any] = {
                        "dataInicial": chunk_start.isoformat(),
                        "dataFinal": chunk_end.isoformat(),
                    }
                    if target_emp_code is not None:
                        extra["empresaCodigo"] = target_emp_code

                    chunk_rows = await self._paginated_get(
                        client,
                        path=self.config.abastecimentos_path,
                        api_key=token,
                        extra_params=extra,
                        limit=self.config.page_limit,
                        max_pages=max_pages,
                    )
                    abasts.extend(chunk_rows)
                    chunk_start = chunk_end + timedelta(days=1)

                for ab in abasts:
                    rec = dict(ab)
                    ecod = rec.get("empresaCodigo")
                    if ecod is not None:
                        try:
                            pid = emp_to_posto.get(int(ecod))
                            if pid is not None:
                                rec["id_posto"] = pid
                        except (TypeError, ValueError):
                            pass

                    # Enriquece codigoFrentista com nome e CPF reais de /FUNCIONARIOS
                    fcod = rec.get("codigoFrentista") or rec.get("frentistaCodigo") or rec.get("funcionarioCodigo")
                    if fcod is not None:
                        try:
                            finfo = func_map.get(int(fcod))
                            if finfo:
                                if finfo.get("nome") and not rec.get("nome_frentista"):
                                    rec["nome_frentista"] = finfo["nome"]
                                if finfo.get("cpf") and not rec.get("cpf_frentista"):
                                    rec["cpf_frentista"] = finfo["cpf"]
                        except (TypeError, ValueError):
                            pass

                    all_records.append(rec)
        finally:
            if own_client:
                await client.aclose()

        return {
            "registros": all_records,
            "tokens_consultados": len(self.config.api_keys),
            "empresas_descobertas": empresas_descobertas,
            "funcionarios_carregados": total_funcionarios,
        }

    async def fetch_abastecimentos(
        self,
        *,
        data_inicial: date,
        data_final: date,
        empresa_codigo: Optional[int] = None,
        max_pages: int = 50,
    ) -> list[dict[str, Any]]:
        """Compatibilidade direta: consulta apenas a rota de abastecimentos do primeiro token."""
        if not self.config.is_configured:
            raise WebPostoApiError(
                "API do WebPosto nao configurada. Defina webposto_apiintegracao (ou WEBPOSTO_API_KEY) no arquivo .env."
            )
        own_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=self.config.timeout, transport=self._transport)
        extra: dict[str, Any] = {
            "dataInicial": data_inicial.isoformat(),
            "dataFinal": data_final.isoformat(),
        }
        if empresa_codigo is not None:
            extra["empresaCodigo"] = empresa_codigo
        try:
            return await self._paginated_get(
                client,
                path=self.config.abastecimentos_path,
                api_key=self.config.api_keys[0],
                extra_params=extra,
                limit=self.config.page_limit,
                max_pages=max_pages,
            )
        finally:
            if own_client:
                await client.aclose()

    async def fetch_clientes(self, *, max_pages_per_token: int = 40) -> list[dict[str, Any]]:
        """Consulta /INTEGRACAO/V1/CLIENTES em todos os tokens unicos configurados (deduplicando empresas)."""
        if not self.config.is_configured:
            raise WebPostoApiError(
                "API do WebPosto nao configurada. Defina webposto_apiintegracao no arquivo .env."
            )
        own_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=self.config.timeout, transport=self._transport)
        all_clients: list[dict[str, Any]] = []
        covered_emps: set[int] = set()
        try:
            for token in self.config.api_keys:
                try:
                    emps = await self._paginated_get(client, path=self.config.empresas_path, api_key=token, limit=200, max_pages=3)
                    emp_codes = {int(e.get("empresaCodigo") or e.get("codigo")) for e in emps if (e.get("empresaCodigo") or e.get("codigo")) is not None}
                    if emp_codes and emp_codes.issubset(covered_emps):
                        continue
                    covered_emps.update(emp_codes)
                except WebPostoApiError:
                    pass
                rows = await self._paginated_get(
                    client,
                    path=self.config.clientes_path,
                    api_key=token,
                    limit=500,
                    max_pages=max_pages_per_token,
                )
                all_clients.extend(rows)
        finally:
            if own_client:
                await client.aclose()
        return all_clients
