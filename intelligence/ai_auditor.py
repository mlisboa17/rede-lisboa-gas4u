"""
Copiloto de Auditoria com IA (Google Gemini API) + Consolidacao em Casos/Dossies.

Reduz milhares de alertas brutos em uma fila enxuta de casos consolidados por
conta/frentista/posto, monta dossies comportamentais 360° sanitizados (LGPD:
sem envio de CPF completo, telefone ou PII sensivel), solicita triagem estruturada
ao Google Gemini e permite aprovacao humana em 1 clique (individual ou em lote).

Variaveis de ambiente (.env):
    GEMINI_API_KEY      Chave da API Google Gemini (alias: GOOGLE_API_KEY)
    GEMINI_MODEL        Modelo Gemini (padrao: gemini-2.5-flash)
    GEMINI_API_BASE_URL Base URL REST (padrao: https://generativelanguage.googleapis.com/v1beta)
    GEMINI_TIMEOUT      Timeout HTTP em segundos (padrao: 60)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Optional

import httpx

from intelligence.audit_engine import (
    AuditEngine,
    _extract_alert_op_ids,
    _match_shift_window,
    _parse_dt,
)
from intelligence.config import AuditThresholds, ROOT_DIR, mask_cpf
from intelligence.storage import IntelligenceStore, utc_now_iso

DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"

VALID_VERDICTS = ("confirmada", "justificada_frota", "justificada_outro", "em_analise")
VALID_PRIORITIES = ("critica", "alta", "media", "baixa")
VALID_HYPOTHESES = (
    "fraude_rajada_turno",
    "frentista_cpf_proprio",
    "compartilhamento_cpf",
    "frota_ou_app_legitimo",
    "abastecimento_combinado_gnv",
    "erro_operacional",
    "suspeita_indeterminada",
)

HYPOTHESIS_LABELS = {
    "fraude_rajada_turno": "Rajada em fechamento de turno",
    "frentista_cpf_proprio": "Possível uso de CPF por frentista",
    "compartilhamento_cpf": "Possível compartilhamento de CPF",
    "frota_ou_app_legitimo": "Frota / motorista de app legítimo",
    "abastecimento_combinado_gnv": "Abastecimento combinado (ex.: GNV + líquido)",
    "erro_operacional": "Erro operacional / lançamento duplicado",
    "suspeita_indeterminada": "Suspeita — requer conferência CFTV",
}

PRIORITY_ORDER = {"critica": 4, "alta": 3, "media": 2, "baixa": 1}

SYSTEM_INSTRUCTION_PT = """Voce e um Auditor Senior de Prevencao de Perdas especializado em redes de postos de combustiveis no Brasil (integracao GAS4YOU/TxFuel + WebPosto).

Sua missao e analisar dossies consolidados de alertas de auditoria e fazer a triagem tecnica para o auditor humano aprovar em 1 clique.

REGRAS DE GOVERNANCA E RIGOR ANTIFRAUDE (OBRIGATORIAS):
1. NUNCA afirme "fraude comprovada" ou acuse culpa definitiva — a decisao final e sempre humana apos conferencia de CFTV/WebPosto. Use linguagem tecnica objetiva ("forte indicio de...", "probabilidade muito alta de irregularidade...", "recomenda-se conferir CFTV e cupom fiscal...").
2. EXISTENCIA REAL NO WEBPOSTO (PRE-REQUISITO OBRIGATORIO PARA FROTA/JUSTIFICATIVA):
   - Antes de considerar qualquer conta como `justificada_frota` ou falso positivo, verifique o bloco `conciliacao_webposto` no JSON.
   - Se `pct_confirmado_webposto < 80%` (abastecimentos ainda sem comprovacao de existencia/valor no WebPosto) OU se houver `divergencias_webposto_qtd > 0`, **NUNCA** sugira `justificada_frota` nem `mark_as_fleet=true`. Classifique como `em_analise` (ou `confirmada` se houver divergencia financeira + outros indicios) e exija validacao dos abastecimentos/descontos no WebPosto.
   - Mesmo com WebPosto batendo, se houver operacao de **alto valor/desconto individual** (ex.: desconto >= R$ 30 ou volume > 350L), **NUNCA** marque `justificada_frota` automaticamente sem conferencia humana do cupom/NF-e no caixa — classifique como `em_analise` orientando conferir se o desconto foi realmente repassado ao cliente/caminhao.
3. MESMOS FRENTISTAS NAO E FROTA + CRUZAMENTO DE INDICIOS (CONVERGENCIA):
   - Uma frota ou motorista de app legitimo abastece com **frentistas variados** em turnos distintos.
   - Se os **mesmos 1 ou 2 frentistas** concentram os abastecimentos dessa conta (`mesmos_frentistas_suspeito=true`) OU se algum frentista envolvido ja possui alertas proprios (`frentista_com_alerta_proprio=true`), **LOGICO QUE NAO E FROTA** — e muito provavel que seja fraude/conluio (ex.: frentista passando CPF proprio/de conhecido).
   - Sempre analise o bloco `analise_convergencia` (`indice_convergencia_fraude` e `indicios_cruzados`): quando 2 ou mais indicios independentes se cruzam (ex.: mesmo frentista + intervalo curto + virada de turno + multiplas regras + sem WebPosto), a probabilidade de fraude aumenta drasticamente -> eleve `priority` para `critica`/`alta` e sugira `confirmada` (quando convergencia muito forte) ou `em_analise` urgente com roteiro de CFTV/caixa.
4. QUANDO `justificada_frota` / `justificada_outro` E PERMITIDO:
   - Apenas quando `bloqueia_whitelist_frota=false` (WebPosto >= 80% confirmado, zero divergencia, frentistas bem diversificados, sem frentista reincidente, sem rajada de turno, sem viagem impossivel e sem descontos extremos individuais).
   - `justificada_outro` + `abastecimento_combinado_gnv`: 2 ops em poucos minutos de GNV + Gasolina/Etanol com WebPosto confirmado e frentistas variados.
5. No campo `recommended_action`, seja pratico e especifico: cite o posto, a data/horario exato e os frentistas/valores a conferir no WebPosto (cupom + desconto) e no CFTV.
6. No campo `suggested_note`, escreva 1 frase objetiva (ate 200 caracteres) pronta para gravar no historico oficial da auditoria.
7. Responda ESTRITAMENTE em JSON valido seguindo o schema fornecido, em portugues do Brasil, retornando 1 item para CADA `case_key` recebido na entrada."""


GEMINI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "cases": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "case_key": {"type": "STRING"},
                    "verdict": {
                        "type": "STRING",
                        "enum": list(VALID_VERDICTS),
                    },
                    "hypothesis": {
                        "type": "STRING",
                        "enum": list(VALID_HYPOTHESES),
                    },
                    "confidence": {"type": "INTEGER"},
                    "priority": {
                        "type": "STRING",
                        "enum": list(VALID_PRIORITIES),
                    },
                    "summary": {"type": "STRING"},
                    "rationale": {"type": "STRING"},
                    "recommended_action": {"type": "STRING"},
                    "suggested_note": {"type": "STRING"},
                    "mark_as_fleet": {"type": "BOOLEAN"},
                    "evidence_highlights": {
                        "type": "ARRAY",
                        "items": {"type": "STRING"},
                    },
                },
                "required": [
                    "case_key",
                    "verdict",
                    "hypothesis",
                    "confidence",
                    "priority",
                    "summary",
                    "rationale",
                    "recommended_action",
                    "suggested_note",
                    "mark_as_fleet",
                    "evidence_highlights",
                ],
            },
        }
    },
    "required": ["cases"],
}

CHAT_SYSTEM_INSTRUCTION_PT = """Voce e o Copiloto de Auditoria & Prevencao de Perdas da Rede Lisboa (postos de combustiveis integrados com GAS4YOU e WebPosto).

Responda em portugues do Brasil de forma objetiva, executiva e acionavel, usando EXCLUSIVAMENTE os dados reais fornecidos no contexto JSON.

REGRAS OBRIGATORIAS:
1. NUNCA invente numeros, postos, nomes ou datas que nao estejam no contexto recebido. Se algo nao constar na base (ex.: cobertura de frentista baixa), diga claramente.
2. Respeite a governanca: alertas indicam anomalias para verificacao humana (CFTV/WebPosto) — nunca afirme culpa definitiva sem conferencia humana.
3. Sempre cite numeros concretos (valores em R$, quantidade de alertas/casos, codigo do posto, `case_key` quando relevante) e termine com 1 a 3 acoes praticas recomendadas no painel.
4. Seja conciso e facil de escanear (use bullets curtos e negrito nos principais pontos)."""

BRIEFING_SYSTEM_INSTRUCTION_PT = """Voce e o Auditor Chefe de Prevencao de Perdas preparando o Parecer Investigativo Matinal (07:00) para a diretoria da Rede Lisboa (rede de postos de combustiveis GAS4YOU + WebPosto).

Com base no resumo diario e nos casos consolidados enviados no JSON, produza um parecer executivo claro, direto e orientado a acao em portugues do Brasil.

REGRAS:
1. Foque no que exige acao HOJE: postos zerados, rajadas de fechamento de turno, maiores impactos em R$ de desconto e frentistas/casos prioritarios.
2. Nunca afirme culpa definitiva — use linguagem de auditoria ("priorizar conferencia CFTV", "validar fechamento de turno").
3. Em `top_acoes_hoje`, liste de 2 a 4 acoes praticas e especificas (citando posto, valor em R$ ou caso).
4. Em `resumo_whatsapp`, escreva um bloco curto (3 a 4 linhas com bullets) pronto para colar no WhatsApp da diretoria usando negrito no padrao *texto*.
5. Responda ESTRITAMENTE em JSON valido seguindo o schema fornecido."""

BRIEFING_AI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "manchete": {"type": "STRING"},
        "diagnostico_executivo": {"type": "STRING"},
        "top_acoes_hoje": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "resumo_whatsapp": {"type": "STRING"},
    },
    "required": ["manchete", "diagnostico_executivo", "top_acoes_hoje", "resumo_whatsapp"],
}

ATTENDANT_NETWORK_SYSTEM_INSTRUCTION_PT = """Voce e um Investigador Senior de Prevencao de Perdas em redes de postos de combustiveis (GAS4YOU + WebPosto).

Voce esta recebendo o DOSSIE CONSOLIDADO DA REDE DE UM FRENTISTA (todas as contas de clientes anormalmente concentradas neste mesmo operador, somando R$ de descontos, repeticoes rapidas <=10 min e horarios de virada de turno).

REGRAS DE AUDITORIA E GOVERNANCA:
1. Em um posto com varios frentistas (ex.: 13 a 23 operadores), e estatisticamente muito improvavel que um mesmo frentista concentre >=50% dos abastecimentos de varias contas de alto desconto por acaso — quanto mais contas concentradas no mesmo operador + maior R$ + repeticoes rapidas, maior a probabilidade de uso de CPF proprio/de terceiros ou conluio de pista.
2. NUNCA acuse culpa comprovada — use linguagem tecnica de auditoria ("forte indicio de rede concentrada", "exige conferencia imediata de CFTV e cupons fiscais").
3. Em `contas_mais_suspeitas`, liste as 2 a 5 contas mais criticas da rede explicando o motivo (ex.: conta 158838 — 50% com este operador, R$ 265 em descontos).
4. Em `roteiro_cftv_caixa`, entregue 3 a 5 passos concretos com DATAS, HORARIOS, VALORES e OPERACOES exatas da timeline para o auditor conferir no CFTV da pista e no fechamento de caixa do WebPosto.
5. Em `dossie_whatsapp`, escreva um resumo executivo curto e pronto para enviar no WhatsApp da diretoria/auditoria (usando *negrito* no padrao WhatsApp).
6. Responda ESTRITAMENTE em JSON valido seguindo o schema fornecido, em portugues do Brasil."""

ATTENDANT_NETWORK_AI_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "veredito_rede": {
            "type": "STRING",
            "enum": ["investigacao_urgente", "monitorar_de_perto", "padrao_operacional_normal"],
        },
        "confianca": {"type": "INTEGER"},
        "resumo_executivo": {"type": "STRING"},
        "padrao_identificado": {"type": "STRING"},
        "contas_mais_suspeitas": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "roteiro_cftv_caixa": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "dossie_whatsapp": {"type": "STRING"},
    },
    "required": [
        "veredito_rede",
        "confianca",
        "resumo_executivo",
        "padrao_identificado",
        "contas_mais_suspeitas",
        "roteiro_cftv_caixa",
        "dossie_whatsapp",
    ],
}


class GeminiAuditError(Exception):
    """Erro de configuracao, rede ou resposta da API Google Gemini."""

    def __init__(self, message: str, *, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _read_dotenv_gemini_vars(env_path: Path = ROOT_DIR / ".env") -> dict[str, str]:
    """Le variaveis GEMINI_* / GOOGLE_API_KEY do .env local sem sobrescrever os.environ."""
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
            ku = key.upper()
            if (ku.startswith("GEMINI_") or ku == "GOOGLE_API_KEY") and val:
                found[ku] = val
    except OSError:
        pass
    return found


@dataclass(frozen=True)
class GeminiConfig:
    """Configuracao da integracao com a Google Gemini API."""

    api_key: str = ""
    model: str = DEFAULT_GEMINI_MODEL
    base_url: str = DEFAULT_GEMINI_BASE_URL
    timeout_seconds: float = 60.0

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key.strip())

    def public_status(self) -> dict[str, Any]:
        return {
            "configurado": self.is_configured,
            "provider": "gemini",
            "model": self.model,
            "base_url": self.base_url,
            "env_var": "GEMINI_API_KEY",
        }

    @classmethod
    def from_env(cls, env_path: Path = ROOT_DIR / ".env") -> "GeminiConfig":
        dotenv = _read_dotenv_gemini_vars(env_path)

        def _get(name: str, default: str = "") -> str:
            val = os.getenv(name)
            if val is not None and val.strip():
                return val.strip()
            return dotenv.get(name, default).strip()

        api_key = _get("GEMINI_API_KEY") or _get("GOOGLE_API_KEY")
        model = _get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL) or DEFAULT_GEMINI_MODEL
        base_url = (_get("GEMINI_API_BASE_URL", DEFAULT_GEMINI_BASE_URL) or DEFAULT_GEMINI_BASE_URL).rstrip("/")
        try:
            timeout = float(_get("GEMINI_TIMEOUT", "60"))
        except ValueError:
            timeout = 60.0
        return cls(
            api_key=api_key,
            model=model,
            base_url=base_url,
            timeout_seconds=max(10.0, min(180.0, timeout)),
        )


def _short_name(full_name: Optional[str]) -> str:
    """Reduz nome completo para primeiro nome + inicial (minimizacao LGPD ao enviar para IA)."""
    clean = (full_name or "").strip()
    if not clean:
        return ""
    parts = [p for p in clean.split() if p]
    if len(parts) == 1:
        return parts[0][:20]
    return f"{parts[0][:16]} {parts[-1][0].upper()}."


def _extract_json_text(raw_text: str) -> Any:
    """Extrai JSON de resposta da IA lidando defensivamente com blocos markdown."""
    txt = (raw_text or "").strip()
    if not txt:
        raise GeminiAuditError("Gemini retornou resposta vazia.")
    if txt.startswith("```"):
        txt = re.sub(r"^```(?:json)?\s*", "", txt, flags=re.IGNORECASE)
        txt = re.sub(r"\s*```$", "", txt)
    try:
        return json.loads(txt)
    except ValueError:
        # Tenta recuperar primeiro objeto ou array JSON valido
        m = re.search(r"(\{.*\}|\[.*\])", txt, flags=re.DOTALL)
        if m:
            try:
                return json.loads(m.group(1))
            except ValueError:
                pass
        raise GeminiAuditError(f"Resposta da IA nao e um JSON valido: {txt[:240]}")


def _normalize_ai_item(raw: dict[str, Any]) -> dict[str, Any]:
    verdict = str(raw.get("verdict") or "em_analise").strip().lower()
    if verdict not in VALID_VERDICTS:
        verdict = "em_analise"

    hypothesis = str(raw.get("hypothesis") or "suspeita_indeterminada").strip().lower()
    if hypothesis not in VALID_HYPOTHESES:
        hypothesis = "suspeita_indeterminada"

    priority = str(raw.get("priority") or "media").strip().lower()
    if priority not in VALID_PRIORITIES:
        priority = "media"

    try:
        confidence = int(round(float(raw.get("confidence", 50))))
    except (TypeError, ValueError):
        confidence = 50
    confidence = max(0, min(100, confidence))

    summary = str(raw.get("summary") or "").strip()[:500]
    rationale = str(raw.get("rationale") or "").strip()[:2000]
    recommended_action = str(raw.get("recommended_action") or "").strip()[:600]
    suggested_note = str(raw.get("suggested_note") or summary or "Triagem assistida por IA Gemini.").strip()[:300]
    mark_as_fleet = bool(raw.get("mark_as_fleet", False)) or verdict == "justificada_frota"

    highlights_raw = raw.get("evidence_highlights")
    highlights: list[str] = []
    if isinstance(highlights_raw, list):
        highlights = [str(x).strip()[:200] for x in highlights_raw if str(x).strip()][:6]

    return {
        "case_key": str(raw.get("case_key") or "").strip(),
        "verdict": verdict,
        "hypothesis": hypothesis,
        "confidence": confidence,
        "priority": priority,
        "summary": summary or "Caso analisado pela IA para verificacao do auditor.",
        "rationale": rationale or summary,
        "recommended_action": recommended_action or "Revisar evidencias e decidir no painel.",
        "suggested_note": suggested_note,
        "mark_as_fleet": mark_as_fleet,
        "evidence_highlights": highlights,
    }


class GeminiAuditClient:
    """Cliente HTTP assincrono leve para a Google Gemini API (usa httpx ja instalado)."""

    def __init__(
        self,
        config: Optional[GeminiConfig] = None,
        *,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.config = config or GeminiConfig.from_env()
        self._external_client = http_client

    async def _generate_text(self, payload: dict[str, Any]) -> str:
        if not self.config.is_configured:
            raise GeminiAuditError(
                "GEMINI_API_KEY nao configurada. Defina GEMINI_API_KEY=... no arquivo .env e tente novamente.",
                status_code=None,
            )

        url = f"{self.config.base_url}/models/{self.config.model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.config.api_key,
        }

        resp: Optional[httpx.Response] = None
        last_exc: Optional[Exception] = None
        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            try:
                if self._external_client is not None:
                    resp = await self._external_client.post(
                        url, headers=headers, json=payload, timeout=self.config.timeout_seconds
                    )
                else:
                    async with httpx.AsyncClient(timeout=self.config.timeout_seconds) as client:
                        resp = await client.post(url, headers=headers, json=payload)
            except httpx.TimeoutException as exc:
                last_exc = exc
                if attempt < max_attempts:
                    await asyncio.sleep(1.5 * attempt)
                    continue
                raise GeminiAuditError(
                    f"Tempo esgotado ({self.config.timeout_seconds:.0f}s) ao aguardar resposta do Gemini.",
                    status_code=504,
                ) from exc
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < max_attempts:
                    await asyncio.sleep(1.5 * attempt)
                    continue
                raise GeminiAuditError(f"Erro de rede ao conectar na API do Gemini: {exc}", status_code=502) from exc

            if resp.status_code in (429, 500, 502, 503, 504) and attempt < max_attempts:
                await asyncio.sleep(1.5 * attempt)
                continue
            break

        assert resp is not None

        if resp.status_code != 200:
            detail_msg = ""
            try:
                err_body = resp.json()
                detail_msg = str((err_body.get("error") or {}).get("message") or err_body)[:300]
            except ValueError:
                detail_msg = resp.text[:300]
            if resp.status_code in (401, 403):
                raise GeminiAuditError(
                    f"Chave GEMINI_API_KEY recusada pelo Google ({resp.status_code}): {detail_msg}",
                    status_code=resp.status_code,
                )
            if resp.status_code == 429:
                raise GeminiAuditError(
                    f"Limite de requisicoes (rate limit) da API Gemini atingido (429): {detail_msg}",
                    status_code=429,
                )
            raise GeminiAuditError(
                f"API Gemini retornou HTTP {resp.status_code}: {detail_msg}",
                status_code=resp.status_code,
            )

        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            block_reason = (data.get("promptFeedback") or {}).get("blockReason")
            raise GeminiAuditError(f"Gemini nao retornou candidatos (blockReason={block_reason}).", status_code=502)

        parts = ((candidates[0].get("content") or {}).get("parts")) or []
        text_chunks = [str(p.get("text") or "") for p in parts if p.get("text")]
        text = "\n".join(text_chunks).strip()
        if not text:
            raise GeminiAuditError("Gemini retornou resposta vazia.", status_code=502)
        return text

    async def analyze_cases_batch(self, dossiers: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not dossiers:
            return []

        prompt_text = (
            "Analise os casos de auditoria abaixo (dados ja sanitizados sem PII sensivel) "
            "e retorne um parecer estruturado para cada `case_key`.\n\n"
            + json.dumps({"casos": dossiers}, ensure_ascii=False)
        )
        payload = {
            "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION_PT}]},
            "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
            "generationConfig": {
                "temperature": 0.15,
                "maxOutputTokens": 8192,
                "responseMimeType": "application/json",
                "responseSchema": GEMINI_RESPONSE_SCHEMA,
            },
        }
        raw_text = await self._generate_text(payload)
        parsed = _extract_json_text(raw_text)

        if isinstance(parsed, dict) and isinstance(parsed.get("cases"), list):
            raw_items = parsed["cases"]
        elif isinstance(parsed, list):
            raw_items = parsed
        else:
            raise GeminiAuditError("Formato inesperado no JSON retornado pelo Gemini (esperado campo 'cases').")

        return [_normalize_ai_item(item) for item in raw_items if isinstance(item, dict)]

    async def chat_with_context(
        self,
        question: str,
        *,
        context_snapshot: dict[str, Any],
        history: Optional[list[dict[str, str]]] = None,
    ) -> str:
        """Responde perguntas livres de auditoria usando o snapshot real sanitizado do banco."""
        contents: list[dict[str, Any]] = []
        for msg in (history or [])[-6:]:
            role = "model" if msg.get("role") in ("assistant", "model") else "user"
            txt = str(msg.get("text") or "").strip()
            if txt:
                contents.append({"role": role, "parts": [{"text": txt[:2000]}]})

        user_prompt = (
            "CONTEXTO REAL DA AUDITORIA (sanitizado LGPD):\n"
            + json.dumps(context_snapshot, ensure_ascii=False)
            + "\n\nPERGUNTA DO AUDITOR:\n"
            + question.strip()
        )
        contents.append({"role": "user", "parts": [{"text": user_prompt}]})

        payload = {
            "systemInstruction": {"parts": [{"text": CHAT_SYSTEM_INSTRUCTION_PT}]},
            "contents": contents,
            "generationConfig": {
                "temperature": 0.25,
                "maxOutputTokens": 2048,
            },
        }
        return await self._generate_text(payload)

    async def generate_briefing_narrative(self, briefing_snapshot: dict[str, Any]) -> dict[str, Any]:
        """Gera parecer executivo matinal estruturado para a diretoria (briefing + WhatsApp)."""
        prompt_text = (
            "Com base no resumo diario e nos principais casos consolidados abaixo, "
            "gere o parecer executivo investigativo para a diretoria:\n\n"
            + json.dumps(briefing_snapshot, ensure_ascii=False)
        )
        payload = {
            "systemInstruction": {"parts": [{"text": BRIEFING_SYSTEM_INSTRUCTION_PT}]},
            "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
            "generationConfig": {
                "temperature": 0.2,
                "maxOutputTokens": 2048,
                "responseMimeType": "application/json",
                "responseSchema": BRIEFING_AI_RESPONSE_SCHEMA,
            },
        }
        raw_text = await self._generate_text(payload)
        parsed = _extract_json_text(raw_text)
        if not isinstance(parsed, dict):
            raise GeminiAuditError("Formato inesperado no parecer de briefing retornado pelo Gemini.")

        acoes_raw = parsed.get("top_acoes_hoje")
        acoes = [str(x).strip()[:280] for x in acoes_raw if str(x).strip()][:5] if isinstance(acoes_raw, list) else []
        return {
            "provider": "gemini",
            "model": self.config.model,
            "gerado_em": utc_now_iso(),
            "manchete": str(parsed.get("manchete") or "Resumo investigativo diário pronto.").strip()[:240],
            "diagnostico_executivo": str(parsed.get("diagnostico_executivo") or "").strip()[:1200],
            "top_acoes_hoje": acoes,
            "resumo_whatsapp": str(parsed.get("resumo_whatsapp") or "").strip()[:1200],
        }

    async def analyze_attendant_network(self, network_dossier: dict[str, Any]) -> dict[str, Any]:
        """Analisa a rede completa de contas concentradas em um frentista e devolve roteiro CFTV/caixa."""
        prompt_text = (
            "Analise o dossie consolidado da Rede do Frentista abaixo (dados sanitizados LGPD) "
            "e produza o parecer estruturado com roteiro de conferencia CFTV/WebPosto:\n\n"
            + json.dumps(network_dossier, ensure_ascii=False)
        )
        payload = {
            "systemInstruction": {"parts": [{"text": ATTENDANT_NETWORK_SYSTEM_INSTRUCTION_PT}]},
            "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
            "generationConfig": {
                "temperature": 0.15,
                "maxOutputTokens": 4096,
                "responseMimeType": "application/json",
                "responseSchema": ATTENDANT_NETWORK_AI_SCHEMA,
            },
        }
        raw_text = await self._generate_text(payload)
        parsed = _extract_json_text(raw_text)
        if not isinstance(parsed, dict):
            raise GeminiAuditError("Formato inesperado na analise de rede do frentista retornada pelo Gemini.")

        verdict = str(parsed.get("veredito_rede") or "monitorar_de_perto").strip().lower()
        if verdict not in ("investigacao_urgente", "monitorar_de_perto", "padrao_operacional_normal"):
            verdict = "monitorar_de_perto"
        try:
            conf = max(0, min(100, int(round(float(parsed.get("confianca", 70))))))
        except (TypeError, ValueError):
            conf = 70

        def _str_list(key: str, lim: int = 6) -> list[str]:
            val = parsed.get(key)
            if not isinstance(val, list):
                return []
            return [str(x).strip()[:280] for x in val if str(x).strip()][:lim]

        return {
            "veredito_rede": verdict,
            "confianca": conf,
            "resumo_executivo": str(parsed.get("resumo_executivo") or "").strip()[:600],
            "padrao_identificado": str(parsed.get("padrao_identificado") or "").strip()[:1200],
            "contas_mais_suspeitas": _str_list("contas_mais_suspeitas", 6),
            "roteiro_cftv_caixa": _str_list("roteiro_cftv_caixa", 6),
            "dossie_whatsapp": str(parsed.get("dossie_whatsapp") or "").strip()[:1500],
        }


class AuditAIOrchestrator:
    """Consolida alertas em casos, orquestra triagem Gemini e aplica decisoes em 1 clique."""

    def __init__(
        self,
        store: IntelligenceStore,
        *,
        gemini_client: Optional[GeminiAuditClient] = None,
        thresholds: Optional[AuditThresholds] = None,
    ) -> None:
        self.store = store
        self.gemini = gemini_client or GeminiAuditClient()
        self.cfg = thresholds or AuditThresholds()

    def get_status(self) -> dict[str, Any]:
        with self.store.connect() as conn:
            open_alerts = int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM audit_alerts WHERE status IN ('aberta', 'em_analise')"
                ).fetchone()["n"]
            )
            case_rows = conn.execute(
                """
                SELECT triage_status, ai_verdict, COUNT(*) AS n,
                       SUM(CASE WHEN alert_count > 0 THEN 1 ELSE 0 END) AS com_pendencia,
                       ROUND(SUM(CASE WHEN alert_count > 0 THEN total_desconto_rs ELSE 0 END), 2) AS desc_rs
                FROM audit_ai_cases
                GROUP BY triage_status, ai_verdict
                """
            ).fetchall()

        by_triage: Counter[str] = Counter()
        by_verdict: Counter[str] = Counter()
        open_cases = 0
        analyzed_open = 0
        pending_ai_open = 0
        total_desc_open = 0.0

        for r in case_rows:
            ts = r["triage_status"]
            n = int(r["n"] or 0)
            cp = int(r["com_pendencia"] or 0)
            by_triage[ts] += n
            if ts in ("pendente_ia", "analisado", "rejeitado") and cp > 0:
                open_cases += cp
                total_desc_open += float(r["desc_rs"] or 0.0)
            if ts == "analisado" and cp > 0:
                analyzed_open += cp
                if r["ai_verdict"]:
                    by_verdict[r["ai_verdict"]] += cp
            elif ts == "pendente_ia" and cp > 0:
                pending_ai_open += cp

        reducao_pct = round((1.0 - (open_cases / open_alerts)) * 100.0, 1) if open_alerts > 0 and open_cases > 0 else 0.0
        return {
            "ia": self.gemini.config.public_status(),
            "alertas_abertos": open_alerts,
            "casos_abertos": open_cases,
            "reducao_fila_pct": max(0.0, reducao_pct),
            "casos_analisados_pendentes_aprovacao": analyzed_open,
            "casos_aguardando_ia": pending_ai_open,
            "casos_aprovados_total": by_triage.get("aprovado", 0),
            "desconto_em_casos_abertos_rs": round(total_desc_open, 2),
            "por_status_triagem": dict(by_triage),
            "sugestoes_por_veredito": dict(by_verdict),
        }

    def consolidate_cases(self) -> dict[str, Any]:
        """Agrupa TODOS os alertas abertos (`aberta`, `em_analise`) em Casos/Dossies unicos."""
        with self.store.connect() as conn:
            open_rows = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT a.id, a.rule_code, a.severity, a.risk_score,
                           a.id_posto, a.posto_nome, a.data_referencia,
                           a.id_tx_pessoa, a.cpf_frentista, a.summary,
                           a.evidence_json, a.status, c.nome AS cliente_nome
                    FROM audit_alerts a
                    LEFT JOIN customers c ON c.id_tx_pessoa = a.id_tx_pessoa
                    WHERE a.status IN ('aberta', 'em_analise')
                    ORDER BY a.risk_score DESC, a.data_referencia DESC, a.id DESC
                    """
                ).fetchall()
            ]

            if not open_rows:
                upsert_res = self.store.upsert_ai_cases_batch([])
                return {
                    "alertas_abertos_total": 0,
                    "casos_consolidados": 0,
                    "reducao_fila_pct": 0.0,
                    "desconto_total_rs": 0.0,
                    **upsert_res,
                }

            # Mapa de nomes de frentistas conhecidos
            frent_names: dict[str, str] = {}
            for fr in conn.execute(
                """
                SELECT cpf_frentista, MAX(nome_frentista) AS nome
                FROM operations
                WHERE cpf_frentista IS NOT NULL AND nome_frentista IS NOT NULL
                GROUP BY cpf_frentista
                """
            ).fetchall():
                if fr["nome"]:
                    frent_names[str(fr["cpf_frentista"])] = str(fr["nome"]).strip()

            posto_names: dict[int, str] = {}
            for pr in conn.execute(
                "SELECT id_posto, MAX(posto_nome) AS nome FROM operations WHERE posto_nome IS NOT NULL GROUP BY id_posto"
            ).fetchall():
                if pr["nome"]:
                    posto_names[int(pr["id_posto"])] = str(pr["nome"]).strip()

            grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
            case_meta: dict[str, dict[str, Any]] = {}
            all_op_ids: set[int] = set()
            alert_op_ids: dict[int, set[int]] = {}

            for r in open_rows:
                try:
                    ev = json.loads(r["evidence_json"])
                except (TypeError, ValueError):
                    ev = {}
                oids = _extract_alert_op_ids(ev)
                alert_op_ids[int(r["id"])] = oids
                all_op_ids.update(oids)

                cid = str(r["id_tx_pessoa"]).strip() if r.get("id_tx_pessoa") else ""
                cpf_f = str(r["cpf_frentista"]).strip() if r.get("cpf_frentista") else ""

                if cid:
                    ck = f"cliente:{cid}"
                    if ck not in case_meta:
                        cname = (r.get("cliente_nome") or "").strip()
                        case_meta[ck] = {
                            "entity_type": "cliente",
                            "entity_id": cid,
                            "entity_label": f"{cname} (ID {cid})" if cname else f"Conta ID {cid}",
                        }
                elif cpf_f:
                    # Nunca expoe CPF bruto na chave do caso (LGPD by design)
                    digest = hashlib.sha256(cpf_f.encode("utf-8")).hexdigest()[:12]
                    ck = f"frentista:{digest}"
                    if ck not in case_meta:
                        masked = mask_cpf(cpf_f) or "***"
                        fnome = frent_names.get(cpf_f) or ""
                        case_meta[ck] = {
                            "entity_type": "frentista",
                            "entity_id": masked,
                            "entity_label": f"{fnome} ({masked})" if fnome else f"Frentista {masked}",
                        }
                else:
                    pid = int(r["id_posto"] or 0)
                    mes = str(r["data_referencia"] or "")[:7] or "geral"
                    ck = f"posto:{pid}:{mes}"
                    if ck not in case_meta:
                        pnome = r.get("posto_nome") or posto_names.get(pid) or f"Posto {pid}"
                        case_meta[ck] = {
                            "entity_type": "posto",
                            "entity_id": str(pid),
                            "entity_label": f"Posto {pid} — {pnome} ({mes})",
                        }

                grouped[ck].append(r)

            # Busca valores reais deduplicados das operacoes em lotes
            op_fin: dict[int, tuple[float, float, int]] = {}
            if all_op_ids:
                olist = sorted(all_op_ids)
                for i in range(0, len(olist), 500):
                    chunk = olist[i : i + 500]
                    ph = ",".join("?" for _ in chunk)
                    for orow in conn.execute(
                        f"SELECT id_operacao, desconto, total, id_posto FROM operations WHERE id_operacao IN ({ph})",
                        chunk,
                    ).fetchall():
                        op_fin[int(orow["id_operacao"])] = (
                            float(orow["desconto"] or 0.0),
                            float(orow["total"] or 0.0),
                            int(orow["id_posto"] or 0),
                        )

        cases_to_save: list[dict[str, Any]] = []
        total_desc_all = 0.0

        for ck, items in grouped.items():
            meta = case_meta[ck]
            alert_ids = sorted(int(x["id"]) for x in items)
            rules_counter = Counter(str(x["rule_code"]) for x in items)
            rules_sorted = [rc for rc, _ in rules_counter.most_common()]
            max_risk = max(int(x["risk_score"] or 0) for x in items)
            dates = sorted(str(x["data_referencia"]) for x in items if x.get("data_referencia"))

            posto_cnt = Counter(int(x["id_posto"]) for x in items if x.get("id_posto") is not None)
            main_posto = posto_cnt.most_common(1)[0][0] if posto_cnt else None
            main_posto_nome = next(
                (x["posto_nome"] for x in items if x.get("id_posto") == main_posto and x.get("posto_nome")),
                posto_names.get(main_posto, "") if main_posto is not None else "",
            )

            case_ops: set[int] = set()
            for aid in alert_ids:
                case_ops.update(alert_op_ids.get(aid, set()))

            desc_rs = round(sum(op_fin[oid][0] for oid in case_ops if oid in op_fin), 2)
            val_rs = round(sum(op_fin[oid][1] for oid in case_ops if oid in op_fin), 2)
            total_desc_all += desc_rs

            fp_raw = "|".join(str(aid) for aid in alert_ids)
            fp = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:16]

            cases_to_save.append(
                {
                    "case_key": ck,
                    "entity_type": meta["entity_type"],
                    "entity_id": meta["entity_id"],
                    "entity_label": meta["entity_label"],
                    "id_posto": main_posto,
                    "posto_nome": main_posto_nome,
                    "alert_ids": alert_ids,
                    "alert_count": len(alert_ids),
                    "rules": rules_sorted,
                    "max_risk_score": max_risk,
                    "total_desconto_rs": desc_rs,
                    "total_valor_rs": val_rs,
                    "operacoes_unicas": len(case_ops),
                    "first_date": dates[0] if dates else None,
                    "last_date": dates[-1] if dates else None,
                    "fingerprint": fp,
                }
            )

        upsert_res = self.store.upsert_ai_cases_batch(cases_to_save)
        reducao = round((1.0 - (len(cases_to_save) / len(open_rows))) * 100.0, 1) if open_rows else 0.0

        return {
            "alertas_abertos_total": len(open_rows),
            "casos_consolidados": len(cases_to_save),
            "reducao_fila_pct": max(0.0, reducao),
            "desconto_total_rs": round(total_desc_all, 2),
            **upsert_res,
        }

    def list_cases(
        self,
        *,
        id_posto: Optional[int] = None,
        triage_status: Optional[str] = None,
        ai_verdict: Optional[str] = None,
        ai_priority: Optional[str] = None,
        min_confidence: Optional[int] = None,
        search: Optional[str] = None,
        only_open_alerts: bool = True,
        sort_by: str = "impact",
        limit: int = 100,
        auto_consolidate_if_empty: bool = True,
    ) -> dict[str, Any]:
        if auto_consolidate_if_empty:
            with self.store.connect() as conn:
                has_cases = conn.execute("SELECT COUNT(*) AS n FROM audit_ai_cases").fetchone()["n"] > 0
                has_open_alerts = (
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM audit_alerts WHERE status IN ('aberta', 'em_analise')"
                    ).fetchone()["n"]
                    > 0
                )
            if not has_cases and has_open_alerts:
                self.consolidate_cases()

        clauses = ["1=1"]
        params: list[Any] = []
        if only_open_alerts and triage_status != "aprovado":
            clauses.append("alert_count > 0")
        if id_posto is not None:
            clauses.append("id_posto = ?")
            params.append(id_posto)
        if triage_status:
            clauses.append("triage_status = ?")
            params.append(triage_status)
        if ai_verdict:
            clauses.append("ai_verdict = ?")
            params.append(ai_verdict)
        if ai_priority:
            clauses.append("ai_priority = ?")
            params.append(ai_priority)
        if min_confidence is not None:
            clauses.append("COALESCE(ai_confidence, 0) >= ?")
            params.append(min_confidence)
        if search and search.strip():
            q = f"%{search.strip()}%"
            clauses.append(
                "(case_key LIKE ? OR entity_label LIKE ? OR COALESCE(posto_nome, '') LIKE ? "
                "OR COALESCE(ai_summary, '') LIKE ? OR COALESCE(ai_recommended_action, '') LIKE ? "
                "OR rules_json LIKE ?)"
            )
            params.extend([q, q, q, q, q, q])

        order_sql = {
            "impact": "total_desconto_rs DESC, max_risk_score DESC, alert_count DESC",
            "alerts": "alert_count DESC, total_desconto_rs DESC, max_risk_score DESC",
            "risk": "max_risk_score DESC, total_desconto_rs DESC, alert_count DESC",
            "confidence": "COALESCE(ai_confidence, -1) DESC, total_desconto_rs DESC",
            "priority": (
                "CASE ai_priority WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2 "
                "WHEN 'baixa' THEN 1 ELSE 0 END DESC, total_desconto_rs DESC, max_risk_score DESC"
            ),
            "recent": "COALESCE(last_date, '') DESC, total_desconto_rs DESC",
        }.get(sort_by, "total_desconto_rs DESC, max_risk_score DESC, alert_count DESC")

        with self.store.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM audit_ai_cases
                WHERE {' AND '.join(clauses)}
                ORDER BY {order_sql}
                LIMIT ?
                """,
                [*params, limit],
            ).fetchall()

        casos = [self._format_case_row(dict(r)) for r in rows]
        return {
            "resumo": self.get_status(),
            "total": len(casos),
            "casos": casos,
        }

    def get_case_detail(self, case_key: str) -> Optional[dict[str, Any]]:
        with self.store.connect() as conn:
            row = conn.execute("SELECT * FROM audit_ai_cases WHERE case_key = ?", (case_key,)).fetchone()
            if row is None:
                return None
            raw = dict(row)

        case_obj = self._format_case_row(raw)
        alert_ids = case_obj["alert_ids"]

        # Hidrata os alertas vinculados e o perfil comportamental
        linked_alerts: list[dict[str, Any]] = []
        if alert_ids:
            engine = AuditEngine(self.store)
            # Busca alertas especificos por ID mantendo hidratacao completa
            all_matching = self._load_hydrated_alerts_by_ids(engine, alert_ids)
            linked_alerts = all_matching

        dossier = self.build_sanitized_dossier(raw)
        case_obj["perfil_comportamental"] = dossier.get("perfil_comportamental") or {}
        case_obj["conciliacao_webposto"] = dossier.get("conciliacao_webposto") or {}
        case_obj["analise_convergencia"] = dossier.get("analise_convergencia") or {}
        case_obj["operacoes_amostra"] = dossier.get("operacoes_relevantes") or []
        case_obj["alertas"] = linked_alerts
        return case_obj

    def build_sanitized_dossier(self, case_row: dict[str, Any]) -> dict[str, Any]:
        """
        Constroi dossie comportamental 360° 100% sanitizado (sem CPF bruto,
        telefone ou PII sensivel) para envio seguro ao Google Gemini.
        """
        alert_ids = _parse_json_list(case_row.get("alert_ids_json"))
        rules_list = _parse_json_list(case_row.get("rules_json"))
        entity_type = case_row["entity_type"]
        entity_id = str(case_row["entity_id"])

        with self.store.connect() as conn:
            alerts_rows: list[dict[str, Any]] = []
            if alert_ids:
                for i in range(0, len(alert_ids), 500):
                    chunk = [int(x) for x in alert_ids[i : i + 500]]
                    ph = ",".join("?" for _ in chunk)
                    alerts_rows.extend(
                        dict(r)
                        for r in conn.execute(
                            f"""
                            SELECT id, rule_code, severity, risk_score, id_posto, posto_nome,
                                   data_referencia, summary, evidence_json, status
                            FROM audit_alerts
                            WHERE id IN ({ph})
                            ORDER BY risk_score DESC, data_referencia DESC
                            """,
                            chunk,
                        ).fetchall()
                    )

            op_ids: set[int] = set()
            for a in alerts_rows:
                try:
                    op_ids.update(_extract_alert_op_ids(json.loads(a["evidence_json"])))
                except (TypeError, ValueError):
                    pass

            alert_ops: list[dict[str, Any]] = []
            if op_ids:
                olist = sorted(op_ids)
                for i in range(0, len(olist), 500):
                    chunk = olist[i : i + 500]
                    ph = ",".join("?" for _ in chunk)
                    alert_ops.extend(
                        dict(r)
                        for r in conn.execute(
                            f"""
                            SELECT id_operacao, id_posto, posto_nome, data_hora, data_dia, hora,
                                   produto, litros, total, desconto, perc_desconto,
                                   cpf_frentista, nome_frentista, manual, fraude_nativa, operacao_tipo,
                                   webposto_confirmado, webposto_valor, webposto_litros,
                                   webposto_desconto, webposto_divergencia_rs
                            FROM operations
                            WHERE id_operacao IN ({ph})
                            ORDER BY data_hora ASC, id_operacao ASC
                            """,
                            chunk,
                        ).fetchall()
                    )

            # Quantos frentistas distintos existem no posto principal do caso (para medir concentracao real)
            main_posto_id = case_row.get("id_posto")
            station_attendants_count = 0
            if main_posto_id is not None:
                station_attendants_count = int(
                    conn.execute(
                        "SELECT COUNT(DISTINCT cpf_frentista) AS n FROM operations WHERE id_posto = ? AND cpf_frentista IS NOT NULL",
                        (int(main_posto_id),),
                    ).fetchone()["n"]
                )

            # Cruzamento: verifica se algum frentista envolvido nas operacoes ja tem alertas proprios
            involved_att_cpfs = sorted(
                {str(o["cpf_frentista"]) for o in alert_ops if o.get("cpf_frentista")}
            )
            attendants_with_own_alerts: list[str] = []
            if involved_att_cpfs:
                ph_att = ",".join("?" for _ in involved_att_cpfs)
                att_al_rows = conn.execute(
                    f"""
                    SELECT cpf_frentista, COUNT(*) AS n
                    FROM audit_alerts
                    WHERE cpf_frentista IN ({ph_att})
                      AND status IN ('aberta', 'em_analise', 'confirmada')
                      AND rule_code IN (
                          'CONCENTRACAO_FRENTISTA',
                          'EXCLUSIVIDADE_CPF_FRENTISTA',
                          'CONLUIO_FRENTISTA_CONTA',
                          'CPF_REPETIDO_FRENTISTA_DIA',
                          'RAJADA_FECHAMENTO_TURNO',
                          'RAJADA_CONTA_ANTIGA',
                          'DIVERGENCIA_WEBPOSTO'
                      )
                    GROUP BY cpf_frentista
                    """,
                    involved_att_cpfs,
                ).fetchall()
                cpf_to_short: dict[str, str] = {}
                for o in alert_ops:
                    c_f = o.get("cpf_frentista")
                    if c_f and str(c_f) not in cpf_to_short:
                        cpf_to_short[str(c_f)] = _short_name(o.get("nome_frentista")) or mask_cpf(c_f) or "***"
                for ar in att_al_rows:
                    c_f = str(ar["cpf_frentista"])
                    # Para cliente, so conta se o frentista tem alertas em outras regras/contas ou concentracao
                    attendants_with_own_alerts.append(f"{cpf_to_short.get(c_f, mask_cpf(c_f))} ({int(ar['n'])} alertas)")

            perfil: dict[str, Any] = {}
            hist_att_top1_pct: Optional[float] = None
            hist_att_top2_pct: Optional[float] = None
            hist_att_ident_ops = 0
            if entity_type == "cliente":
                cust = conn.execute(
                    "SELECT is_frota FROM customers WHERE id_tx_pessoa = ?", (entity_id,)
                ).fetchone()
                hist = conn.execute(
                    """
                    SELECT data_hora, data_dia, hora, id_posto, produto, litros, total, desconto,
                           cpf_frentista, nome_frentista, webposto_confirmado
                    FROM operations
                    WHERE id_tx_pessoa = ? AND operacao_tipo = 'CONSUMO'
                    ORDER BY data_hora ASC
                    """,
                    (entity_id,),
                ).fetchall()
                if hist:
                    first_d = date.fromisoformat(hist[0]["data_dia"])
                    last_d = date.fromisoformat(hist[-1]["data_dia"])
                    liters = [float(h["litros"]) for h in hist if float(h["litros"] or 0) > 0]
                    fuels = Counter((h["produto"] or "").strip() for h in hist if h["produto"])
                    stations = Counter(int(h["id_posto"]) for h in hist)
                    attendants = Counter(
                        (_short_name(h["nome_frentista"]) or mask_cpf(h["cpf_frentista"]) or "")
                        for h in hist
                        if h["nome_frentista"] or h["cpf_frentista"]
                    )
                    hist_att_ident_ops = sum(attendants.values())
                    shift_hits = 0
                    for h in hist:
                        dt = _parse_dt(h["data_hora"])
                        if dt and _match_shift_window(dt, self.cfg.shift_burst_windows):
                            shift_hits += 1
                    usa_gnv = any("gnv" in f.lower() for f in fuels)
                    if attendants and hist_att_ident_ops > 0:
                        top2 = attendants.most_common(2)
                        hist_att_top1_pct = round((top2[0][1] / hist_att_ident_ops) * 100.0, 1)
                        hist_att_top2_pct = round((sum(c for _, c in top2) / hist_att_ident_ops) * 100.0, 1)
                    perfil = {
                        "ja_marcado_frota": bool(cust["is_frota"]) if cust else False,
                        "historico_total_ops": len(hist),
                        "dias_distintos": len({h["data_dia"] for h in hist}),
                        "idade_conta_dias": (last_d - first_d).days,
                        "primeiro_dia": first_d.isoformat(),
                        "ultimo_dia": last_d.isoformat(),
                        "postos_distintos": len(stations),
                        "combustiveis_principais": dict(fuels.most_common(5)),
                        "usa_gnv": usa_gnv,
                        "mediana_litros": round(statistics.median(liters), 1) if liters else 0.0,
                        "max_litros": round(max(liters), 1) if liters else 0.0,
                        "pct_ops_virada_turno": round((shift_hits / len(hist)) * 100.0, 1),
                        "frentistas_distintos_identificados": len(attendants),
                        "ops_com_frentista_identificado": hist_att_ident_ops,
                        "frentistas_ativos_no_posto": station_attendants_count,
                        "top_frentista_share_pct": hist_att_top1_pct,
                        "top2_frentistas_share_pct": hist_att_top2_pct,
                        "top_frentistas": [{"frentista": k, "qtd": v} for k, v in attendants.most_common(3)],
                    }
            elif entity_type == "frentista":
                # Busca historico usando os cpfs das operacoes ligadas aos alertas (sem expor CPF)
                cpfs = {str(o["cpf_frentista"]) for o in alert_ops if o.get("cpf_frentista")}
                if cpfs:
                    cpf_target = next(iter(cpfs))
                    f_ops = conn.execute(
                        """
                        SELECT id_tx_pessoa, id_posto, data_dia, hora, litros, total, desconto
                        FROM operations
                        WHERE cpf_frentista = ? AND operacao_tipo = 'CONSUMO'
                        """,
                        (cpf_target,),
                    ).fetchall()
                    cust_cnt = Counter(str(o["id_tx_pessoa"]) for o in f_ops)
                    top3 = sum(v for _, v in cust_cnt.most_common(3))
                    perfil = {
                        "historico_total_ops_frentista": len(f_ops),
                        "clientes_unicos": len(cust_cnt),
                        "top3_clientes_share_pct": round((top3 / len(f_ops)) * 100.0, 1) if f_ops else 0.0,
                        "desconto_total_frentista_rs": round(sum(float(o["desconto"] or 0) for o in f_ops), 2),
                    }

        # Resumo das regras acionadas no caso
        rules_breakdown: dict[str, dict[str, Any]] = {}
        for a in alerts_rows:
            rc = a["rule_code"]
            b = rules_breakdown.setdefault(
                rc, {"regra": rc, "qtd": 0, "max_risk_score": 0, "severidades": set()}
            )
            b["qtd"] += 1
            b["max_risk_score"] = max(b["max_risk_score"], int(a["risk_score"] or 0))
            b["severidades"].add(a["severity"])

        rules_summary = [
            {
                "regra": v["regra"],
                "qtd": v["qtd"],
                "max_risk_score": v["max_risk_score"],
                "severidades": sorted(v["severidades"]),
            }
            for v in sorted(rules_breakdown.values(), key=lambda x: (x["max_risk_score"], x["qtd"]), reverse=True)
        ]

        # Conciliacao WebPosto nas operacoes em alerta
        ops_total_al = len(alert_ops)
        ops_conf_wp = sum(
            1 for o in alert_ops if int(o.get("webposto_confirmado") or 0) == 1 or bool(o.get("cpf_frentista"))
        )
        ops_fin_wp = sum(1 for o in alert_ops if o.get("webposto_valor") is not None)
        div_ops = [
            float(o.get("webposto_divergencia_rs") or 0.0)
            for o in alert_ops
            if int(o.get("webposto_confirmado") or 0) == 1 and float(o.get("webposto_divergencia_rs") or 0.0) > 1.0
        ]
        pct_conf_wp = round((ops_conf_wp / ops_total_al) * 100.0, 1) if ops_total_al else 0.0
        conciliacao_webposto = {
            "ops_em_alerta_total": ops_total_al,
            "ops_confirmadas_webposto": ops_conf_wp,
            "ops_com_prova_valor_webposto": ops_fin_wp,
            "pct_confirmado_webposto": pct_conf_wp,
            "divergencias_webposto_qtd": len(div_ops),
            "max_divergencia_rs": round(max(div_ops), 2) if div_ops else 0.0,
        }

        # Concentracao de frentistas especificamente nas operacoes em alerta
        al_att_counter = Counter(
            (_short_name(o.get("nome_frentista")) or mask_cpf(o.get("cpf_frentista")) or "")
            for o in alert_ops
            if o.get("nome_frentista") or o.get("cpf_frentista")
        )
        al_att_total = sum(al_att_counter.values())
        al_top1_pct = round((al_att_counter.most_common(1)[0][1] / al_att_total) * 100.0, 1) if al_att_total else None
        al_top2_pct = (
            round((sum(c for _, c in al_att_counter.most_common(2)) / al_att_total) * 100.0, 1)
            if al_att_total
            else None
        )

        # Motor deterministico de Cruzamento de Indicios (Convergencia de Risco)
        rule_codes_set = {r["regra"] for r in rules_summary} | set(rules_list)
        max_desc_op = max((float(o.get("desconto") or 0.0) for o in alert_ops), default=0.0)
        max_lit_op = max((float(o.get("litros") or 0.0) for o in alert_ops), default=0.0)
        total_desc_case = round(float(case_row.get("total_desconto_rs") or 0.0), 2)

        mesmos_frentistas_suspeito = False
        if station_attendants_count >= 3:
            if (hist_att_ident_ops >= 3 and (hist_att_top1_pct or 0.0) >= 50.0) or (
                al_att_total >= 3 and (al_top1_pct or 0.0) >= 50.0
            ):
                mesmos_frentistas_suspeito = True
        if station_attendants_count >= 4:
            if (hist_att_ident_ops >= 4 and (hist_att_top2_pct or 0.0) >= 75.0) or (
                al_att_total >= 4 and (al_top2_pct or 0.0) >= 75.0
            ):
                mesmos_frentistas_suspeito = True
        if rule_codes_set & {"EXCLUSIVIDADE_CPF_FRENTISTA", "CONCENTRACAO_FRENTISTA", "CONLUIO_FRENTISTA_CONTA"}:
            mesmos_frentistas_suspeito = True

        frentista_com_alerta_proprio = bool(attendants_with_own_alerts) and entity_type == "cliente"
        sem_comprovacao_webposto = (ops_total_al > 0 and pct_conf_wp < 80.0) or ("SEM_LASTRO_WEBPOSTO" in rule_codes_set)
        divergencia_webposto = len(div_ops) > 0 or "DIVERGENCIA_WEBPOSTO" in rule_codes_set
        alto_valor_exige_cupom = max_desc_op >= 30.0 or max_lit_op > 350.0 or ("ACUMULO_DESCONTO_MENSAL" in rule_codes_set)
        shift_pct = float(perfil.get("pct_ops_virada_turno") or 0.0)

        indicios: list[str] = []
        conv_score = 0

        critical_rules_hit = rule_codes_set & {
            "RAJADA_FECHAMENTO_TURNO",
            "RAJADA_CONTA_ANTIGA",
            "VIAGEM_IMPOSSIVEL",
            "FRAUDE_NATIVA_GAS4YOU",
            "SEM_LASTRO_WEBPOSTO",
        }
        if critical_rules_hit:
            indicios.append("Regra critica acionada (" + ", ".join(sorted(critical_rules_hit)) + ")")
            conv_score += 35
        if divergencia_webposto:
            indicios.append(f"Divergencia financeira GAS4YOU x WebPosto (ate R$ {conciliacao_webposto['max_divergencia_rs']:.2f})")
            conv_score += 35
        if mesmos_frentistas_suspeito:
            top_lbl = f"Top 1={hist_att_top1_pct or al_top1_pct}% / Top 2={hist_att_top2_pct or al_top2_pct}%"
            indicios.append(f"Mesmos 1-2 frentistas concentram abastecimentos ({top_lbl} em posto com {station_attendants_count} frentistas) — incompativel com frota")
            conv_score += 30
        if frentista_com_alerta_proprio:
            indicios.append("Frentista reincidente com alertas proprios atuando nesta conta: " + ", ".join(attendants_with_own_alerts[:3]))
            conv_score += 28
        if len(rule_codes_set) >= 2:
            indicios.append(f"Multiplas regras distintas disparando juntas ({len(rule_codes_set)} regras)")
            conv_score += 20 if len(rule_codes_set) == 2 else 30
        if shift_pct >= 40.0:
            indicios.append(f"Alta concentracao em horarios de virada de turno ({shift_pct:.0f}% das operacoes)")
            conv_score += 18
        if sem_comprovacao_webposto:
            indicios.append(f"Apenas {pct_conf_wp:.0f}% das operacoes em alerta estao conciliadas no WebPosto (existencia/valor pendente de prova)")
            conv_score += 15
        if alto_valor_exige_cupom:
            indicios.append(f"Operacao de alto impacto individual (max {max_lit_op:.1f}L / desc. max R$ {max_desc_op:.2f}) exige conferencia de cupom/caixa")
            conv_score += 12

        # Efeito multiplicador por cruzamento de indicios independentes
        if len(indicios) >= 4:
            conv_score += 30
        elif len(indicios) == 3:
            conv_score += 22
        elif len(indicios) == 2:
            conv_score += 12
        conv_score = min(100, conv_score)

        nivel_conv = (
            "critico" if conv_score >= 80 else ("alto" if conv_score >= 55 else ("moderado" if conv_score >= 30 else "baixo"))
        )
        bloqueia_frota = any(
            (
                mesmos_frentistas_suspeito,
                frentista_com_alerta_proprio,
                sem_comprovacao_webposto,
                divergencia_webposto,
                alto_valor_exige_cupom,
                bool(rule_codes_set & {"RAJADA_FECHAMENTO_TURNO", "VIAGEM_IMPOSSIVEL", "FRAUDE_NATIVA_GAS4YOU"}),
            )
        )

        analise_convergencia = {
            "indice_convergencia_fraude": conv_score,
            "nivel_convergencia": nivel_conv,
            "qtd_indicios_cruzados": len(indicios),
            "indicios_cruzados": indicios,
            "mesmos_frentistas_suspeito": mesmos_frentistas_suspeito,
            "frentista_com_alerta_proprio": frentista_com_alerta_proprio,
            "sem_comprovacao_webposto": sem_comprovacao_webposto,
            "divergencia_webposto": divergencia_webposto,
            "alto_valor_exige_cupom": alto_valor_exige_cupom,
            "bloqueia_whitelist_frota": bloqueia_frota,
            "max_desconto_op_rs": round(max_desc_op, 2),
            "max_litros_op": round(max_lit_op, 1),
            "total_desconto_caso_rs": total_desc_case,
        }

        # Amostra cronologica compacta (ate 18 ops) com intervalo entre consecutivas
        sample_ops_raw = alert_ops[-18:] if len(alert_ops) > 18 else alert_ops
        sample_ops: list[dict[str, Any]] = []
        prev_dt: Optional[datetime] = None
        for o in sample_ops_raw:
            dt = _parse_dt(o["data_hora"])
            gap_min = round((dt - prev_dt).total_seconds() / 60.0, 2) if (dt and prev_dt) else None
            prev_dt = dt
            sample_ops.append(
                {
                    "id_operacao": o["id_operacao"],
                    "data_hora": o["data_hora"],
                    "id_posto": o["id_posto"],
                    "posto_nome": (o.get("posto_nome") or "")[:40],
                    "produto": o["produto"],
                    "litros": round(float(o["litros"] or 0), 2),
                    "total_rs": round(float(o["total"] or 0), 2),
                    "desconto_rs": round(float(o["desconto"] or 0), 2),
                    "perc_desconto": round(float(o["perc_desconto"] or 0), 2),
                    "frentista": _short_name(o.get("nome_frentista")) or mask_cpf(o.get("cpf_frentista")) or "nao_identificado",
                    "webposto_confirmado": bool(int(o.get("webposto_confirmado") or 0) == 1 or o.get("cpf_frentista")),
                    "webposto_divergencia_rs": round(float(o.get("webposto_divergencia_rs") or 0.0), 2) if o.get("webposto_divergencia_rs") is not None else None,
                    "gap_min_anterior": gap_min,
                    "manual": bool(o.get("manual")),
                    "fraude_nativa": bool(o.get("fraude_nativa")),
                }
            )

        return {
            "case_key": case_row["case_key"],
            "entity_type": entity_type,
            "id_posto_principal": case_row.get("id_posto"),
            "posto_nome": (case_row.get("posto_nome") or "")[:50],
            "qtd_alertas_abertos": int(case_row.get("alert_count") or len(alert_ids)),
            "max_risk_score": int(case_row.get("max_risk_score") or 0),
            "operacoes_unicas_em_alerta": int(case_row.get("operacoes_unicas") or len(op_ids)),
            "total_desconto_rs": total_desc_case,
            "total_valor_rs": round(float(case_row.get("total_valor_rs") or 0.0), 2),
            "periodo_alertas": {
                "inicio": case_row.get("first_date"),
                "fim": case_row.get("last_date"),
            },
            "regras_acionadas": rules_summary or [{"regra": r, "qtd": 1} for r in rules_list],
            "conciliacao_webposto": conciliacao_webposto,
            "analise_convergencia": analise_convergencia,
            "perfil_comportamental": perfil,
            "operacoes_relevantes": sample_ops,
        }

    async def triage_cases(
        self,
        *,
        limit: int = 20,
        id_posto: Optional[int] = None,
        case_keys: Optional[list[str]] = None,
        only_pending: bool = True,
        force_reanalyze: bool = False,
        min_alerts: int = 1,
        batch_size: int = 5,
    ) -> dict[str, Any]:
        """
        Executa consolidacao + triagem estruturada em lote com Google Gemini.
        Nunca altera o status dos alertas originais: grava pareceres para aprovacao humana em 1 clique.
        """
        consol = self.consolidate_cases()

        if not self.gemini.config.is_configured:
            raise GeminiAuditError(
                "GEMINI_API_KEY nao configurada. Defina GEMINI_API_KEY=... no arquivo .env para rodar a triagem com IA.",
                status_code=None,
            )

        with self.store.connect() as conn:
            if case_keys:
                ph = ",".join("?" for _ in case_keys)
                candidates = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT * FROM audit_ai_cases WHERE case_key IN ({ph}) AND alert_count > 0",
                        list(case_keys),
                    ).fetchall()
                ]
            else:
                clauses = ["alert_count >= ?"]
                params: list[Any] = [max(1, min_alerts)]
                if id_posto is not None:
                    clauses.append("id_posto = ?")
                    params.append(id_posto)
                if only_pending and not force_reanalyze:
                    clauses.append("triage_status IN ('pendente_ia', 'rejeitado')")
                else:
                    clauses.append("triage_status != 'aprovado'")

                candidates = [
                    dict(r)
                    for r in conn.execute(
                        f"""
                        SELECT * FROM audit_ai_cases
                        WHERE {' AND '.join(clauses)}
                        ORDER BY total_desconto_rs DESC, max_risk_score DESC, alert_count DESC
                        LIMIT ?
                        """,
                        [*params, max(1, min(100, limit))],
                    ).fetchall()
                ]

        if not candidates:
            return {
                "status": "ok",
                "consolidacao": consol,
                "casos_selecionados": 0,
                "casos_analisados": 0,
                "por_veredito": {},
                "por_prioridade": {},
                "model": self.gemini.config.model,
                "casos": [],
            }

        eff_batch = max(1, min(10, batch_size))
        analyzed_cases: list[dict[str, Any]] = []
        verdict_counter: Counter[str] = Counter()
        priority_counter: Counter[str] = Counter()
        missing_keys: list[str] = []

        for i in range(0, len(candidates), eff_batch):
            chunk = candidates[i : i + eff_batch]
            dossiers = [self.build_sanitized_dossier(row) for row in chunk]
            dossiers_by_key = {d["case_key"]: d for d in dossiers}
            ai_results = await self.gemini.analyze_cases_batch(dossiers)
            by_key = {item["case_key"]: item for item in ai_results if item.get("case_key")}

            # Fallback posicional se o lote tiver 1 unico caso e o modelo omitir case_key
            if len(chunk) == 1 and not by_key and len(ai_results) == 1:
                by_key[chunk[0]["case_key"]] = ai_results[0]

            for row in chunk:
                ck = row["case_key"]
                res = by_key.get(ck)
                if not res:
                    missing_keys.append(ck)
                    continue
                res = _apply_audit_guardrails(res, dossiers_by_key.get(ck) or {})
                saved = self.store.save_ai_case_analysis(
                    ck,
                    provider="gemini",
                    model=self.gemini.config.model,
                    verdict=res["verdict"],
                    hypothesis=res["hypothesis"],
                    confidence=res["confidence"],
                    priority=res["priority"],
                    summary=res["summary"],
                    rationale=res["rationale"],
                    recommended_action=res["recommended_action"],
                    suggested_note=res["suggested_note"],
                    mark_as_fleet=res["mark_as_fleet"],
                    evidence_highlights=res["evidence_highlights"],
                )
                verdict_counter[res["verdict"]] += 1
                priority_counter[res["priority"]] += 1
                analyzed_cases.append(self._format_case_row(saved))

        return {
            "status": "ok",
            "consolidacao": consol,
            "casos_selecionados": len(candidates),
            "casos_analisados": len(analyzed_cases),
            "casos_sem_retorno_ia": missing_keys,
            "por_veredito": dict(verdict_counter),
            "por_prioridade": dict(priority_counter),
            "model": self.gemini.config.model,
            "casos": analyzed_cases,
        }

    def apply_case_decision(
        self,
        case_key: str,
        *,
        actor: str,
        status_override: Optional[str] = None,
        note_override: Optional[str] = None,
        mark_as_fleet_override: Optional[bool] = None,
    ) -> dict[str, Any]:
        """
        Aprova a sugestao da IA (ou ajuste manual) em 1 clique e aplica em TODOS os
        alertas abertos vinculados ao caso, registrando trilha completa em `audit_history`.
        """
        with self.store.connect() as conn:
            row = conn.execute("SELECT * FROM audit_ai_cases WHERE case_key = ?", (case_key,)).fetchone()
            if row is None:
                raise KeyError(f"Caso de auditoria IA '{case_key}' nao encontrado.")
            case_data = dict(row)

            stored_ids = [int(x) for x in _parse_json_list(case_data.get("alert_ids_json"))]
            open_ids: list[int] = []
            if stored_ids:
                ph = ",".join("?" for _ in stored_ids)
                open_ids = [
                    int(r["id"])
                    for r in conn.execute(
                        f"SELECT id FROM audit_alerts WHERE id IN ({ph}) AND status IN ('aberta', 'em_analise')",
                        stored_ids,
                    ).fetchall()
                ]

        target_status = (status_override or case_data.get("ai_verdict") or "").strip()
        if target_status not in VALID_VERDICTS:
            raise ValueError(
                "Caso ainda nao possui veredito sugerido pela IA. Rode a triagem IA ou informe `status_override`."
            )

        note_text = (
            (note_override or "").strip()
            or (case_data.get("ai_suggested_note") or "").strip()
            or (case_data.get("ai_summary") or "").strip()
            or f"Aprovado via Copiloto IA ({target_status})."
        )
        if not note_text.startswith("[IA"):
            model_tag = case_data.get("ai_model") or "Gemini"
            note_text = f"[IA {model_tag}] {note_text}"

        mark_fleet = (
            bool(mark_as_fleet_override)
            if mark_as_fleet_override is not None
            else (bool(case_data.get("ai_mark_as_fleet")) or target_status == "justificada_frota")
        )

        updated_alerts = 0
        if open_ids:
            updated_alerts = self.store.bulk_transition_audit_alerts(
                open_ids,
                target_status,
                actor=actor,
                note=note_text,
                mark_customer_as_fleet=mark_fleet,
            )

        decision_label = "ajustado_manual" if (status_override and status_override != case_data.get("ai_verdict")) else "aprovado_ia"
        remaining = open_ids if target_status == "em_analise" else []
        updated_case = self.store.mark_ai_case_reviewed(
            case_key,
            triage_status="aprovado",
            actor=actor,
            decision=decision_label,
            remaining_alert_ids=remaining,
        )

        return {
            "status": "ok",
            "case_key": case_key,
            "novo_status_alertas": target_status,
            "alertas_atualizados": updated_alerts,
            "marcado_como_frota": mark_fleet,
            "decisao": decision_label,
            "caso": self._format_case_row(updated_case),
        }

    def bulk_apply_cases(
        self,
        case_keys: list[str],
        *,
        actor: str,
        status_override: Optional[str] = None,
        note_override: Optional[str] = None,
    ) -> dict[str, Any]:
        applied = 0
        total_alerts = 0
        errors: list[dict[str, str]] = []
        for ck in case_keys:
            try:
                res = self.apply_case_decision(
                    ck,
                    actor=actor,
                    status_override=status_override,
                    note_override=note_override,
                )
                applied += 1
                total_alerts += int(res["alertas_atualizados"])
            except (KeyError, ValueError) as exc:
                errors.append({"case_key": ck, "detail": str(exc)})
        return {
            "status": "ok",
            "casos_aprovados": applied,
            "alertas_atualizados": total_alerts,
            "erros": errors,
        }

    def reject_case_suggestion(self, case_key: str, *, actor: str) -> dict[str, Any]:
        updated = self.store.mark_ai_case_reviewed(
            case_key,
            triage_status="rejeitado",
            actor=actor,
            decision="rejeitado",
        )
        return {"status": "ok", "case_key": case_key, "caso": self._format_case_row(updated)}

    def build_chat_context_snapshot(
        self,
        *,
        question: str = "",
        id_posto: Optional[int] = None,
    ) -> dict[str, Any]:
        """
        Monta snapshot operacional 100% sanitizado (LGPD) com dashboard, top casos,
        ranking de frentistas e enriquecimento dinamico se a pergunta citar posto/conta.
        """
        engine = AuditEngine(self.store)
        dash = engine.get_dashboard(id_posto=id_posto)
        analytics = engine.get_analytics(id_posto=id_posto)
        cases_res = self.list_cases(id_posto=id_posto, sort_by="impact", limit=20)
        ai_status = cases_res["resumo"]

        top_cases = [
            {
                "case_key": c["case_key"],
                "entity_type": c["entity_type"],
                "entidade": _short_name(c["entity_label"].split("(")[0]) or c["case_key"],
                "id_posto": c["id_posto"],
                "posto_nome": (c["posto_nome"] or "")[:36],
                "alert_count": c["alert_count"],
                "operacoes_unicas": c["operacoes_unicas"],
                "rules": c["rules"][:4],
                "max_risk_score": c["max_risk_score"],
                "total_desconto_rs": c["total_desconto_rs"],
                "total_valor_rs": c["total_valor_rs"],
                "periodo": f"{c['first_date'] or ''}..{c['last_date'] or ''}",
                "triage_status": c["triage_status"],
                "ai_verdict": c["ai_verdict"],
                "ai_confidence": c["ai_confidence"],
                "ai_priority": c["ai_priority"],
                "ai_summary": c["ai_summary"],
            }
            for c in cases_res["casos"]
        ]

        top_attendants = [
            {
                "frentista": _short_name(r.get("nome_frentista")) or r.get("frentista_mascarado"),
                "cpf_mascarado": r.get("frentista_mascarado"),
                "id_posto": r.get("id_posto_principal"),
                "posto_nome": (r.get("posto_nome") or "")[:30],
                "abastecimentos": r.get("abastecimentos"),
                "alertas_pendentes": r.get("alertas_pendentes"),
                "alertas_alta": r.get("alertas_alta_prioridade"),
                "prioridade": r.get("prioridade_verificacao"),
            }
            for r in (dash.get("ranking_frentistas") or [])[:12]
        ]

        # Enriquecimento dinamico: se a pergunta mencionar um ID de conta especifico ou posto
        mentioned_dossiers: list[dict[str, Any]] = []
        q_text = question or ""
        mentioned_case_keys: list[str] = []
        for m in re.findall(r"cliente:([A-Za-z0-9_-]+)", q_text):
            mentioned_case_keys.append(f"cliente:{m}")
        for num in re.findall(r"\b(\d{4,8})\b", q_text):
            ck = f"cliente:{num}"
            if ck not in mentioned_case_keys:
                mentioned_case_keys.append(ck)

        if mentioned_case_keys:
            with self.store.connect() as conn:
                for ck in mentioned_case_keys[:3]:
                    row = conn.execute("SELECT * FROM audit_ai_cases WHERE case_key = ?", (ck,)).fetchone()
                    if row is not None:
                        mentioned_dossiers.append(self.build_sanitized_dossier(dict(row)))

        # Se mencionou um posto especifico (ex.: 425) sem filtro global, destaca casos daquele posto
        mentioned_station_cases: list[dict[str, Any]] = []
        if id_posto is None:
            known_stations = {int(p["id_posto"]) for p in (dash.get("postos_disponiveis") or [])}
            for m_st in re.findall(r"\b(\d{3})\b", q_text):
                pid = int(m_st)
                if pid in known_stations:
                    st_list = self.list_cases(id_posto=pid, sort_by="impact", limit=8)["casos"]
                    mentioned_station_cases = [
                        {
                            "case_key": c["case_key"],
                            "id_posto": c["id_posto"],
                            "alert_count": c["alert_count"],
                            "rules": c["rules"][:4],
                            "total_desconto_rs": c["total_desconto_rs"],
                            "ai_verdict": c["ai_verdict"],
                            "ai_summary": c["ai_summary"],
                        }
                        for c in st_list
                    ]
                    break

        snapshot: dict[str, Any] = {
            "escopo_posto": id_posto,
            "data_ultima_operacao": dash.get("data_max_operacao"),
            "indicadores": {
                "total_abastecimentos": dash.get("total_abastecimentos_analisados"),
                "cobertura_frentista_pct": dash.get("cobertura_cpf_frentista_pct"),
                "alertas_pendentes": dash.get("alertas_pendentes"),
                "alertas_concluidos": dash.get("alertas_concluidos"),
                "pendentes_por_severidade": dash.get("pendentes_por_severidade"),
                "resumo_financeiro_alertas": dash.get("resumo_financeiro"),
                "por_regra": dash.get("por_regra"),
            },
            "fila_casos_ia": {
                "casos_abertos": ai_status.get("casos_abertos"),
                "reducao_fila_pct": ai_status.get("reducao_fila_pct"),
                "analisados_pendentes_aprovacao": ai_status.get("casos_analisados_pendentes_aprovacao"),
                "aguardando_ia": ai_status.get("casos_aguardando_ia"),
                "aprovados_total": ai_status.get("casos_aprovados_total"),
                "sugestoes_por_veredito": ai_status.get("sugestoes_por_veredito"),
            },
            "por_posto": [
                {
                    "id_posto": p["id_posto"],
                    "posto_nome": (p.get("posto_nome") or "")[:36],
                    "pendentes": p.get("pendentes"),
                    "alta_prioridade": p.get("alta_prioridade"),
                    "total_desconto_rs": p.get("total_desconto_rs"),
                }
                for p in (dash.get("ocorrencias_por_posto") or [])[:12]
            ],
            "evolucao_mensal_recente": (analytics.get("evolucao_mensal") or [])[-6:],
            "mapa_calor_picos": {
                "pico_dia": (analytics.get("mapa_calor") or {}).get("pico_dia"),
                "pico_hora": (analytics.get("mapa_calor") or {}).get("pico_hora"),
            },
            "top_casos_por_impacto": top_cases,
            "ranking_frentistas": top_attendants,
        }
        if mentioned_dossiers:
            snapshot["dossies_citados_na_pergunta"] = mentioned_dossiers
        if mentioned_station_cases:
            snapshot["casos_do_posto_citado"] = mentioned_station_cases
        return snapshot

    async def ask_copilot(
        self,
        question: str,
        *,
        history: Optional[list[dict[str, str]]] = None,
        id_posto: Optional[int] = None,
    ) -> dict[str, Any]:
        """Executa uma consulta conversacional no Copiloto de Auditoria com dados reais sanitizados."""
        clean_q = (question or "").strip()
        if not clean_q:
            raise ValueError("Informe uma pergunta para o Copiloto de Auditoria.")

        snapshot = self.build_chat_context_snapshot(question=clean_q, id_posto=id_posto)
        answer = await self.gemini.chat_with_context(
            clean_q,
            context_snapshot=snapshot,
            history=history,
        )

        # Identifica case_keys citados na resposta para atalhos clicaveis na UI
        found_keys = list(dict.fromkeys(re.findall(r"\b(?:cliente|frentista|posto):[A-Za-z0-9_:-]+", answer)))
        valid_keys = {c["case_key"] for c in snapshot.get("top_casos_por_impacto") or []}
        for d in snapshot.get("dossies_citados_na_pergunta") or []:
            valid_keys.add(d["case_key"])
        for c in snapshot.get("casos_do_posto_citado") or []:
            valid_keys.add(c["case_key"])
        referenced = [k for k in found_keys if k in valid_keys][:6]

        return {
            "status": "ok",
            "model": self.gemini.config.model,
            "escopo_posto": id_posto,
            "resposta": answer,
            "casos_referenciados": referenced,
            "gerado_em": utc_now_iso(),
        }

    async def generate_briefing_ai_narrative(
        self,
        briefing: dict[str, Any],
        *,
        id_posto: Optional[int] = None,
    ) -> dict[str, Any]:
        """Gera parecer executivo investigativo com Gemini para o Resumo Matinal (07:00 e /briefing/ui)."""
        cases_res = self.list_cases(id_posto=id_posto, sort_by="impact", limit=10)
        top_cases = [
            {
                "case_key": c["case_key"],
                "id_posto": c["id_posto"],
                "posto_nome": (c["posto_nome"] or "")[:36],
                "alert_count": c["alert_count"],
                "rules": c["rules"][:3],
                "total_desconto_rs": c["total_desconto_rs"],
                "ai_verdict": c["ai_verdict"],
                "ai_confidence": c["ai_confidence"],
                "ai_summary": c["ai_summary"],
            }
            for c in cases_res["casos"]
        ]
        op = briefing.get("operacao_rede") or {}
        au = briefing.get("auditoria") or {}
        cm = briefing.get("comercial") or {}

        snapshot = {
            "data_referencia": briefing.get("data_referencia"),
            "mes_referencia": briefing.get("mes_referencia"),
            "escopo_posto": id_posto,
            "operacao_rede": {
                "postos_ativos": op.get("postos_ativos_no_dia"),
                "postos_esperados": op.get("total_postos_esperados"),
                "ops_dia": op.get("ops_totais_no_dia"),
                "faturamento_dia_rs": op.get("faturamento_dia_rs"),
                "postos_zerados_7d": [
                    {"id_posto": p["id_posto"], "posto_nome": p["posto_nome"], "ultimo_movimento": p["ultimo_movimento"]}
                    for p in (op.get("postos_zerados_7d") or [])
                ],
                "postos_zerados_no_dia": [
                    {"id_posto": p["id_posto"], "posto_nome": p["posto_nome"]}
                    for p in (op.get("postos_zerados_no_dia") or [])
                ],
            },
            "auditoria": {
                "alertas_no_dia": au.get("alertas_no_dia"),
                "alertas_alta_no_dia": au.get("alertas_alta_no_dia"),
                "rajadas_turno_no_dia": au.get("rajadas_turno_no_dia"),
                "desconto_alertas_dia_rs": au.get("desconto_alertas_dia_rs"),
                "desconto_alertas_mes_rs": au.get("desconto_alertas_mes_rs"),
                "desconto_alertas_acumulado_rs": au.get("desconto_alertas_acumulado_rs"),
                "alertas_pendentes_total": au.get("alertas_pendentes_total"),
                "cobertura_frentista_pct": au.get("cobertura_cpf_frentista_pct"),
                "top_postos_mes": (au.get("top_postos_mes") or [])[:5],
            },
            "fila_casos_consolidados": cases_res["resumo"],
            "top_casos_prioritarios": top_cases,
            "comercial": {
                "vips_em_risco": cm.get("vips_reais_em_risco"),
                "vips_total": cm.get("vips_reais_total"),
                "faturamento_vips_em_risco_rs": cm.get("faturamento_mensal_vips_em_risco_rs"),
                "contas_excluidas_anomalia": cm.get("contas_excluidas_anomalia"),
            },
        }
        return await self.gemini.generate_briefing_narrative(snapshot)

    async def analyze_attendant_network_by_key(self, attendant_key: str) -> dict[str, Any]:
        """Monta dossie sanitizado da Rede do Frentista, consulta Gemini e persiste parecer."""
        detail = AuditEngine(self.store).get_attendant_network_detail(attendant_key)
        if detail is None:
            raise KeyError(f"Rede de frentista '{attendant_key}' nao encontrada.")

        sanitized = {
            "attendant_key": detail["attendant_key"],
            "frentista_curto": _short_name(detail["nome_frentista"]) or detail["frentista_mascarado"],
            "cpf_mascarado": detail["frentista_mascarado"],
            "id_posto": detail["id_posto_principal"],
            "posto_nome": (detail["posto_nome"] or "")[:45],
            "frentistas_ativos_no_posto": detail["frentistas_ativos_no_posto"],
            "total_ops_frentista": detail["total_ops_frentista"],
            "total_desconto_frentista_rs": detail["total_desconto_frentista_rs"],
            "contas_concentradas_qtd": detail["contas_concentradas_qtd"],
            "contas_com_alerta_qtd": detail["contas_com_alerta_qtd"],
            "desconto_rede_concentrada_rs": detail["desconto_rede_concentrada_rs"],
            "valor_rede_concentrada_rs": detail["valor_rede_concentrada_rs"],
            "alertas_proprios_frentista": detail["alertas_proprios_frentista"],
            "alertas_abertos_contas_rede": detail["alertas_abertos_contas_rede"],
            "repeticoes_rapidas_10m": detail["repeticoes_rapidas_10m"],
            "pct_virada_turno": detail["pct_virada_turno"],
            "indice_risco_rede": detail["indice_risco_rede"],
            "nivel_risco": detail["nivel_risco"],
            "contas_vinculadas": [
                {
                    "id_tx_pessoa": c["id_tx_pessoa"],
                    "cliente_curto": _short_name(c["cliente_nome"]) or f"Conta {c['id_tx_pessoa']}",
                    "ops_com_frentista": c["ops_com_frentista"],
                    "ops_totais_conta": c["ops_totais_conta"],
                    "share_frentista_pct": c["share_frentista_pct"],
                    "desconto_com_frentista_rs": c["desconto_com_frentista_rs"],
                    "valor_com_frentista_rs": c["valor_com_frentista_rs"],
                    "alertas_abertos": c["alertas_abertos"],
                    "regras_abertas": c["regras_abertas"][:4],
                    "periodo": f"{c['primeiro_dia']}..{c['ultimo_dia']}",
                }
                for c in detail["contas_vinculadas"][:15]
            ],
            "amostra_operacoes_rede": [
                {
                    "id_operacao": o["id_operacao"],
                    "data_hora": o["data_hora"],
                    "id_tx_pessoa": o["id_tx_pessoa"],
                    "produto": o["produto"],
                    "litros": o["litros"],
                    "total_rs": o["total_rs"],
                    "desconto_rs": o["desconto_rs"],
                    "gap_min_mesmo_cliente": o["gap_min_mesmo_cliente"],
                }
                for o in (detail.get("operacoes_rede") or [])[:25]
            ],
        }

        ai_res = await self.gemini.analyze_attendant_network(sanitized)

        # Trava deterministica: rede critica (>=75) com 3+ contas nunca pode ser "padrao_operacional_normal"
        if detail["indice_risco_rede"] >= 75 and detail["contas_concentradas_qtd"] >= 3 and ai_res["veredito_rede"] == "padrao_operacional_normal":
            ai_res["veredito_rede"] = "investigacao_urgente"

        saved = self.store.save_attendant_network_ai(
            attendant_key,
            nome_frentista=detail["nome_frentista"],
            cpf_mascarado=detail["frentista_mascarado"],
            id_posto=detail["id_posto_principal"],
            posto_nome=detail["posto_nome"],
            contas_concentradas_qtd=detail["contas_concentradas_qtd"],
            desconto_rede_rs=detail["desconto_rede_concentrada_rs"],
            indice_risco_rede=detail["indice_risco_rede"],
            provider="gemini",
            model=self.gemini.config.model,
            verdict=ai_res["veredito_rede"],
            confidence=ai_res["confianca"],
            summary=ai_res["resumo_executivo"],
            pattern=ai_res["padrao_identificado"],
            top_accounts=ai_res["contas_mais_suspeitas"],
            cftv_script=ai_res["roteiro_cftv_caixa"],
            whatsapp_text=ai_res["dossie_whatsapp"],
        )
        detail["parecer_ia"] = {
            **saved,
            "ai_top_accounts": ai_res["contas_mais_suspeitas"],
            "ai_cftv_script": ai_res["roteiro_cftv_caixa"],
        }
        return {"status": "ok", "rede": detail}

    def _load_hydrated_alerts_by_ids(self, engine: AuditEngine, alert_ids: list[int]) -> list[dict[str, Any]]:
        """Carrega alertas hidratados mantendo o mesmo contrato visual da aba Ocorrencias."""
        # Reaproveita list_alerts por entidade quando possivel, ou consulta direta leve
        wanted = set(int(x) for x in alert_ids)
        if not wanted:
            return []
        with self.store.connect() as conn:
            placeholders = ",".join("?" for _ in wanted)
            rows = conn.execute(
                f"""
                SELECT id, rule_code, severity, risk_score, id_posto, posto_nome,
                       data_referencia, id_tx_pessoa, cpf_frentista, summary,
                       status, resolved_by, resolution_note
                FROM audit_alerts
                WHERE id IN ({placeholders})
                ORDER BY risk_score DESC, data_referencia DESC, id DESC
                LIMIT 100
                """,
                sorted(wanted),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            raw_cpf = d.pop("cpf_frentista", None)
            d["cpf_frentista_mascarado"] = mask_cpf(raw_cpf)
            out.append(d)
        return out

    @staticmethod
    def _format_case_row(row: dict[str, Any]) -> dict[str, Any]:
        alert_ids = [int(x) for x in _parse_json_list(row.get("alert_ids_json"))]
        rules = [str(x) for x in _parse_json_list(row.get("rules_json"))]
        highlights = [str(x) for x in _parse_json_list(row.get("ai_evidence_highlights_json"))]
        hyp = row.get("ai_hypothesis")
        return {
            "case_key": row["case_key"],
            "entity_type": row["entity_type"],
            "entity_id": row["entity_id"],
            "entity_label": row["entity_label"],
            "id_posto": row.get("id_posto"),
            "posto_nome": row.get("posto_nome") or "",
            "alert_ids": alert_ids,
            "alert_count": int(row.get("alert_count") or len(alert_ids)),
            "rules": rules,
            "max_risk_score": int(row.get("max_risk_score") or 0),
            "total_desconto_rs": round(float(row.get("total_desconto_rs") or 0.0), 2),
            "total_valor_rs": round(float(row.get("total_valor_rs") or 0.0), 2),
            "operacoes_unicas": int(row.get("operacoes_unicas") or 0),
            "first_date": row.get("first_date"),
            "last_date": row.get("last_date"),
            "triage_status": row.get("triage_status") or "pendente_ia",
            "ai_provider": row.get("ai_provider"),
            "ai_model": row.get("ai_model"),
            "ai_verdict": row.get("ai_verdict"),
            "ai_hypothesis": hyp,
            "ai_hypothesis_label": HYPOTHESIS_LABELS.get(hyp or "", hyp or ""),
            "ai_confidence": row.get("ai_confidence"),
            "ai_priority": row.get("ai_priority"),
            "ai_summary": row.get("ai_summary"),
            "ai_rationale": row.get("ai_rationale"),
            "ai_recommended_action": row.get("ai_recommended_action"),
            "ai_suggested_note": row.get("ai_suggested_note"),
            "ai_mark_as_fleet": bool(row.get("ai_mark_as_fleet")),
            "ai_evidence_highlights": highlights,
            "analyzed_at": row.get("analyzed_at"),
            "reviewed_by": row.get("reviewed_by"),
            "reviewed_at": row.get("reviewed_at"),
            "review_decision": row.get("review_decision"),
        }


def _apply_audit_guardrails(ai_item: dict[str, Any], dossier: dict[str, Any]) -> dict[str, Any]:
    """
    Travas deterministicas de Prevencao de Perdas aplicadas apos a resposta da IA:
    1. Bloqueia whitelist de frota/justificativa sem comprovacao no WebPosto (<80%) ou com divergencia.
    2. Bloqueia frota quando os mesmos 1-2 frentistas concentram os abastecimentos ou ha frentista reincidente.
    3. Bloqueia whitelist automatica de frota em operacoes de alto valor/desconto individual (>R$30 ou >350L).
    4. Escala prioridade/risco quando ha cruzamento forte de multiplos indicios (`indice_convergencia_fraude`).
    """
    out = dict(ai_item)
    conv = dossier.get("analise_convergencia") or {}
    wp = dossier.get("conciliacao_webposto") or {}
    highlights = list(out.get("evidence_highlights") or [])

    conv_score = int(conv.get("indice_convergencia_fraude") or 0)
    mesmos_frent = bool(conv.get("mesmos_frentistas_suspeito"))
    frent_reinc = bool(conv.get("frentista_com_alerta_proprio"))
    sem_wp = bool(conv.get("sem_comprovacao_webposto"))
    div_wp = bool(conv.get("divergencia_webposto"))
    alto_val = bool(conv.get("alto_valor_exige_cupom"))
    pct_wp = float(wp.get("pct_confirmado_webposto") or 0.0)
    total_desc = float(conv.get("total_desconto_caso_rs") or 0.0)

    def _add_hl(msg: str) -> None:
        if msg not in highlights:
            highlights.insert(0, msg[:200])

    # 1) Divergencia financeira GAS4YOU x WebPosto
    if div_wp:
        out["mark_as_fleet"] = False
        if out["verdict"] in ("justificada_frota", "justificada_outro"):
            out["verdict"] = "confirmada" if conv_score >= 75 else "em_analise"
        out["priority"] = "critica"
        out["confidence"] = max(int(out.get("confidence") or 50), 90)
        _add_hl(f"TRAVA WEBPOSTO: divergencia financeira de ate R$ {wp.get('max_divergencia_rs', 0):.2f} entre GAS4YOU e WebPosto.")

    # 2) Concentracao nos mesmos 1-2 frentistas ou frentista ja em alerta -> NAO e frota!
    if mesmos_frent or frent_reinc:
        if out["verdict"] in ("justificada_frota", "justificada_outro") or out.get("mark_as_fleet"):
            out["mark_as_fleet"] = False
            out["verdict"] = "confirmada" if conv_score >= 80 else "em_analise"
            out["hypothesis"] = "frentista_cpf_proprio"
            out["priority"] = "critica" if conv_score >= 80 else "alta"
            out["summary"] = (
                f"[Trava Antifraude — Convergencia {conv_score}%] Concentracao nos mesmos frentistas/reincidencia "
                f"descarta frota legitima; alta probabilidade de irregularidade. {out['summary']}"
            )[:500]
            out["recommended_action"] = (
                "NAO marcar como frota. Conferir cupom/desconto no WebPosto e CFTV dos frentistas recorrentes. "
                + out["recommended_action"]
            )[:600]
            out["suggested_note"] = (
                f"Escalado por cruzamento de indicios ({conv_score}%): mesmos frentistas recorrentes — validar WebPosto/CFTV."
            )
        _add_hl(f"CRUZAMENTO DE INDICIOS ({conv_score}%): concentracao nos mesmos frentistas — incompativel com frota.")

    # 3) Sem comprovacao suficiente no WebPosto (<80%) -> nao pode aprovar como frota/justificada
    if sem_wp and (out["verdict"] in ("justificada_frota", "justificada_outro") or out.get("mark_as_fleet")):
        out["mark_as_fleet"] = False
        out["verdict"] = "em_analise"
        if PRIORITY_ORDER.get(out["priority"], 1) < PRIORITY_ORDER["media"]:
            out["priority"] = "alta" if total_desc >= 100.0 else "media"
        out["summary"] = (
            f"[Trava WebPosto — {pct_wp:.0f}% conciliado] Abastecimentos ainda sem comprovacao completa no WebPosto "
            f"(existencia/valor/desconto). {out['summary']}"
        )[:500]
        out["recommended_action"] = (
            "Antes de considerar frota ou justificar, sincronizar/conferir no WebPosto se os abastecimentos "
            "realmente existiram nesses litros, valores e descontos. " + out["recommended_action"]
        )[:600]
        out["suggested_note"] = (
            f"Pendente validacao de existencia/desconto no WebPosto ({pct_wp:.0f}% conciliado) antes de justificar."
        )
        _add_hl(f"TRAVA WEBPOSTO: apenas {pct_wp:.0f}% das operacoes confirmadas no WebPosto — conferencia obrigatoria.")

    # 4) Alto valor/desconto individual (>R$30 desc ou >350L) -> exige conferencia de cupom antes de whitelist frota
    if alto_val and (out["verdict"] == "justificada_frota" or out.get("mark_as_fleet")):
        out["mark_as_fleet"] = False
        out["verdict"] = "em_analise"
        if PRIORITY_ORDER.get(out["priority"], 1) < PRIORITY_ORDER["media"]:
            out["priority"] = "alta" if total_desc >= 150.0 else "media"
        out["summary"] = (
            f"[Trava Alto Valor — max {conv.get('max_litros_op', 0)}L / desc. R$ {conv.get('max_desconto_op_rs', 0):.2f}] "
            f"Exige validacao de cupom/NF-e no caixa antes de liberar frota. {out['summary']}"
        )[:500]
        out["recommended_action"] = (
            "Conferir no WebPosto (cupom/NF-e e caixa) se o desconto alto foi efetivamente concedido ao cliente/veiculo "
            "antes de incluir na whitelist de frota. " + out["recommended_action"]
        )[:600]
        out["suggested_note"] = (
            f"Validar cupom/desconto no WebPosto (max R$ {conv.get('max_desconto_op_rs', 0):.2f}/op) antes de marcar frota."
        )
        _add_hl(
            f"TRAVA ALTO VALOR: max {conv.get('max_litros_op', 0)}L / desc. R$ {conv.get('max_desconto_op_rs', 0):.2f} — validar cupom no caixa."
        )

    # 5) Eleva prioridade quando convergencia de multiplos indicios e critica/alta
    if conv_score >= 80 and out["verdict"] in ("confirmada", "em_analise"):
        out["priority"] = "critica"
    elif conv_score >= 55 and out["verdict"] in ("confirmada", "em_analise") and PRIORITY_ORDER.get(out["priority"], 1) < PRIORITY_ORDER["alta"]:
        out["priority"] = "alta"

    if conv.get("qtd_indicios_cruzados", 0) >= 2:
        _add_hl(f"Indice de convergencia de risco: {conv_score}% ({conv.get('qtd_indicios_cruzados')} indicios cruzados)")

    out["evidence_highlights"] = highlights[:6]
    return out


def _parse_json_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if not raw:
        return []
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, list) else []
    except ValueError:
        return []
