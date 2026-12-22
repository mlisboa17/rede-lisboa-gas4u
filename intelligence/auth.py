"""
Autenticacao amigavel por Login + Senha (cookie HttpOnly assinado com HMAC-SHA256)
com 3 perfis isolados (`admin`, `auditoria`, `comercial`) e total retrocompatibilidade
com `X-Audit-Key` e `X-Commercial-Key` para integracoes via API.

Variaveis de ambiente (.env / EasyPanel / VPS):
    AUTH_ADMIN_USER       Padrao: diretoria
    AUTH_ADMIN_PASSWORD   Senha do perfil Diretoria (acessa Auditoria + Comercial + Briefing)
    AUTH_AUDIT_USER       Padrao: auditoria
    AUTH_AUDIT_PASSWORD   Senha do perfil Auditoria (acessa apenas Auditoria + Briefing)
    AUTH_COMMERCIAL_USER  Padrao: comercial
    AUTH_COMMERCIAL_PASSWORD Senha do perfil Comercial (acessa apenas Comercial)
    AUTH_USERS_JSON       Opcional: JSON com usuarios extras [{"username","password","name","role"}]
    SESSION_SECRET        Opcional: segredo HMAC (fallback derivado das chaves configuradas)
    SESSION_TTL_DAYS      Padrao: 7 dias
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any, Literal, Optional

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

SESSION_COOKIE_NAME = "gas4u_session"
VALID_ROLES = ("admin", "auditoria", "comercial")


@dataclass(frozen=True)
class AuthUser:
    username: str
    password: str
    display_name: str
    role: Literal["admin", "auditoria", "comercial"]


def load_auth_users() -> dict[str, AuthUser]:
    """Carrega usuarios configurados nas variaveis de ambiente (case-insensitive no username)."""
    users: dict[str, AuthUser] = {}

    def _add(username: str, password: str, display_name: str, role: str) -> None:
        u = (username or "").strip().lower()
        p = (password or "").strip()
        r = (role or "").strip().lower()
        if not u or not p or r not in VALID_ROLES:
            return
        users[u] = AuthUser(
            username=u,
            password=p,
            display_name=(display_name or username).strip(),
            role=r,  # type: ignore[arg-type]
        )

    admin_pwd = os.getenv("AUTH_ADMIN_PASSWORD", "").strip()
    if admin_pwd:
        _add(
            os.getenv("AUTH_ADMIN_USER", "diretoria"),
            admin_pwd,
            os.getenv("AUTH_ADMIN_NAME", "Diretoria"),
            "admin",
        )

    audit_pwd = os.getenv("AUTH_AUDIT_PASSWORD", "").strip()
    if audit_pwd:
        _add(
            os.getenv("AUTH_AUDIT_USER", "auditoria"),
            audit_pwd,
            os.getenv("AUTH_AUDIT_NAME", "Auditoria"),
            "auditoria",
        )

    comm_pwd = os.getenv("AUTH_COMMERCIAL_PASSWORD", "").strip()
    if comm_pwd:
        _add(
            os.getenv("AUTH_COMMERCIAL_USER", "comercial"),
            comm_pwd,
            os.getenv("AUTH_COMMERCIAL_NAME", "Comercial"),
            "comercial",
        )

    extra_raw = os.getenv("AUTH_USERS_JSON", "").strip()
    if extra_raw:
        try:
            parsed = json.loads(extra_raw)
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict):
                        _add(
                            str(item.get("username") or ""),
                            str(item.get("password") or ""),
                            str(item.get("name") or item.get("username") or ""),
                            str(item.get("role") or ""),
                        )
        except ValueError:
            pass

    return users


def is_login_configured() -> bool:
    return bool(load_auth_users())


def _session_secret_bytes() -> bytes:
    raw = (
        os.getenv("SESSION_SECRET", "").strip()
        or "|".join(
            part
            for part in (
                os.getenv("AUDIT_API_KEY", "").strip(),
                os.getenv("COMMERCIAL_API_KEY", "").strip(),
                os.getenv("AUTH_ADMIN_PASSWORD", "").strip(),
                os.getenv("AUTH_AUDIT_PASSWORD", "").strip(),
                os.getenv("AUTH_COMMERCIAL_PASSWORD", "").strip(),
            )
            if part
        )
        or "gas4u-local-dev-ephemeral-secret"
    )
    return hashlib.sha256(f"gas4u_sess_v1:{raw}".encode("utf-8")).digest()


def _session_ttl_seconds() -> int:
    try:
        days = int(os.getenv("SESSION_TTL_DAYS", "7"))
    except ValueError:
        days = 7
    return max(1, min(60, days)) * 86400


def create_session_token(user: AuthUser) -> str:
    payload = {
        "u": user.username,
        "name": user.display_name,
        "role": user.role,
        "exp": int(time.time()) + _session_ttl_seconds(),
    }
    body_b64 = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).decode("ascii").rstrip("=")
    sig = hmac.new(_session_secret_bytes(), body_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{body_b64}.{sig_b64}"


def verify_session_token(token: Optional[str]) -> Optional[dict[str, Any]]:
    if not token or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    body_b64, sig_b64 = parts
    expected_sig = hmac.new(_session_secret_bytes(), body_b64.encode("ascii"), hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
    if not secrets.compare_digest(sig_b64, expected_b64):
        return None
    try:
        pad = "=" * (-len(body_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(body_b64 + pad).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    if int(data.get("exp") or 0) < int(time.time()):
        return None
    if data.get("role") not in VALID_ROLES:
        return None
    return {
        "username": str(data.get("u") or ""),
        "name": str(data.get("name") or data.get("u") or ""),
        "role": str(data.get("role")),
    }


def get_session_user(request: Request) -> Optional[dict[str, Any]]:
    return verify_session_token(request.cookies.get(SESSION_COOKIE_NAME))


def role_can_access_audit(role: Optional[str]) -> bool:
    return role in ("admin", "auditoria")


def role_can_access_commercial(role: Optional[str]) -> bool:
    return role in ("admin", "comercial")


def default_home_for_role(role: str) -> str:
    if role == "auditoria":
        return "/audit/ui"
    if role == "comercial":
        return "/commercial/ui"
    return "/"


def _is_https_request(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").lower()
    return proto == "https"


def _safe_next_path(next_path: Optional[str], role: str) -> str:
    default_dest = default_home_for_role(role)
    if not next_path:
        return default_dest
    p = next_path.strip()
    if not p.startswith("/") or p.startswith("//") or p.startswith("/login"):
        return default_dest
    if p.startswith(("/audit", "/briefing")) and not role_can_access_audit(role):
        return default_dest
    if p.startswith("/commercial") and not role_can_access_commercial(role):
        return default_dest
    return p


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=1, max_length=256)
    next: Optional[str] = None


auth_router = APIRouter(prefix="/auth", tags=["Autenticacao"])


@auth_router.post("/login")
def login_with_password(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    users = load_auth_users()
    if not users:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Login por senha ainda nao configurado neste servidor.",
        )

    uname = payload.username.strip().lower()
    candidate = users.get(uname)
    if candidate is None or not secrets.compare_digest(payload.password, candidate.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuario ou senha incorretos.",
        )

    token = create_session_token(candidate)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        max_age=_session_ttl_seconds(),
        path="/",
    )
    redirect_to = _safe_next_path(payload.next, candidate.role)
    return {
        "status": "ok",
        "user": {
            "username": candidate.username,
            "name": candidate.display_name,
            "role": candidate.role,
        },
        "redirect": redirect_to,
    }


@auth_router.post("/logout")
def logout_session(response: Response) -> dict[str, str]:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"status": "ok"}


@auth_router.get("/me")
def current_session_info(request: Request) -> dict[str, Any]:
    user = get_session_user(request)
    return {
        "authenticated": user is not None,
        "login_enabled": is_login_configured(),
        "user": user,
    }
