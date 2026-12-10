"""요청 인증·인가 의존성 (설계서 15.5).

기존 라우터의 require_admin / require_ingest 는 이름을 유지하되, 경로별 권한표(services.auth.perm_for)로
역할(RBAC)·API Key scope 를 검사한다. 인증 주체는 request.state.principal 과 contextvar 로 전달되어
라우터(작업자 기록)와 감사 미들웨어가 사용한다.
"""
from __future__ import annotations

import contextvars
import json
from typing import Any

from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from .services import auth

_api_key = APIKeyHeader(name="X-API-Key", auto_error=False, description="시스템 API Key (scope 제한)")
_bearer = HTTPBearer(auto_error=False, description="POST /api/v1/auth/login 으로 발급한 JWT")
current: contextvars.ContextVar[auth.Principal | None] = contextvars.ContextVar("principal", default=None)

SECRET_KEYS = {"password", "new_password", "old_password", "target", "headers", "api_key", "token",
               "refresh_token", "access_token", "secret", "smtp_password"}


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None     # uvicorn --proxy-headers 가 X-Forwarded-For 반영


def _redact(v: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "…"
    if isinstance(v, dict):
        return {k: ("***" if k.lower() in SECRET_KEYS else _redact(x, depth + 1)) for k, x in list(v.items())[:40]}
    if isinstance(v, list):
        return [_redact(x, depth + 1) for x in v[:20]]
    if isinstance(v, str) and len(v) > 300:
        return v[:300] + "…"
    return v


async def _authorize(request: Request, bearer: HTTPAuthorizationCredentials | None, key: str | None,
                     perm: str | None = None) -> auth.Principal:
    perm = perm or auth.perm_for(request.method, request.url.path)
    request.state.permission = perm
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        try:
            raw = await request.body()
            request.state.audit_body = _redact(json.loads(raw)) if raw else None
        except Exception:
            request.state.audit_body = {"_note": "non-json body"}
    try:
        p = auth.authenticate(bearer.credentials if bearer else None, key, _client_ip(request))
    except auth.AuthError as e:
        raise HTTPException(e.status, str(e))
    request.state.principal = p
    current.set(p)
    if not p.has(perm):
        raise HTTPException(403, f"권한 없음: {perm} (역할 {p.role or p.kind})")
    return p


async def require_admin(request: Request, bearer: HTTPAuthorizationCredentials | None = Security(_bearer),
                        key: str | None = Security(_api_key)) -> auth.Principal:
    """경로·메서드별 권한 검사 (이름은 기존 호환)."""
    return await _authorize(request, bearer, key)


async def require_ingest(request: Request, bearer: HTTPAuthorizationCredentials | None = Security(_bearer),
                         key: str | None = Security(_api_key)) -> auth.Principal:
    return await _authorize(request, bearer, key)          # /ingest → ingest:write, /alerts/ingest → alert:ingest


def require_perm(perm: str):
    async def dep(request: Request, bearer: HTTPAuthorizationCredentials | None = Security(_bearer),
                  key: str | None = Security(_api_key)) -> auth.Principal:
        return await _authorize(request, bearer, key, perm)
    return dep


def actor(x_actor: str | None = None) -> str:
    """이력 기록용 작업자: 로그인 사용자는 본인 계정(위조 불가), 키 인증은 X-Actor(선택) 또는 키 이름."""
    p = current.get()
    if p and p.is_user:
        return p.name
    a = (x_actor or "").strip()[:60]
    base = p.name if p else "api"
    return f"{a} (via {base})" if a else base


def has_perm(perm: str) -> bool:
    p = current.get()
    return bool(p and p.has(perm))
