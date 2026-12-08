"""인증·사용자·API Key·감사 API (설계서 15.5 ~ 15.7, 20.12)."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..security import actor, current, require_admin
from ..services import auth

router = APIRouter(tags=["auth"])
admin = [Depends(require_admin)]
ROLE = Literal["siem_admin", "siem_secmgr", "siem_analyst", "siem_operator", "siem_viewer", "siem_auditor"]


def _j(r: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else (str(v) if k in ("ip",) and v is not None else v))
            for k, v in r.items() if k not in ("password_hash", "key_hash")}


def _ae(e: auth.AuthError):
    raise HTTPException(e.status, str(e))


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=4000)


@router.post("/auth/login", summary="로그인 (local scrypt / LDAP bind) → JWT (Access 30분, Refresh 8시간)")
def login(body: LoginIn, request: Request):
    ip = request.client.host if request.client else None
    request.state.audit_actor = body.username
    try:
        return auth.login(body.username, body.password, ip, request.headers.get("user-agent"))
    except auth.AuthError as e:
        _ae(e)


@router.post("/auth/refresh", summary="Refresh 토큰으로 재발급 (Refresh 토큰 1회용)")
def refresh(body: RefreshIn, request: Request):
    try:
        return auth.refresh(body.refresh_token, request.client.host if request.client else None,
                            request.headers.get("user-agent"))
    except auth.AuthError as e:
        _ae(e)


@router.post("/auth/logout", summary="로그아웃 (Access/Refresh jti 폐기)")
def logout(request: Request, body: RefreshIn | None = None, p: auth.Principal = Depends(require_admin)):
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        try:
            auth.revoke(auth.decode(authz[7:]), "logout")
        except auth.AuthError:
            pass
    if body:
        try:
            auth.revoke(auth.decode(body.refresh_token, "refresh"), "logout")
        except auth.AuthError:
            pass
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO login_history (username, ip, result) VALUES (%s,%s,'logout')",
                    (p.name, auth._ip(request.client.host if request.client else None)))
        conn.commit()
    return {"ok": True}


@router.get("/auth/me", summary="현재 인증 주체·권한")
def me(p: auth.Principal = Depends(require_admin)):
    return {"name": p.name, "kind": p.kind, "role": p.role, "display": p.display, "department": p.department,
            "permissions": sorted(p.perms)}


# ───────────────────────── 사용자 관리 (siem_admin) ─────────────────────────
class UserIn(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9._\-]{2,40}$")
    display: str = Field(min_length=1, max_length=60)
    email: str | None = Field(None, max_length=200)
    role: ROLE
    auth_source: Literal["local", "ldap"] = "local"
    password: str | None = Field(None, max_length=200)
    department: str | None = Field(None, max_length=60)
    link_analyst: bool = Field(False, description="SOC 담당자(analysts)에도 등록 (티켓 자동 할당 대상)")


class UserPatch(BaseModel):
    display: str | None = Field(None, max_length=60)
    email: str | None = Field(None, max_length=200)
    role: ROLE | None = None
    department: str | None = Field(None, max_length=60)
    active: bool | None = None
    unlock: bool | None = None


class PasswordIn(BaseModel):
    new_password: str = Field(min_length=1, max_length=200)
    old_password: str | None = Field(None, max_length=200)


@router.get("/auth/users", summary="사용자 목록", dependencies=admin)
def users():
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("""SELECT u.*, (SELECT max(at) FROM login_history h WHERE h.username = u.username
                         AND h.result='failure') AS last_failure FROM users u ORDER BY u.username""")
        return [_j(r) for r in cur.fetchall()]


@router.post("/auth/users", status_code=201, summary="사용자 생성", dependencies=admin)
def user_create(body: UserIn):
    pw_hash = None
    if body.auth_source == "local":
        if not body.password:
            raise HTTPException(422, "local 계정은 password 필요")
        try:
            auth.check_password_policy(body.password)
        except auth.AuthError as e:
            _ae(e)
        pw_hash = auth.hash_password(body.password)
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO users (username, display, email, role, auth_source, password_hash, department,
                         must_change_pw, password_changed_at, created_by)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s, now(), %s) ON CONFLICT (username) DO NOTHING RETURNING *""",
                    (body.username, body.display, body.email, body.role, body.auth_source, pw_hash, body.department,
                     body.auth_source == "local", actor()))
        r = cur.fetchone()
        if not r:
            raise HTTPException(409, "이미 존재하는 사용자")
        if body.link_analyst:
            soc_role = {"siem_secmgr": "manager", "siem_admin": "lead"}.get(body.role, "analyst")
            cur.execute("""INSERT INTO analysts (username, display, email, role) VALUES (%s,%s,%s,%s)
                           ON CONFLICT (username) DO NOTHING""", (body.username, body.display, body.email, soc_role))
        conn.commit()
    return _j(r)


@router.patch("/auth/users/{username}", summary="사용자 수정 (역할·활성·잠금 해제)", dependencies=admin)
def user_patch(username: str, body: UserPatch):
    sets, args = [], []
    for k in ("display", "email", "role", "department", "active"):
        v = getattr(body, k)
        if v is not None:
            sets.append(f"{k} = %s")
            args.append(v)
    if body.unlock:
        sets += ["locked_until = NULL", "failed_count = 0"]
    if not sets:
        raise HTTPException(422, "변경 항목 없음")
    p = current.get()
    if p and p.name == username and (body.active is False or (body.role and body.role != "siem_admin")):
        raise HTTPException(409, "본인 계정의 관리자 권한 해제·비활성화는 다른 관리자가 수행")
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute(f"UPDATE users SET {', '.join(sets)} WHERE username = %s RETURNING *", (*args, username))
        r = cur.fetchone()
        conn.commit()
    if not r:
        raise HTTPException(404, "사용자 없음")
    return _j(r)


@router.post("/auth/password", summary="본인 비밀번호 변경", dependencies=admin)
def password_self(body: PasswordIn):
    p = current.get()
    if not p or not p.is_user:
        raise HTTPException(400, "로그인 사용자만 가능")
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = %s", (p.name,))
        u = cur.fetchone()
        if u["auth_source"] != "local":
            raise HTTPException(400, "LDAP 계정은 AD 에서 변경")
        if not auth.verify_password(body.old_password or "", u["password_hash"]):
            raise HTTPException(401, "현재 비밀번호 불일치")
        try:
            auth.check_password_policy(body.new_password)
        except auth.AuthError as e:
            _ae(e)
        cur.execute("""UPDATE users SET password_hash = %s, must_change_pw = false, password_changed_at = now()
                       WHERE id = %s""", (auth.hash_password(body.new_password), u["id"]))
        conn.commit()
    return {"ok": True}


@router.post("/auth/users/{username}/password", summary="비밀번호 재설정 (관리자, 다음 로그인 시 변경 요구)",
             dependencies=admin)
def password_reset(username: str, body: PasswordIn):
    try:
        auth.check_password_policy(body.new_password)
    except auth.AuthError as e:
        _ae(e)
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE users SET password_hash = %s, must_change_pw = true, password_changed_at = now(),
                         failed_count = 0, locked_until = NULL WHERE username = %s AND auth_source = 'local'
                       RETURNING username""", (auth.hash_password(body.new_password), username))
        r = cur.fetchone()
        conn.commit()
    if not r:
        raise HTTPException(404, "local 사용자 없음")
    return {"ok": True}


@router.get("/auth/roles", summary="역할 → 권한 (15.2)", dependencies=admin)
def roles():
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM roles ORDER BY name")
        return {"roles": [_j(r) for r in cur.fetchall()], "scopes": auth.ALL_SCOPES,
                "routes": [{"method": m, "path": p, "permission": perm} for m, p, perm in auth.ROUTE_PERMS]}


# ───────────────────────── API Key ─────────────────────────
class ApiKeyIn(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9._\-]{2,60}$")
    scopes: list[str] = Field(min_length=1, max_length=30)
    allowed_ips: list[str] = Field(default_factory=list, max_length=20)
    expires_days: int | None = Field(365, ge=1, le=1095)


@router.get("/auth/apikeys", summary="API Key 목록 (해시·원문 비노출)", dependencies=admin)
def apikeys():
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, name, key_prefix, scopes, allowed_ips::text[] AS allowed_ips, expires_at, active, "
                    "last_used, created_at, created_by FROM api_keys ORDER BY id")
        return [_j(r) for r in cur.fetchall()]


@router.post("/auth/apikeys", status_code=201, summary="API Key 발급 (원문은 이 응답에서 1회만)", dependencies=admin)
def apikey_create(body: ApiKeyIn):
    try:
        return auth.new_api_key(body.name, body.scopes, body.allowed_ips, body.expires_days, actor())
    except auth.AuthError as e:
        _ae(e)
    except ValueError as e:
        raise HTTPException(422, f"allowed_ips 형식 오류: {e}")
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "이미 존재하는 API Key 이름 (폐기된 키 포함)")


@router.delete("/auth/apikeys/{key_id}", summary="API Key 폐기 (비활성)", dependencies=admin)
def apikey_revoke(key_id: int):
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE api_keys SET active = false WHERE id = %s RETURNING id", (key_id,))
        r = cur.fetchone()
        conn.commit()
    if not r:
        raise HTTPException(404, "키 없음")
    return {"ok": True}


# ───────────────────────── 감사 · 접속 이력 · 권한 재검토 ─────────────────────────
@router.get("/audit", summary="SOC API 감사 로그 (append-only)", dependencies=admin)
def audit(limit: int = Query(100, ge=1, le=1000), actor_q: str | None = Query(None, alias="actor", max_length=60),
          path: str | None = Query(None, max_length=100), failed: bool = False):
    where, args = [], []
    if actor_q:
        where.append("actor ILIKE %s"); args.append(f"%{actor_q}%")
    if path:
        where.append("path ILIKE %s"); args.append(f"%{path}%")
    if failed:
        where.append("status >= 400")
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM audit_logs" + (" WHERE " + " AND ".join(where) if where else "")
                    + " ORDER BY id DESC LIMIT %s", (*args, limit))
        return [_j(r) for r in cur.fetchall()]


@router.get("/auth/login-history", summary="계정 접속 이력 (15.7)", dependencies=admin)
def login_history(limit: int = Query(100, ge=1, le=1000), username: str | None = Query(None, max_length=60)):
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM login_history" + (" WHERE username = %s" if username else "")
                    + " ORDER BY id DESC LIMIT %s", ((username, limit) if username else (limit,)))
        return [_j(r) for r in cur.fetchall()]


@router.get("/auth/review", summary="권한 재검토 보고 (미사용 90일·잠김·비밀번호 변경 경과·역할별 인원)", dependencies=admin)
def review(days: int = Query(90, ge=7, le=365)):
    with auth._connect() as conn, conn.cursor() as cur:
        cur.execute("""SELECT username, display, role, auth_source, last_login, created_at FROM users
                       WHERE active AND coalesce(last_login, created_at) < now() - make_interval(days => %s)
                       ORDER BY coalesce(last_login, created_at)""", (days,))
        unused = [_j(r) for r in cur.fetchall()]
        cur.execute("SELECT role, count(*) FILTER (WHERE active) AS active, count(*) AS total FROM users GROUP BY role")
        by_role = [_j(r) for r in cur.fetchall()]
        cur.execute("SELECT username, locked_until FROM users WHERE locked_until > now()")
        locked = [_j(r) for r in cur.fetchall()]
        cur.execute("""SELECT username, password_changed_at FROM users WHERE active AND auth_source='local'
                       AND coalesce(password_changed_at, created_at) < now() - interval '90 days'""")
        stale_pw = [_j(r) for r in cur.fetchall()]
        cur.execute("""SELECT name, scopes, expires_at, last_used FROM api_keys WHERE active
                       AND (expires_at < now() + interval '30 days' OR last_used IS NULL
                            OR last_used < now() - make_interval(days => %s))""", (days,))
        keys = [_j(r) for r in cur.fetchall()]
    return {"unused_days": days, "unused_accounts": unused, "by_role": by_role, "locked": locked,
            "password_over_90d": stale_pw, "api_keys_attention": keys,
            "note": "미사용 계정은 비활성화 대상 (15.7). 분기별 검토 결과를 감사 보고서에 첨부"}
