"""SOC API 인증·인가 (설계서 15.5 / 15.7).

인증 수단 (우선순위)
  1) Authorization: Bearer <JWT>   — POST /auth/login (local scrypt 또는 LDAP bind) 로 발급, RS256, Access 30분 / Refresh 8시간
  2) X-API-Key: DB api_keys       — sha256 만 저장, scope·만료·허용 IP
  3) X-API-Key: 환경변수 키        — ADMIN_API_KEYS(전권) / INGEST_API_KEYS(수집) — 기존 연동 호환 (break-glass 성격)
인가: 경로·메서드 → 권한(perm_for) → 역할 권한(roles.permissions) 또는 API Key scope 검사
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization

from ..config import get_settings

log = logging.getLogger(__name__)

ACCESS_MIN, REFRESH_HOURS = 30, 8
LOCK_FAILS, LOCK_MIN = 5, 15
ISSUER = "siem-soc-api"

# ───────────────────────── 역할 → 권한 (15.2 SOC Portal 권한 열) ─────────────────────────
BUILTIN_ROLES: dict[str, tuple[str, list[str]]] = {
    "siem_admin": ("관리자 — 사용자·역할·룰·파서·채널·시스템 설정 전권", ["*"]),
    "siem_secmgr": ("보안관리자 — 룰 승인, 티켓 종결 승인, 보고서, 억제 규칙 승인", [
        "incident:read", "incident:update", "incident:assign", "incident:note", "incident:close",
        "suppression:read", "suppression:write", "rule:read", "rule:write", "report:read", "report:send",
        "analyst:read", "channel:read", "health:read", "search:read", "collect:read", "mitre:read",
        "dashboard:read", "alert:ingest"]),
    "siem_analyst": ("관제 담당자 — 티켓 처리·할당·메모, 억제 규칙 요청, 룰 조회·테스트", [
        "incident:read", "incident:update", "incident:assign", "incident:note",
        "suppression:read", "suppression:request", "rule:read", "report:read", "analyst:read",
        "channel:read", "health:read", "search:read", "collect:read", "mitre:read", "dashboard:read"]),
    "siem_operator": ("시스템/네트워크 운영자 — 담당 자산 티켓 조회·의견, 수집 상태", [
        "incident:read", "incident:note", "incident:scoped", "health:read", "collect:read", "search:read",
        "dashboard:read", "mitre:read"]),
    "siem_viewer": ("조회 사용자 — 보고서·현황 조회", [
        "report:read", "health:read", "mitre:read", "dashboard:read"]),
    "siem_auditor": ("감사자 — 감사 로그·접속 이력 조회", ["audit:read", "report:read"]),
}
ALL_SCOPES = sorted({p for _, ps in BUILTIN_ROLES.values() for p in ps if p != "*"}
                    | {"ingest:write", "collect:write", "dashboard:write", "analyst:write", "channel:write",
                       "health:write", "user:admin", "sink:write"})

# 경로 → 권한. (메서드 정규식, 경로 정규식(/api/v1 이후), 권한) — 위에서부터 첫 일치. 없으면 '*'(관리자)
ROUTE_PERMS: list[tuple[str, str, str]] = [
    ("POST", r"^/alerts/ingest$", "alert:ingest"),
    ("POST", r"^/ingest(/|$)", "ingest:write"),
    ("GET", r"^/incidents/[^/]+/report$", "report:read"),
    ("GET", r"^/incidents(/|$)", "incident:read"),
    ("POST", r"^/incidents/[^/]+/assign$", "incident:assign"),
    ("POST", r"^/incidents/[^/]+/notes$", "incident:note"),
    ("POST", r"^/incidents/", "incident:update"),
    ("GET", r"^/reports/", "report:read"),
    ("POST", r"^/reports/daily/send$", "report:send"),
    ("GET", r"^/soc/analysts$", "analyst:read"),
    (".*", r"^/soc/analysts", "analyst:write"),
    ("GET", r"^/soc/(channels|notifications)", "channel:read"),
    (".*", r"^/soc/channels", "channel:write"),
    ("POST", r"^/soc/sink$", "sink:write"),
    ("GET", r"^/soc/sink$", "channel:read"),
    ("GET", r"^/soc/suppressions$", "suppression:read"),
    ("POST", r"^/soc/suppressions$", "suppression:request"),
    (".*", r"^/soc/suppressions/", "suppression:write"),
    ("GET", r"^/soc/health$", "health:read"),
    ("GET", r"^/soc/ops$", "health:read"),
    ("POST", r"^/soc/ops/daily$", "report:send"),
    ("POST", r"^/soc/ops/check$", "health:write"),
    ("POST", r"^/soc/health/collect$", "health:write"),
    ("GET", r"^/(correlation|correlate)(/|$)", "rule:read"),
    ("POST", r"^/correlation/rules/[^/]+/test$|^/correlation/test$|^/correlate(/|$)", "rule:read"),
    (".*", r"^/correlation(/|$)", "rule:write"),
    ("GET", r"^/mitre(/|$)", "mitre:read"),
    ("GET", r"^/search(/|$)", "search:read"),
    ("POST", r"^/search(/|$)", "search:read"),
    ("GET", r"^/dashboards(/|$)", "dashboard:read"),
    ("POST", r"^/dashboards/[^/]+/(run|data|query)$", "dashboard:read"),
    (".*", r"^/dashboards(/|$)", "dashboard:write"),
    ("GET", r"^/collect(/|$)", "collect:read"),
    ("POST", r"^/collect/(test|parse-preview|devices/[^/]+/test)$", "collect:read"),
    (".*", r"^/collect(/|$)", "collect:write"),
    (".*", r"^/auth/(me|logout|password)$", "self"),
    ("GET", r"^/audit(/|$)", "audit:read"),
    ("GET", r"^/auth/login-history$", "audit:read"),
    (".*", r"^/auth/(users|apikeys|review)", "user:admin"),
]
_ROUTE_RE = [(re.compile(m), re.compile(p), perm) for m, p, perm in ROUTE_PERMS]


def perm_for(method: str, path: str) -> str:
    sub = path.split("/api/v1", 1)[-1] or "/"
    for mre, pre, perm in _ROUTE_RE:
        if mre.fullmatch(method) and pre.search(sub):
            return perm
    return "*"


@dataclass
class Principal:
    name: str
    kind: str                          # user / apikey / env-admin / env-ingest
    role: str | None = None
    perms: frozenset = field(default_factory=frozenset)
    display: str | None = None
    jti: str | None = None
    department: str | None = None

    @property
    def incident_scope(self) -> str | None:
        """'incident:scoped' 역할(운영자)은 담당 부서 자산 관련 사고만 — 부서 미지정이면 '' (일치 없음)."""
        if "*" in self.perms or "incident:scoped" not in self.perms:
            return None
        return self.department or ""

    def has(self, perm: str) -> bool:
        if perm == "self" or "*" in self.perms or perm in self.perms:
            return True
        # 'suppression:write' 보유자는 'suppression:request' 도 가능
        return perm == "suppression:request" and "suppression:write" in self.perms

    @property
    def is_user(self) -> bool:
        return self.kind == "user"


class AuthError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status


def _connect():
    import psycopg
    from psycopg.rows import dict_row
    return psycopg.connect(get_settings().pg_dsn, connect_timeout=5, autocommit=False, row_factory=dict_row)


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ───────────────────────── 비밀번호 (scrypt, stdlib) ─────────────────────────
_SCRYPT = (2 ** 15, 8, 1)


def hash_password(pw: str) -> str:
    n, r, p = _SCRYPT
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt${n}${r}${p}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(pw: str, stored: str | None) -> bool:
    try:
        alg, n, r, p, salt, dk = (stored or "").split("$")
        if alg != "scrypt":
            return False
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=64 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except Exception:
        return False


PW_RULE = "12자 이상, 영문 대/소문자·숫자·특수문자 중 3종 이상"


def check_password_policy(pw: str) -> None:
    kinds = sum(bool(re.search(x, pw)) for x in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if len(pw) < 12 or kinds < 3:
        raise AuthError(422, f"비밀번호 정책 위반: {PW_RULE}")


# ───────────────────────── JWT 키 (RS256, 키 로테이션) ─────────────────────────
_keys: dict[str, Any] = {"at": 0.0}
_klock = threading.Lock()


def _load_keys() -> dict:
    """jwt_key_dir/*.key (개인키, 최신 mtime = 서명용) 와 *.pub (검증용, 로테이션 후에도 유지)."""
    with _klock:
        if time.monotonic() - _keys["at"] < 60 and _keys.get("signing"):
            return _keys
        d = Path(get_settings().jwt_key_dir)
        privs = sorted(d.glob("*.key"), key=lambda p: p.stat().st_mtime)
        if not privs:
            raise AuthError(503, f"JWT 서명키 없음 ({d}/*.key) — 배포 스크립트로 생성 필요")
        sk = privs[-1]
        pubs = {}
        for p in d.glob("*.pub"):
            pubs[p.stem] = serialization.load_pem_public_key(p.read_bytes())
        _keys.update(at=time.monotonic(), kid=sk.stem,
                     signing=serialization.load_pem_private_key(sk.read_bytes(), password=None), pubs=pubs)
        return _keys


def _issue(user: dict, typ: str, minutes: int) -> tuple[str, str, datetime]:
    k = _load_keys()
    jti = uuid.uuid4().hex
    exp = _now() + timedelta(minutes=minutes)
    claims = {"iss": ISSUER, "sub": user["username"], "role": user["role"], "typ": typ, "jti": jti,
              "iat": int(_now().timestamp()), "exp": int(exp.timestamp())}
    tok = jwt.encode(claims, k["signing"], algorithm="RS256", headers={"kid": k["kid"]})
    return tok, jti, exp


def issue_tokens(user: dict) -> dict:
    a, _, aexp = _issue(user, "access", ACCESS_MIN)
    r, _, rexp = _issue(user, "refresh", REFRESH_HOURS * 60)
    return {"access_token": a, "refresh_token": r, "token_type": "bearer",
            "expires_in": ACCESS_MIN * 60, "refresh_expires_in": REFRESH_HOURS * 3600}


def decode(token: str, typ: str = "access") -> dict:
    k = _load_keys()
    try:
        kid = jwt.get_unverified_header(token).get("kid")
        key = k["pubs"].get(kid)
        if key is None:
            raise AuthError(401, "알 수 없는 서명키 (kid)")
        c = jwt.decode(token, key, algorithms=["RS256"], issuer=ISSUER,
                       options={"require": ["exp", "iat", "sub", "jti"]})
    except jwt.ExpiredSignatureError:
        raise AuthError(401, "토큰 만료")
    except jwt.PyJWTError as e:
        raise AuthError(401, f"토큰 오류: {e}")
    if c.get("typ") != typ:
        raise AuthError(401, "토큰 유형 불일치")
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM revoked_tokens WHERE jti = %s", (c["jti"],))
        if cur.fetchone():
            raise AuthError(401, "폐기된 토큰")
    return c


def revoke(claims: dict, reason: str) -> None:
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO revoked_tokens (jti, expires_at, reason) VALUES (%s, to_timestamp(%s), %s)
                       ON CONFLICT DO NOTHING""", (claims["jti"], claims["exp"], reason))
        cur.execute("DELETE FROM revoked_tokens WHERE expires_at < now() - interval '1 day'")
        conn.commit()


# ───────────────────────── 역할 캐시 ─────────────────────────
_roles: dict[str, Any] = {"at": 0.0, "map": {}}


def role_perms(role: str | None) -> frozenset:
    if time.monotonic() - _roles["at"] > 30:
        try:
            with _connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT name, permissions FROM roles")
                _roles["map"] = {r["name"]: frozenset(r["permissions"]) for r in cur.fetchall()}
                _roles["at"] = time.monotonic()
        except Exception:
            log.exception("role load failed")
    return _roles["map"].get(role or "", frozenset(BUILTIN_ROLES.get(role or "", ("", []))[1]))


def seed_roles() -> dict:
    with _connect() as conn, conn.cursor() as cur:
        for name, (desc, perms) in BUILTIN_ROLES.items():
            cur.execute("""INSERT INTO roles (name, description, permissions, builtin) VALUES (%s,%s,%s,true)
                           ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description,
                             permissions = EXCLUDED.permissions, builtin = true, updated_at = now()""",
                        (name, desc, perms))
        conn.commit()
    _roles["at"] = 0.0
    return {"roles": len(BUILTIN_ROLES)}


# ───────────────────────── 로그인 (local / LDAP) ─────────────────────────
def _ldap_bind(username: str, password: str) -> bool:
    s = get_settings()
    if not s.ldap_url:
        return False
    from ldap3 import Connection, Server, Tls
    import ssl
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=s.ldap_ca_file or None)
    srv = Server(s.ldap_url, use_ssl=s.ldap_url.startswith("ldaps://"), tls=tls, connect_timeout=5)
    user_dn = s.ldap_user_template.format(username=username)
    try:
        c = Connection(srv, user=user_dn, password=password, auto_bind=True, receive_timeout=5)
        c.unbind()
        return True
    except Exception as e:
        log.info("ldap bind failed for %s: %s", username, type(e).__name__)
        return False


def login(username: str, password: str, ip: str | None, ua: str | None) -> dict:
    username = (username or "").strip()
    with _connect() as conn, conn.cursor() as cur:
        def hist(result: str, reason: str | None = None):
            cur.execute("INSERT INTO login_history (username, ip, user_agent, result, reason) VALUES (%s,%s,%s,%s,%s)",
                        (username[:60], _ip(ip), (ua or "")[:300], result, reason))

        cur.execute("SELECT * FROM users WHERE username = %s FOR UPDATE", (username,))
        u = cur.fetchone()
        if not u or not u["active"]:
            hist("failure", "unknown_or_inactive")
            conn.commit()
            raise AuthError(401, "아이디 또는 비밀번호가 올바르지 않습니다")
        if u["locked_until"] and u["locked_until"] > _now():
            hist("locked", f"until {u['locked_until'].isoformat()}")
            conn.commit()
            raise AuthError(423, f"계정 잠김 — {LOCK_FAILS}회 연속 실패, {u['locked_until']:%H:%M} 이후 재시도")
        ok = verify_password(password, u["password_hash"]) if u["auth_source"] == "local" else _ldap_bind(username, password)
        if not ok:
            fails = u["failed_count"] + 1
            lock = _now() + timedelta(minutes=LOCK_MIN) if fails >= LOCK_FAILS else None
            cur.execute("UPDATE users SET failed_count = %s, locked_until = %s WHERE id = %s",
                        (0 if lock else fails, lock, u["id"]))
            hist("failure", "bad_password" + (" → locked" if lock else f" ({fails}/{LOCK_FAILS})"))
            conn.commit()
            raise AuthError(401, "아이디 또는 비밀번호가 올바르지 않습니다")
        cur.execute("UPDATE users SET failed_count = 0, locked_until = NULL, last_login = now() WHERE id = %s", (u["id"],))
        hist("success")
        conn.commit()
    out = issue_tokens(u)
    out["user"] = public_user(u)
    return out


def refresh(token: str, ip: str | None, ua: str | None) -> dict:
    c = decode(token, "refresh")
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = %s", (c["sub"],))
        u = cur.fetchone()
        if not u or not u["active"]:
            raise AuthError(401, "비활성 계정")
        cur.execute("INSERT INTO login_history (username, ip, user_agent, result) VALUES (%s,%s,%s,'refresh')",
                    (u["username"], _ip(ip), (ua or "")[:300]))
        conn.commit()
    revoke(c, "rotated")                 # refresh 토큰 1회용 (rotation)
    out = issue_tokens(u)
    out["user"] = public_user(u)
    return out


def public_user(u: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in u.items()
            if k not in ("password_hash",)} | {"permissions": sorted(role_perms(u["role"]))}


def _ip(ip: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((ip or "").split(",")[0].strip()))
    except ValueError:
        return None


# ───────────────────────── 인증 (요청별) ─────────────────────────
def _env_key(key: str) -> Principal | None:
    s = get_settings()
    if any(hmac.compare_digest(key, a) for a in s.admin_keys):
        return Principal("env-admin-key", "env-admin", "siem_admin", frozenset({"*"}), "환경변수 관리 키")
    if any(hmac.compare_digest(key, a) for a in s.ingest_keys):
        return Principal("env-ingest-key", "env-ingest", None, frozenset({"ingest:write", "alert:ingest"}),
                         "환경변수 수집 키")
    return None


def _db_key(key: str, ip: str | None) -> Principal | None:
    h = hashlib.sha256(key.encode()).hexdigest()
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM api_keys WHERE key_hash = %s", (h,))
        k = cur.fetchone()
        if not k:
            return None
        if not k["active"] or (k["expires_at"] and k["expires_at"] < _now()):
            raise AuthError(401, "만료 또는 비활성 API Key")
        if k["allowed_ips"]:
            addr = _ip(ip)
            if not addr or not any(ipaddress.ip_address(addr) in ipaddress.ip_network(str(n)) for n in k["allowed_ips"]):
                raise AuthError(403, "허용되지 않은 출발지 IP")
        cur.execute("UPDATE api_keys SET last_used = now() WHERE id = %s", (k["id"],))
        conn.commit()
    return Principal(f"apikey:{k['name']}", "apikey", None, frozenset(k["scopes"]), k["name"])


def authenticate(bearer: str | None, api_key: str | None, ip: str | None) -> Principal:
    if bearer:
        c = decode(bearer, "access")
        with _connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT username, display, role, active, department, must_change_pw FROM users WHERE username = %s",
                        (c["sub"],))
            u = cur.fetchone()
        if not u or not u["active"]:
            raise AuthError(401, "비활성 계정")
        # 15.7: 초기/재설정 비밀번호 상태에서는 본인 계정 API(/auth/me·password·logout = 'self')만 허용
        perms = frozenset() if u["must_change_pw"] else role_perms(u["role"])
        return Principal(u["username"], "user", u["role"], perms, u["display"], c["jti"], u["department"])
    if api_key:
        p = _env_key(api_key) or _db_key(api_key, ip)
        if p:
            return p
        raise AuthError(401, "invalid X-API-Key")
    raise AuthError(401, "인증 필요 (Bearer 토큰 또는 X-API-Key)")


def new_api_key(name: str, scopes: list[str], allowed_ips: list[str], days: int | None, by: str) -> dict:
    bad = [s for s in scopes if s not in ALL_SCOPES]
    if bad:
        raise AuthError(422, f"알 수 없는 scope: {bad}")
    for n in allowed_ips:
        ipaddress.ip_network(n, strict=False)
    key = "siem_" + secrets.token_urlsafe(32)
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO api_keys (name, key_prefix, key_hash, scopes, allowed_ips, expires_at, created_by)
                       VALUES (%s,%s,%s,%s,%s::cidr[], %s, %s) RETURNING id, name, key_prefix, scopes, expires_at""",
                    (name, key[:12], hashlib.sha256(key.encode()).hexdigest(), scopes, allowed_ips,
                     _now() + timedelta(days=days) if days else None, by))
        r = cur.fetchone()
        conn.commit()
    return {**{k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in r.items()}, "api_key": key,
            "notice": "API Key 는 지금 한 번만 표시됩니다. 안전한 곳에 보관하세요."}
