"""Log & Infra Analytics API — 프론트엔드 ↔ OpenSearch 인터페이스."""
import logging
from contextlib import asynccontextmanager

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from opensearchpy import ConnectionError as OSConnectionError
from opensearchpy import NotFoundError, RequestError, TransportError

from .config import get_settings
from .os_client import ensure_config_indices
from .routers import auth as auth_router, collect, correlate, correlation, dashboards, health, ingest, mitre, search, soc
from .services.correlation_engine import engine

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    if not s.admin_keys:
        log.warning("ADMIN_API_KEYS is empty — 관리 API가 모두 401을 반환합니다")
    try:
        ensure_config_indices()
    except Exception:
        log.exception("config index init failed (OpenSearch 연결 확인)")
    from .services import asset_db, collector_sync
    try:
        log.info("builtin parser files: %s", collector_sync.sync_parser_files())
    except Exception:
        log.exception("builtin parser file sync failed")
    log.info("parser registry sync: %s", asset_db.safe(asset_db.sync_parsers))
    try:
        from .routers.collect import _load_all
        log.info("asset registry sync: %s", asset_db.safe(asset_db.sync_assets, _load_all()))
    except Exception:
        log.exception("asset registry sync skipped")
    try:
        from .services import detection_library
        log.info("detection library: %s", detection_library.ensure())
        log.info("detection registry sync: %s", asset_db.safe(detection_library.sync_db))
    except Exception:
        log.exception("detection library init failed")
    try:
        from .services import auth as auth_svc
        log.info("rbac roles: %s", auth_svc.seed_roles())
    except Exception:
        log.exception("rbac role seed failed (schema-004 적용 확인)")
    if s.engine_enabled:
        await engine.start()
    yield
    if s.engine_enabled:
        await engine.stop()


app = FastAPI(
    title="Log & Infra Analytics API",
    version="1.0.0",
    description="OpenSearch 기반 로그 검색 · 수집 설정 · 상관분석 · 대시보드 API",
    lifespan=lifespan,
)

if get_settings().cors_list:
    app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_list,
                       allow_methods=["*"], allow_headers=["*"])


# ───────── 15.6 SOC API 감사: 변경 요청(POST/PUT/PATCH/DELETE) + 인증·인가 실패 → PostgreSQL audit_logs + siem-audit-api-* ─────────
import time as _time
from concurrent.futures import ThreadPoolExecutor as _TPE
_audit_pool = _TPE(max_workers=1, thread_name_prefix="audit")


def _audit_write(rec: dict) -> None:
    import json as _json
    from datetime import datetime as _dt, timezone as _tz
    from .services import auth as _a
    from .os_client import get_client as _gc
    try:
        with _a._connect() as conn, conn.cursor() as cur:
            cur.execute("""INSERT INTO audit_logs (actor, actor_kind, role, ip, method, path, permission, status,
                             duration_ms, body) VALUES (%(actor)s,%(actor_kind)s,%(role)s,%(ip)s,%(method)s,%(path)s,
                             %(permission)s,%(status)s,%(duration_ms)s,%(body)s)""",
                        rec | {"ip": _a._ip(rec["ip"]), "body": _json.dumps(rec["body"], ensure_ascii=False)
                               if rec["body"] is not None else None})
            conn.commit()
    except Exception:
        log.exception("audit db write failed")
    try:
        now = _dt.now(_tz.utc)
        _gc().index(index=f"{get_settings().idx_audit_api_prefix}-{now:%Y.%m}",
                    body={"@timestamp": now.isoformat().replace("+00:00", "Z"), "event": {"kind": "event",
                          "category": ["iam" if "/auth/" in rec["path"] else "configuration"],
                          "action": f"{rec['method']} {rec['path']}",
                          "outcome": "success" if rec["status"] < 400 else "failure"},
                          "user": {"name": rec["actor"], "roles": [rec["role"]] if rec["role"] else []},
                          "source": {"ip": _a._ip(rec["ip"])}, "http": {"request": {"method": rec["method"]},
                          "response": {"status_code": rec["status"]}}, "url": {"path": rec["path"]},
                          "siem": {"audit": {"actor_kind": rec["actor_kind"], "permission": rec["permission"],
                                             "duration_ms": rec["duration_ms"], "body": rec["body"]}}})
    except Exception as e:
        log.warning("audit index write failed: %s", e)


@app.middleware("http")
async def _audit_mw(request: Request, call_next):
    t0 = _time.monotonic()
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/api/v1/") and (request.method in ("POST", "PUT", "PATCH", "DELETE")
                                        or response.status_code in (401, 403, 423)):
        if path == "/api/v1/soc/sink":            # 내부 테스트 수신함은 제외 (알림 발송마다 기록되는 소음)
            return response
        st = request.state
        p = getattr(st, "principal", None)
        _audit_pool.submit(_audit_write, {
            "actor": p.name if p else (getattr(st, "audit_actor", None) or "anonymous"),
            "actor_kind": p.kind if p else "anonymous", "role": p.role if p else None,
            "ip": request.client.host if request.client else None, "method": request.method, "path": path[:300],
            "permission": getattr(st, "permission", None), "status": response.status_code,
            "duration_ms": int((_time.monotonic() - t0) * 1000), "body": getattr(st, "audit_body", None)})
    return response


def _reason(e: TransportError) -> str:
    info = e.info if isinstance(e.info, dict) else {}
    err = info.get("error", {})
    if isinstance(err, dict):
        rc = err.get("root_cause") or [{}]
        return rc[0].get("reason") or err.get("reason") or str(e.error)
    return str(err or e.error)


@app.exception_handler(RequestError)
async def _bad_request(_: Request, e: RequestError):
    return JSONResponse(status_code=400, content={"detail": f"query error: {_reason(e)}"})


@app.exception_handler(NotFoundError)
async def _not_found(_: Request, e: NotFoundError):
    return JSONResponse(status_code=404, content={"detail": _reason(e)})


@app.exception_handler(OSConnectionError)
async def _conn(_: Request, e: OSConnectionError):
    return JSONResponse(status_code=503, content={"detail": "OpenSearch unreachable"})


@app.exception_handler(TransportError)
async def _transport(_: Request, e: TransportError):
    code = e.status_code if isinstance(e.status_code, int) and 400 <= e.status_code < 600 else 502
    return JSONResponse(status_code=code, content={"detail": _reason(e)})


API = "/api/v1"
app.include_router(health.router, prefix=API)
app.include_router(search.router, prefix=API)
app.include_router(ingest.router, prefix=API)
app.include_router(collect.router, prefix=API)
app.include_router(correlation.router, prefix=API)
app.include_router(dashboards.router, prefix=API)
app.include_router(correlate.router, prefix=API)
app.include_router(mitre.router, prefix=API)
app.include_router(soc.router, prefix=API)
app.include_router(auth_router.router, prefix=API)

# 상관검색 웹 UI (같은 출처에서 서빙 → CORS 불필요)
app.mount("/ui", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="ui")


@app.get("/", include_in_schema=False)
def _root():
    return RedirectResponse("/ui/")
