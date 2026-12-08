"""대시보드 설정 저장 및 위젯 데이터 조회 (프론트엔드 대시보드용) + OpenSearch Dashboards 연동."""
import base64
import json
import ssl
import urllib.request
import uuid

from fastapi import APIRouter, Depends, HTTPException
from opensearchpy import NotFoundError

from ..config import get_settings
from ..models.common import TimeExpr
from ..models.dashboards import Dashboard, DashboardIn, WidgetQuery
from ..os_client import get_client, utcnow_iso
from ..security import require_admin
from ..services.widgets import run_widgets

router = APIRouter(prefix="/dashboards", tags=["dashboards"], dependencies=[Depends(require_admin)])


def _idx() -> str:
    return get_settings().idx_dashboards


def _get(did: str) -> Dashboard:
    try:
        r = get_client().get(index=_idx(), id=did)
    except NotFoundError:
        raise HTTPException(404, "dashboard not found")
    return Dashboard(id=r["_id"], **r["_source"])


@router.get("", response_model=list[Dashboard], summary="대시보드 목록")
def list_dashboards():
    res = get_client().search(index=_idx(), body={"size": 1000, "sort": [{"name": "asc"}]})
    return [Dashboard(id=h["_id"], **h["_source"]) for h in res["hits"]["hits"]]


@router.post("", response_model=Dashboard, status_code=201, summary="대시보드 생성")
def create_dashboard(body: DashboardIn):
    did = uuid.uuid4().hex[:12]
    doc = body.model_dump(mode="json") | {"created_at": utcnow_iso(), "updated_at": utcnow_iso()}
    get_client().index(index=_idx(), id=did, body=doc, refresh="wait_for", op_type="create")
    return Dashboard(id=did, **doc)


@router.get("/{dashboard_id}", response_model=Dashboard)
def get_dashboard(dashboard_id: str):
    return _get(dashboard_id)


@router.put("/{dashboard_id}", response_model=Dashboard, summary="대시보드 수정 (위젯/배치 저장)")
def update_dashboard(dashboard_id: str, body: DashboardIn):
    cur = _get(dashboard_id)
    doc = body.model_dump(mode="json") | {"created_at": cur.created_at, "updated_at": utcnow_iso()}
    get_client().index(index=_idx(), id=dashboard_id, body=doc, refresh="wait_for")
    return Dashboard(id=dashboard_id, **doc)


@router.delete("/{dashboard_id}")
def delete_dashboard(dashboard_id: str):
    try:
        get_client().delete(index=_idx(), id=dashboard_id, refresh="wait_for")
    except NotFoundError:
        raise HTTPException(404, "dashboard not found")
    return {"deleted": dashboard_id}


@router.get("/{dashboard_id}/data", summary="대시보드 전체 위젯 데이터 (msearch 일괄)")
def dashboard_data(dashboard_id: str, time_from: TimeExpr | None = None, time_to: TimeExpr | None = None):
    d = _get(dashboard_id)
    try:
        data = run_widgets(d.widgets, time_from or d.time_from, time_to or d.time_to)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"dashboard_id": d.id, "time_from": time_from or d.time_from, "time_to": time_to or d.time_to,
            "widgets": data}


@router.post("/widgets/query", summary="위젯 단건 미리보기 (편집 화면용)")
def widget_query(body: WidgetQuery):
    try:
        return run_widgets([body.widget], body.time_from, body.time_to)[body.widget.id]
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/osd/index-patterns", summary="OpenSearch Dashboards 인덱스 패턴(logs/metrics/alerts) 등록")
def osd_index_patterns():
    s = get_settings()
    out = {}
    # Security 플러그인 활성화 후: OSD도 basic auth 필요, HTTPS(사설 CA) 대비 SSL 컨텍스트
    hdr = {"osd-xsrf": "true", "Content-Type": "application/json"}
    if s.os_user:
        hdr["Authorization"] = "Basic " + base64.b64encode(f"{s.os_user}:{s.os_password}".encode()).decode()
    ctx = ssl.create_default_context(cafile=s.os_ca_certs) if s.os_ca_certs else ssl.create_default_context()
    for p in ("logs", "metrics", "alerts"):
        req = urllib.request.Request(
            f"{s.osd_url}/api/saved_objects/index-pattern/{p}-pattern?overwrite=true",
            data=json.dumps({"attributes": {"title": f"{p}-*", "timeFieldName": "@timestamp"}}).encode(),
            headers=hdr, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                out[f"{p}-*"] = r.status
        except Exception as e:
            out[f"{p}-*"] = f"error: {e}"
    return out
