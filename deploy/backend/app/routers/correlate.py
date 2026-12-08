"""대화형 상관검색 · 타임라인 · 피벗 · 저장된 검색."""
import uuid

from fastapi import APIRouter, Depends, HTTPException
from opensearchpy import NotFoundError

from ..config import get_settings
from ..models.correlate import (CorrelateRequest, CorrelateResponse, PivotRequest, SavedSearch, SavedSearchIn,
                                TimelineRequest)
from ..os_client import get_client, utcnow_iso
from ..security import require_admin
from ..services import correlate as svc

router = APIRouter(prefix="/correlate", tags=["correlate"], dependencies=[Depends(require_admin)])


@router.post("/search", response_model=CorrelateResponse, summary="다중 로그 상관검색 (공통 키 기준)")
def correlate_search(req: CorrelateRequest):
    try:
        return svc.correlate(req)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/timeline", summary="특정 키의 쿼리별 이벤트 통합 타임라인")
def correlate_timeline(req: TimelineRequest):
    return svc.timeline(req)


@router.post("/pivot", summary="값 하나로 전체 로그/메트릭/알림 피벗 검색")
def correlate_pivot(req: PivotRequest):
    return svc.pivot(req)


def _idx() -> str:
    return get_settings().idx_saved_searches


@router.get("/saved", response_model=list[SavedSearch], summary="저장된 상관검색 목록")
def list_saved():
    res = get_client().search(index=_idx(), body={"size": 1000, "sort": [{"name": "asc"}]})
    return [SavedSearch(id=h["_id"], **h["_source"]) for h in res["hits"]["hits"]]


@router.post("/saved", response_model=SavedSearch, status_code=201, summary="상관검색 저장")
def create_saved(body: SavedSearchIn):
    sid = uuid.uuid4().hex[:12]
    doc = body.model_dump(mode="json") | {"created_at": utcnow_iso(), "updated_at": utcnow_iso()}
    get_client().index(index=_idx(), id=sid, body=doc, refresh="wait_for", op_type="create")
    return SavedSearch(id=sid, **doc)


@router.put("/saved/{sid}", response_model=SavedSearch)
def update_saved(sid: str, body: SavedSearchIn):
    try:
        cur = get_client().get(index=_idx(), id=sid)["_source"]
    except NotFoundError:
        raise HTTPException(404, "saved search not found")
    doc = body.model_dump(mode="json") | {"created_at": cur.get("created_at"), "updated_at": utcnow_iso()}
    get_client().index(index=_idx(), id=sid, body=doc, refresh="wait_for")
    return SavedSearch(id=sid, **doc)


@router.delete("/saved/{sid}")
def delete_saved(sid: str):
    try:
        get_client().delete(index=_idx(), id=sid, refresh="wait_for")
    except NotFoundError:
        raise HTTPException(404, "saved search not found")
    return {"deleted": sid}
