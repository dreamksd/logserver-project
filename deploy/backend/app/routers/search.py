from fastapi import APIRouter, Depends, HTTPException, Query

from ..config import get_settings
from ..models.common import _index
from ..models.search import SearchHit, SearchRequest, SearchResponse
from ..os_client import get_client
from ..security import require_admin
from ..services.query_builder import build_search_body, check_shards

router = APIRouter(prefix="/search", tags=["search"], dependencies=[Depends(require_admin)])


@router.post("", response_model=SearchResponse, summary="로그/메트릭 검색 (검색어+기간+필터 → DSL)")
def search(req: SearchRequest):
    if req.page * req.size > get_settings().max_result_window:
        raise HTTPException(400, "page*size exceeds max_result_window — 기간/필터를 좁혀 주세요")
    body = build_search_body(req)
    res = get_client().search(index=req.index, body=body, ignore_unavailable=True, allow_no_indices=True)
    try:
        warnings = check_shards(res)
    except ValueError as e:
        raise HTTPException(400, str(e))
    aggs = res.get("aggregations", {})
    facets = {f: [{"key": b["key"], "count": b["doc_count"]} for b in aggs.get(f"facet_{i}", {}).get("buckets", [])]
              for i, f in enumerate(req.facets)}
    histogram = None
    if "histogram" in aggs:
        histogram = [{"time": b.get("key_as_string", b["key"]), "count": b["doc_count"]}
                     for b in aggs["histogram"]["buckets"]]
    total = res["hits"]["total"]
    return SearchResponse(
        total=total["value"], total_relation=total["relation"], took_ms=res["took"],
        page=req.page, size=req.size,
        hits=[SearchHit(id=h["_id"], index=h["_index"], source=h.get("_source", {}), highlight=h.get("highlight"))
              for h in res["hits"]["hits"]],
        facets=facets, histogram=histogram, dsl=body if req.include_dsl else None, warnings=warnings,
    )


@router.post("/dsl", summary="검색 조건 → DSL 미리보기 (실행 안 함)")
def dsl_preview(req: SearchRequest):
    return build_search_body(req)


@router.get("/fields", summary="검색/집계 가능한 필드 목록 (UI 필드 선택용)")
def fields(index: str = Query("logs-*")):
    idx = _validate(index)
    res = get_client().field_caps(index=idx, fields="*", ignore_unavailable=True, allow_no_indices=True)
    out = []
    for name, caps in sorted(res.get("fields", {}).items()):
        if name.startswith("_"):
            continue
        for t, c in caps.items():
            if t == "object":
                continue
            out.append({"name": name, "type": t, "searchable": c["searchable"], "aggregatable": c["aggregatable"]})
    return out


@router.get("/indices", summary="검색 대상 인덱스 목록")
def indices(pattern: str = Query("logs-*,metrics-*,alerts-*")):
    idx = _validate(pattern)
    rows = get_client().cat.indices(index=idx, format="json", h="index,health,docs.count,store.size,creation.date.string",
                                    s="index:desc", expand_wildcards="open")
    return rows


@router.get("/doc/{index}/{doc_id}", summary="단건 상세 조회")
def get_doc(index: str, doc_id: str):
    idx = _validate(index)
    r = get_client().get(index=idx, id=doc_id)
    return {"id": r["_id"], "index": r["_index"], "source": r["_source"]}


def _validate(index: str) -> str:
    try:
        return _index(index)
    except ValueError as e:
        raise HTTPException(400, str(e))
