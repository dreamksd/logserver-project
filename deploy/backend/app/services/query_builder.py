"""검색 조건 → OpenSearch Query DSL 변환."""
from typing import Any

from ..models.common import Filter, FilterOp
from ..models.search import SearchRequest


def _wc_escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def filter_clause(f: Filter) -> tuple[str, dict]:
    """(bool 절 종류, 쿼리) 반환. 점수 계산이 불필요하므로 filter/must_not 만 사용."""
    fld, v, op = f.field, f.value, f.op
    match op:
        case FilterOp.eq:
            return "filter", ({"terms": {fld: v}} if isinstance(v, list) else {"term": {fld: v}})
        case FilterOp.neq:
            return "must_not", ({"terms": {fld: v}} if isinstance(v, list) else {"term": {fld: v}})
        case FilterOp.in_:
            return "filter", {"terms": {fld: v}}
        case FilterOp.not_in:
            return "must_not", {"terms": {fld: v}}
        case FilterOp.exists:
            return "filter", {"exists": {"field": fld}}
        case FilterOp.not_exists:
            return "must_not", {"exists": {"field": fld}}
        case FilterOp.gt | FilterOp.gte | FilterOp.lt | FilterOp.lte:
            return "filter", {"range": {fld: {op.value: v}}}
        case FilterOp.contains:
            return "filter", {"wildcard": {fld: {"value": f"*{_wc_escape(str(v))}*", "case_insensitive": True}}}
        case FilterOp.prefix:
            return "filter", {"prefix": {fld: {"value": str(v), "case_insensitive": True}}}
        case FilterOp.phrase:
            return "filter", {"match_phrase": {fld: v}}
    raise ValueError(f"unsupported op {op}")


def build_query(
    query: str | None,
    filters: list[Filter],
    time_field: str = "@timestamp",
    time_from: str | None = None,
    time_to: str | None = None,
    dsl: dict | None = None,
) -> dict[str, Any]:
    b: dict[str, list] = {"filter": [], "must": [], "must_not": []}
    if time_from or time_to:
        rng = {}
        if time_from:
            rng["gte"] = time_from
        if time_to:
            rng["lte"] = time_to
        b["filter"].append({"range": {time_field: rng}})
    q = (query or "").strip()
    if q and q != "*":
        b["must"].append({"query_string": {
            "query": q,
            "default_operator": "AND",
            "analyze_wildcard": True,
            "allow_leading_wildcard": False,   # 성능 보호
            "lenient": True,
        }})
    for f in filters:
        kind, clause = filter_clause(f)
        b[kind].append(clause)
    if dsl:
        b["filter"].append(dsl)
    body = {k: v for k, v in b.items() if v}
    return {"bool": body} if body else {"match_all": {}}


def group_agg(fields: list[str], size: int, min_doc_count: int = 1) -> dict:
    if len(fields) == 1:
        return {"terms": {"field": fields[0], "size": size, "min_doc_count": min_doc_count}}
    return {"multi_terms": {"terms": [{"field": f} for f in fields], "size": size, "min_doc_count": min_doc_count}}


def bucket_values(bucket: dict, n: int) -> list:
    """terms → [key], multi_terms → [k1, k2, ...]"""
    return list(bucket["key"]) if n > 1 else [bucket["key"]]


def shard_failures(res: dict) -> list[str]:
    """여러 인덱스 검색 시 일부 샤드만 실패하면 OpenSearch 는 200 + 빈 결과를 돌려주므로 사유를 추출."""
    out = []
    for f in res.get("_shards", {}).get("failures", []) or []:
        r = f.get("reason", {})
        msg = r.get("caused_by", {}).get("reason") or r.get("reason") or str(r)
        if msg not in out:
            out.append(f"[{f.get('index', '?')}] {msg}")
    return out


def check_shards(res: dict) -> list[str]:
    """결과 0건 + 샤드 실패 → ValueError(쿼리 오류), 일부 실패 → 경고 목록 반환."""
    fails = shard_failures(res)
    if fails and res.get("hits", {}).get("total", {}).get("value", 0) == 0:
        raise ValueError("query error: " + "; ".join(fails[:3]))
    return fails


def build_search_body(req: SearchRequest) -> dict[str, Any]:
    body: dict[str, Any] = {
        "query": build_query(req.query, req.filters, req.time_field, req.time_from, req.time_to),
        "from": (req.page - 1) * req.size,
        "size": req.size,
        "track_total_hits": True,
        "sort": [{s.field: {"order": s.order, "unmapped_type": "keyword"}} for s in req.sort],
    }
    if req.fields:
        body["_source"] = {"includes": req.fields}
    if req.highlight and req.query:
        body["highlight"] = {
            "fields": {"message": {}, "*": {}},
            "require_field_match": False,
            "pre_tags": ["<mark>"], "post_tags": ["</mark>"],
            "fragment_size": 300, "number_of_fragments": 3,
        }
    aggs: dict[str, Any] = {}
    for i, f in enumerate(req.facets):
        aggs[f"facet_{i}"] = {"terms": {"field": f, "size": req.facet_size}}
    if req.histogram:
        if req.histogram_interval:
            aggs["histogram"] = {"date_histogram": {"field": req.time_field,
                                                    "fixed_interval": req.histogram_interval,
                                                    "min_doc_count": 0}}
        else:
            aggs["histogram"] = {"auto_date_histogram": {"field": req.time_field, "buckets": 60}}
    if aggs:
        body["aggs"] = aggs
    return body
