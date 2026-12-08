"""대시보드 위젯 정의 → 쿼리 실행 (msearch 로 일괄 처리)."""
import re
import time
from datetime import datetime
from typing import Any

from ..models.dashboards import Widget
from ..os_client import get_client
from .query_builder import build_query, check_shards


_SEC = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "M": 2592000, "y": 31536000}
_STEPS = ["1m", "5m", "10m", "15m", "30m", "1h", "3h", "6h", "12h", "1d", "7d"]


def _epoch(expr: str, now: float) -> float:
    if expr.startswith("now"):
        t = now
        for sign, n, u in re.findall(r"([+-])(\d+)([smhdwMy])", expr):
            t += (1 if sign == "+" else -1) * int(n) * _SEC[u]
        return t
    if expr.isdigit():
        return int(expr) / 1000 if len(expr) > 10 else int(expr)
    return datetime.fromisoformat(expr.replace("Z", "+00:00")).timestamp()


def auto_interval(time_from: str, time_to: str, target: int = 60) -> str:
    """조회 기간 / 목표 버킷 수(≈60) 에 맞는 고정 간격. 분할(split) 시리즈 간 x축 정렬을 위해 auto 대신 사용."""
    now = time.time()
    try:
        span = max(60.0, _epoch(time_to, now) - _epoch(time_from, now))
    except ValueError:
        return "1h"
    for s in _STEPS:
        if span / (int(s[:-1]) * _SEC[s[-1]]) <= target:
            return s
    return _STEPS[-1]


def widget_body(w: Widget, time_from: str, time_to: str) -> dict[str, Any]:
    q = build_query(w.query, w.filters, w.time_field, time_from, time_to)
    body: dict[str, Any] = {"query": q, "size": 0, "track_total_hits": True}
    metric = {w.metric: {"field": w.field}} if (w.metric and w.field) else None
    if w.type == "metric":
        if not metric:
            raise ValueError(f"widget {w.id}: metric and field required")
        body["aggs"] = {"m": metric}
    elif w.type == "terms":
        if not w.field:
            raise ValueError(f"widget {w.id}: field required")
        body["aggs"] = {"t": {"terms": {"field": w.field, "size": w.size}}}
    elif w.type == "timeseries":
        hist = {"date_histogram": {"field": w.time_field, "fixed_interval": w.interval or auto_interval(time_from, time_to),
                                   "min_doc_count": 0, "extended_bounds": {"min": time_from, "max": time_to}}}
        if metric:
            hist["aggs"] = {"m": metric}
        if w.split_by:
            body["aggs"] = {"split": {"terms": {"field": w.split_by, "size": 5}, "aggs": {"h": hist}}}
        else:
            body["aggs"] = {"h": hist}
    elif w.type == "table":
        body["size"] = w.size
        body["sort"] = [{w.time_field: "desc"}]
        if w.columns:
            body["_source"] = {"includes": [w.time_field, *w.columns]}
    return body


def _points(h: dict, metric: bool) -> list[dict]:
    return [{"t": b.get("key_as_string", b["key"]), "v": (b["m"]["value"] if metric else b["doc_count"])}
            for b in h["buckets"]]


def parse_result(w: Widget, r: dict) -> dict[str, Any]:
    if "error" in r:
        return {"error": r["error"].get("root_cause", [{}])[0].get("reason", str(r["error"]))}
    try:
        check_shards(r)
    except ValueError as e:
        return {"error": str(e)}
    total = r["hits"]["total"]["value"]
    aggs = r.get("aggregations", {})
    metric = bool(w.metric and w.field)
    if w.type == "count":
        return {"value": total}
    if w.type == "metric":
        return {"value": aggs["m"]["value"], "total": total}
    if w.type == "terms":
        return {"buckets": [{"key": b["key"], "count": b["doc_count"]} for b in aggs["t"]["buckets"]],
                "other": aggs["t"].get("sum_other_doc_count", 0)}
    if w.type == "timeseries":
        if w.split_by:
            return {"series": [{"name": b["key"], "points": _points(b["h"], metric)} for b in aggs["split"]["buckets"]]}
        return {"series": [{"name": w.title, "points": _points(aggs["h"], metric)}]}
    if w.type == "table":
        return {"total": total, "rows": [{"_id": h["_id"], "_index": h["_index"], **h["_source"]}
                                         for h in r["hits"]["hits"]]}
    return {}


def run_widgets(widgets: list[Widget], time_from: str, time_to: str) -> dict[str, Any]:
    if not widgets:
        return {}
    lines: list[dict] = []
    for w in widgets:
        lines.append({"index": w.index, "ignore_unavailable": True, "allow_no_indices": True})
        lines.append(widget_body(w, time_from, time_to))
    res = get_client().msearch(body=lines)
    out = {}
    for w, r in zip(widgets, res["responses"]):
        out[w.id] = parse_result(w, r)
        if w.type == "timeseries":
            out[w.id]["interval"] = w.interval or auto_interval(time_from, time_to)
    return out
