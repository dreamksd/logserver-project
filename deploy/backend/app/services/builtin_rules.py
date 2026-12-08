"""집계 DSL 만으로 표현하기 어려운 내장 탐지 (룰 type=builtin).

- beacon         : DET-009 C2 Beaconing — (src, dst, dport) 연결이 window 내 min_conn 회 이상이고
                   연결 간격 변동계수(CV = 표준편차/평균) ≤ max_cv (설계서 11.6.2 is_beacon)
- source_silence : DET-025 로그 수집 중단 — 자산 레지스트리(PostgreSQL assets)의 수집 대상 중
                   최근 수신 시각이 장비별 허용치(expected_silence_minutes) 를 넘은 장비
"""
import logging
import statistics
from datetime import datetime, timedelta, timezone

from ..models.correlation import Match, RuleIn
from ..os_client import get_client
from .query_builder import build_query

log = logging.getLogger(__name__)

PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]


def _iso(ms: float | None) -> str | None:
    if ms is None:
        return None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def evaluate(rule: RuleIn, now: datetime, window: int) -> list[Match]:
    fn = {"beacon": _beacon, "source_silence": _silence}[rule.builtin.name]
    return fn(rule, now, window, rule.builtin.params or {})


def is_beacon(ts_ms: list[float], min_conn: int, max_cv: float) -> tuple[bool, dict | None]:
    if len(ts_ms) < min_conn:
        return False, None
    ts = sorted(ts_ms)
    gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if len(gaps) < min_conn - 1:
        return False, None
    mean = statistics.mean(gaps)
    cv = statistics.pstdev(gaps) / mean if mean else 1.0
    return cv <= max_cv, {"mean_interval_s": round(mean / 1000, 1), "cv": round(cv, 3), "connections": len(ts)}


def _beacon(rule: RuleIn, now: datetime, window: int, p: dict) -> list[Match]:
    min_conn = int(p.get("min_conn", 20))
    max_cv = float(p.get("max_cv", 0.2))
    allow = list(p.get("allow_destinations", []))
    t_from, t_to = (now - timedelta(minutes=window)).isoformat(), now.isoformat()
    q = build_query(p.get("query", "siem.action:allow"), [], rule.time_field, t_from, t_to)
    q.setdefault("bool", {}).setdefault("must_not", [])
    if p.get("exclude_private_destination", True):
        q["bool"]["must_not"].append({"terms": {"destination.ip": PRIVATE}})
    if allow:
        q["bool"]["must_not"].append({"terms": {"destination.ip": allow}})
    keys = ["source.ip", "destination.ip", "destination.port"]
    body = {"size": 0, "query": q,
            "aggs": {"g": {"multi_terms": {"terms": [{"field": k} for k in keys], "size": int(p.get("max_candidates", 50)),
                                           "min_doc_count": min_conn}}}}
    c = get_client()
    res = c.search(index=rule.index, body=body, ignore_unavailable=True, allow_no_indices=True)
    out = []
    for b in res.get("aggregations", {}).get("g", {}).get("buckets", []):
        src, dst, port = b["key"]
        filt = [{"term": {"source.ip": src}}, {"term": {"destination.ip": dst}}, {"term": {"destination.port": port}}]
        qq = build_query(None, [], rule.time_field, t_from, t_to)
        qq["bool"]["filter"] += filt
        hits = c.search(index=rule.index, ignore_unavailable=True, allow_no_indices=True, body={
            "size": 1000, "query": qq, "_source": False, "sort": [{rule.time_field: "asc"}],
            "docvalue_fields": [{"field": rule.time_field, "format": "epoch_millis"}]})["hits"]["hits"]
        ts = [float(h["fields"][rule.time_field][0]) for h in hits if h.get("fields", {}).get(rule.time_field)]
        ok, stat = is_beacon(ts, min_conn, max_cv)
        if not ok:
            continue
        stat["summary"] = (f"{stat['connections']}회 연결, 평균 간격 {stat['mean_interval_s']}s, "
                           f"CV {stat['cv']} (≤ {max_cv})")
        out.append(Match(group_key=f"{src}|{dst}|{port}",
                         group_fields={"source.ip": src, "destination.ip": dst, "destination.port": port},
                         count=len(ts), first_seen=_iso(min(ts)), last_seen=_iso(max(ts)), detail=stat,
                         evidence=[{"index": h["_index"], "id": h["_id"]} for h in hits[-5:]]))
    return out


def _silence(rule: RuleIn, now: datetime, window: int, p: dict) -> list[Match]:
    from . import asset_db
    try:
        assets = asset_db.list_assets()
    except Exception as e:
        raise RuntimeError(f"asset registry unavailable: {e}")
    lookback_days = int(p.get("lookback_days", 7))
    default_min = int(p.get("default_minutes", 60))
    exclude_sites = set(p.get("exclude_sites", []))
    body = {"size": 0,
            "query": {"range": {rule.time_field: {"gte": f"now-{lookback_days}d"}}},
            "aggs": {"ip": {"terms": {"field": "log.source.ip", "size": 5000},
                            "aggs": {"last": {"max": {"field": rule.time_field}}}}}}
    res = get_client().search(index=rule.index, body=body, ignore_unavailable=True, allow_no_indices=True)
    last = {b["key"]: b["last"]["value"] for b in res.get("aggregations", {}).get("ip", {}).get("buckets", [])}
    now_ms = now.timestamp() * 1000
    out = []
    for a in assets:
        if not a.get("collect_enabled", True) or not a.get("ip") or a.get("site") in exclude_sites:
            continue
        if a.get("collect_method") not in (None, "syslog", "agent"):
            continue
        allow = int(a.get("expected_silence_minutes") or default_min)
        ls = last.get(a["ip"])
        if ls is not None and (now_ms - ls) / 60000 <= allow:
            continue
        gap = f"{int((now_ms - ls) / 60000)}분" if ls is not None else f"{lookback_days}일 이상"
        out.append(Match(
            group_key=a["ip"],
            group_fields={"log.source.ip": a["ip"], "device.name": a.get("name"),
                          "siem.asset.criticality": a.get("criticality")},
            count=0, last_seen=_iso(ls),
            detail={"summary": f"마지막 수신 {gap} 전 (허용 {allow}분, 중요도 {a.get('criticality')})",
                    "silence_minutes": int((now_ms - ls) / 60000) if ls is not None else None,
                    "allowed_minutes": allow, "criticality": a.get("criticality")}))
    return out
