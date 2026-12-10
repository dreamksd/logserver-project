"""SIEM 헬스 수집기 (설계서 13.3 화면 12 · siem-health-*).

1분마다 OpenSearch 클러스터/노드 상태, 서비스(systemd) 상태, 장비별 수집 상태를 문서로 적재한다.
설계서의 Fluent Bit / Data Prepper / Kafka 지표는 이 서버 구성(rsyslog → Vector → OpenSearch)에 없으므로
Vector API /health 와 서비스 상태, 색인 속도로 대체한다.
"""
from __future__ import annotations

import logging
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

import requests

from ..config import get_settings
from ..os_client import get_client
from . import asset_db

log = logging.getLogger(__name__)

SERVICES = ["opensearch", "opensearch-dashboards", "vector", "rsyslog", "telegraf", "nginx",
            "postgresql", "log-platform-api"]
STATUS_CODE = {"green": 0, "yellow": 1, "red": 2}
DELAY_MIN, DOWN_MIN = 15, 60          # 화면 4·12 신호등: 15분 지연(노랑) / 60분 미수신(빨강)
LATEST = "siem-health-latest"
_state: dict[str, Any] = {"at": 0.0, "prev": None}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _svc_active(name: str) -> int:
    try:
        r = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=3)
        return 1 if r.stdout.strip() == "active" else 0
    except Exception:
        return 0


def _cluster(es, now: str) -> list[dict]:
    h = es.cluster.health()
    docs = [{"@timestamp": now, "health": {"type": "cluster", "component": "opensearch",
             "cluster": {"status": h["status"], "status_code": STATUS_CODE.get(h["status"], 2),
                         "nodes": h["number_of_nodes"], "active_shards": h["active_shards"],
                         "unassigned_shards": h["unassigned_shards"],
                         "pending_tasks": h["number_of_pending_tasks"]}}}]
    st = es.nodes.stats(metric="jvm,fs,os,indices,thread_pool")
    t = time.monotonic()
    prev = _state["prev"] or {}
    cur: dict[str, dict] = {}
    for nid, n in st["nodes"].items():
        fs = n["fs"]["total"]
        idx = n["indices"]
        wr = n.get("thread_pool", {}).get("write", {})
        c = {"index_total": idx["indexing"]["index_total"], "query_total": idx["search"]["query_total"],
             "query_ms": idx["search"]["query_time_in_millis"], "rejected": wr.get("rejected", 0), "t": t}
        cur[nid] = c
        p = prev.get(nid)
        dt = (t - p["t"]) if p else 0
        rate = lambda k: round((c[k] - p[k]) / dt, 2) if p and dt > 0 and c[k] >= p[k] else None
        dq = (c["query_total"] - p["query_total"]) if p else 0
        docs.append({"@timestamp": now, "health": {"type": "node", "component": "opensearch", "server": n["name"],
                     "node": {"heap_pct": n["jvm"]["mem"]["heap_used_percent"],
                              "cpu_pct": n["os"]["cpu"]["percent"],
                              "mem_pct": n["os"]["mem"]["used_percent"],
                              "disk_used_pct": round(100 - fs["available_in_bytes"] * 100 / fs["total_in_bytes"], 2),
                              "disk_free_gb": round(fs["available_in_bytes"] / 1024 ** 3, 2),
                              "docs": idx["docs"]["count"], "store_gb": round(idx["store"]["size_in_bytes"] / 1024 ** 3, 3),
                              "index_rate": rate("index_total"), "search_rate": rate("query_total"),
                              "search_latency_ms": round((c["query_ms"] - p["query_ms"]) / dq, 2) if p and dq > 0 else None,
                              "write_rejected": c["rejected"],
                              "write_rejected_delta": (c["rejected"] - p["rejected"]) if p else None}}})
    _state["prev"] = cur
    return docs


def _services(now: str) -> list[dict]:
    docs = []
    for s in SERVICES:
        docs.append({"@timestamp": now, "health": {"type": "service", "component": s, "service": {"active": _svc_active(s)}}})
    try:
        ok = requests.get("http://127.0.0.1:8686/health", timeout=2).json().get("ok") is True
    except Exception:
        ok = False
    docs.append({"@timestamp": now, "health": {"type": "pipeline", "component": "vector-api",
                 "service": {"active": 1 if ok else 0}}})
    return docs


def _devices(es, now: str, now_dt: datetime) -> list[dict]:
    body = {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
            "aggs": {"dev": {"terms": {"field": "device.name", "size": 500, "missing": "(미식별)"},
                             "aggs": {"last": {"max": {"field": "@timestamp"}},
                                      "lt": {"terms": {"field": "siem.log_type", "size": 1}},
                                      "ip": {"terms": {"field": "log.source.ip", "size": 1}},
                                      "fail": {"filter": {"bool": {"must_not": {"term": {"siem.parse_status": "ok"}}}}},
                                      "h1": {"filter": {"range": {"@timestamp": {"gte": "now-1h"}}},
                                             "aggs": {"f": {"filter": {"bool": {"must_not": {"term": {"siem.parse_status": "ok"}}}}}}},
                                      "lag": {"filter": {"bool": {"filter": [{"exists": {"field": "siem.ingest_time"}},
                                                                             {"range": {"@timestamp": {"gte": "now-1h"}}}]}},
                                              "aggs": {"p": {"percentiles": {"percents": [95], "script": {"lang": "painless",
                                                  "source": "(doc['siem.ingest_time'].value.toInstant().toEpochMilli() - doc['@timestamp'].value.toInstant().toEpochMilli()) / 1000.0"}}}}}}}}}
    res = es.search(index="logs-all", body=body, ignore_unavailable=True, request_timeout=30)
    seen: dict[str, dict] = {}
    for b in res["aggregations"]["dev"]["buckets"]:
        last = b["last"].get("value_as_string")
        p95 = (b["lag"]["p"]["values"].get("95.0") if b["lag"]["doc_count"] else None)
        seen[b["key"]] = {"count_24h": b["doc_count"], "count_1h": b["h1"]["doc_count"], "last_seen": last,
                          "parse_fail_1h": b["h1"]["f"]["doc_count"],
                          "log_type": (b["lt"]["buckets"] or [{}])[0].get("key"),
                          "ip": (b["ip"]["buckets"] or [{}])[0].get("key"),
                          "parse_fail": b["fail"]["doc_count"],
                          "lag_p95_s": round(max(p95, 0), 2) if isinstance(p95, (int, float)) else None}
    try:
        assets = {a["name"]: a for a in asset_db.list_assets() if a.get("collect_enabled", True)}
    except Exception:
        assets = {}
    docs = []
    for name in sorted(set(seen) | set(assets)):
        d = seen.get(name, {})
        a = assets.get(name, {})
        silence = a.get("expected_silence_minutes") or 0
        mins = None
        if d.get("last_seen"):
            mins = round((now_dt - datetime.fromisoformat(d["last_seen"].replace("Z", "+00:00"))).total_seconds() / 60, 1)
        if mins is None or mins >= max(DOWN_MIN, silence):
            status, code = "down", 2
        elif mins >= max(DELAY_MIN, silence / 4 if silence else 0):
            status, code = "delay", 1
        else:
            status, code = "ok", 0
        docs.append({"@timestamp": now, "health": {"type": "device", "component": "collector",
                     "device": {"name": name, "registered": bool(a), "asset_type": a.get("asset_type"),
                                "vendor": a.get("vendor"), "site": a.get("site"), "criticality": a.get("criticality"),
                                "ip": a.get("ip") or d.get("ip"), "log_type": d.get("log_type"),
                                "last_seen": d.get("last_seen"), "minutes_since": mins,
                                "count_24h": d.get("count_24h", 0), "count_1h": d.get("count_1h", 0),
                                "eps_1h": round(d.get("count_1h", 0) / 3600, 3),
                                "parse_fail_24h": d.get("parse_fail", 0),
                                "parse_fail_pct": round(d.get("parse_fail", 0) * 100 / d["count_24h"], 2) if d.get("count_24h") else 0,
                                "parse_fail_1h": d.get("parse_fail_1h", 0),
                                "parse_fail_pct_1h": round(d.get("parse_fail_1h", 0) * 100 / d["count_1h"], 2) if d.get("count_1h") else 0,
                                "lag_p95_s": d.get("lag_p95_s"), "status": status, "status_code": code}}})
    return docs


def collect(force: bool = False) -> dict:
    """60초 간격 (엔진 tick 에서 호출)."""
    if not force and time.monotonic() - _state["at"] < 60:
        return {}
    _state["at"] = time.monotonic()
    s = get_settings()
    es = get_client()
    now_dt = datetime.now(timezone.utc)
    now = _iso(now_dt)
    docs: list[dict] = []
    errors = {}
    for name, fn in (("cluster", lambda: _cluster(es, now)), ("services", lambda: _services(now)),
                     ("devices", lambda: _devices(es, now, now_dt))):
        try:
            docs += fn()
        except Exception as e:
            errors[name] = f"{type(e).__name__}: {e}"[:200]
            log.warning("health collect %s failed: %s", name, e)
    index = f"{s.idx_health_prefix}-{now_dt:%Y.%m.%d}"
    ops: dict = {}
    try:  # DET-OPS-* 평가는 적재 전에 — OpenSearch 장애로 bulk 가 실패해도 PG 사고·Slack 알림은 나가도록
        from . import ops_monitor
        ops = ops_monitor.evaluate(docs)
    except Exception as e:
        errors["ops"] = f"{type(e).__name__}: {e}"[:200]
    if docs:
        lines = []
        for d in docs:
            lines += [{"create": {"_index": index}}, d]
        # 현재 상태 스냅샷 (시간 필터와 무관하게 '지금' 상태를 보여주는 화면 4·12 표/신호등용, 문서 ID 고정 덮어쓰기)
        for d in docs:
            hh = d["health"]
            key = (hh.get("device") or {}).get("name") or hh.get("server") or ""
            lines += [{"index": {"_index": LATEST, "_id": f"{hh['type']}:{hh['component']}:{key}"}}, d]
        r = es.bulk(body=lines)
        if r.get("errors"):
            errors["bulk"] = str([i for i in r["items"]
                                  if "error" in (i.get("create") or i.get("index") or {})][:1])[:300]
        try:  # 사라진 장비 등 5분 이상 갱신 안 된 스냅샷 정리
            es.delete_by_query(index=LATEST, body={"query": {"range": {"@timestamp": {"lt": "now-5m"}}}},
                               conflicts="proceed", ignore_unavailable=True)
        except Exception:
            pass
    return {"index": index, "docs": len(docs), "errors": errors, "ops_fired": len((ops or {}).get("fired", []))}


def latest() -> dict:
    """화면 12/포털용: 현재 상태 스냅샷 (siem-health-latest)."""
    r = get_client().search(index=LATEST, ignore_unavailable=True, body={"size": 1000, "sort": [{"@timestamp": "desc"}]})
    hits = r["hits"]["hits"]
    return {"at": hits[0]["_source"]["@timestamp"] if hits else None, "items": [h["_source"]["health"] for h in hits]}
