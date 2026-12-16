"""상관분석 룰 관리 / 테스트 / 알림 조회·처리."""
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from opensearchpy import NotFoundError

from ..config import get_settings
from ..models.common import TimeExpr
from ..models.correlation import AlertUpdate, Rule, RuleIn, RuleTestResult, Severity
from ..os_client import get_client, utcnow_iso
from ..security import require_admin
from ..services import correlation_engine as ce
from ..services import detection_library as dl
from ..services import mitre
from ..services.asset_db import safe

router = APIRouter(prefix="/correlation", tags=["correlation"], dependencies=[Depends(require_admin)])


def _idx() -> str:
    return get_settings().idx_rules


def _get(rule_id: str) -> Rule:
    try:
        r = get_client().get(index=_idx(), id=rule_id)
    except NotFoundError:
        raise HTTPException(404, "rule not found")
    return Rule(id=r["_id"], **r["_source"])


# ── 룰 ────────────────────────────────────────────────────────────────
@router.get("/rules", response_model=list[Rule], summary="룰 목록")
def list_rules(enabled: bool | None = None, severity: Severity | None = None, tag: str | None = None):
    f = []
    if enabled is not None:
        f.append({"term": {"enabled": enabled}})
    if severity:
        f.append({"term": {"severity": severity.value}})
    if tag:
        f.append({"term": {"tags": tag}})
    res = get_client().search(index=_idx(), body={"size": 1000, "query": {"bool": {"filter": f}},
                                                  "sort": [{"name": "asc"}]})
    return [Rule(id=h["_id"], **h["_source"]) for h in res["hits"]["hits"]]


@router.post("/rules", response_model=Rule, status_code=201, summary="룰 생성")
def create_rule(body: RuleIn):
    rid = uuid.uuid4().hex[:12]
    dl.normalize_threat(body)
    doc = body.model_dump(mode="json") | {"created_at": utcnow_iso(), "updated_at": utcnow_iso(), "state": {}}
    get_client().index(index=_idx(), id=rid, body=doc, refresh="wait_for", op_type="create")
    safe(dl.sync_db)
    return Rule(id=rid, **doc)


@router.get("/rules/{rule_id}", response_model=Rule)
def get_rule(rule_id: str):
    return _get(rule_id)


@router.put("/rules/{rule_id}", response_model=Rule, summary="룰 수정 (실행 상태 유지)")
def update_rule(rule_id: str, body: RuleIn):
    cur = _get(rule_id)
    dl.normalize_threat(body)
    doc = body.model_dump(mode="json") | {"created_at": cur.created_at, "updated_at": utcnow_iso(),
                                          "state": cur.state.model_dump()}
    get_client().index(index=_idx(), id=rule_id, body=doc, refresh="wait_for")
    safe(dl.sync_db)
    return Rule(id=rule_id, **doc)


@router.patch("/rules/{rule_id}/enabled", response_model=Rule, summary="룰 활성/비활성")
def set_enabled(rule_id: str, enabled: bool = Query(...)):
    _get(rule_id)
    get_client().update(index=_idx(), id=rule_id, body={"doc": {"enabled": enabled, "updated_at": utcnow_iso()}},
                        refresh="wait_for")
    safe(dl.sync_db)
    return _get(rule_id)


@router.delete("/rules/{rule_id}", summary="룰 삭제")
def delete_rule(rule_id: str):
    try:
        get_client().delete(index=_idx(), id=rule_id, refresh="wait_for")
    except NotFoundError:
        raise HTTPException(404, "rule not found")
    safe(dl.sync_db)
    return {"deleted": rule_id}


# ── 내장 탐지 라이브러리 (DET-001~025) ───────────────────────────────────
@router.get("/library", summary="내장 탐지 룰 정의 (설계서 11.5, MITRE ATT&CK v20.1 매핑)")
def library():
    from ..content import detections
    return {"version": detections.VERSION, "rules": dl.definitions()}


@router.post("/library/ensure", summary="누락된 내장 탐지 룰 생성 (기존 룰은 유지)")
def library_ensure():
    res = dl.ensure()
    res["db"] = safe(dl.sync_db)
    return res


@router.post("/library/{code}/reset", summary="내장 탐지 룰을 기본 정의로 복원")
def library_reset(code: str):
    try:
        res = dl.reset(code)
    except KeyError:
        raise HTTPException(404, "unknown library rule")
    safe(dl.sync_db)
    return res


@router.post("/rules/test", response_model=RuleTestResult, summary="저장 전 룰 시험 실행 (알림 미생성)")
def test_unsaved(body: RuleIn, lookback_minutes: int | None = Query(None, ge=1, le=10080)):
    return _test(body, lookback_minutes)


@router.post("/rules/{rule_id}/test", response_model=RuleTestResult, summary="저장된 룰 시험 실행 (알림 미생성)")
def test_saved(rule_id: str, lookback_minutes: int | None = Query(None, ge=1, le=10080)):
    return _test(_get(rule_id), lookback_minutes)


@router.get("/rules/{rule_id}/search", summary="룰이 실행하는 OpenSearch 검색문 (Dev Tools 형식) + MITRE 탐지 전략")
def rule_search(rule_id: str):
    r = _get(rule_id)
    techs = [t.id for t in (r.threat.techniques if r.threat else [])]
    return ce.search_preview(r) | {"detection_strategies": mitre.strategies_for(techs)}


@router.post("/rules/{rule_id}/run", summary="즉시 실행 (알림 생성)")
def run_now(rule_id: str):
    return ce.run_rule(_get(rule_id))


def _test(rule: RuleIn, lookback: int | None) -> RuleTestResult:
    t0 = time.monotonic()
    matches = ce.evaluate(rule, lookback_minutes=lookback)
    lb = lookback or (rule.sequence.within_minutes + max(1, rule.interval_seconds // 60) if rule.type == "sequence"
                      else rule.window_minutes)
    return RuleTestResult(matches=matches, took_ms=int((time.monotonic() - t0) * 1000), lookback_minutes=lb)


@router.get("/engine", summary="상관분석 엔진 상태")
def engine_status():
    return ce.engine.status


# ── 알림 ──────────────────────────────────────────────────────────────
@router.get("/alerts", summary="상관분석 알림 조회")
def list_alerts(
    time_from: TimeExpr = "now-24h", time_to: TimeExpr = "now",
    status: str | None = Query(None, pattern="^(open|acknowledged|closed|false_positive)$"),
    severity: Severity | None = None, rule_id: str | None = None,
    technique: str | None = Query(None, pattern=r"^[Tt]\d{4}(\.\d{3})?$",
                                  description="MITRE 기법/하위 기법 ID (T1110 → T1110 및 T1110.xxx 경보)"),
    page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500),
):
    f: list[dict] = [{"range": {"@timestamp": {"gte": time_from, "lte": time_to}}}]
    if status:
        f.append({"term": {"status": status}})
    if rule_id:
        f.append({"term": {"rule.id": rule_id}})
    if technique:
        t = technique.upper()
        f.append({"bool": {"should": [{"term": {"threat.technique.id": t}},
                                      {"term": {"threat.technique.subtechnique.id": t}}],
                           "minimum_should_match": 1}})
    body: dict = {"query": {"bool": {"filter": f}}, "sort": [{"@timestamp": "desc"}],
                  "from": (page - 1) * size, "size": size, "track_total_hits": True,
                  "aggs": {"by_severity": {"terms": {"field": "rule.severity"}},
                           "by_status": {"terms": {"field": "status"}}}}
    # 위험도는 post_filter: 목록만 거르고 by_severity 집계는 전체 위험도 건수 유지 (UI 위험도 칩 필터)
    if severity:
        body["post_filter"] = {"term": {"rule.severity": severity.value}}
    res = get_client().search(
        index=f"{get_settings().alerts_prefix}-*", ignore_unavailable=True, allow_no_indices=True, body=body)
    aggs = res.get("aggregations", {})
    return {
        "total": res["hits"]["total"]["value"],
        "summary": {k: {b["key"]: b["doc_count"] for b in aggs.get(k, {}).get("buckets", [])}
                    for k in ("by_severity", "by_status")},
        "alerts": [{"id": h["_id"], "index": h["_index"], **h["_source"]} for h in res["hits"]["hits"]],
    }


@router.get("/alerts/{alert_id}/logs", summary="경보 관련 로그 (근거 이벤트 + 같은 그룹 키·탐지 구간 로그)")
def alert_logs(alert_id: str, size: int = Query(50, ge=1, le=200)):
    """evidence: 경보 저장 시 기록한 근거 이벤트(최대 5건, sequence 는 단계별).
    related : 룰 검색 조건 + 경보 그룹 키(group.fields) + 탐지 구간(match.first_seen~last_seen) 으로 다시 검색한 로그."""
    from ..services.query_builder import build_query
    c = get_client()
    res = c.search(index=f"{get_settings().alerts_prefix}-*", ignore_unavailable=True, allow_no_indices=True,
                   body={"size": 1, "query": {"ids": {"values": [alert_id]}}})
    hits = res["hits"]["hits"]
    if not hits:
        raise HTTPException(404, "alert not found")
    a = hits[0]["_source"]
    ev = [e for e in (a.get("evidence") or []) if isinstance(e, dict) and e.get("index") and e.get("id")][:20]
    evidence: list[dict] = []
    if ev:
        r = c.mget(body={"docs": [{"_index": e["index"], "_id": e["id"]} for e in ev]})
        evidence = [{"index": d["_index"], "id": d["_id"], "source": d.get("_source", {})}
                    for d in r.get("docs", []) if d.get("found")]
    m = a.get("match") or {}
    gf = {k: v for k, v in ((a.get("group") or {}).get("fields") or {}).items() if v not in (None, "")}
    related: dict = {"available": False, "reason": None, "logs": [], "total": 0}
    rule = None
    rid = (a.get("rule") or {}).get("id")
    if rid:
        try:
            rule = _get(rid)
        except HTTPException:
            related["reason"] = "룰이 삭제되어 관련 로그 재검색 불가 (근거 이벤트만 표시)"
    else:
        related["reason"] = "외부 경보(룰 정보 없음) — 근거 이벤트만 표시"
    t_from, t_to = m.get("first_seen"), m.get("last_seen") or m.get("first_seen")
    if rule and (t_from or t_to):
        tf = rule.time_field
        specs: list[tuple] = []
        if rule.type == "threshold" and rule.threshold:
            specs.append((rule.index, rule.threshold.query, rule.threshold.filters, rule.threshold.dsl))
        elif rule.type == "sequence" and rule.sequence:
            specs += [(st.index or rule.index, st.query, st.filters, st.dsl) for st in rule.sequence.steps]
        else:
            specs.append((rule.index, None, [], None))   # 내장 로직: 그룹 키·구간만으로 검색
        indices = ",".join(sorted({x[0] for x in specs}))
        should = [build_query(q, flt, tf, None, None, dsl) for _, q, flt, dsl in specs]
        rng = {"lte": t_to} | ({"gte": t_from} if t_from else {})
        flt_all: list[dict] = [{"range": {tf: rng}}]
        flt_all += [{"term": {k: v}} for k, v in gf.items()]
        body = {"size": size, "sort": [{tf: "desc"}], "track_total_hits": True,
                "query": {"bool": {"filter": flt_all, "should": should, "minimum_should_match": 1}}}
        try:
            rr = c.search(index=indices, body=body, ignore_unavailable=True, allow_no_indices=True)
            related.update(available=True, index=indices, time_from=t_from, time_to=t_to, group_fields=gf,
                           note=None if t_from else "탐지 구간 시작 정보 없음(예: 수집 중단 경보) → 마지막 수신 시각 이전 로그",
                           total=rr["hits"]["total"]["value"],
                           logs=[{"index": x["_index"], "id": x["_id"], "source": x["_source"]}
                                 for x in rr["hits"]["hits"]])
        except Exception as e:  # 인덱스 패턴·필드 매핑 문제 등 — 근거 이벤트는 그대로 반환
            related["reason"] = f"관련 로그 검색 실패: {str(e)[:200]}"
    elif rule:
        related["reason"] = "경보에 탐지 구간(match.first_seen/last_seen) 정보 없음"
    return {"alert": {"id": alert_id, "index": hits[0]["_index"], **a}, "evidence": evidence, "related": related}


@router.patch("/alerts/{alert_id}", summary="알림 상태 변경 (확인/종결/오탐)")
def update_alert(alert_id: str, body: AlertUpdate):
    c = get_client()
    res = c.search(index=f"{get_settings().alerts_prefix}-*", ignore_unavailable=True,
                   body={"size": 1, "query": {"ids": {"values": [alert_id]}}, "_source": False})
    hits = res["hits"]["hits"]
    if not hits:
        raise HTTPException(404, "alert not found")
    doc = {"status": body.status, "updated_at": utcnow_iso()}
    if body.note is not None:
        doc["note"] = body.note
    c.update(index=hits[0]["_index"], id=alert_id, body={"doc": doc}, refresh="wait_for")
    return {"id": alert_id, **doc}
