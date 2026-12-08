"""내장 탐지 룰(DET-001~025) 등록·복원 + PostgreSQL detection_rules 레지스트리 동기화."""
import logging

from opensearchpy import NotFoundError

from ..config import get_settings
from ..content import detections
from ..models.correlation import RuleIn
from ..os_client import get_client, utcnow_iso
from . import mitre

log = logging.getLogger(__name__)


def definitions() -> list[dict]:
    return detections.RULES


def definition(code: str) -> dict | None:
    return next((r for r in detections.RULES if r["id"] == code), None)


def _doc(defn: dict) -> dict:
    body = {k: v for k, v in defn.items() if k != "id"}
    rule = RuleIn(**body)                      # 모델 검증 (필드명·인덱스 패턴·MITRE ID 형식)
    return rule.model_dump(mode="json")


def ensure() -> dict:
    """없는 DET 룰만 생성 (사용자가 튜닝한 룰은 덮어쓰지 않음)."""
    c, idx = get_client(), get_settings().idx_rules
    created, existing, errors = [], [], {}
    for d in detections.RULES:
        try:
            if c.exists(index=idx, id=d["id"]):
                existing.append(d["id"])
                continue
            doc = _doc(d) | {"created_at": utcnow_iso(), "updated_at": utcnow_iso(), "state": {}}
            c.index(index=idx, id=d["id"], body=doc, op_type="create")
            created.append(d["id"])
        except Exception as e:
            errors[d["id"]] = str(e)[:300]
            log.warning("detection %s not created: %s", d["id"], e)
    if created:
        c.indices.refresh(index=idx)
    return {"version": detections.VERSION, "created": created, "existing": len(existing), "errors": errors}


def reset(code: str) -> dict:
    """내장 정의로 복원 (실행 상태는 유지)."""
    d = definition(code)
    if not d:
        raise KeyError(code)
    c, idx = get_client(), get_settings().idx_rules
    state, created = {}, utcnow_iso()
    try:
        cur = c.get(index=idx, id=code)["_source"]
        state, created = cur.get("state", {}), cur.get("created_at", created)
    except NotFoundError:
        pass
    doc = _doc(d) | {"created_at": created, "updated_at": utcnow_iso(), "state": state}
    c.index(index=idx, id=code, body=doc, refresh="wait_for")
    return {"id": code, **doc}


def normalize_threat(rule: RuleIn) -> list[str]:
    """폐기된 기법 ID 를 현재 ID 로 바꾸고 경고 목록 반환."""
    if not rule.threat:
        return []
    warn = mitre.check_threat(rule.threat)
    for t in rule.threat.techniques:
        t.id = mitre.normalize(t.id)
    return warn


def rule_summaries() -> list[dict]:
    res = get_client().search(index=get_settings().idx_rules, body={"size": 1000, "query": {"match_all": {}}},
                              ignore_unavailable=True)
    out = []
    for h in res["hits"]["hits"]:
        s = h["_source"]
        th, meta = s.get("threat") or {}, s.get("meta") or {}
        out.append({"id": h["_id"], "code": meta.get("code") or h["_id"], "name": s.get("name"),
                    "severity": s.get("severity"), "enabled": s.get("enabled"), "type": s.get("type"),
                    "engine": meta.get("engine"), "status": meta.get("status"),
                    "data_ready": meta.get("data_ready", True), "data_note": meta.get("data_note"),
                    "index": s.get("index"),
                    "tactics": [t["id"] for t in th.get("tactics", [])],
                    "techniques": [t["id"] for t in th.get("techniques", [])],
                    "state": s.get("state") or {}})
    return sorted(out, key=lambda r: (r["code"] or ""))


def sync_db() -> int:
    """detection_rules 테이블 (설계서 11.2 룰 메타데이터) ← 룰 인덱스."""
    from .asset_db import _connect
    rules = rule_summaries()
    with _connect() as conn, conn.cursor() as cur:
        for r in rules:
            cur.execute("""
                INSERT INTO detection_rules (id, code, name, severity, rule_type, engine, status, enabled, data_ready,
                                             tactics, techniques, index_pattern, updated_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, now())
                ON CONFLICT (id) DO UPDATE SET code=EXCLUDED.code, name=EXCLUDED.name, severity=EXCLUDED.severity,
                  rule_type=EXCLUDED.rule_type, engine=EXCLUDED.engine, status=EXCLUDED.status,
                  enabled=EXCLUDED.enabled, data_ready=EXCLUDED.data_ready, tactics=EXCLUDED.tactics,
                  techniques=EXCLUDED.techniques, index_pattern=EXCLUDED.index_pattern, updated_at=now()""",
                        (r["id"], r["code"], r["name"], r["severity"], r["type"], r["engine"], r["status"] or "test",
                         bool(r["enabled"]), bool(r["data_ready"]), r["tactics"], r["techniques"], r["index"]))
        cur.execute("DELETE FROM detection_rules WHERE NOT (id = ANY(%s))", ([r["id"] for r in rules],))
        conn.commit()
    return len(rules)


def alert_counts(time_from: str = "now-7d") -> dict[str, int]:
    """기법별 경보 건수 (상위 기법 + 하위 기법 모두)."""
    res = get_client().search(index=f"{get_settings().alerts_prefix}-*", ignore_unavailable=True,
                              allow_no_indices=True, body={
        "size": 0, "query": {"range": {"@timestamp": {"gte": time_from}}},
        "aggs": {"t": {"terms": {"field": "threat.technique.id", "size": 500}},
                 "s": {"terms": {"field": "threat.technique.subtechnique.id", "size": 500}}}})
    out: dict[str, int] = {}
    for k in ("t", "s"):
        for b in res.get("aggregations", {}).get(k, {}).get("buckets", []):
            out[b["key"]] = out.get(b["key"], 0) + b["doc_count"]
    return out
