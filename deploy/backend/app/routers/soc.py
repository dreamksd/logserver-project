"""경보·사고 대응 API — 설계서 14장 (경보 수신, 사고 티켓, 담당자, 알림 채널, 억제 규칙, 보고서).

nginx 경유 시 /soc-api/... → /api/v1/... (Dashboards 의 /api/v1/alerts 와 충돌 회피)
작업자 식별: RBAC(⑤단계) 전까지 X-Actor 헤더(화면의 '작업자' 선택값)를 이력에 기록.
"""
import json
import uuid
from datetime import date
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from opensearchpy import NotFoundError
from pydantic import BaseModel, Field

from ..config import get_settings
from ..models.correlation import ThreatSpec
from ..os_client import get_client, utcnow, utcnow_iso
from ..security import require_admin, require_ingest
from .. import security
from ..services import mitre, soc

router = APIRouter(tags=["soc"])
admin = [Depends(require_admin)]


def _actor(x_actor: str | None) -> str:
    """⑤ RBAC: 로그인 사용자는 본인 계정으로 고정(X-Actor 무시), 키 인증만 X-Actor 를 '(via 키)' 와 함께 기록."""
    return security.actor(x_actor)


def _err(e: Exception):
    if isinstance(e, KeyError):
        raise HTTPException(404, f"not found: {e}")
    if isinstance(e, soc.SocError):
        raise HTTPException(409, str(e))
    raise e


def _db():
    return soc._connect()


# ───────────── 경보 수신 Webhook (14.1 단일 진입점) ─────────────
class IngestIn(BaseModel):
    rule_id: str = Field(min_length=1, max_length=80)
    rule_name: str | None = Field(None, max_length=200)
    severity: str | None = Field(None, description="critical/high/medium/low 또는 Alerting 1~5")
    mitre: list[str] = Field(default_factory=list, max_length=20, description="기법 ID (T1110.001 등)")
    tactics: list[str] = Field(default_factory=list, max_length=15)
    message: str | None = Field(None, max_length=4000)
    fields: dict[str, Any] = Field(default_factory=dict, description="엔티티 필드 (source.ip, host.name, user.name …)")
    buckets: list[dict[str, Any]] | None = Field(None, max_length=500, description="Alerting bucket 트리거 결과")
    period_end: str | None = None
    evidence: list[dict[str, str]] = Field(default_factory=list, max_length=20)


SEV_NUM = {"1": "critical", "2": "high", "3": "medium", "4": "low", "5": "low"}


@router.post("/alerts/ingest", summary="외부 탐지 엔진 경보 수신 (OpenSearch Alerting/SA Webhook 등)",
             dependencies=[Depends(require_ingest)])
def ingest(body: IngestIn):
    s = get_settings()
    rule = None
    try:
        rule = get_client().get(index=s.idx_rules, id=body.rule_id)["_source"]
    except NotFoundError:
        pass
    except Exception:
        pass
    sev = SEV_NUM.get(str(body.severity), body.severity) or (rule or {}).get("severity") or "medium"
    if sev not in soc.SEV_SCORE:
        raise HTTPException(422, "severity must be critical/high/medium/low or 1-5")
    name = body.rule_name or (rule or {}).get("name") or body.rule_id
    code = ((rule or {}).get("meta") or {}).get("code") or (body.rule_id if body.rule_id.startswith("DET-") else None)
    threat = None
    if body.mitre or body.tactics:
        techs = [mitre.normalize(t) for t in body.mitre]
        tacs = body.tactics or sorted({tt["id"] for t in techs if (m := mitre.technique(t))
                                       for tt in [mitre.tactic_short(x) for x in m["tactics"]] if tt})
        threat = mitre.ecs_threat(ThreatSpec(tactics=[{"id": t} for t in tacs], techniques=[{"id": t} for t in techs]))
    elif rule and rule.get("threat"):
        threat = mitre.ecs_threat(ThreatSpec(**rule["threat"]))
    def _bucket_group(b: dict[str, Any]) -> dict[str, Any]:
        # Alerting bucket: {"key": {...}} / {"bucket_keys": {...}} / 평면 필드 {"source.ip": ..., "doc_count": n}
        for k in ("key", "bucket_keys"):
            if isinstance(b.get(k), dict):
                return b[k]
        flat = {k: v for k, v in b.items() if k not in ("doc_count", "count", "key", "bucket_keys")
                and isinstance(v, (str, int, float))}
        return flat or ({"key": b["key"]} if b.get("key") is not None else {})

    groups = [_bucket_group(b) for b in body.buckets] if body.buckets else [body.fields]
    counts = [b.get("count", b.get("doc_count")) for b in body.buckets] if body.buckets else [None]
    index = f"{s.alerts_prefix}-{utcnow():%Y.%m}"
    out = []
    for g, cnt in zip(groups, counts):
        g = {k: v for k, v in (g or {}).items() if v is not None}
        gk = "|".join(f"{k}={g[k]}" for k in sorted(g)) or body.rule_id
        doc_id = uuid.uuid4().hex
        src: dict[str, Any] = {"@timestamp": utcnow_iso(), "status": "open",
                               "message": body.message or f"[{sev.upper()}] {code + ' ' if code else ''}{name} — {gk}",
                               "rule": {"id": body.rule_id, "name": name, "type": "external", "severity": sev,
                                        **({"code": code} if code else {})},
                               "group": {"key": gk, "fields": g},
                               "match": {"count": cnt, "last_seen": body.period_end}, "evidence": body.evidence,
                               "siem": {"alert": {"code": code, "engine": "webhook"}}}
        if threat:
            src["threat"] = threat
        for f in ("source.ip", "destination.ip", "user.name", "host.name"):
            if f in g:
                a, b2 = f.split(".")
                src.setdefault(a, {})[b2] = g[f]
        r = soc.process(doc_id, index, src, body.rule_id, code, name, sev, (rule or {}).get("index", ""), source="webhook")
        if r.get("suppressed"):
            out.append({"group": gk, "suppressed": True})
            continue
        for k in ("priority", "priority_score", "incident_no", "dedup_of"):
            if r.get(k) is not None:
                src["siem"]["alert"][k] = r[k]
        get_client().index(index=index, id=doc_id, body=src, refresh="wait_for")
        out.append({"group": gk, "alert_id": doc_id, **{k: r.get(k) for k in ("priority", "priority_score",
                                                                             "incident_no", "dedup_of")}})
    return {"received": len(out), "results": out}


# ───────────── 사고 (티켓) ─────────────
@router.get("/incidents", summary="사고 목록 + 상태/우선순위 요약 + SLA 초과 건수", dependencies=admin)
def incidents(status: str | None = None, priority: Literal["P1", "P2", "P3", "P4"] | None = None,
              assignee_id: int | None = None, open_only: bool = False, q: str | None = Query(None, max_length=100),
              limit: int = Query(200, ge=1, le=1000)):
    return soc.list_incidents(status, priority, assignee_id, open_only, q, limit, dept=_scope())


def _scope() -> str | None:
    p = security.current.get()
    return p.incident_scope if p else None


def _check_scope(inc_no: str) -> None:
    """운영자(incident:scoped)는 담당 부서 자산 관련 사고만 — 범위 밖은 존재 노출 없이 404."""
    if not soc.incident_in_scope(inc_no, _scope()):
        raise HTTPException(404, "incident not found")


@router.get("/incidents/{inc_no}", summary="사고 상세 (경보·이력·타임라인·가능한 전이)", dependencies=admin)
def incident(inc_no: str):
    _check_scope(inc_no)
    try:
        return soc.get_incident(inc_no)
    except Exception as e:
        _err(e)


class TransitionIn(BaseModel):
    to: Literal["ASSIGNED", "INVESTIGATING", "FALSE_POSITIVE", "CONTAINMENT", "ERADICATION", "RECOVERY", "RESOLVED", "CLOSED"]
    note: str | None = Field(None, max_length=4000)
    assignee_id: int | None = None
    root_cause: str | None = Field(None, max_length=4000)
    resolution: str | None = Field(None, max_length=4000)
    approver: str | None = Field(None, max_length=100)
    suppress: dict[str, Any] | None = Field(None, description="오탐 시 억제 규칙 {field, value, expires_days, per_rule}")


@router.post("/incidents/{inc_no}/transition", summary="상태 전이 (14.6 상태도·필수 입력 검증)", dependencies=admin)
def transition(inc_no: str, body: TransitionIn, x_actor: str | None = Header(None)):
    # ⑤ 15.2: 종결(CLOSED) 승인은 보안관리자(incident:close), 오탐 억제는 suppression:write 없으면 승인 대기
    if body.to == "CLOSED" and not security.has_perm("incident:close"):
        raise HTTPException(403, "권한 없음: incident:close (종결 승인은 보안관리자)")
    p = security.current.get()
    approver = body.approver
    if body.to == "CLOSED" and p and p.is_user:
        approver = p.name                              # 승인자 = 인증된 본인 (위조 방지)
    sup = dict(body.suppress) if body.suppress else None
    if sup is not None and not security.has_perm("suppression:write"):
        sup["pending"] = True
    try:
        return soc.transition(inc_no, body.to, _actor(x_actor), body.note, body.assignee_id, body.root_cause,
                              body.resolution, approver, sup)
    except Exception as e:
        _err(e)


class AssignIn(BaseModel):
    analyst_id: int
    note: str | None = Field(None, max_length=1000)


@router.post("/incidents/{inc_no}/assign", summary="담당자 지정/변경", dependencies=admin)
def assign(inc_no: str, body: AssignIn, x_actor: str | None = Header(None)):
    try:
        return soc.assign(inc_no, body.analyst_id, _actor(x_actor), body.note)
    except Exception as e:
        _err(e)


class NoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=4000)
    evidence_name: str | None = Field(None, max_length=200, description="증거 파일명 (파일은 별도 저장소)")
    evidence_sha256: str | None = Field(None, pattern=r"^[A-Fa-f0-9]{64}$")


@router.post("/incidents/{inc_no}/notes", summary="분석 메모 / 증거 메타데이터(SHA-256) 기록", dependencies=admin)
def note(inc_no: str, body: NoteIn, x_actor: str | None = Header(None)):
    _check_scope(inc_no)
    ev = {"name": body.evidence_name, "sha256": body.evidence_sha256.lower()} if body.evidence_sha256 else None
    try:
        return soc.add_note(inc_no, _actor(x_actor), body.note, ev)
    except Exception as e:
        _err(e)


class MergeIn(BaseModel):
    from_incident: str


@router.post("/incidents/{inc_no}/merge", summary="다른 사고를 이 사고로 병합", dependencies=admin)
def merge(inc_no: str, body: MergeIn, x_actor: str | None = Header(None)):
    try:
        return soc.merge(inc_no, body.from_incident, _actor(x_actor))
    except Exception as e:
        _err(e)


class SplitIn(BaseModel):
    alert_ids: list[int] = Field(min_length=1, max_length=500)


@router.post("/incidents/{inc_no}/split", summary="선택 경보를 새 사고로 분리", dependencies=admin)
def split(inc_no: str, body: SplitIn, x_actor: str | None = Header(None)):
    try:
        return soc.split(inc_no, body.alert_ids, _actor(x_actor))
    except Exception as e:
        _err(e)


@router.post("/incidents/{inc_no}/notify", summary="알림 재발송 (채널 지정 가능)", dependencies=admin)
def renotify(inc_no: str, channel_id: int | None = None):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM incidents WHERE incident_no = %s", (inc_no,))
        r = cur.fetchone()
    if not r:
        raise HTTPException(404, "incident not found")
    return soc.notify(r["id"], "new_incident", channel_id)


@router.get("/incidents/{inc_no}/report", response_class=HTMLResponse, summary="사고 보고서 (HTML, 브라우저 인쇄로 PDF)",
            dependencies=admin)
def report(inc_no: str):
    try:
        return HTMLResponse(soc.report_html(inc_no))
    except Exception as e:
        _err(e)


@router.get("/reports/daily", summary="일일 관제 보고 (기본: 어제)", dependencies=admin)
def daily(day: date | None = None):
    from datetime import datetime, timedelta
    d = day or (datetime.now(soc._tz()).date() - timedelta(days=1))
    return soc.daily_report(d)


@router.post("/reports/daily/send", summary="일일 관제 보고 즉시 발송 (활성 채널 전체)", dependencies=admin)
def daily_send(day: date | None = None):
    rep = daily(day)
    return {"report": rep, "sent": soc.send_text_to_channels(rep["text"], "daily_report")}


# ───────────── 담당자 ─────────────
class AnalystIn(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9._\-]{1,40}$")
    display: str = Field(min_length=1, max_length=60)
    email: str | None = Field(None, max_length=200)
    role: Literal["analyst", "lead", "manager"] = "analyst"
    skills: list[Literal["network", "server", "web"]] = Field(default_factory=list)
    on_duty: bool = True
    active: bool = True


@router.get("/soc/analysts", summary="담당자 목록 (진행 티켓 수·근무 여부)", dependencies=admin)
def analysts():
    with _db() as conn, conn.cursor() as cur:
        duty = {r["id"] for r in soc._on_duty(cur)}
        cur.execute("""SELECT a.*, (SELECT count(*) FROM incidents i WHERE i.assignee_id = a.id AND i.status = ANY(%s)) AS open_incidents
                       FROM analysts a ORDER BY a.role DESC, a.id""", (list(soc.OPEN_STATES),))
        return [soc._jsonable(r) | {"working_now": r["id"] in duty} for r in cur.fetchall()]


@router.post("/soc/analysts", status_code=201, dependencies=admin)
def analyst_create(body: AnalystIn):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO analysts (username, display, email, role, skills, on_duty, active)
                       VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (username) DO UPDATE SET display=EXCLUDED.display,
                       email=EXCLUDED.email, role=EXCLUDED.role, skills=EXCLUDED.skills, on_duty=EXCLUDED.on_duty,
                       active=EXCLUDED.active RETURNING *""",
                    (body.username, body.display, body.email, body.role, body.skills, body.on_duty, body.active))
        r = cur.fetchone()
        conn.commit()
        return soc._jsonable(r)


@router.patch("/soc/analysts/{aid}", dependencies=admin)
def analyst_patch(aid: int, on_duty: bool | None = None, active: bool | None = None):
    sets, args = [], []
    if on_duty is not None:
        sets.append("on_duty = %s"); args.append(on_duty)
    if active is not None:
        sets.append("active = %s"); args.append(active)
    if not sets:
        raise HTTPException(422, "nothing to update")
    with _db() as conn, conn.cursor() as cur:
        cur.execute(f"UPDATE analysts SET {', '.join(sets)} WHERE id = %s RETURNING *", args + [aid])
        r = cur.fetchone()
        conn.commit()
    if not r:
        raise HTTPException(404, "analyst not found")
    return soc._jsonable(r)


# ───────────── 알림 채널 ─────────────
class ChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    type: Literal["webhook", "slack", "teams", "email"]
    target: str = Field(min_length=3, max_length=2000, description="URL 또는 수신자 이메일(쉼표 구분)")
    headers: dict[str, str] = Field(default_factory=dict, description="추가 헤더 (예: X-API-Key) — 조회 시 마스킹")
    min_priority: Literal["P1", "P2", "P3", "P4"] = "P2"
    enabled: bool = True


def _mask_ch(r: dict) -> dict:
    r = soc._jsonable(r)
    r["headers"] = {k: "********" for k in (r.get("headers") or {})}
    if r["type"] in ("slack", "teams") or "hooks." in r["target"]:
        r["target"] = r["target"][:32] + "…(masked)" if len(r["target"]) > 32 else r["target"]
    return r


@router.get("/soc/channels", summary="알림 채널 목록 (비밀값 마스킹)", dependencies=admin)
def channels():
    with _db() as conn, conn.cursor() as cur:
        cur.execute("""SELECT c.*, (SELECT count(*) FROM notifications n WHERE n.channel_id = c.id AND n.status='sent') sent,
                              (SELECT count(*) FROM notifications n WHERE n.channel_id = c.id AND n.status='failed') failed
                       FROM notification_channels c ORDER BY c.id""")
        return [_mask_ch(r) for r in cur.fetchall()]


@router.post("/soc/channels", status_code=201, summary="알림 채널 등록", dependencies=admin)
def channel_create(body: ChannelIn):
    if body.type != "email" and not body.target.startswith(("https://", "http://")):
        raise HTTPException(422, "target must be http(s) URL")
    with _db() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO notification_channels (name, type, target, headers, min_priority, enabled)
                       VALUES (%s,%s,%s,%s,%s,%s) RETURNING *""",
                    (body.name, body.type, body.target, json.dumps(body.headers), body.min_priority, body.enabled))
        r = cur.fetchone()
        conn.commit()
    return _mask_ch(r)


@router.patch("/soc/channels/{cid}", dependencies=admin)
def channel_patch(cid: int, enabled: bool | None = None, min_priority: Literal["P1", "P2", "P3", "P4"] | None = None):
    sets, args = [], []
    if enabled is not None:
        sets.append("enabled = %s"); args.append(enabled)
    if min_priority:
        sets.append("min_priority = %s"); args.append(min_priority)
    if not sets:
        raise HTTPException(422, "nothing to update")
    with _db() as conn, conn.cursor() as cur:
        cur.execute(f"UPDATE notification_channels SET {', '.join(sets)} WHERE id = %s RETURNING *", args + [cid])
        r = cur.fetchone()
        conn.commit()
    if not r:
        raise HTTPException(404, "channel not found")
    return _mask_ch(r)


@router.delete("/soc/channels/{cid}", dependencies=admin)
def channel_delete(cid: int):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM notification_channels WHERE id = %s", (cid,))
        conn.commit()
    return {"deleted": cid}


@router.post("/soc/channels/{cid}/test", summary="채널 시험 발송", dependencies=admin)
def channel_test(cid: int):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM notification_channels WHERE id = %s", (cid,))
        ch = cur.fetchone()
        if not ch:
            raise HTTPException(404, "channel not found")
        st, code, err = soc._send(ch, "[TEST] SIEM 알림 채널 시험 발송입니다.", None, "test")
        cur.execute("INSERT INTO notifications (channel_id, kind, status, http_status, error) VALUES (%s,'test',%s,%s,%s)",
                    (cid, st, code, err))
        conn.commit()
    return {"status": st, "http_status": code, "error": err}


@router.get("/soc/notifications", summary="알림 발송 기록", dependencies=admin)
def notifications(limit: int = Query(100, ge=1, le=1000)):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("""SELECT n.*, c.name AS channel, i.incident_no FROM notifications n
                       LEFT JOIN notification_channels c ON c.id = n.channel_id LEFT JOIN incidents i ON i.id = n.incident_id
                       ORDER BY n.id DESC LIMIT %s""", (limit,))
        return [soc._jsonable(r) for r in cur.fetchall()]


# 테스트용 내부 수신함 (Slack/Teams 대체) — 채널 target 을 http://127.0.0.1:8000/api/v1/soc/sink 로
@router.post("/soc/sink", summary="[테스트] 내부 Webhook 수신함", dependencies=admin)
def sink(payload: dict[str, Any]):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO notification_sink (payload) VALUES (%s) RETURNING id", (json.dumps(payload, ensure_ascii=False),))
        r = cur.fetchone()
        cur.execute("DELETE FROM notification_sink WHERE id < %s - 500", (r["id"],))
        conn.commit()
    return {"ok": True, "id": r["id"]}


@router.get("/soc/sink", summary="[테스트] 내부 수신함 조회", dependencies=admin)
def sink_list(limit: int = Query(20, ge=1, le=200)):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM notification_sink ORDER BY id DESC LIMIT %s", (limit,))
        return [soc._jsonable(r) for r in cur.fetchall()]


# ───────────── 억제 규칙 (예외) ─────────────
class SuppressionIn(BaseModel):
    rule_id: str | None = Field(None, max_length=80, description="없으면 전체 룰")
    field: str = Field(pattern=r"^[A-Za-z0-9_.@\-]{1,100}$")
    value: str = Field(min_length=1, max_length=200, description="정확히 일치 / CIDR / 와일드카드(*, ?)")
    reason: str | None = Field(None, max_length=500)
    expires_days: int | None = Field(30, ge=1, le=3650)


@router.get("/soc/suppressions", dependencies=admin)
def suppressions():
    with _db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM suppressions ORDER BY id DESC")
        return [soc._jsonable(r) for r in cur.fetchall()]


@router.post("/soc/suppressions", status_code=201, dependencies=admin)
def suppression_create(body: SuppressionIn, x_actor: str | None = Header(None)):
    from datetime import timedelta
    with _db() as conn, conn.cursor() as cur:
        if body.rule_id:
            cur.execute("SELECT 1 FROM detection_rules WHERE id = %s", (body.rule_id,))
            if not cur.fetchone():
                raise HTTPException(422, "unknown rule_id")
        ok = security.has_perm("suppression:write")      # 없으면 승인 요청(비활성)
        who = _actor(x_actor)
        cur.execute("""INSERT INTO suppressions (rule_id, field, value, reason, created_by, expires_at, enabled,
                         approved_by, approved_at)
                       VALUES (%s,%s,%s,%s,%s, CASE WHEN %s::int IS NULL THEN NULL ELSE now() + %s END, %s, %s,
                               CASE WHEN %s THEN now() END) RETURNING *""",
                    (body.rule_id, body.field, body.value, body.reason, who, body.expires_days,
                     timedelta(days=body.expires_days or 0), ok, who if ok else None, ok))
        r = cur.fetchone()
        conn.commit()
    return soc._jsonable(r)


@router.patch("/soc/suppressions/{sid}", dependencies=admin)
def suppression_toggle(sid: int, enabled: bool):
    who = security.actor()
    with _db() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE suppressions SET enabled = %s,
                         approved_by = CASE WHEN %s AND approved_by IS NULL THEN %s ELSE approved_by END,
                         approved_at = CASE WHEN %s AND approved_at IS NULL THEN now() ELSE approved_at END
                       WHERE id = %s RETURNING *""", (enabled, enabled, who, enabled, sid))
        r = cur.fetchone()
        conn.commit()
    if not r:
        raise HTTPException(404, "suppression not found")
    return soc._jsonable(r)


@router.delete("/soc/suppressions/{sid}", dependencies=admin)
def suppression_delete(sid: int):
    with _db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM suppressions WHERE id = %s", (sid,))
        conn.commit()
    return {"deleted": sid}


# 화면 12: 헬스 스냅샷 (siem-health-*) — 수집은 엔진 tick 1분 간격
@router.get("/soc/health", summary="최근 헬스 스냅샷 (클러스터·서비스·장비 수집 상태)", dependencies=admin)
def soc_health():
    from ..services import health
    return health.latest()


@router.post("/soc/health/collect", summary="헬스 즉시 수집", dependencies=admin)
def soc_health_collect():
    from ..services import health
    return health.collect(force=True)


@router.get("/soc/ops", summary="운영 경보 DET-OPS-* 상태 (임계치·대기·최근 경보·인증서·스냅샷)", dependencies=admin)
def soc_ops():
    from ..services import ops_monitor
    return ops_monitor.status()


@router.post("/soc/ops/check", summary="시간 단위 점검(인증서·스냅샷) 즉시 실행", dependencies=admin)
def soc_ops_check():
    from ..services import ops_monitor
    return {"fired": ops_monitor._eval_hourly(force=True), "status": ops_monitor.status()}


@router.post("/soc/ops/daily", summary="일일 운영 점검 보고 즉시 발송", dependencies=admin)
def soc_ops_daily(dry_run: bool = False):
    from ..services import ops_monitor
    if dry_run:
        return {"text": ops_monitor.daily_text()}
    return {"sent": ops_monitor.daily_check(force=True)}


@router.post("/soc/mirror/rebuild", summary="siem-incidents 미러 전체 재색인 (템플릿 변경 후)", dependencies=admin)
def soc_mirror_rebuild():
    with soc._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM incidents ORDER BY id")
        ids = [r["id"] for r in cur.fetchall()]
    errs = 0
    for i in ids:
        try:
            soc.mirror(i)
        except Exception:
            errs += 1
    return {"mirrored": len(ids) - errs, "errors": errs}
