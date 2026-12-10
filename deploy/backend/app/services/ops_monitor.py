"""플랫폼 운영 경보 DET-OPS-01~10 + 일일 운영 점검 보고 (설계서 11-operations-test-roadmap 20장).

설계서는 Alerting Cluster Metrics / Query monitor 를 제시하지만, 이 서버는 헬스 수집기(health.collect, 60초)가
이미 같은 지표를 수집하므로 그 결과를 평가해 SOC 파이프라인(soc.process → 사고·Slack 알림)에 바로 넣는다.
보안 경보와 같은 처리 흐름(억제·중복·우선순위·할당·알림)을 그대로 쓰기 위함이다.

이 구성에 없는 요소의 대체:
  DET-OPS-06 Kafka lag / Fluent Bit 재시도 → Vector API /health 실패 또는 수집·저장 서비스 중단 3분 지속
  DET-OPS-01 break-glass 로그인 → Security 감사(AUTHENTICATED REST 범주는 비활성: 서비스 계정 대량 기록 방지)에
             남는 break-glass 계정의 모든 이벤트 + SOC 포털 login_history 성공 기록
"""
from __future__ import annotations

import logging
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509

from ..config import get_settings
from ..os_client import get_client
from . import soc

log = logging.getLogger(__name__)

RULES: dict[str, tuple[str, str]] = {
    "DET-OPS-01": ("break-glass 계정 사용", "critical"),
    "DET-OPS-02": ("클러스터 상태 이상 10분 지속", "critical"),
    "DET-OPS-03": ("디스크 사용률 ≥ 80%", "high"),
    "DET-OPS-04": ("JVM Heap ≥ 85% 5분 지속", "high"),
    "DET-OPS-05": ("write 스레드풀 rejected 증가", "high"),
    "DET-OPS-06": ("수집 파이프라인·서비스 중단", "high"),
    "DET-OPS-07": ("스냅샷 실패·지연", "high"),
    "DET-OPS-08": ("인증서 만료 30일 이내", "medium"),
    "DET-OPS-09": ("파싱 실패율 ≥ 1% (장비별 1시간)", "medium"),
    "DET-OPS-10": ("인덱스·보안 설정 삭제/변경 API 호출", "high"),
    "DET-OPS-11": ("원본 아카이브 무결성 검증 실패", "critical"),     # 07 15.9 (설계서 DET-OPS 표 외 추가)
}
DISK_PCT, HEAP_PCT, PARSE_PCT, PARSE_MIN_EVENTS, CERT_DAYS = 80, 85, 1.0, 20, 30
SUSTAIN = {"DET-OPS-02": 10, "DET-OPS-04": 5, "DET-OPS-06": 3}       # 분
COOLDOWN_S = 30 * 60                                                 # 같은 대상 재경보 최소 간격
SNAPSHOT_MAX_AGE_H = 26
# DET-OPS-10: Security 감사 INDEX_EVENT 중 파괴적 관리 작업
DANGER_PRIVS = ["indices:admin/delete", "indices:admin/close", "indices:admin/index_template/delete",
                "indices:admin/template/delete", "cluster:admin/snapshot/delete",
                "cluster:admin/opendistro/ism/policy/delete",
                "cluster:admin/opensearch/snapshot_management/policy/delete"]
AUDIT_IDX = "siem-audit-security-*,siem-audit-20*"
_st: dict[str, Any] = {"since": {}, "fired": {}, "audit_from": None, "login_from": None,
                       "hourly_at": 0.0, "certs": [], "snap": {}, "last": {}}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sustained(key: str, cond: bool, minutes: int) -> bool:
    now = time.time()
    if not cond:
        _st["since"].pop(key, None)
        return False
    first = _st["since"].setdefault(key, now)
    return now - first >= minutes * 60


def _fire(code: str, key: str, message: str, fields: dict[str, Any], severity: str | None = None,
          host: str | None = None) -> dict | None:
    k = f"{code}|{key}"
    now = time.time()
    if now - _st["fired"].get(k, 0) < COOLDOWN_S:
        return None
    _st["fired"][k] = now
    title, sev = RULES[code]
    sev = severity or sev
    s = get_settings()
    dt = datetime.now(timezone.utc)
    index, uid = f"{s.alerts_prefix}-{dt:%Y.%m}", uuid.uuid4().hex
    src = {"@timestamp": _iso(dt), "message": message, "status": "open",
           "rule": {"id": code, "code": code, "name": title, "type": "ops", "severity": sev,
                    "tags": ["platform", "ops"]},
           "group": {"key": k, "fields": fields},
           "host": {"name": host or s.ops_host_name},
           "siem": {"alert": {"code": code, "engine": "ops-monitor"}},
           "match": {"first_seen": _iso(dt), "last_seen": _iso(dt)}}
    try:
        r = soc.process(uid, index, src, code, code, title, sev, rule_index="platform", source="ops")
    except Exception as e:
        log.exception("ops alert soc pipeline failed %s", k)
        r = {"error": str(e)[:300]}
    if r.get("suppressed"):
        return {"code": code, "key": key, "suppressed": True}
    sa = src["siem"]["alert"]
    for f in ("priority", "priority_score", "incident_no", "dedup_of"):
        if r.get(f) is not None:
            sa[f] = r[f]
    try:
        get_client().index(index=index, id=uid, body=src)
    except Exception as e:                      # OpenSearch 장애(DET-OPS-02/06) 중에도 PG 사고·Slack 알림은 진행
        log.warning("ops alert index write failed: %s", e)
    log.warning("ops alert %s %s → %s", code, key, r.get("incident_no") or r.get("dedup_of") or r)
    _st["last"][k] = {"at": _iso(dt), "message": message, "incident_no": r.get("incident_no")}
    return {"code": code, "key": key, "incident_no": r.get("incident_no"), "dedup_of": r.get("dedup_of")}


# ───────────────────────── 헬스 문서 평가 (DET-OPS-02~06, 09) ─────────────────────────
def _eval_health(docs: list[dict]) -> list[dict]:
    out = []
    for d in docs:
        h = d["health"]
        t = h["type"]
        if t == "cluster":
            st = h["cluster"]["status"]
            if _sustained("cluster", st != "green", SUSTAIN["DET-OPS-02"]):
                out.append(_fire("DET-OPS-02", f"cluster:{st}",
                                 f"OpenSearch 클러스터 {st} 상태 {SUSTAIN['DET-OPS-02']}분 이상 지속 "
                                 f"(미할당 샤드 {h['cluster']['unassigned_shards']})",
                                 {"cluster.status": st, "cluster.unassigned_shards": h["cluster"]["unassigned_shards"]},
                                 severity="critical" if st == "red" else "medium"))
        elif t == "node":
            n, srv = h["node"], h.get("server")
            if n["disk_used_pct"] >= DISK_PCT:
                out.append(_fire("DET-OPS-03", f"disk:{srv}", f"{srv} 디스크 사용률 {n['disk_used_pct']}% "
                                 f"(여유 {n['disk_free_gb']} GB) — high watermark 근접",
                                 {"node.name": srv, "node.disk_used_pct": n["disk_used_pct"]}))
            if _sustained(f"heap:{srv}", n["heap_pct"] >= HEAP_PCT, SUSTAIN["DET-OPS-04"]):
                out.append(_fire("DET-OPS-04", f"heap:{srv}", f"{srv} JVM Heap {n['heap_pct']}% "
                                 f"{SUSTAIN['DET-OPS-04']}분 이상 지속", {"node.name": srv, "node.heap_pct": n["heap_pct"]}))
            if (n.get("write_rejected_delta") or 0) > 0:
                out.append(_fire("DET-OPS-05", f"reject:{srv}", f"{srv} write 스레드풀 rejected "
                                 f"+{n['write_rejected_delta']} (누적 {n['write_rejected']})",
                                 {"node.name": srv, "thread_pool.write.rejected_delta": n["write_rejected_delta"]}))
        elif t in ("service", "pipeline"):
            c = h["component"]
            if _sustained(f"svc:{c}", h["service"]["active"] == 0, SUSTAIN["DET-OPS-06"]):
                out.append(_fire("DET-OPS-06", f"svc:{c}", f"{c} 비활성 {SUSTAIN['DET-OPS-06']}분 이상 지속 "
                                 f"({'Vector API /health 실패' if t == 'pipeline' else 'systemctl is-active ≠ active'})",
                                 {"service.name": c}))
        elif t == "device":
            dv = h["device"]
            if dv.get("count_1h", 0) >= PARSE_MIN_EVENTS and (dv.get("parse_fail_pct_1h") or 0) >= PARSE_PCT:
                out.append(_fire("DET-OPS-09", f"parse:{dv['name']}", f"{dv['name']} 파싱 실패율 "
                                 f"{dv['parse_fail_pct_1h']}% (최근 1시간 {dv['count_1h']}건 중 {dv.get('parse_fail_1h')}건)",
                                 {"observer.name": dv["name"], "observer.ip": dv.get("ip"),
                                  "siem.parse_fail_pct_1h": dv["parse_fail_pct_1h"]}))
    return [o for o in out if o]


# ───────────────────────── 감사 (DET-OPS-01, 10) ─────────────────────────
def _breakglass() -> list[str]:
    return [u.strip() for u in get_settings().breakglass_users.split(",") if u.strip()]


def _eval_audit() -> list[dict]:
    es, out = get_client(), []
    now = datetime.now(timezone.utc)
    frm = _st["audit_from"] or _iso(now - timedelta(minutes=2))
    bg = _breakglass()
    q = {"size": 100, "sort": [{"@timestamp": "asc"}],
         "query": {"bool": {"filter": [{"range": {"@timestamp": {"gt": frm}}}],
                            "should": [{"term": {"audit_category.keyword": "COMPLIANCE_INTERNAL_CONFIG_WRITE"}},
                                       {"bool": {"filter": [{"term": {"audit_category.keyword": "INDEX_EVENT"}},
                                                            {"terms": {"audit_request_privilege.keyword": DANGER_PRIVS}}]}},
                                       {"terms": {"audit_request_effective_user.keyword": bg or ["-"]}}],
                            "minimum_should_match": 1,
                            "must_not": [{"term": {"audit_request_effective_user.keyword": "plugin"}}]}}}
    r = es.search(index=AUDIT_IDX, body=q, ignore_unavailable=True, request_timeout=20)
    for h in r["hits"]["hits"]:
        a = h["_source"]
        frm = max(frm, a["@timestamp"])
        user = a.get("audit_request_effective_user") or "-"
        cat = a.get("audit_category")
        what = a.get("audit_trace_doc_id") or ",".join(a.get("audit_trace_indices") or []) or "-"
        ip = a.get("audit_request_remote_address")
        if user in bg:
            out.append(_fire("DET-OPS-01", f"os:{user}", f"break-glass 계정 {user} 사용 — {cat} {what} (출발지 {ip or '-'})",
                             {"user.name": user, "source.ip": ip, "event.action": cat}))
        if cat == "COMPLIANCE_INTERNAL_CONFIG_WRITE" or a.get("audit_request_privilege") in DANGER_PRIVS:
            act = a.get("audit_request_privilege") or a.get("audit_compliance_operation") or cat
            out.append(_fire("DET-OPS-10", f"{act}:{what}:{user}", f"{user} — {act} 대상 {what} "
                             f"(감사 {cat}, 변경 승인 기록과 대조 필요)",
                             {"user.name": user, "event.action": act, "siem.audit.target": what, "source.ip": ip}))
    _st["audit_from"] = frm
    # SOC 포털 break-glass 로그인 (login_history)
    if bg:
        lf = _st["login_from"] or (now - timedelta(minutes=2))
        with soc._connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT at, username, host(ip) ip FROM login_history WHERE result = 'success'
                           AND username = ANY(%s) AND at > %s ORDER BY at""", (bg, lf))
            for row in cur.fetchall():
                lf = max(lf, row["at"])
                out.append(_fire("DET-OPS-01", f"portal:{row['username']}",
                                 f"break-glass 계정 {row['username']} SOC 포털 로그인 (출발지 {row['ip'] or '-'})",
                                 {"user.name": row["username"], "source.ip": row["ip"]}))
        _st["login_from"] = lf
    return [o for o in out if o]


# ───────────────────────── 시간 단위 (DET-OPS-07, 08) ─────────────────────────
def cert_status() -> list[dict]:
    s = get_settings()
    now = datetime.now(timezone.utc)
    res = []
    targets: list[tuple[str, str]] = []
    for ep in [e.strip() for e in s.ops_cert_endpoints.split(",") if e.strip()]:
        host, port = ep.rsplit(":", 1)
        try:
            targets.append((f"tls://{ep}", ssl.get_server_certificate((host, int(port)), timeout=5)))
        except Exception as e:
            res.append({"name": f"tls://{ep}", "error": f"{type(e).__name__}: {e}"[:150]})
    for path in [p.strip() for p in s.ops_cert_files.split(",") if p.strip()]:
        try:
            targets.append((path, open(path).read()))
        except Exception as e:
            res.append({"name": path, "error": f"{type(e).__name__}"})
    for name, pem in targets:
        c = x509.load_pem_x509_certificate(pem.encode())
        exp = c.not_valid_after_utc
        res.append({"name": name, "subject": c.subject.rfc4514_string()[:120], "not_after": _iso(exp),
                    "days_left": (exp - now).days})
    return res


def snapshot_status() -> list[dict]:
    es = get_client()
    out = []
    pols = es.transport.perform_request("GET", "/_plugins/_sm/policies").get("policies", [])
    for p in pols:
        name = p["sm_policy"]["name"]
        ex = es.transport.perform_request("GET", f"/_plugins/_sm/policies/{name}/_explain")["policies"][0]
        le = (ex.get("creation") or {}).get("latest_execution") or {}
        out.append({"policy": name, "enabled": ex.get("enabled"), "status": le.get("status"),
                    "start": _iso(datetime.fromtimestamp(le["start_time"] / 1000, timezone.utc)) if le.get("start_time") else None,
                    "end": _iso(datetime.fromtimestamp(le["end_time"] / 1000, timezone.utc)) if le.get("end_time") else None,
                    "message": ((le.get("info") or {}).get("message") or "")[:200],
                    "start_ms": le.get("start_time")})
    return out


def _eval_hourly(force: bool = False) -> list[dict]:
    if not force and time.time() - _st["hourly_at"] < 3600:
        return []
    _st["hourly_at"] = time.time()
    out = []
    try:
        _st["certs"] = cert_status()
        for c in _st["certs"]:
            if c.get("days_left") is not None and c["days_left"] <= CERT_DAYS:
                out.append(_fire("DET-OPS-08", f"cert:{c['name']}", f"인증서 만료 {c['days_left']}일 전 — {c['name']} "
                                 f"({c['subject']}, 만료 {c['not_after']})",
                                 {"tls.server.x509.subject.distinguished_name": c["subject"],
                                  "tls.server.x509.not_after": c["not_after"], "file.path": c["name"]}))
    except Exception as e:
        log.warning("cert check failed: %s", e)
    try:
        snaps = snapshot_status()
        _st["snap"] = {"at": _iso(datetime.now(timezone.utc)), "items": snaps}
        now_ms = time.time() * 1000
        for sp in snaps:
            if sp["status"] in ("FAILED", "TIME_LIMIT_EXCEEDED"):
                out.append(_fire("DET-OPS-07", f"snap:{sp['policy']}:{sp['start_ms']}",
                                 f"스냅샷 정책 {sp['policy']} 실행 {sp['status']} — {sp['message']}",
                                 {"snapshot.policy": sp["policy"], "snapshot.status": sp["status"]}))
            elif sp["enabled"] and sp["start_ms"] and now_ms - sp["start_ms"] > SNAPSHOT_MAX_AGE_H * 3600 * 1000:
                out.append(_fire("DET-OPS-07", f"snap-age:{sp['policy']}",
                                 f"스냅샷 정책 {sp['policy']} 최근 실행이 {SNAPSHOT_MAX_AGE_H}시간 이상 경과 ({sp['start']})",
                                 {"snapshot.policy": sp["policy"], "snapshot.status": "STALE"}))
    except Exception as e:
        log.warning("snapshot check failed: %s", e)
        _st["snap"] = {"error": f"{type(e).__name__}: {e}"[:200]}
    try:
        out += _eval_integrity()
    except Exception as e:
        log.warning("integrity check failed: %s", e)
    return [o for o in out if o]


def integrity_last() -> dict:
    r = get_client().search(index="siem-integrity", ignore_unavailable=True, body={
        "size": 1, "sort": [{"@timestamp": "desc"}], "query": {"term": {"integrity.type": "verify"}}})
    h = r["hits"]["hits"]
    return {"id": h[0]["_id"], **h[0]["_source"]["integrity"], "at": h[0]["_source"]["@timestamp"]} if h else {}


def _eval_integrity() -> list[dict]:
    v = integrity_last()
    _st["integrity"] = v
    if v.get("status") == "fail":
        return [_fire("DET-OPS-11", f"verify:{v['id']}", f"원본 아카이브 무결성 검증 실패 ({v.get('at')}): "
                      + "; ".join(v.get("problems", [])[:5]), {"siem.integrity.problems": len(v.get("problems", []))})]
    return []


def evaluate(docs: list[dict]) -> dict:
    """health.collect() 직후 호출 (60초)."""
    if not get_settings().ops_alerts_enabled:
        return {}
    fired: list[dict] = []
    for name, fn in (("health", lambda: _eval_health(docs)), ("audit", _eval_audit), ("hourly", _eval_hourly)):
        try:
            fired += fn()
        except Exception as e:
            log.warning("ops evaluate %s failed: %s", name, e)
    try:
        daily_check()
    except Exception:
        log.exception("ops daily check failed")
    return {"fired": fired}


def status() -> dict:
    return {"rules": {k: {"name": v[0], "severity": v[1]} for k, v in RULES.items()},
            "thresholds": {"disk_pct": DISK_PCT, "heap_pct": HEAP_PCT, "parse_fail_pct": PARSE_PCT,
                           "parse_min_events_1h": PARSE_MIN_EVENTS, "cert_days": CERT_DAYS, "sustain_min": SUSTAIN,
                           "cooldown_min": COOLDOWN_S // 60, "snapshot_max_age_h": SNAPSHOT_MAX_AGE_H},
            "pending": {k: _iso(datetime.fromtimestamp(v, timezone.utc)) for k, v in _st["since"].items()},
            "recent": _st["last"], "certs": _st["certs"], "snapshot": _st["snap"],
            "audit_checkpoint": _st["audit_from"], "breakglass_users": _breakglass(),
            "integrity": _st.get("integrity")}


# ───────────────────────── 일일 운영 점검 보고 (20.1 일일 09:00) ─────────────────────────
def daily_text() -> str:
    from . import health
    es = get_client()
    tz = soc._tz()
    now = datetime.now(tz)
    items = health.latest().get("items", [])
    by = lambda t: [i for i in items if i["type"] == t]
    L = [f"🛠 일일 운영 점검 — {now:%Y-%m-%d %H:%M} KST"]
    cl = (by("cluster") or [{}])[0].get("cluster", {})
    L.append(f"• 클러스터: {cl.get('status', '?')} · 노드 {cl.get('nodes', '?')} · 미할당 샤드 {cl.get('unassigned_shards', '?')}")
    for n in by("node"):
        nd = n["node"]
        L.append(f"• 노드 {n.get('server')}: 디스크 {nd['disk_used_pct']}% (여유 {nd['disk_free_gb']} GB) · Heap {nd['heap_pct']}% "
                 f"· write rejected 누적 {nd['write_rejected']}")
    down = [i["component"] for i in by("service") + by("pipeline") if i["service"]["active"] == 0]
    L.append(f"• 서비스: {'모두 정상' if not down else '중단 ' + ', '.join(down)}")
    try:
        sn = snapshot_status()
        L += [f"• 스냅샷 {s_['policy']}: {s_['status']} ({s_['start'] or '-'})" for s_ in sn] or ["• 스냅샷: 정책 없음"]
    except Exception as e:
        L.append(f"• 스냅샷: 조회 실패 ({type(e).__name__})")
    try:
        ex = es.transport.perform_request("GET", "/_plugins/_ism/explain/*", params={"show_policy": "false"})
        failed = [k for k, v in ex.items() if isinstance(v, dict) and (v.get("info") or {}).get("cause")]
        L.append(f"• ISM 실패 인덱스: {len(failed)}" + (f" ({', '.join(failed[:5])})" if failed else ""))
    except Exception as e:
        L.append(f"• ISM 실패 인덱스: 조회 실패 ({type(e).__name__})")
    devs = [i["device"] for i in by("device")]
    top = sorted([d for d in devs if d.get("parse_fail_pct")], key=lambda d: -d["parse_fail_pct"])[:5]
    L.append("• 파싱 실패율 TOP5(24h): " + (", ".join(f"{d['name']} {d['parse_fail_pct']}%" for d in top) or "없음"))
    unreg = [d["name"] for d in devs if not d.get("registered")]
    dn = [d["name"] for d in devs if d.get("registered") and d.get("status") == "down"]
    L.append(f"• 미식별 출처: {len(unreg)}" + (f" ({', '.join(unreg[:5])})" if unreg else "")
             + f" · 미수신(60분+) 장비: {len(dn)}" + (f" ({', '.join(dn[:5])})" if dn else ""))
    certs = _st["certs"] or cert_status()
    if certs:
        m = min((c for c in certs if c.get("days_left") is not None), key=lambda c: c["days_left"], default=None)
        if m:
            L.append(f"• 인증서 최단 만료: {m['days_left']}일 ({m['name']})")
    try:
        v = integrity_last()
        L.append(f"• 아카이브 무결성 최근 검증: {v.get('status', '기록 없음')}" + (f" ({v['at']}, {v.get('days')}일치)" if v else ""))
    except Exception as e:
        L.append(f"• 아카이브 무결성: 조회 실패 ({type(e).__name__})")
    with soc._connect() as conn, conn.cursor() as cur:
        cur.execute("""SELECT priority, count(*) n FROM incidents WHERE status = ANY(%s) AND priority IN ('P1','P2')
                       GROUP BY priority""", (list(soc.OPEN_STATES),))
        pp = {r["priority"]: r["n"] for r in cur.fetchall()}
        cur.execute("""SELECT rule_code, count(*) n FROM alerts WHERE source = 'ops' AND created_at > now() - interval '24 hours'
                       GROUP BY rule_code ORDER BY rule_code""")
        ops = [f"{r['rule_code']} {r['n']}" for r in cur.fetchall()]
    L.append(f"• P1/P2 미처리: P1 {pp.get('P1', 0)} · P2 {pp.get('P2', 0)}")
    L.append("• 운영 경보(24h): " + (", ".join(ops) or "없음"))
    return "\n".join(L)


def daily_check(force: bool = False) -> list[dict] | None:
    s = get_settings()
    local = datetime.now(soc._tz())
    if not force:
        if local.strftime("%H:%M") < s.ops_daily_time:
            return None
        with soc._connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT 1 FROM notifications WHERE kind = 'ops_daily'
                           AND (sent_at AT TIME ZONE %s)::date = %s::date LIMIT 1""", (s.soc_timezone, local.date()))
            if cur.fetchone():
                return None
    return soc.send_text_to_channels(daily_text(), "ops_daily")
