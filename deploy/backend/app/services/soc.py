"""경보 처리 · 사고(티켓) 관리 — 설계서 14.1~14.9.

경보 처리 흐름 (process):
  탐지 엔진/Webhook → 억제 규칙(suppressions) → 중복 판정(dedup_key, open 경보) → 우선순위(Priority Score)
  → 상관 그룹핑(동일 엔티티 2h, 열린 사고) → 티켓 생성/연결 → 자동 할당 → 알림(우선순위별 채널) → siem-incidents 미러

저장소: PostgreSQL(alerts, incidents, incident_alerts, incident_history, analysts, shifts, notification_*, suppressions)
"""
import fnmatch
import hashlib
import html
import ipaddress
import json
import logging
import smtplib
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any
from zoneinfo import ZoneInfo

import requests

from ..config import get_settings
from ..os_client import get_client

log = logging.getLogger(__name__)

SEV_SCORE = {"critical": 40, "high": 30, "medium": 20, "low": 10}
# 자산 중요도 가중치: 설계서 상/중/하 → critical / high / medium·low, 미등록 1.2
CRIT_W = {"critical": 2.0, "high": 1.5, "medium": 1.0, "low": 1.0}
UNREGISTERED_W = 1.2
PRIO = ["P1", "P2", "P3", "P4"]
RANK = {p: i for i, p in enumerate(PRIO)}
SLA_MIN = {"P1": (15, 60), "P2": (30, 240), "P3": (240, 1440), "P4": (10080, 20160)}   # (확인, 조치) [가정]
OPEN_STATES = ("NEW", "ASSIGNED", "INVESTIGATING", "CONTAINMENT", "ERADICATION", "RECOVERY")
TRANSITIONS = {
    "NEW": {"ASSIGNED"},
    "ASSIGNED": {"ASSIGNED", "INVESTIGATING"},
    "INVESTIGATING": {"FALSE_POSITIVE", "CONTAINMENT", "RESOLVED"},
    "CONTAINMENT": {"ERADICATION"},
    "ERADICATION": {"RECOVERY"},
    "RECOVERY": {"RESOLVED"},
    "FALSE_POSITIVE": {"CLOSED"},
    "RESOLVED": {"CLOSED"},
    "CLOSED": {"INVESTIGATING"},
}
REQUIRED = {  # 14.6 상태별 필수 입력
    "ASSIGNED": ["assignee_id"], "INVESTIGATING": ["note"], "FALSE_POSITIVE": ["note"],
    "CONTAINMENT": ["note"], "ERADICATION": ["note"], "RECOVERY": ["note"],
    "RESOLVED": ["resolution", "root_cause"], "CLOSED": ["approver"],
}
STATUS_KO = {"NEW": "신규", "ASSIGNED": "할당", "INVESTIGATING": "분석 중", "FALSE_POSITIVE": "오탐",
             "CONTAINMENT": "격리", "ERADICATION": "제거", "RECOVERY": "복구", "RESOLVED": "조치 완료", "CLOSED": "종결"}
ENTITY_FIELDS = {"source.ip": "ip", "destination.ip": "ip", "host.name": "host", "user.name": "user",
                 "device.name": "device"}

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="soc-notify")
_lock = threading.Lock()


class SocError(ValueError):
    pass


# ───────────────────────── 공통 ─────────────────────────
def _connect():
    import psycopg
    from psycopg.rows import dict_row
    return psycopg.connect(get_settings().pg_dsn, connect_timeout=5, autocommit=False, row_factory=dict_row)


def _tz() -> ZoneInfo:
    return ZoneInfo(get_settings().soc_timezone)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _flatten(d: dict, p: str = "") -> dict[str, Any]:
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, dict):
            out |= _flatten(v, p + k + ".")
        else:
            out[p + k] = v
    return out


def entities_of(fields: dict[str, Any]) -> list[str]:
    ents = []
    for f, kind in ENTITY_FIELDS.items():
        v = fields.get(f)
        if v in (None, "", "-"):
            continue
        for x in (v if isinstance(v, list) else [v]):
            s = str(x).strip()
            if kind in ("host", "user", "device"):
                s = s.lower()
            e = f"{kind}:{s}"
            if e not in ents:
                ents.append(e)
    return ents


def _off_hours(ts: datetime) -> bool:
    t = ts.astimezone(_tz())
    start, end = get_settings().business_hours.split("-")
    hm = t.strftime("%H:%M")
    return t.isoweekday() >= 6 or not (start <= hm < end)


def _uplevel(p: str) -> str:
    return PRIO[max(0, RANK[p] - 1)]


def priority_of(score: float) -> str:
    return "P1" if score >= 70 else "P2" if score >= 45 else "P3" if score >= 25 else "P4"


def _evidence_context(evidence: list[dict]) -> dict:
    """첫 근거 문서에서 자산 중요도·결과(성공/허용) 조회."""
    for ev in (evidence or [])[:1]:
        try:
            d = get_client().get(index=ev["index"], id=ev["id"], _source_includes=[
                "siem.asset.criticality", "event.outcome", "siem.action", "log.source.ip", "device.name",
                "threat.indicator.matched"])["_source"]
            f = _flatten(d)
            return {"criticality": f.get("siem.asset.criticality"), "outcome": f.get("event.outcome"),
                    "action": f.get("siem.action"), "device": f.get("device.name"),
                    "ti": f.get("threat.indicator.matched") is not None}
        except Exception as e:  # 근거 문서 조회 실패는 우선순위 계산만 보수적으로
            log.debug("evidence lookup failed: %s", e)
    return {}


def _match_suppression(sup: dict, fields: dict[str, Any]) -> bool:
    v = fields.get(sup["field"])
    if v is None:
        return False
    want = str(sup["value"])
    for x in (v if isinstance(v, list) else [v]):
        sx = str(x)
        if "/" in want:
            try:
                if ipaddress.ip_address(sx) in ipaddress.ip_network(want, strict=False):
                    return True
            except ValueError:
                pass
        if any(c in want for c in "*?"):
            if fnmatch.fnmatchcase(sx.lower(), want.lower()):
                return True
        elif sx.lower() == want.lower():
            return True
    return False


# ───────────────────────── 경보 처리 ─────────────────────────
def process(alert_uid: str, alert_index: str, src: dict, rule_id: str, rule_code: str | None, rule_name: str,
            severity: str, rule_index: str = "", source: str = "engine") -> dict:
    """한 건의 경보를 처리하고 경보 문서에 덧붙일 siem.alert.* 값을 돌려준다.

    반환: {"suppressed": bool, "dedup_of": uid|None, "priority", "priority_score", "incident_no", ...}
    """
    s = get_settings()
    if not s.soc_enabled:
        return {}
    fields = _flatten(src.get("group", {}).get("fields", {})) | {
        k: v for k, v in _flatten({x: src.get(x) for x in ("source", "destination", "host", "user")}).items()
        if v is not None}
    fields = {k[len("group.fields."):] if k.startswith("group.fields.") else k: v for k, v in fields.items()}
    group_key = src.get("group", {}).get("key", "")
    ents = entities_of(fields)
    th = src.get("threat") or {}
    tactics = list((th.get("tactic") or {}).get("id") or [])
    techniques = list((th.get("technique") or {}).get("id") or []) + \
        list(((th.get("technique") or {}).get("subtechnique") or {}).get("id") or [])
    now = _now()
    notify_jobs: list[tuple[int, str]] = []
    with _connect() as conn, conn.cursor() as cur:
        # 1) 억제 규칙
        cur.execute("""SELECT id, field, value FROM suppressions WHERE enabled
                       AND (expires_at IS NULL OR expires_at > now()) AND (rule_id IS NULL OR rule_id = %s)""",
                    (rule_id,))
        for sup in cur.fetchall():
            if _match_suppression(sup, fields):
                cur.execute("UPDATE suppressions SET hit_count = hit_count + 1, last_hit = now() WHERE id = %s",
                            (sup["id"],))
                conn.commit()
                return {"suppressed": True, "suppression_id": sup["id"]}

        # 2) 중복 판정: 같은 룰 + 같은 엔티티 키의 open 경보가 있으면 카운트만 증가
        dedup_key = hashlib.sha256(f"{rule_id}|{group_key}".encode()).hexdigest()
        cur.execute("""SELECT a.id, a.alert_uid, a.priority, a.priority_score, i.incident_no
                       FROM alerts a LEFT JOIN incidents i ON i.id = a.incident_id
                       WHERE a.dedup_key = %s AND a.status = 'open' FOR UPDATE OF a""", (dedup_key,))
        dup = cur.fetchone()
        if dup:
            cur.execute("""UPDATE alerts SET occurrence_count = occurrence_count + 1, last_seen = now() WHERE id = %s""",
                        (dup["id"],))
            cur.execute("""UPDATE incidents SET last_seen = now(), updated_at = now()
                           WHERE id = (SELECT incident_id FROM alerts WHERE id = %s)""", (dup["id"],))
            conn.commit()
            return {"suppressed": False, "dedup_of": dup["alert_uid"], "priority": dup["priority"],
                    "priority_score": float(dup["priority_score"] or 0), "incident_no": dup["incident_no"]}

        # 3) 우선순위 점수 (14.3)
        ev = _evidence_context(src.get("evidence") or [])
        ips = [e[3:] for e in ents if e.startswith("ip:")]
        hosts = [e[5:] for e in ents if e.startswith("host:")]
        cur.execute("""SELECT name, criticality FROM assets
                       WHERE ip = ANY(%s::inet[]) OR lower(coalesce(hostname,'')) = ANY(%s) OR lower(name) = ANY(%s)""",
                    (ips or ["0.0.0.0"], hosts or [""], hosts or [""]))
        crits = [r["criticality"] for r in cur.fetchall()]
        if ev.get("criticality"):
            crits.append(ev["criticality"])
        if fields.get("siem.asset.criticality"):
            crits.append(fields["siem.asset.criticality"])
        asset_w = max([CRIT_W.get(c, 1.0) for c in crits], default=UNREGISTERED_W)
        ctx, why = 1.0, []
        if ev.get("ti"):
            ctx *= 1.25; why.append("TI 매칭 ×1.25")
        if ev.get("outcome") == "success" or ev.get("action") == "allow":
            ctx *= 1.2; why.append("성공/허용 ×1.2")
        if ents and tactics:
            cur.execute("""SELECT 1 FROM alerts WHERE entities && %s AND last_seen > now() - interval '2 hours'
                           AND NOT (tactics <@ %s) LIMIT 1""", (ents, tactics))
            if cur.fetchone():
                ctx *= 1.2; why.append("동일 엔티티 다른 Tactic ×1.2")
        if _off_hours(now):
            ctx *= 1.1; why.append("비업무시간 ×1.1")
        ctx = min(ctx, 1.25)
        score = round(min(100.0, SEV_SCORE.get(severity, 20) * asset_w * ctx), 1)
        prio = priority_of(score)
        factors = {"severity": severity, "severity_score": SEV_SCORE.get(severity, 20), "asset_weight": asset_w,
                   "asset_criticality": crits, "context_weight": round(ctx, 3), "context": why}

        cur.execute("""INSERT INTO alerts (alert_uid, alert_index, dedup_key, source, rule_id, rule_code, rule_name,
                         severity, priority, priority_score, score_factors, entities, group_fields, tactics, techniques,
                         message, first_seen, last_seen)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
                               coalesce(%s::timestamptz, now()), coalesce(%s::timestamptz, now())) RETURNING id""",
                    (alert_uid, alert_index, dedup_key, source, rule_id, rule_code, rule_name, severity, prio, score,
                     json.dumps(factors, ensure_ascii=False), ents, json.dumps(fields, ensure_ascii=False, default=str),
                     tactics, techniques, src.get("message"), (src.get("match") or {}).get("first_seen"),
                     (src.get("match") or {}).get("last_seen")))
        aid = cur.fetchone()["id"]

        # 4) 상관 그룹핑: 열린 사고 중 동일 엔티티 + 2시간 이내
        inc = None
        if ents:
            cur.execute(f"""SELECT * FROM incidents WHERE status IN {OPEN_STATES} AND entities && %s
                            AND last_seen > now() - interval '2 hours' ORDER BY last_seen DESC LIMIT 1 FOR UPDATE""",
                        (ents,))
            inc = cur.fetchone()
        if inc:
            new_tac = sorted(set(inc["tactics"]) | set(tactics))
            base = min([prio] + [r["priority"] for r in _alert_prios(cur, inc["id"])], key=lambda p: RANK[p])
            new_prio = _uplevel(base) if len(new_tac) >= 2 else base
            if RANK[new_prio] > RANK[inc["priority"]]:
                new_prio = inc["priority"]                  # 자동으로 낮추지는 않음
            # array_agg 는 빈 집합에서 NULL → NOT NULL 컬럼 위반 (MITRE 없는 경보·운영 경보 병합 시). coalesce 로 '{}' 유지
            cur.execute("""UPDATE incidents SET entities = coalesce((SELECT array_agg(DISTINCT e) FROM unnest(entities || %s::text[]) e), '{}'),
                             tactics = %s, techniques = coalesce((SELECT array_agg(DISTINCT t) FROM unnest(techniques || %s::text[]) t), '{}'),
                             rule_codes = coalesce((SELECT array_agg(DISTINCT r) FROM unnest(rule_codes || %s::text[]) r), '{}'),
                             alert_count = alert_count + 1, last_seen = now(), updated_at = now(),
                             priority = %s, priority_score = greatest(priority_score, %s)
                           WHERE id = %s""",
                        (ents, new_tac, techniques, [rule_code or rule_id], new_prio, score, inc["id"]))
            _history(cur, inc["id"], "system", "alert_linked",
                     note=f"{rule_code or ''} {rule_name} 경보 연결 ({prio}, {score}점)",
                     data={"alert_id": aid, "alert_uid": alert_uid})
            if new_prio != inc["priority"]:
                _history(cur, inc["id"], "system", "priority", note=f"{inc['priority']} → {new_prio} "
                         f"(서로 다른 Tactic {len(new_tac)}개 / 경보 우선순위 반영)")
                notify_jobs.append((inc["id"], "priority_up"))
                if RANK[new_prio] < RANK[inc["priority"]]:
                    a_due, r_due = SLA_MIN[new_prio]
                    cur.execute("""UPDATE incidents SET ack_due = least(ack_due, created_at + %s), resolve_due =
                                   least(resolve_due, created_at + %s) WHERE id = %s""",
                                (timedelta(minutes=a_due), timedelta(minutes=r_due), inc["id"]))
            inc_id, inc_no = inc["id"], inc["incident_no"]
        else:
            cur.execute("SELECT nextval('incident_seq') AS n")
            n = cur.fetchone()["n"]
            inc_no = f"INC-{now.astimezone(_tz()):%Y%m%d}-{n:04d}"
            prim = next((e.split(":", 1)[1] for e in ents if e.startswith(("host:", "user:", "ip:", "device:"))), "")
            title = f"{rule_code + ' ' if rule_code else ''}{rule_name}" + (f" — {prim}" if prim else "")
            a_due, r_due = SLA_MIN[prio]
            cur.execute("""INSERT INTO incidents (incident_no, title, priority, priority_score, severity, entities, tactics,
                             techniques, rule_codes, alert_count, summary, ack_due, resolve_due, first_seen, last_seen)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,1,%s, now() + %s, now() + %s, now(), now()) RETURNING id""",
                        (inc_no, title[:300], prio, score, severity, ents, tactics, techniques, [rule_code or rule_id],
                         src.get("message"), timedelta(minutes=a_due), timedelta(minutes=r_due)))
            inc_id = cur.fetchone()["id"]
            _history(cur, inc_id, "system", "created", to_status="NEW",
                     note=f"{rule_code or ''} {rule_name} 경보로 사고 생성 ({prio}, {score}점)",
                     data={"alert_uid": alert_uid, "factors": factors})
            _auto_assign(cur, inc_id, rule_index or src.get("_rule_index", ""))
            notify_jobs.append((inc_id, "new_incident"))
        cur.execute("UPDATE alerts SET incident_id = %s WHERE id = %s", (inc_id, aid))
        cur.execute("INSERT INTO incident_alerts (incident_id, alert_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (inc_id, aid))
        conn.commit()
    for iid, kind in notify_jobs:
        _pool.submit(_notify_safe, iid, kind)
    _pool.submit(mirror_safe, inc_id)
    return {"suppressed": False, "priority": prio, "priority_score": score, "incident_no": inc_no,
            "score_factors": factors}


def _alert_prios(cur, inc_id: int) -> list[dict]:
    cur.execute("SELECT priority FROM alerts WHERE incident_id = %s AND priority IS NOT NULL", (inc_id,))
    return cur.fetchall()


def _history(cur, inc_id: int, actor: str, action: str, from_status: str | None = None, to_status: str | None = None,
             note: str | None = None, data: dict | None = None) -> None:
    cur.execute("""INSERT INTO incident_history (incident_id, actor, action, from_status, to_status, note, data)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (inc_id, actor, action, from_status, to_status, note,
                 json.dumps(data, ensure_ascii=False, default=str) if data else None))


# ───────────────────────── 담당자 할당 (14.7) ─────────────────────────
def _skill_of(rule_index: str) -> str | None:
    ri = rule_index or ""
    if "waf" in ri or "app-" in ri:
        return "web"
    if ri.startswith("fw-") or "fw-" in ri or "network" in ri:
        return "network"
    if "system-" in ri:
        return "server"
    return None


def _on_duty(cur, role: str | None = None) -> list[dict]:
    t = _now().astimezone(_tz())
    cur.execute("""SELECT a.*, (SELECT count(*) FROM incidents i WHERE i.assignee_id = a.id AND i.status = ANY(%s)) AS load,
                          (SELECT count(*) FROM shifts s WHERE s.analyst_id = a.id) AS shift_rows,
                          (SELECT count(*) FROM shifts s WHERE s.analyst_id = a.id AND %s = ANY(s.weekday) AND
                             CASE WHEN s.start_time <= s.end_time THEN %s::time >= s.start_time AND %s::time < s.end_time
                                  ELSE %s::time >= s.start_time OR %s::time < s.end_time END) AS in_shift
                   FROM analysts a WHERE a.active AND (%s::text IS NULL OR a.role = %s)""",
                (list(OPEN_STATES), t.isoweekday(), t.time(), t.time(), t.time(), t.time(), role, role))
    rows = cur.fetchall()
    return [r for r in rows if (r["in_shift"] > 0 if r["shift_rows"] else r["on_duty"])]


def _auto_assign(cur, inc_id: int, rule_index: str) -> dict | None:
    cands = [r for r in _on_duty(cur) if r["role"] == "analyst"] or _on_duty(cur)
    if not cands:
        return None
    skill = _skill_of(rule_index)
    cands.sort(key=lambda r: (0 if skill and skill in r["skills"] else 1, r["load"], r["id"]))
    a = cands[0]
    cur.execute("UPDATE incidents SET assignee_id = %s, status = 'ASSIGNED', updated_at = now() WHERE id = %s",
                (a["id"], inc_id))
    _history(cur, inc_id, "system", "assign", from_status="NEW", to_status="ASSIGNED",
             note=f"자동 할당: {a['display']} (근무 중, 진행 티켓 {a['load']}건{', 전문분야 ' + skill if skill and skill in a['skills'] else ''})",
             data={"assignee_id": a["id"]})
    return a


# ───────────────────────── 알림 (14.2) ─────────────────────────
def _incident_row(cur, inc_id: int) -> dict | None:
    cur.execute("""SELECT i.*, a.display AS assignee, a.email AS assignee_email FROM incidents i
                   LEFT JOIN analysts a ON a.id = i.assignee_id WHERE i.id = %s""", (inc_id,))
    return cur.fetchone()


def message_text(inc: dict, kind: str) -> str:
    tz = _tz()
    head = {"new_incident": "", "priority_up": "[우선순위 상향] ", "escalation": "[에스컬레이션] "}.get(kind, "")
    ents = ", ".join(inc["entities"][:6])
    url = get_settings().ui_base_url + f"#tab=inc&inc={inc['incident_no']}"
    return "\n".join([
        f"{head}[{inc['priority']}][{(inc.get('severity') or '').capitalize()}] {inc['title']}",
        f"- 시각: {inc['last_seen'].astimezone(tz):%Y-%m-%d %H:%M:%S} KST (최초 {inc['first_seen'].astimezone(tz):%H:%M:%S})",
        f"- 엔티티: {ents or '-'}",
        f"- 근거: 경보 {inc['alert_count']}건 · 룰 {', '.join(inc['rule_codes'])} · 점수 {inc['priority_score']}",
        f"- MITRE: {', '.join(inc['techniques']) or '-'} ({', '.join(inc['tactics']) or '-'})",
        f"- 티켓: {inc['incident_no']} (담당: {inc.get('assignee') or '미할당'}, 상태: {STATUS_KO.get(inc['status'], inc['status'])})",
        f"- 확인 기한: {inc['ack_due'].astimezone(tz):%H:%M} / 조치 기한: {inc['resolve_due'].astimezone(tz):%m-%d %H:%M}"
        if inc.get("ack_due") else "",
        f"▶ {url}"]).strip()


PRIO_EMOJI = {"P1": ":red_circle:", "P2": ":large_orange_circle:", "P3": ":large_yellow_circle:", "P4": ":large_blue_circle:"}
KIND_KO = {"new_incident": "신규 사고", "priority_up": "우선순위 상향", "escalation": "에스컬레이션",
           "daily_report": "일일 관제 보고", "ops_daily": "일일 운영 점검", "test": "시험 발송"}


def _sx(v: Any, n: int = 2000) -> str:
    """Slack mrkdwn 제어문자(&, <, >) 이스케이프 + 길이 제한 (docs.slack.dev/messaging/formatting-message-text)."""
    s = str(v if v is not None else "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return s if len(s) <= n else s[: n - 1] + "…"


def _slack_payload(text: str, inc: dict | None, kind: str) -> dict:
    """Slack Incoming Webhook — Block Kit (header ≤150자, section fields ≤10개·각 ≤2000자, 메시지 ≤50 blocks).
    top-level text 는 모바일/데스크톱 알림 미리보기용 fallback."""
    s = get_settings()
    if not inc:
        lines = text.split("\n")
        return {"text": _sx(lines[0], 3000), "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": lines[0][:150], "emoji": True}},
            {"type": "section", "text": {"type": "mrkdwn", "text": _sx("\n".join(lines[1:]) or lines[0], 3000)}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": f"SIEM SOC · {KIND_KO.get(kind, kind)}"}]}]}
    tz = _tz()
    head = {"priority_up": "[상향] ", "escalation": "[에스컬레이션] "}.get(kind, "")
    title = f"{PRIO_EMOJI.get(inc['priority'], '')} {head}[{inc['priority']}][{(inc.get('severity') or '').capitalize()}] {inc['title']}"
    url = s.ui_base_url + f"#tab=inc&inc={inc['incident_no']}"
    due = (f"{inc['ack_due'].astimezone(tz):%H:%M} / {inc['resolve_due'].astimezone(tz):%m-%d %H:%M}"
           if inc.get("ack_due") else "-")
    fields = [
        ("우선순위 · 점수", f"{inc['priority']} · {inc['priority_score']}"),
        ("상태 · 담당", f"{STATUS_KO.get(inc['status'], inc['status'])} · {inc.get('assignee') or '미할당'}"),
        ("최근 탐지", f"{inc['last_seen'].astimezone(tz):%Y-%m-%d %H:%M:%S} KST"),
        ("확인 / 조치 기한", due),
        ("엔티티", ", ".join(inc["entities"][:6]) or "-"),
        ("경보 · 룰", f"{inc['alert_count']}건 · {', '.join(inc['rule_codes'][:6]) or '-'}"),
        ("MITRE 기법", ", ".join(inc["techniques"][:8]) or "-"),
        ("MITRE 전술", ", ".join(inc["tactics"][:8]) or "-"),
    ]
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": title[:150], "emoji": True}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{_sx(v)}"} for k, v in fields]},
    ]
    if inc.get("escalation_level") and kind == "escalation":
        blocks.append({"type": "section", "text": {"type": "mrkdwn",
                       "text": f":warning: 확인 기한 초과 — 에스컬레이션 {inc['escalation_level']}단계"}})
    blocks += [
        {"type": "actions", "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "사고 열기"}, "url": url, "style": "primary"},
            {"type": "button", "text": {"type": "plain_text", "text": "탐지 상세 대시보드"},
             "url": f"{s.osd_public_url}{s.osd_workspace_path}/app/dashboards#/view/siem-d11-detail"}]},
        {"type": "context", "elements": [{"type": "mrkdwn",
         "text": f"{_sx(inc['incident_no'])} · {KIND_KO.get(kind, kind)} · SIEM SOC"}]},
    ]
    return {"text": _sx(f"{head}[{inc['priority']}] {inc['title']} ({inc['incident_no']})", 3000), "blocks": blocks}


def _payload(ch: dict, text: str, inc: dict | None, kind: str) -> dict:
    if ch["type"] == "slack":
        return _slack_payload(text, inc, kind)
    if ch["type"] == "teams":
        # Teams Workflows "When a Teams webhook request is received" — Adaptive Card 첨부 형식 [확인 필요]
        return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                "content": {"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                            "body": [{"type": "TextBlock", "text": line, "wrap": True,
                                      **({"weight": "Bolder", "size": "Medium"} if i == 0 else {})}
                                     for i, line in enumerate(text.split("\n"))]}}]}
    body = {"kind": kind, "text": text}
    if inc:
        body["incident"] = {k: (v.isoformat() if isinstance(v, datetime) else (float(v) if k == "priority_score" else v))
                            for k, v in inc.items() if k not in ("assignee_email",)}
    return body


def _send(ch: dict, text: str, inc: dict | None, kind: str) -> tuple[str, int | None, str | None]:
    try:
        if ch["type"] == "email":
            s = get_settings()
            if not s.smtp_host:
                return "failed", None, "SMTP 미설정 (SMTP_HOST)"
            msg = EmailMessage()
            msg["Subject"] = text.split("\n", 1)[0][:200]
            msg["From"], msg["To"] = s.smtp_from, ch["target"]
            msg.set_content(text)
            with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as sm:
                if s.smtp_starttls:
                    sm.starttls()
                if s.smtp_user:
                    sm.login(s.smtp_user, s.smtp_password)
                sm.send_message(msg)
            return "sent", None, None
        r = requests.post(ch["target"], json=_payload(ch, text, inc, kind), timeout=10,
                          headers={"Content-Type": "application/json", **(ch.get("headers") or {})})
        return ("sent" if r.status_code < 300 else "failed"), r.status_code, (None if r.status_code < 300 else r.text[:300])
    except Exception as e:
        return "failed", None, f"{type(e).__name__}: {e}"[:300]


def notify(inc_id: int, kind: str, force_channel: int | None = None) -> list[dict]:
    with _connect() as conn, conn.cursor() as cur:
        inc = _incident_row(cur, inc_id)
        if not inc:
            return []
        cur.execute("SELECT * FROM notification_channels WHERE enabled" + (" AND id = %s" if force_channel else ""),
                    (force_channel,) if force_channel else ())
        chans = [c for c in cur.fetchall() if force_channel or RANK[inc["priority"]] <= RANK[c["min_priority"]]]
        text = message_text(inc, kind)
        out = []
        for ch in chans:
            st, code, err = _send(ch, text, inc, kind)
            cur.execute("""INSERT INTO notifications (channel_id, incident_id, kind, status, http_status, error)
                           VALUES (%s,%s,%s,%s,%s,%s)""", (ch["id"], inc_id, kind, st, code, err))
            _history(cur, inc_id, "system", "notified", note=f"{ch['name']} ({ch['type']}): {st}"
                     + (f" — {err}" if err else ""), data={"channel_id": ch["id"], "kind": kind})
            out.append({"channel": ch["name"], "status": st, "http_status": code, "error": err})
        conn.commit()
        return out


def _notify_safe(inc_id: int, kind: str) -> None:
    try:
        notify(inc_id, kind)
    except Exception:
        log.exception("notify failed (incident %s)", inc_id)


def send_text_to_channels(text: str, kind: str, payload_extra: dict | None = None) -> list[dict]:
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM notification_channels WHERE enabled")
        out = []
        for ch in cur.fetchall():
            st, code, err = _send(ch, text, None, kind)
            cur.execute("INSERT INTO notifications (channel_id, kind, status, http_status, error) VALUES (%s,%s,%s,%s,%s)",
                        (ch["id"], kind, st, code, err))
            out.append({"channel": ch["name"], "status": st, "http_status": code, "error": err})
        conn.commit()
        return out


# ───────────────────────── 사고 미러 (siem-incidents) ─────────────────────────
def mirror(inc_id: int) -> None:
    with _connect() as conn, conn.cursor() as cur:
        inc = _incident_row(cur, inc_id)
    if not inc:
        return
    doc = {k: (v.isoformat() if isinstance(v, datetime) else (float(v) if k == "priority_score" and v is not None else v))
           for k, v in inc.items() if k not in ("assignee_email",)}
    doc["@timestamp"] = doc.get("created_at")
    # 화면 5: MTTA(생성→확인) / MTTR(생성→조치 완료), 분
    for k, col in (("mtta_min", "acknowledged_at"), ("mttr_min", "resolved_at")):
        if inc.get(col) and inc.get("created_at"):
            doc[k] = round((inc[col] - inc["created_at"]).total_seconds() / 60, 1)
    doc["is_open"] = inc["status"] not in ("RESOLVED", "CLOSED", "FALSE_POSITIVE")
    get_client().index(index=get_settings().idx_incidents, id=inc["incident_no"], body=doc)


def mirror_safe(inc_id: int) -> None:
    try:
        mirror(inc_id)
    except Exception as e:
        log.warning("incident mirror failed (%s): %s", inc_id, e)


# ───────────────────────── 상태 전이 / 할당 / 메모 (14.6~14.8) ─────────────────────────
def _get_inc(cur, inc_no: str, lock: bool = False) -> dict:
    cur.execute("SELECT * FROM incidents WHERE incident_no = %s" + (" FOR UPDATE" if lock else ""), (inc_no,))
    inc = cur.fetchone()
    if not inc:
        raise KeyError(inc_no)
    return inc


def _set_alert_status(cur, inc_id: int, status: str) -> list[tuple[str, str]]:
    cur.execute("UPDATE alerts SET status = %s WHERE incident_id = %s AND status <> %s RETURNING alert_uid, alert_index",
                (status, inc_id, status))
    return [(r["alert_uid"], r["alert_index"]) for r in cur.fetchall()]


def _sync_os_alerts(pairs: list[tuple[str, str]], status: str) -> None:
    c = get_client()
    for uid, idx in pairs:
        if not idx:
            continue
        try:
            c.update(index=idx, id=uid, body={"doc": {"status": status, "updated_at": _now().isoformat()}})
        except Exception as e:
            log.debug("alert status sync failed %s: %s", uid, e)


def transition(inc_no: str, to: str, actor: str, note: str | None = None, assignee_id: int | None = None,
               root_cause: str | None = None, resolution: str | None = None, approver: str | None = None,
               suppress: dict | None = None) -> dict:
    vals = {"note": note, "assignee_id": assignee_id, "root_cause": root_cause, "resolution": resolution,
            "approver": approver}
    with _connect() as conn, conn.cursor() as cur:
        inc = _get_inc(cur, inc_no, lock=True)
        cur_st = inc["status"]
        if to not in TRANSITIONS.get(cur_st, set()):
            raise SocError(f"{cur_st} → {to} 전이는 허용되지 않습니다 (허용: {', '.join(sorted(TRANSITIONS.get(cur_st, [])))})")
        miss = [f for f in REQUIRED.get(to, []) if not vals.get(f)]
        if to == "ASSIGNED" and not assignee_id and inc["assignee_id"]:
            miss = []
        if miss:
            raise SocError(f"{to} 전이에 필수 입력 누락: {', '.join(miss)}")
        sets, args = ["status = %s", "updated_at = now()"], [to]
        if assignee_id:
            sets.append("assignee_id = %s"); args.append(assignee_id)
        if to == "INVESTIGATING" and not inc["acknowledged_at"]:
            sets.append("acknowledged_at = now()")
        if to in ("RESOLVED", "FALSE_POSITIVE"):
            sets.append("resolved_at = now()")
        if to == "CLOSED":
            sets.append("closed_at = now()")
        if cur_st == "CLOSED" and to == "INVESTIGATING":
            sets += ["closed_at = NULL", "resolved_at = NULL"]
        for f in ("root_cause", "resolution", "approver"):
            if vals.get(f):
                sets.append(f"{f} = %s"); args.append(vals[f])
        cur.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id = %s", args + [inc["id"]])
        _history(cur, inc["id"], actor, "status", from_status=cur_st, to_status=to, note=note,
                 data={k: v for k, v in vals.items() if v and k != "note"} or None)
        alert_status = {"INVESTIGATING": "acknowledged", "FALSE_POSITIVE": "false_positive", "CLOSED": None,
                        "RESOLVED": "closed"}.get(to)
        if cur_st == "CLOSED" and to == "INVESTIGATING":
            alert_status = "acknowledged"
        pairs = _set_alert_status(cur, inc["id"], alert_status) if alert_status else []
        created = []
        if to == "FALSE_POSITIVE" and suppress and suppress.get("field") and suppress.get("value"):
            cur.execute("SELECT DISTINCT rule_id FROM alerts WHERE incident_id = %s", (inc["id"],))
            rules = [r["rule_id"] for r in cur.fetchall()] if suppress.get("per_rule", True) else [None]
            days = int(suppress.get("expires_days") or 30)
            for rid in rules:
                cur.execute("SELECT 1 FROM detection_rules WHERE id = %s", (rid,))
                rid_ok = rid if (rid and cur.fetchone()) else None
                pending = bool(suppress.get("pending"))      # ⑤ 관제 담당자 = 승인 대기(비활성), 보안관리자 승인 후 활성
                cur.execute("""INSERT INTO suppressions (rule_id, field, value, reason, created_by, expires_at, enabled,
                                 approved_by, approved_at)
                               VALUES (%s,%s,%s,%s,%s, now() + %s, %s, %s, CASE WHEN %s THEN NULL ELSE now() END)
                               RETURNING id""",
                            (rid_ok, suppress["field"], str(suppress["value"]), f"{inc_no} 오탐: {note}"[:500], actor,
                             timedelta(days=days), not pending, None if pending else actor, pending))
                created.append(cur.fetchone()["id"])
            _history(cur, inc["id"], actor, "suppression", note=f"억제 규칙 {len(created)}건 "
                     + ("승인 요청(대기)" if suppress.get("pending") else "등록")
                     + f": {suppress['field']}={suppress['value']} ({days}일)", data={"ids": created})
        conn.commit()
    _sync_os_alerts(pairs, alert_status or "")
    _pool.submit(mirror_safe, inc["id"])
    return get_incident(inc_no) | {"suppressions_created": created}


def assign(inc_no: str, analyst_id: int, actor: str, note: str | None = None) -> dict:
    with _connect() as conn, conn.cursor() as cur:
        inc = _get_inc(cur, inc_no, lock=True)
        cur.execute("SELECT * FROM analysts WHERE id = %s AND active", (analyst_id,))
        a = cur.fetchone()
        if not a:
            raise SocError("unknown or inactive analyst")
        new_st = "ASSIGNED" if inc["status"] == "NEW" else inc["status"]
        cur.execute("UPDATE incidents SET assignee_id = %s, status = %s, updated_at = now() WHERE id = %s",
                    (analyst_id, new_st, inc["id"]))
        _history(cur, inc["id"], actor, "assign", from_status=inc["status"], to_status=new_st,
                 note=f"담당자: {a['display']}" + (f" — {note}" if note else ""), data={"assignee_id": analyst_id})
        conn.commit()
    _pool.submit(mirror_safe, inc["id"])
    return get_incident(inc_no)


def add_note(inc_no: str, actor: str, note: str, evidence: dict | None = None) -> dict:
    with _connect() as conn, conn.cursor() as cur:
        inc = _get_inc(cur, inc_no)
        _history(cur, inc["id"], actor, "evidence" if evidence else "note", note=note, data=evidence)
        cur.execute("UPDATE incidents SET updated_at = now() WHERE id = %s", (inc["id"],))
        conn.commit()
    return get_incident(inc_no)


def merge(into_no: str, from_no: str, actor: str) -> dict:
    with _connect() as conn, conn.cursor() as cur:
        a, b = _get_inc(cur, into_no, lock=True), _get_inc(cur, from_no, lock=True)
        if a["id"] == b["id"]:
            raise SocError("same incident")
        cur.execute("UPDATE alerts SET incident_id = %s WHERE incident_id = %s", (a["id"], b["id"]))
        cur.execute("""INSERT INTO incident_alerts (incident_id, alert_id, linked_by)
                       SELECT %s, alert_id, %s FROM incident_alerts WHERE incident_id = %s ON CONFLICT DO NOTHING""",
                    (a["id"], actor, b["id"]))
        _recalc(cur, a["id"])
        cur.execute("UPDATE incidents SET status = 'CLOSED', closed_at = now(), approver = %s, resolution = %s, "
                    "alert_count = 0, updated_at = now() WHERE id = %s", (actor, f"{into_no} 로 병합", b["id"]))
        _history(cur, a["id"], actor, "merged", note=f"{from_no} 병합", data={"from": from_no})
        _history(cur, b["id"], actor, "merged", from_status=b["status"], to_status="CLOSED", note=f"{into_no} 로 병합")
        conn.commit()
    for i in (a["id"], b["id"]):
        _pool.submit(mirror_safe, i)
    return get_incident(into_no)


def split(inc_no: str, alert_ids: list[int], actor: str) -> dict:
    with _connect() as conn, conn.cursor() as cur:
        src = _get_inc(cur, inc_no, lock=True)
        cur.execute("SELECT * FROM alerts WHERE incident_id = %s AND id = ANY(%s)", (src["id"], alert_ids))
        rows = cur.fetchall()
        if not rows or len(rows) == src["alert_count"]:
            raise SocError("분리할 경보를 일부만 선택하세요")
        cur.execute("SELECT nextval('incident_seq') AS n")
        new_no = f"INC-{_now().astimezone(_tz()):%Y%m%d}-{cur.fetchone()['n']:04d}"
        top = min(rows, key=lambda r: RANK.get(r["priority"] or "P4", 3))
        a_due, r_due = SLA_MIN[top["priority"] or "P4"]
        cur.execute("""INSERT INTO incidents (incident_no, title, status, priority, priority_score, severity, assignee_id,
                         ack_due, resolve_due, first_seen, last_seen, summary)
                       VALUES (%s,%s,%s,%s,%s,%s,%s, now() + %s, now() + %s, now(), now(), %s) RETURNING id""",
                    (new_no, f"{top['rule_code'] or ''} {top['rule_name']} (분리: {inc_no})".strip(),
                     "ASSIGNED" if src["assignee_id"] else "NEW", top["priority"] or "P4", top["priority_score"] or 0,
                     top["severity"], src["assignee_id"], timedelta(minutes=a_due), timedelta(minutes=r_due),
                     top["message"]))
        nid = cur.fetchone()["id"]
        cur.execute("UPDATE alerts SET incident_id = %s WHERE id = ANY(%s)", (nid, [r["id"] for r in rows]))
        cur.execute("""INSERT INTO incident_alerts (incident_id, alert_id, linked_by) SELECT %s, id, %s FROM alerts
                       WHERE id = ANY(%s) ON CONFLICT DO NOTHING""", (nid, actor, [r["id"] for r in rows]))
        _recalc(cur, nid)
        _recalc(cur, src["id"])
        _history(cur, nid, actor, "split", to_status="ASSIGNED" if src["assignee_id"] else "NEW",
                 note=f"{inc_no} 에서 경보 {len(rows)}건 분리")
        _history(cur, src["id"], actor, "split", note=f"경보 {len(rows)}건을 {new_no} 로 분리")
        conn.commit()
    for i in (src["id"], nid):
        _pool.submit(mirror_safe, i)
    return get_incident(new_no)


def _recalc(cur, inc_id: int) -> None:
    cur.execute("""UPDATE incidents i SET
                     alert_count = s.n, entities = s.ents, tactics = s.tac, techniques = s.tech, rule_codes = s.rules,
                     first_seen = coalesce(s.fs, i.first_seen), last_seen = coalesce(s.ls, i.last_seen), updated_at = now()
                   FROM (SELECT count(*) n,
                           coalesce((SELECT array_agg(DISTINCT e) FROM alerts x, unnest(x.entities) e WHERE x.incident_id = %s), '{}') ents,
                           coalesce((SELECT array_agg(DISTINCT t) FROM alerts x, unnest(x.tactics) t WHERE x.incident_id = %s), '{}') tac,
                           coalesce((SELECT array_agg(DISTINCT t) FROM alerts x, unnest(x.techniques) t WHERE x.incident_id = %s), '{}') tech,
                           coalesce(array_agg(DISTINCT coalesce(rule_code, rule_id)), '{}') rules,
                           min(first_seen) fs, max(last_seen) ls
                         FROM alerts WHERE incident_id = %s) s WHERE i.id = %s""",
                (inc_id, inc_id, inc_id, inc_id, inc_id))


# ───────────────────────── 조회 ─────────────────────────
def _jsonable(r: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else (float(v) if hasattr(v, "as_integer_ratio") and not
                isinstance(v, (int, float, bool)) else v)) for k, v in r.items()}


# ⑤ 07-access-control 15.2: 운영자는 "담당 자산 관련 티켓" — 사고 엔터티(ip:/host:)가 담당 부서 자산과 일치
SCOPE_SQL = """EXISTS (SELECT 1 FROM assets s WHERE s.owner_dept = %s AND (('ip:' || host(s.ip)) = ANY(i.entities)
                 OR ('host:' || s.hostname) = ANY(i.entities)))"""


def incident_in_scope(inc_no: str, dept: str | None) -> bool:
    if dept is None:
        return True
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT 1 FROM incidents i WHERE i.incident_no = %s AND {SCOPE_SQL}", (inc_no, dept))
        return cur.fetchone() is not None


def list_incidents(status: str | None = None, priority: str | None = None, assignee_id: int | None = None,
                   open_only: bool = False, q: str | None = None, limit: int = 200, dept: str | None = None) -> dict:
    where, args = [], []
    if dept is not None:
        where.append(SCOPE_SQL); args.append(dept)
    if status:
        where.append("i.status = %s"); args.append(status)
    if open_only:
        where.append("i.status = ANY(%s)"); args.append(list(OPEN_STATES))
    if priority:
        where.append("i.priority = %s"); args.append(priority)
    if assignee_id:
        where.append("i.assignee_id = %s"); args.append(assignee_id)
    if q:
        where.append("(i.incident_no ILIKE %s OR i.title ILIKE %s OR %s = ANY(i.entities))")
        args += [f"%{q}%", f"%{q}%", q]
    w = ("WHERE " + " AND ".join(where)) if where else ""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(f"""SELECT i.*, a.display AS assignee FROM incidents i LEFT JOIN analysts a ON a.id = i.assignee_id
                        {w} ORDER BY (i.status = ANY(%s)) DESC, i.priority, i.last_seen DESC LIMIT %s""",
                    args + [list(OPEN_STATES), limit])
        rows = [_jsonable(r) for r in cur.fetchall()]
        cur.execute(f"""SELECT status, priority, count(*) n, count(*) FILTER (WHERE status = ANY(%s) AND ack_due < now()
                         AND acknowledged_at IS NULL) ack_over,
                         count(*) FILTER (WHERE status = ANY(%s) AND resolve_due < now()) res_over
                       FROM incidents i {"WHERE " + SCOPE_SQL if dept is not None else ""} GROUP BY status, priority""",
                    (["NEW", "ASSIGNED"], list(OPEN_STATES)) + ((dept,) if dept is not None else ()))
        agg = cur.fetchall()
    summary = {"by_status": {}, "by_priority_open": {}, "ack_overdue": 0, "resolve_overdue": 0}
    for r in agg:
        summary["by_status"][r["status"]] = summary["by_status"].get(r["status"], 0) + r["n"]
        if r["status"] in OPEN_STATES:
            summary["by_priority_open"][r["priority"]] = summary["by_priority_open"].get(r["priority"], 0) + r["n"]
        summary["ack_overdue"] += r["ack_over"]
        summary["resolve_overdue"] += r["res_over"]
    return {"incidents": rows, "summary": summary}


def get_incident(inc_no: str) -> dict:
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("""SELECT i.*, a.display AS assignee FROM incidents i LEFT JOIN analysts a ON a.id = i.assignee_id
                       WHERE i.incident_no = %s""", (inc_no,))
        inc = cur.fetchone()
        if not inc:
            raise KeyError(inc_no)
        cur.execute("""SELECT id, alert_uid, alert_index, source, rule_id, rule_code, rule_name, severity, priority,
                              priority_score, score_factors, status, entities, group_fields, tactics, techniques, message,
                              occurrence_count, first_seen, last_seen FROM alerts WHERE incident_id = %s ORDER BY first_seen""",
                    (inc["id"],))
        alerts = [_jsonable(r) for r in cur.fetchall()]
        cur.execute("SELECT * FROM incident_history WHERE incident_id = %s ORDER BY at, id", (inc["id"],))
        hist = [_jsonable(r) for r in cur.fetchall()]
    timeline = sorted([{"at": a["first_seen"], "type": "alert", "title": f"{a['rule_code'] or ''} {a['rule_name']}",
                        "detail": a["message"], "ref": {"index": a["alert_index"], "id": a["alert_uid"]},
                        "priority": a["priority"]} for a in alerts] +
                      [{"at": h["at"], "type": h["action"], "title": f"{h['actor']}: {h['action']}"
                        + (f" {h['from_status'] or ''}→{h['to_status']}" if h["to_status"] else ""),
                        "detail": h["note"]} for h in hist], key=lambda x: x["at"])
    return _jsonable(inc) | {"alerts": alerts, "history": hist, "timeline": timeline,
                             "transitions": sorted(TRANSITIONS.get(inc["status"], [])),
                             "required": {t: REQUIRED.get(t, []) for t in TRANSITIONS.get(inc["status"], [])}}


# ───────────────────────── SLA 에스컬레이션 · 일일 보고 (주기 실행) ─────────────────────────
_last_maint = {"at": None}


def maintenance() -> dict:
    """엔진 루프에서 호출 (60초 간격). 확인 기한 초과 → 근무조장 → 보안관리자 재할당·알림. 09:00 일일 보고."""
    now = _now()
    if _last_maint["at"] and (now - _last_maint["at"]).total_seconds() < 60:
        return {}
    _last_maint["at"] = now
    res = {"escalated": [], "daily_report": None}
    jobs = []
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("""SELECT * FROM incidents WHERE status IN ('NEW','ASSIGNED') AND acknowledged_at IS NULL
                       AND ack_due < now() AND escalation_level < 2
                       AND (escalation_level = 0 OR ack_due + (ack_due - created_at) * escalation_level * 2 < now())
                       FOR UPDATE SKIP LOCKED""")
        for inc in cur.fetchall():
            level = inc["escalation_level"] + 1
            role = "lead" if level == 1 else "manager"
            cands = _on_duty(cur, role) or _on_duty(cur, "manager" if role == "lead" else "lead")
            tgt = sorted(cands, key=lambda r: (r["load"], r["id"]))[0] if cands else None
            cur.execute("""UPDATE incidents SET escalation_level = %s, updated_at = now(),
                             assignee_id = coalesce(%s, assignee_id), status = 'ASSIGNED' WHERE id = %s""",
                        (level, tgt["id"] if tgt else None, inc["id"]))
            _history(cur, inc["id"], "system", "escalated", from_status=inc["status"], to_status="ASSIGNED",
                     note=f"확인 기한({inc['ack_due'].astimezone(_tz()):%H:%M}) 초과 → {level}단계 에스컬레이션"
                     + (f": {tgt['display']} ({role})" if tgt else " (대상 근무자 없음)"))
            jobs.append(inc["id"])
            res["escalated"].append(inc["incident_no"])
        conn.commit()
    for i in jobs:
        _pool.submit(_notify_safe, i, "escalation")
        _pool.submit(mirror_safe, i)
    # 일일 보고
    local = now.astimezone(_tz())
    if local.strftime("%H:%M") >= get_settings().daily_report_time:
        with _connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT 1 FROM notifications WHERE kind = 'daily_report'
                           AND (sent_at AT TIME ZONE %s)::date = %s::date LIMIT 1""",
                        (get_settings().soc_timezone, local.date()))
            done = cur.fetchone()
        if not done:
            rep = daily_report(local.date() - timedelta(days=1))
            res["daily_report"] = send_text_to_channels(rep["text"], "daily_report")
    return res


def daily_report(day) -> dict:
    tz = get_settings().soc_timezone
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("""SELECT count(*) n, count(*) FILTER (WHERE priority='P1') p1, count(*) FILTER (WHERE priority='P2') p2,
                         count(*) FILTER (WHERE status='FALSE_POSITIVE' OR (status='CLOSED' AND resolution ILIKE '%%오탐%%')) fp,
                         avg(extract(epoch FROM acknowledged_at - created_at)/60) mtta,
                         avg(extract(epoch FROM resolved_at - created_at)/60) mttr
                       FROM incidents WHERE (created_at AT TIME ZONE %s)::date = %s""", (tz, day))
        inc = cur.fetchone()
        cur.execute("""SELECT count(*) n, count(*) FILTER (WHERE severity='critical') c, count(*) FILTER (WHERE severity='high') h
                       FROM alerts WHERE (created_at AT TIME ZONE %s)::date = %s""", (tz, day))
        al = cur.fetchone()
        cur.execute("""SELECT coalesce(rule_code, rule_id) r, rule_name, count(*) n FROM alerts
                       WHERE (created_at AT TIME ZONE %s)::date = %s GROUP BY 1, 2 ORDER BY n DESC LIMIT 5""", (tz, day))
        top = cur.fetchall()
        cur.execute("""SELECT incident_no, priority, status, title FROM incidents WHERE status = ANY(%s)
                       AND priority IN ('P1','P2') ORDER BY priority, created_at""", (list(OPEN_STATES),))
        open_hi = cur.fetchall()
        cur.execute("SELECT count(*) n, coalesce(sum(hit_count),0) hits FROM suppressions WHERE enabled")
        sup = cur.fetchone()
    f = lambda v: "-" if v is None else f"{float(v):.0f}분"
    lines = [f"[일일 관제 보고] {day}",
             f"- 경보 {al['n']}건 (Critical {al['c']}, High {al['h']}) / 사고 {inc['n']}건 (P1 {inc['p1']}, P2 {inc['p2']}, 오탐 {inc['fp']})",
             f"- MTTA {f(inc['mtta'])} / MTTR {f(inc['mttr'])}",
             "- 상위 룰: " + (", ".join(f"{t['r']}({t['n']})" for t in top) or "-"),
             f"- 미종결 P1/P2: {len(open_hi)}건" + "".join(f"\n  · {o['incident_no']} [{o['priority']}] {STATUS_KO.get(o['status'])} {o['title']}" for o in open_hi[:10]),
             f"- 억제 규칙 {sup['n']}건 (누적 억제 {sup['hits']}건)"]
    return {"date": str(day), "alerts": dict(al), "incidents": _jsonable(dict(inc)), "top_rules": top,
            "open_p1_p2": open_hi, "text": "\n".join(lines)}


# ───────────────────────── 사고 보고서 (14.9) ─────────────────────────
def report_html(inc_no: str) -> str:
    d = get_incident(inc_no)
    tz = _tz()
    e = lambda v: html.escape(str(v if v is not None else "-"))

    def t(v):
        if not v:
            return "-"
        return datetime.fromisoformat(v).astimezone(tz).strftime("%Y-%m-%d %H:%M:%S")
    rows = "".join(f"<tr><td>{t(x['at'])}</td><td>{e(x['type'])}</td><td>{e(x['title'])}</td><td>{e(x.get('detail'))}</td></tr>"
                   for x in d["timeline"])
    al = "".join(f"<tr><td>{e(a['rule_code'])}</td><td>{e(a['rule_name'])}</td><td>{e(a['priority'])} ({e(a['priority_score'])})</td>"
                 f"<td>{e(', '.join(a['techniques']))}</td><td>{e(a['occurrence_count'])}</td><td>{e(a['message'])}</td></tr>"
                 for a in d["alerts"])
    mitre = ", ".join(f'<a href="https://attack.mitre.org/techniques/{x.replace(".", "/")}/">{e(x)}</a>' for x in d["techniques"])
    return f"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><title>{e(inc_no)} 사고 보고서</title>
<style>body{{font:14px/1.6 "Malgun Gothic",sans-serif;margin:32px;color:#1d2330}}h1{{font-size:20px}}h2{{font-size:16px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}}
table{{border-collapse:collapse;width:100%;font-size:12.5px}}td,th{{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}}th{{background:#f3f4f6}}
.kv td:first-child{{width:160px;background:#f9fafb;font-weight:600}}@media print{{a{{color:inherit}}}}</style></head><body>
<h1>침해사고 대응 보고서 — {e(inc_no)}</h1>
<h2>1. 개요</h2><table class="kv">
<tr><td>제목</td><td>{e(d['title'])}</td></tr><tr><td>우선순위 / 점수</td><td>{e(d['priority'])} / {e(d['priority_score'])}</td></tr>
<tr><td>상태</td><td>{e(STATUS_KO.get(d['status'], d['status']))}</td></tr><tr><td>담당자</td><td>{e(d.get('assignee'))}</td></tr>
<tr><td>최초 / 최종 탐지</td><td>{t(d['first_seen'])} / {t(d['last_seen'])}</td></tr>
<tr><td>생성 / 확인 / 조치 / 종결</td><td>{t(d['created_at'])} / {t(d['acknowledged_at'])} / {t(d['resolved_at'])} / {t(d['closed_at'])}</td></tr>
<tr><td>MITRE ATT&amp;CK</td><td>{mitre or '-'} ({e(', '.join(d['tactics']))})</td></tr></table>
<h2>2. 영향 범위 (엔티티)</h2><p>{e(', '.join(d['entities']))}</p>
<h2>3. 관련 경보 ({len(d['alerts'])}건)</h2><table><tr><th>룰</th><th>이름</th><th>우선순위</th><th>기법</th><th>발생</th><th>내용</th></tr>{al}</table>
<h2>4. 타임라인</h2><table><tr><th>시각(KST)</th><th>유형</th><th>내용</th><th>상세</th></tr>{rows}</table>
<h2>5. 원인</h2><p>{e(d.get('root_cause'))}</p>
<h2>6. 조치 내역 및 결과</h2><p>{e(d.get('resolution'))}</p>
<h2>7. 재발 방지</h2><p>(작성 필요)</p>
<p style="color:#888;font-size:12px">승인자: {e(d.get('approver'))} · 생성: {datetime.now(tz):%Y-%m-%d %H:%M} · 원본 로그 근거는 경보 문서의 evidence(인덱스명 + _id) 참조</p>
</body></html>"""
