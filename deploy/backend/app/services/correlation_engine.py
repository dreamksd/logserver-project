"""상관분석 엔진.

룰 유형
- threshold : window 내 조건 일치 이벤트가 group_by 키별로 count 이상
              (distinct_field 지정 시 고유값 수 기준 → 예: 패스워드 스프레이)
- sequence  : 동일 group_by 키에서 step1 → step2 → ... 순서로 within_minutes 내 발생
              (예: 로그인 실패 → 로그인 성공 = 계정 탈취 의심, step1.min_count 로 "실패 N회 이상")
- builtin   : 집계 DSL 로 표현하기 어려운 탐지 (services/builtin_rules.py: beacon, source_silence)

threat(MITRE ATT&CK) 이 지정된 룰은 경보에 ECS threat.* 필드를 기록한다 (설계서 12.3).

주기 실행 결과는 alerts-correlation-YYYY.MM 인덱스에 저장되며,
suppress_minutes 동안 같은 룰·키 조합은 중복 알림하지 않습니다.
"""
import asyncio
import json
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from opensearchpy import helpers

from ..config import get_settings
from ..models.correlation import Match, Rule, RuleIn
from ..os_client import get_client, utcnow, utcnow_iso
from . import builtin_rules, health, mitre, soc
from .query_builder import build_query, bucket_values, group_agg

log = logging.getLogger(__name__)

GROUP_SIZE = 1000          # 룰당 평가하는 최대 키 수
SEQ_HITS_PER_KEY = 50      # sequence: 키·단계별 검토 이벤트 수
EVIDENCE = 5


def _iso(ms: float | None) -> str | None:
    if ms is None:
        return None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _key(values: list) -> str:
    return "|".join(str(v) for v in values)


def evaluate(rule: RuleIn, now: datetime | None = None, lookback_minutes: int | None = None) -> list[Match]:
    now = now or utcnow()
    if rule.type == "threshold":
        return _eval_threshold(rule, now, lookback_minutes or rule.window_minutes)
    if rule.type == "builtin":
        return builtin_rules.evaluate(rule, now, lookback_minutes or rule.window_minutes)
    lb = lookback_minutes or (rule.sequence.within_minutes + max(1, rule.interval_seconds // 60))
    return _eval_sequence(rule, now, lb)


def search_preview(rule: RuleIn) -> dict[str, Any]:
    """룰이 실제로 실행하는 OpenSearch 검색문 (_eval_threshold/_eval_sequence 와 같은 build_query·group_agg 사용).
    시간 범위는 상대 표현(now-Nm), 근거 이벤트 수집용 top_hits 는 생략. UI '검색문' · OSD Dev Tools 붙여넣기용."""
    out: dict[str, Any] = {"type": rule.type, "index": rule.index, "time_field": rule.time_field,
                           "group_by": rule.group_by, "searches": [], "note": None}
    tf = rule.time_field
    if rule.type == "threshold" and rule.threshold:
        spec, w = rule.threshold, rule.window_minutes
        agg = group_agg(rule.group_by, GROUP_SIZE, 1 if (spec.distinct_field or spec.sum_field) else spec.count)
        agg["aggs"] = {"first": {"min": {"field": tf}}, "last": {"max": {"field": tf}}}
        if spec.distinct_field:
            agg["aggs"]["distinct"] = {"cardinality": {"field": spec.distinct_field}}
        if spec.sum_field:
            agg["aggs"]["total"] = {"sum": {"field": spec.sum_field}}
        cond = (f"고유 {spec.distinct_field} {spec.count}개 이상" if spec.distinct_field else
                f"{spec.sum_field} 합계 {spec.count} 이상" if spec.sum_field else f"{spec.count}건 이상")
        out["searches"].append({
            "label": f"최근 {w}분 · {' + '.join(rule.group_by)} 별 {cond} → 경보", "index": rule.index,
            "query_string": spec.query, "dsl": spec.dsl,
            "body": {"size": 0, "query": build_query(spec.query, spec.filters, tf, f"now-{w}m", "now", spec.dsl),
                     "aggs": {"g": agg}}})
    elif rule.type == "sequence" and rule.sequence:
        spec = rule.sequence
        lb = spec.within_minutes + max(1, rule.interval_seconds // 60)
        for i, st in enumerate(spec.steps):
            agg = group_agg(rule.group_by, GROUP_SIZE)
            agg["aggs"] = {"hits": {"top_hits": {"size": SEQ_HITS_PER_KEY, "_source": False, "sort": [{tf: "asc"}],
                                                 "docvalue_fields": [{"field": tf, "format": "epoch_millis"}]}}}
            out["searches"].append({
                "label": f"{i + 1}단계 {st.name}" + (f" (최소 {st.min_count}건)" if i == 0 and st.min_count > 1 else ""),
                "index": st.index or rule.index, "query_string": st.query, "dsl": st.dsl,
                "body": {"size": 0, "query": build_query(st.query, st.filters, tf, f"now-{lb}m", "now", st.dsl),
                         "aggs": {"g": agg}}})
        out["note"] = (f"모든 단계가 같은 {' + '.join(rule.group_by)} 에서 {spec.within_minutes}분 안에 순서대로 발생하면 경보 "
                       f"(단계별 결과를 엔진이 시간순으로 대조)")
    elif rule.builtin:
        out["note"] = (f"내장 로직 '{rule.builtin.name}' — 단일 검색문이 아니라 엔진 코드(services/builtin_rules.py)가 "
                       f"여러 집계를 조합해 판정. 매개변수: {json.dumps(rule.builtin.params, ensure_ascii=False)}")
    for s in out["searches"]:
        s["devtools"] = f"GET {s['index']}/_search\n" + json.dumps(s["body"], ensure_ascii=False, indent=2)
    return out


def _eval_threshold(rule: RuleIn, now: datetime, window: int) -> list[Match]:
    spec = rule.threshold
    t_to = now.isoformat()
    t_from = (now - timedelta(minutes=window)).isoformat()
    agg = group_agg(rule.group_by, GROUP_SIZE, 1 if (spec.distinct_field or spec.sum_field) else spec.count)
    agg["aggs"] = {
        "first": {"min": {"field": rule.time_field}},
        "last": {"max": {"field": rule.time_field}},
        "evidence": {"top_hits": {"size": EVIDENCE, "_source": False,
                                  "sort": [{rule.time_field: "desc"}]}},
    }
    if spec.distinct_field:
        agg["aggs"]["distinct"] = {"cardinality": {"field": spec.distinct_field}}
    if spec.sum_field:
        agg["aggs"]["total"] = {"sum": {"field": spec.sum_field}}
    body = {
        "size": 0,
        "query": build_query(spec.query, spec.filters, rule.time_field, t_from, t_to, spec.dsl),
        "aggs": {"g": agg},
    }
    res = get_client().search(index=rule.index, body=body, ignore_unavailable=True, allow_no_indices=True)
    out: list[Match] = []
    for b in res.get("aggregations", {}).get("g", {}).get("buckets", []):
        vals = bucket_values(b, len(rule.group_by))
        distinct = int(b["distinct"]["value"]) if spec.distinct_field else None
        total = float(b["total"]["value"] or 0) if spec.sum_field else None
        score = distinct if spec.distinct_field else (total if spec.sum_field else b["doc_count"])
        if score < spec.count:
            continue
        out.append(Match(
            group_key=_key(vals),
            group_fields=dict(zip(rule.group_by, vals)),
            count=b["doc_count"],
            distinct_count=distinct,
            sum_value=total,
            first_seen=_iso(b["first"]["value"]),
            last_seen=_iso(b["last"]["value"]),
            evidence=[{"index": h["_index"], "id": h["_id"]} for h in b["evidence"]["hits"]["hits"]],
        ))
    return out


def _eval_sequence(rule: RuleIn, now: datetime, lookback: int) -> list[Match]:
    spec = rule.sequence
    t_to = now.isoformat()
    t_from = (now - timedelta(minutes=lookback)).isoformat()
    within_ms = spec.within_minutes * 60_000
    n = len(rule.group_by)

    # 단계별 {키: [(ts, index, id), ...] (시간 오름차순)}
    per_step: list[dict[str, list[tuple]]] = []
    fields_by_key: dict[str, dict] = {}
    client = get_client()
    for step in spec.steps:
        agg = group_agg(rule.group_by, GROUP_SIZE)
        agg["aggs"] = {"hits": {"top_hits": {
            "size": SEQ_HITS_PER_KEY, "_source": False, "sort": [{rule.time_field: "asc"}],
            "docvalue_fields": [{"field": rule.time_field, "format": "epoch_millis"}]}}}
        body = {"size": 0,
                "query": build_query(step.query, step.filters, rule.time_field, t_from, t_to, step.dsl),
                "aggs": {"g": agg}}
        res = client.search(index=step.index or rule.index, body=body, ignore_unavailable=True,
                            allow_no_indices=True)
        m: dict[str, list[tuple]] = {}
        for b in res.get("aggregations", {}).get("g", {}).get("buckets", []):
            vals = bucket_values(b, n)
            k = _key(vals)
            fields_by_key[k] = dict(zip(rule.group_by, vals))
            m[k] = [(float(h["fields"][rule.time_field][0]), h["_index"], h["_id"])
                    for h in b["hits"]["hits"]["hits"] if h.get("fields", {}).get(rule.time_field)]
        per_step.append(m)
        if not m:
            return []   # 어느 한 단계라도 없으면 매칭 불가

    out: list[Match] = []
    common = set(per_step[0]).intersection(*per_step[1:])
    need = spec.steps[0].min_count
    for k in common:
        firsts = per_step[0][k]
        for fi, first in enumerate(firsts):
            if need > 1:   # 첫 단계 N건: first 부터 N번째 이벤트 이후에 다음 단계가 와야 함
                if fi + need > len(firsts):
                    break
                first_n = firsts[fi:fi + need]
                if first_n[-1][0] - first[0] > within_ms:
                    continue
            else:
                first_n = [first]
            chain, cur = [first], first_n[-1][0]
            used = {e[2] for e in first_n}
            for step_map in per_step[1:]:
                # syslog(RFC3164)은 초 단위 → 같은 시각도 허용하되 같은 문서는 재사용하지 않음
                nxt = next((e for e in step_map[k] if e[0] >= cur and e[2] not in used), None)
                if nxt is None or nxt[0] - first[0] > within_ms:
                    chain = None
                    break
                chain.append(nxt)
                used.add(nxt[2])
                cur = nxt[0]
            if chain:
                out.append(Match(
                    group_key=k,
                    group_fields=fields_by_key[k],
                    count=len(chain) + len(first_n) - 1,
                    detail={"first_step_count": len(first_n)} if need > 1 else None,
                    first_seen=_iso(chain[0][0]),
                    last_seen=_iso(chain[-1][0]),
                    steps=[{"name": s.name, "at": _iso(e[0]), "index": e[1], "id": e[2]}
                           for s, e in zip(spec.steps, chain)],
                    evidence=[{"index": e[1], "id": e[2]} for e in chain],
                ))
                break
    return out


def _suppressed_keys(rule_id: str, keys: list[str], minutes: int) -> set[str]:
    if not keys or minutes <= 0:
        return set()
    s = get_settings()
    body = {
        "size": 0,
        "query": {"bool": {"filter": [
            {"term": {"rule.id": rule_id}},
            {"terms": {"group.key": keys}},
            {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        ]}},
        "aggs": {"k": {"terms": {"field": "group.key", "size": len(keys)}}},
    }
    res = get_client().search(index=f"{s.alerts_prefix}-*", body=body, ignore_unavailable=True, allow_no_indices=True)
    return {b["key"] for b in res.get("aggregations", {}).get("k", {}).get("buckets", [])}


def _alert_message(rule: RuleIn, m: Match) -> str:
    key = ", ".join(f"{k}={v}" for k, v in m.group_fields.items())
    code = f"{rule.meta.code} " if rule.meta and rule.meta.code else ""
    if rule.type == "builtin":
        return f"[{rule.severity.value.upper()}] {code}{rule.name} — {key}: {(m.detail or {}).get('summary', '')}"
    if rule.type == "threshold":
        t = rule.threshold
        if t.distinct_field:
            what = f"고유 {t.distinct_field} {m.distinct_count}개"
        elif t.sum_field:
            what = f"{t.sum_field} 합계 {int(m.sum_value or 0):,}"
        else:
            what = f"{m.count}건"
        return f"[{rule.severity.value.upper()}] {code}{rule.name} — {key}: {rule.window_minutes}분 내 {what} (임계치 {t.count:,})"
    seq = " → ".join(s["name"] for s in (m.steps or []))
    return f"[{rule.severity.value.upper()}] {code}{rule.name} — {key}: {seq} ({rule.sequence.within_minutes}분 내)"


def write_alerts(rule: Rule, matches: list[Match]) -> int:
    if not matches:
        return 0
    s = get_settings()
    sup = _suppressed_keys(rule.id, [m.group_key for m in matches], rule.suppress_minutes)
    now = utcnow()
    index = f"{s.alerts_prefix}-{now:%Y.%m}"
    actions = []
    for m in matches:
        if m.group_key in sup:
            continue
        src_extra: dict[str, Any] = {}
        if rule.threat and (rule.threat.tactics or rule.threat.techniques):
            src_extra["threat"] = mitre.ecs_threat(rule.threat)
        if rule.meta:
            src_extra["siem"] = {"alert": {"code": rule.meta.code, "engine": rule.meta.engine,
                                           "rule_status": rule.meta.status}}
        # ECS 상위 필드 (대시보드·피벗용): 그룹 키 중 표준 필드를 경보 최상위에도 복사
        for f in ("source.ip", "destination.ip", "user.name", "host.name", "log.source.ip"):
            if f in m.group_fields:
                a, b2 = f.rsplit(".", 1)
                cur = src_extra
                for seg in a.split("."):
                    cur = cur.setdefault(seg, {})
                cur[b2] = m.group_fields[f]
        doc_id = uuid.uuid4().hex
        source = src_extra | {
                "@timestamp": utcnow_iso(),
                "message": _alert_message(rule, m),
                "status": "open",
                "rule": {"id": rule.id, "name": rule.name, "type": rule.type,
                         "severity": rule.severity.value, "tags": rule.tags,
                         **({"code": rule.meta.code} if rule.meta and rule.meta.code else {})},
                "group": {"key": m.group_key, "fields": m.group_fields},
                "match": {"count": m.count, "distinct_count": m.distinct_count, "sum": m.sum_value,
                          "detail": m.detail,
                          "first_seen": m.first_seen, "last_seen": m.last_seen,
                          "window_minutes": rule.sequence.within_minutes if rule.type == "sequence"
                          else rule.window_minutes,
                          "steps": m.steps},
                "evidence": m.evidence,
            }
        # 설계서 14.1: 억제 → 중복 → 우선순위 → 사고 그룹핑·할당·알림 (PostgreSQL). 실패해도 경보 저장은 계속
        try:
            r = soc.process(doc_id, index, source, rule.id, rule.meta.code if rule.meta else None, rule.name,
                            rule.severity.value, rule.index)
        except Exception as e:
            log.exception("soc pipeline failed for rule %s", rule.id)
            r = {"error": str(e)[:300]}
        if r.get("suppressed"):
            continue
        sa = source.setdefault("siem", {}).setdefault("alert", {})
        for k in ("priority", "priority_score", "incident_no", "dedup_of", "error"):
            if r.get(k) is not None:
                sa["pipeline_error" if k == "error" else k] = r[k]
        if r.get("dedup_of"):
            sa["duplicate"] = True
        actions.append({"_index": index, "_id": doc_id, "_source": source})
    if actions:
        helpers.bulk(get_client(), actions, refresh="wait_for")
    return len(actions)


def run_rule(rule: Rule) -> dict:
    s = get_settings()
    t0 = time.monotonic()
    state: dict[str, Any] = {"last_run_at": utcnow_iso()}
    try:
        matches = evaluate(rule)
        alerts = write_alerts(rule, matches)
        state.update(last_status="ok", last_error=None, last_match_count=len(matches), last_alert_count=alerts)
    except Exception as e:  # 룰 하나의 실패가 엔진 전체를 멈추지 않도록
        log.exception("rule %s failed", rule.id)
        state.update(last_status="error", last_error=str(e)[:1000], last_match_count=0, last_alert_count=0)
    state["last_duration_ms"] = int((time.monotonic() - t0) * 1000)
    get_client().update(index=s.idx_rules, id=rule.id, body={"doc": {"state": state}}, retry_on_conflict=3)
    return state


class CorrelationEngine:
    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()
        self.status: dict[str, Any] = {"running": False, "last_tick_at": None, "last_tick_ms": None,
                                       "rules_enabled": 0, "rules_run": 0, "last_error": None}

    async def start(self) -> None:
        self._stop.clear()
        self._task = asyncio.create_task(self._loop(), name="correlation-engine")
        self.status["running"] = True

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            await self._task
        self.status["running"] = False

    async def _loop(self) -> None:
        tick = get_settings().engine_tick_seconds
        while not self._stop.is_set():
            try:
                await asyncio.to_thread(self.tick)
            except Exception as e:
                log.exception("engine tick failed")
                self.status["last_error"] = str(e)[:500]
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=tick)
            except asyncio.TimeoutError:
                pass

    def tick(self) -> None:
        s = get_settings()
        t0 = time.monotonic()
        res = get_client().search(index=s.idx_rules, body={"size": 1000, "query": {"term": {"enabled": True}}},
                                  ignore_unavailable=True)
        now = utcnow()
        run = 0
        hits = res["hits"]["hits"]
        for h in hits:
            try:
                rule = Rule(id=h["_id"], **h["_source"])
            except Exception as e:
                log.warning("invalid rule %s: %s", h["_id"], e)
                continue
            last = rule.state.last_run_at
            if last:
                last_dt = datetime.fromisoformat(last.replace("Z", "+00:00"))
                if (now - last_dt).total_seconds() < rule.interval_seconds:
                    continue
            run_rule(rule)
            run += 1
        try:
            m = soc.maintenance()
            if m.get("escalated") or m.get("daily_report"):
                log.info("soc maintenance: %s", m)
        except Exception:
            log.exception("soc maintenance failed")
        try:
            hres = health.collect()
            if hres.get("errors"):
                log.warning("health collect: %s", hres)
        except Exception:
            log.exception("health collect failed")
        self.status.update(last_tick_at=utcnow_iso(), last_tick_ms=int((time.monotonic() - t0) * 1000),
                           rules_enabled=len(hits), rules_run=run, last_error=None)


engine = CorrelationEngine()
