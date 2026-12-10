"""수집 설정: Syslog / SNMP / ICMP 수집 대상(장비) 관리 → Telegraf·Vector 자동 반영."""
import ipaddress
import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from opensearchpy import NotFoundError

from ..config import get_settings
from ..models.collect import MASK, ApplyResult, CollectTestResult, Device, DeviceHealth, DeviceIn, ParsePreviewIn
from ..os_client import get_client, utcnow, utcnow_iso
from ..security import require_admin
from ..services import asset_db, collector_sync, device_parser, parser_library

log = logging.getLogger(__name__)
router = APIRouter(prefix="/collect", tags=["collect"], dependencies=[Depends(require_admin)])
SECRET_FIELDS = ("community", "auth_password", "priv_password")


def _idx() -> str:
    return get_settings().idx_devices


def _mask(d: Device) -> Device:
    if d.snmp:
        upd = {k: MASK for k in SECRET_FIELDS if getattr(d.snmp, k)}
        d = d.model_copy(update={"snmp": d.snmp.model_copy(update=upd)})
    return d


def _load_all() -> list[Device]:
    res = get_client().search(index=_idx(), body={"size": 10000, "query": {"match_all": {}}, "sort": [{"name": "asc"}]})
    return [Device(id=h["_id"], **h["_source"]) for h in res["hits"]["hits"]]


def _get(device_id: str) -> Device:
    try:
        r = get_client().get(index=_idx(), id=device_id)
    except NotFoundError:
        raise HTTPException(404, "device not found")
    return Device(id=r["_id"], **r["_source"])


def _check_unique(body: DeviceIn, exclude_id: str | None = None):
    q = {"bool": {"should": [{"term": {"name": body.name}}, {"term": {"ip": str(body.ip)}}],
                  "minimum_should_match": 1}}
    if exclude_id:
        q["bool"]["must_not"] = [{"ids": {"values": [exclude_id]}}]
    hits = get_client().search(index=_idx(), body={"size": 1, "query": q})["hits"]["hits"]
    if hits:
        raise HTTPException(409, f"name or ip already registered (device {hits[0]['_id']})")


def _validate_parser(body: DeviceIn):
    """저장 전에 생성될 VRL 을 컴파일해 오류면 422 (잘못된 정규식 등이 수집기를 멈추지 않도록)."""
    if not body.parser_id and body.parser and body.parser.type != "auto":
        try:
            device_parser.check(device_parser.device_block(str(body.ip), body.name, body.parser)
                                + device_parser.FOOTER)
        except device_parser.ParserError as e:
            raise HTTPException(422, str(e))


def _apply_if_enabled() -> dict | None:
    if not get_settings().apply_on_change:
        return None
    try:
        return collector_sync.apply(_load_all())
    except collector_sync.ApplyError as e:
        return {"error": str(e)}


@router.get("/devices", response_model=list[Device], summary="수집 대상 목록")
def list_devices(q: str | None = Query(None, description="이름/IP/사이트 검색"),
                 site: str | None = None, device_type: str | None = None):
    devs = _load_all()
    if q:
        ql = q.lower()
        devs = [d for d in devs if ql in d.name.lower() or ql in str(d.ip) or ql in (d.site or "").lower()]
    if site:
        devs = [d for d in devs if d.site == site]
    if device_type:
        devs = [d for d in devs if d.device_type == device_type]
    return [_mask(d) for d in devs]


@router.post("/devices", status_code=201, summary="수집 대상 추가 (설정 자동 반영)")
def create_device(body: DeviceIn):
    _check_unique(body)
    _validate_parser(body)
    did = uuid.uuid4().hex[:12]
    doc = body.model_dump(mode="json") | {"created_at": utcnow_iso(), "updated_at": utcnow_iso()}
    get_client().index(index=_idx(), id=did, body=doc, refresh="wait_for", op_type="create")
    return {"device": _mask(Device(id=did, **doc)), "apply": _apply_if_enabled()}


@router.get("/devices/{device_id}", response_model=Device)
def get_device(device_id: str):
    return _mask(_get(device_id))


@router.put("/devices/{device_id}", summary="수집 대상 수정 (비밀값이 ******** 이면 기존 값 유지)")
def update_device(device_id: str, body: DeviceIn):
    cur = _get(device_id)
    _check_unique(body, exclude_id=device_id)
    _validate_parser(body)
    if body.snmp and cur.snmp:
        keep = {k: getattr(cur.snmp, k) for k in SECRET_FIELDS if getattr(body.snmp, k) == MASK}
        body = body.model_copy(update={"snmp": body.snmp.model_copy(update=keep)})
    doc = body.model_dump(mode="json") | {"created_at": cur.created_at, "updated_at": utcnow_iso()}
    get_client().index(index=_idx(), id=device_id, body=doc, refresh="wait_for")
    return {"device": _mask(Device(id=device_id, **doc)), "apply": _apply_if_enabled()}


@router.delete("/devices/{device_id}", summary="수집 대상 삭제")
def delete_device(device_id: str):
    try:
        get_client().delete(index=_idx(), id=device_id, refresh="wait_for")
    except NotFoundError:
        raise HTTPException(404, "device not found")
    return {"deleted": device_id, "apply": _apply_if_enabled()}


@router.post("/apply", response_model=ApplyResult, summary="현재 등록 정보로 수집기 설정 재생성·반영")
def apply_now():
    try:
        return collector_sync.apply(_load_all())
    except collector_sync.ApplyError as e:
        raise HTTPException(422, str(e))


@router.post("/devices/{device_id}/test", response_model=CollectTestResult,
             summary="등록 장비 SNMP/ICMP 연결 테스트 (telegraf --test 1회 수집)")
def test_device(device_id: str, kind: str = Query(..., pattern="^(snmp|icmp)$")):
    return collector_sync.test_device(_get(device_id), kind)


@router.post("/test", response_model=CollectTestResult, summary="저장 전 SNMP/ICMP 연결 테스트")
def test_unsaved(body: DeviceIn, kind: str = Query(..., pattern="^(snmp|icmp)$")):
    return collector_sync.test_device(Device(id="test", **body.model_dump()), kind)


@router.post("/parse-preview", summary="파싱 미리보기 — 샘플 로그를 실제 생성될 VRL 로 파싱한 결과")
def parse_preview(body: ParsePreviewIn):
    try:
        events = device_parser.preview(str(body.ip), body.name, body.parser, body.samples, body.parser_id)
    except device_parser.ParserError as e:
        raise HTTPException(422, str(e))
    if body.parser_id:
        vrl = parser_library.get(body.parser_id).vrl
    else:
        vrl = device_parser.device_block(str(body.ip), body.name, body.parser) if body.parser.type != "auto" else ""
    return {"events": events, "vrl": vrl}


@router.get("/parsers", summary="내장 파서 라이브러리 목록 (설계서 8.5 Parser Registry)")
def list_parsers():
    used: dict[str, list[str]] = {}
    for d in _load_all():
        if d.parser_id:
            used.setdefault(d.parser_id, []).append(d.name)
    return [parser_library.as_dict(p) | {"devices": used.get(p.id, [])} for p in parser_library.PARSERS.values()]


@router.get("/parsers/{parser_id}", summary="내장 파서 상세 (VRL 코드·샘플 포함)")
def get_parser(parser_id: str):
    p = parser_library.get(parser_id)
    if not p:
        raise HTTPException(404, "parser not found")
    return parser_library.as_dict(p, with_vrl=True)


@router.get("/assets", summary="자산 레지스트리 (PostgreSQL assets — 수집 장비와 동기화)")
def list_assets():
    try:
        return asset_db.list_assets()
    except Exception as e:
        raise HTTPException(503, f"asset db unavailable: {type(e).__name__}")


@router.get("/preview", summary="생성될 Telegraf/Vector 설정 미리보기 (비밀값 마스킹)")
def preview():
    devs = [_mask(d) for d in _load_all()]
    return {"10-snmp-targets.conf": collector_sync.render_snmp(devs),
            "20-icmp-targets.conf": collector_sync.render_icmp(devs),
            "devices.csv": collector_sync.render_devices_csv(devs),
            "device_parsers.vrl": device_parser.render(devs)}


@router.get("/health", response_model=list[DeviceHealth], summary="장비별 수집 상태 (Syslog 최종수신 / Ping / SNMP)")
def collect_health():
    devs = _load_all()
    if not devs:
        return []
    c = get_client()
    ips = [str(d.ip) for d in devs]
    ids = [d.id for d in devs]

    sys_res = c.search(index="logs-syslog-*", ignore_unavailable=True, allow_no_indices=True, body={
        "size": 0, "query": {"bool": {"filter": [{"terms": {"log.source.ip": ips}},
                                                 {"range": {"@timestamp": {"gte": "now-7d"}}}]}},
        "aggs": {"k": {"terms": {"field": "log.source.ip", "size": len(ips)},
                       "aggs": {"last": {"max": {"field": "@timestamp"}}}}}})
    last_syslog = {str(ipaddress.ip_address(b["key"])): b["last"]["value_as_string"]
                   for b in sys_res.get("aggregations", {}).get("k", {}).get("buckets", [])}

    def latest(index: str, src: list[str]) -> dict:
        r = c.search(index=index, ignore_unavailable=True, allow_no_indices=True, body={
            "size": 0, "query": {"bool": {"filter": [{"terms": {"tag.device_id": ids}},
                                                     {"range": {"@timestamp": {"gte": "now-1d"}}}]}},
            "aggs": {"k": {"terms": {"field": "tag.device_id", "size": len(ids)},
                           "aggs": {"top": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}],
                                                         "_source": ["@timestamp", *src]}}}}}})
        return {b["key"]: b["top"]["hits"]["hits"][0]["_source"]
                for b in r.get("aggregations", {}).get("k", {}).get("buckets", [])}

    ping = latest("metrics-icmp-*", ["ping"])
    snmp = latest("metrics-snmp-*", ["measurement_name"])
    now = utcnow()

    def age(ts: str | None) -> float | None:
        if not ts:
            return None
        return (now - datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)).total_seconds()

    out = []
    for d in devs:
        ip = str(d.ip)
        ls = last_syslog.get(ip)
        a = age(ls)
        if not d.syslog.enabled:
            sl = {"status": "disabled", "last_seen": ls}
        else:
            sl = {"status": "ok" if a is not None and a < d.syslog.silent_minutes * 60 else "silent", "last_seen": ls}

        p = ping.get(d.id)
        if not (d.icmp and d.icmp.enabled):
            ic = {"status": "disabled"}
        elif not p:
            ic = {"status": "no_data"}
        else:
            pf = p.get("ping", {})
            stale = (age(p["@timestamp"]) or 0) > d.icmp.interval_seconds * 3
            loss = pf.get("percent_packet_loss")
            st = "stale" if stale else ("down" if loss is None or loss >= 100 else ("degraded" if loss > 0 else "up"))
            ic = {"status": st, "last_seen": p["@timestamp"], "loss_pct": loss, "rtt_ms": pf.get("average_response_ms")}

        sn = snmp.get(d.id)
        if not (d.snmp and d.snmp.enabled):
            sm = {"status": "disabled"}
        elif not sn:
            sm = {"status": "no_data"}
        else:
            stale = (age(sn["@timestamp"]) or 0) > d.snmp.interval_seconds * 3
            sm = {"status": "stale" if stale else "ok", "last_seen": sn["@timestamp"]}
        out.append(DeviceHealth(id=d.id, name=d.name, ip=ip, syslog=sl, icmp=ic, snmp=sm))
    return out


@router.get("/services", summary="수집기 서비스 상태")
def services():
    import subprocess
    res = {}
    for u in ("rsyslog", "vector", "telegraf", "opensearch", "opensearch-dashboards", "postgresql"):
        res[u] = subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True).stdout.strip()
    return res
