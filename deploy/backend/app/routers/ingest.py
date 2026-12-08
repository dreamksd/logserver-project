"""REST 수집: 외부 시스템이 HTTP(JSON)로 이벤트 전송 → logs-api-<dataset>-YYYY.MM.DD"""
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Request
from opensearchpy import helpers

from ..os_client import get_client, utcnow, utcnow_iso
from ..security import require_ingest

router = APIRouter(prefix="/ingest", tags=["ingest"], dependencies=[Depends(require_ingest)])

MAX_DOCS = 5000
MAX_BYTES = 10 * 1024 * 1024


@router.post("/{dataset}", summary="JSON 이벤트 적재 (단건 객체 또는 배열)")
def ingest(
    request: Request,
    dataset: str = Path(pattern=r"^[a-z0-9_]{1,40}$", description="데이터 구분 (예: waf, edr, app_audit)"),
    payload: dict[str, Any] | list[dict[str, Any]] = Body(
        ..., examples=[[{"@timestamp": "2026-11-17T09:00:00+09:00", "message": "blocked", "source": {"ip": "192.0.2.5"},
                         "event": {"action": "waf_block"}}]]),
):
    if int(request.headers.get("content-length") or 0) > MAX_BYTES:
        raise HTTPException(413, f"payload too large (>{MAX_BYTES} bytes)")
    docs = payload if isinstance(payload, list) else [payload]
    if not docs or len(docs) > MAX_DOCS:
        raise HTTPException(400, f"1..{MAX_DOCS} documents per request")

    index = f"logs-api-{dataset}-{utcnow():%Y.%m.%d}"
    now = utcnow_iso()
    client_ip = request.client.host if request.client else None
    actions = []
    for d in docs:
        d.setdefault("@timestamp", now)
        ev = d.get("event") if isinstance(d.get("event"), dict) else {}
        ev.update({"dataset": f"api.{dataset}", "ingested": now})
        ev.setdefault("kind", "event")
        d["event"] = ev
        labels = d.get("labels") if isinstance(d.get("labels"), dict) else {}
        labels["ingest_client_ip"] = client_ip
        d["labels"] = labels
        actions.append({"_index": index, "_source": d})

    ok, errors = helpers.bulk(get_client(), actions, raise_on_error=False, stats_only=False)
    return {"index": index, "indexed": ok, "failed": len(errors),
            "errors": [e.get("index", {}).get("error") for e in errors[:10]]}
