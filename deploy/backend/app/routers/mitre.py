"""MITRE ATT&CK 매트릭스 · 기법 상세 · 탐지 커버리지 (UI '탐지 · MITRE' 화면)."""
from fastapi import APIRouter, Depends, HTTPException

from ..models.common import TimeExpr
from ..security import require_admin
from ..services import detection_library as dl
from ..services import mitre

router = APIRouter(prefix="/mitre", tags=["mitre"], dependencies=[Depends(require_admin)])


@router.get("/matrix", summary="Enterprise ATT&CK 매트릭스 + 탐지 룰 커버리지 + 기법별 경보 수")
def matrix(time_from: TimeExpr = "now-7d"):
    return mitre.matrix(dl.rule_summaries(), dl.alert_counts(time_from))


@router.get("/techniques/{tid}", summary="기법 상세 (설명·하위 기법·탐지 룰·경보 수)")
def technique(tid: str, time_from: TimeExpr = "now-7d"):
    d = mitre.technique_detail(tid.upper(), dl.rule_summaries(), dl.alert_counts(time_from))
    if not d:
        raise HTTPException(404, f"unknown technique {tid}")
    return d


@router.get("/tactics", summary="전술 목록 (ID·명칭·한글 설명)")
def tactics():
    return [{k: t.get(k) for k in ("id", "name", "ko", "desc_ko", "desc_en", "url")} for t in mitre.data()["tactics"]]
