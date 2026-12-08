from fastapi import APIRouter

from ..os_client import get_client
from ..services.correlation_engine import engine

router = APIRouter(tags=["health"])


@router.get("/health", summary="서비스 상태 (인증 불필요)")
def health():
    try:
        os_status = get_client().cluster.health()["status"]
    except Exception as e:
        os_status = f"unreachable: {type(e).__name__}"
    return {"status": "ok" if os_status in ("green", "yellow") else "degraded",
            "opensearch": os_status, "correlation_engine": engine.status["running"]}
