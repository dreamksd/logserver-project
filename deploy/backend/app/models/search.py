from typing import Any, Literal

from pydantic import BaseModel, Field

from .common import FieldName, IndexPattern, QuerySpec, TimeExpr


class SortSpec(BaseModel):
    field: FieldName = "@timestamp"
    order: Literal["asc", "desc"] = "desc"


class SearchRequest(QuerySpec):
    index: IndexPattern = "logs-*"
    time_field: FieldName = "@timestamp"
    time_from: TimeExpr | None = "now-15m"
    time_to: TimeExpr | None = "now"
    sort: list[SortSpec] = Field(default_factory=lambda: [SortSpec()], max_length=5)
    page: int = Field(1, ge=1)
    size: int = Field(50, ge=0, le=1000)
    fields: list[FieldName] | None = Field(None, description="반환할 _source 필드 (없으면 전체)")
    highlight: bool = True
    facets: list[FieldName] = Field(default_factory=list, max_length=10, description="terms 집계 필드")
    facet_size: int = Field(10, ge=1, le=100)
    histogram: bool = False
    histogram_interval: str | None = Field(None, pattern=r"^\d+[smhdwMy]$", description="없으면 자동")
    include_dsl: bool = False

    model_config = {"json_schema_extra": {"examples": [{
        "index": "logs-*",
        "query": "event.outcome:failure AND process.name:sshd",
        "time_from": "now-24h", "time_to": "now",
        "filters": [{"field": "log.syslog.severity.code", "op": "lte", "value": 4}],
        "facets": ["source.ip", "user.name"], "histogram": True, "size": 20,
    }]}}


class SearchHit(BaseModel):
    id: str
    index: str
    source: dict[str, Any]
    highlight: dict[str, list[str]] | None = None


class SearchResponse(BaseModel):
    total: int
    total_relation: str
    took_ms: int
    page: int
    size: int
    hits: list[SearchHit]
    facets: dict[str, list[dict[str, Any]]] = {}
    histogram: list[dict[str, Any]] | None = None
    dsl: dict[str, Any] | None = None
    warnings: list[str] = []
