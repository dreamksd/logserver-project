"""상관검색(대화형): 서로 다른 로그를 공통 키(IP/계정/호스트 등)로 엮어 조회."""
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from .common import FieldName, IndexPattern, QuerySpec, TimeExpr


class CorrQuery(QuerySpec):
    id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,32}$")
    label: str = Field(min_length=1, max_length=60)
    index: IndexPattern = "logs-*"
    join_field: FieldName = Field(description="이 쿼리에서 상관 키로 쓸 필드 (쿼리마다 달라도 됨)")
    time_field: FieldName = "@timestamp"
    exclude: bool = Field(False, description="True 면 이 쿼리에 나타난 키는 결과에서 제외 (NOT)")


class CorrelateRequest(BaseModel):
    queries: list[CorrQuery] = Field(min_length=2, max_length=6)
    time_from: TimeExpr = "now-24h"
    time_to: TimeExpr = "now"
    mode: Literal["all", "any", "sequence"] = Field(
        "all", description="all: 모든 포함 쿼리에 등장 / any: min_match 개 이상 / sequence: 순서대로 발생")
    min_match: int = Field(2, ge=1, le=6)
    window_minutes: int | None = Field(None, ge=1, le=10080,
                                       description="all/any: 기준 이벤트 ±N분 / sequence: 첫 단계부터 N분 내")
    normalize: Literal["none", "lower"] = Field("none", description="lower: 대소문자 무시 (계정명 등)")
    max_keys: int = Field(2000, ge=10, le=10000)
    limit: int = Field(200, ge=1, le=2000)

    @model_validator(mode="after")
    def _check(self):
        ids = [q.id for q in self.queries]
        if len(set(ids)) != len(ids):
            raise ValueError("query id must be unique")
        inc = [q for q in self.queries if not q.exclude]
        if not inc:
            raise ValueError("at least one non-excluded query required")
        if self.mode in ("all", "sequence") and len(inc) < 2 and not any(q.exclude for q in self.queries):
            raise ValueError("need >=2 included queries (or an exclude query)")
        if self.mode == "any" and self.min_match > len(inc):
            raise ValueError("min_match exceeds number of included queries")
        if self.mode == "sequence" and len(inc) < 2:
            raise ValueError("sequence needs >=2 included queries")
        return self


class QueryStat(BaseModel):
    id: str
    label: str
    exclude: bool
    total_hits: int
    distinct_keys: int
    truncated: bool
    join_field_types: list[str]


class CorrRow(BaseModel):
    key: str
    matched: list[str]
    queries: dict[str, dict[str, Any]]
    total: int
    first_seen: str | None
    last_seen: str | None
    chain: list[dict[str, Any]] | None = None


class CorrelateResponse(BaseModel):
    took_ms: int
    mode: str
    candidates: int
    matched_keys: int
    excluded_keys: int
    rows: list[CorrRow]
    stats: list[QueryStat]
    warnings: list[str] = []


class TimelineRequest(BaseModel):
    queries: list[CorrQuery] = Field(min_length=1, max_length=6)
    key: str = Field(min_length=1, max_length=500)
    time_from: TimeExpr = "now-24h"
    time_to: TimeExpr = "now"
    normalize: Literal["none", "lower"] = "none"
    size_per_query: int = Field(100, ge=1, le=500)


class PivotRequest(BaseModel):
    value: str | None = Field(None, min_length=1, max_length=300, description="단일 값 (하위 호환)")
    values: list[str] | None = Field(None, min_length=1, max_length=10, description="여러 값 (최대 10개)")
    op: Literal["and", "or"] = Field("or", description="and: 모든 값 포함 / or: 하나라도 포함")
    index: IndexPattern = "logs-*,metrics-*,alerts-*"
    time_from: TimeExpr = "now-24h"
    time_to: TimeExpr = "now"
    size: int = Field(100, ge=1, le=500)

    @model_validator(mode="after")
    def _terms(self):
        raw = self.values if self.values else ([self.value] if self.value else [])
        terms = list(dict.fromkeys(t.strip() for t in raw if t and t.strip()))
        if not terms:
            raise ValueError("value 또는 values 에 검색 값이 하나 이상 필요")
        if any(len(t) > 300 for t in terms):
            raise ValueError("검색 값은 300자 이하")
        self.values = terms
        return self


class SavedSearchIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(None, max_length=2000)
    request: CorrelateRequest


class SavedSearch(SavedSearchIn):
    id: str
    created_at: str | None = None
    updated_at: str | None = None
