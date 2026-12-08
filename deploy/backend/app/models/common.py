"""공통 타입: 필드명/인덱스 패턴/시간 표현 검증, 필터 조건."""
import re
from enum import Enum
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, Field, model_validator

_FIELD_RE = re.compile(r"^[A-Za-z0-9_@][A-Za-z0-9_@.\-]{0,199}$")
_INDEX_RE = re.compile(r"^(logs|metrics|alerts|fw|security|system|network|app|unknown|siem-alerts)-[A-Za-z0-9_.*\-]*$")
_TIME_RE = re.compile(
    r"^(now([+-]\d+[smhdwMy])*(/[smhdwMy])?|\d{4}-\d{2}-\d{2}([T ][0-9:.]+)?(Z|[+-]\d{2}:?\d{2})?|\d{10,13})$"
)


def _field(v: str) -> str:
    if not _FIELD_RE.match(v):
        raise ValueError(f"invalid field name: {v!r}")
    return v


def _index(v: str) -> str:
    """검색 가능한 인덱스를 logs-* / metrics-* / alerts-* 로 제한 (내부 설정 인덱스 노출 방지)."""
    parts = [p.strip() for p in v.split(",")]
    if not parts or any(not _INDEX_RE.match(p) for p in parts):
        raise ValueError("index must be logs-*, metrics-*, alerts-*, fw-*, security-*, system-*, network-*, app-*, "
                         "unknown-* or siem-alerts-* pattern(s)")
    return ",".join(parts)


def _time(v: str) -> str:
    if not _TIME_RE.match(v):
        raise ValueError("time must be ISO8601, epoch millis, or date-math like now-15m")
    return v


FieldName = Annotated[str, AfterValidator(_field)]
IndexPattern = Annotated[str, AfterValidator(_index)]
TimeExpr = Annotated[str, AfterValidator(_time)]


class FilterOp(str, Enum):
    eq = "eq"            # term (ip 필드는 CIDR 허용: 10.0.0.0/8)
    neq = "neq"
    in_ = "in"           # terms
    not_in = "not_in"
    exists = "exists"
    not_exists = "not_exists"
    gt = "gt"
    gte = "gte"
    lt = "lt"
    lte = "lte"
    contains = "contains"  # *value* (대소문자 무시, keyword 필드)
    prefix = "prefix"
    phrase = "phrase"      # match_phrase (text 필드)


class Filter(BaseModel):
    field: FieldName
    op: FilterOp = FilterOp.eq
    value: Any = None

    @model_validator(mode="after")
    def _check(self):
        if self.op in (FilterOp.exists, FilterOp.not_exists):
            return self
        if self.value is None:
            raise ValueError(f"value required for op={self.op.value}")
        if self.op in (FilterOp.in_, FilterOp.not_in):
            if not isinstance(self.value, list) or not self.value or len(self.value) > 1000:
                raise ValueError("value must be a non-empty list (<=1000) for in/not_in")
        elif isinstance(self.value, (dict, list)) and self.op != FilterOp.eq:
            raise ValueError("value must be scalar")
        return self


class QuerySpec(BaseModel):
    query: str | None = Field(None, max_length=4000, description="Lucene query_string 문법")
    filters: list[Filter] = Field(default_factory=list, max_length=50)
    dsl: dict | None = Field(None, description="추가 OpenSearch bool 절 (filter 로 결합). 예: {\"bool\": {\"should\": [...]}}")
