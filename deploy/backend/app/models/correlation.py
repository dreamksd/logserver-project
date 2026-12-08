from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from .common import FieldName, IndexPattern, QuerySpec


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ThresholdSpec(QuerySpec):
    count: int = Field(ge=1, description="임계치 (distinct_field → 고유값 수, sum_field → 합계 기준)")
    distinct_field: FieldName | None = None
    sum_field: FieldName | None = Field(None, description="합계 기준 필드 (예: source.bytes)")


class SequenceStep(QuerySpec):
    name: str = Field(min_length=1, max_length=60)
    index: IndexPattern | None = Field(None, description="단계별 인덱스 (없으면 룰 index)")
    min_count: int = Field(1, ge=1, le=50, description="이 단계 이벤트 최소 건수 (첫 단계만 적용: 예 실패 5회 이상)")


class BuiltinSpec(BaseModel):
    name: Literal["beacon", "source_silence"]
    params: dict[str, Any] = Field(default_factory=dict)


class MitreRef(BaseModel):
    id: str = Field(pattern=r"^(TA\d{4}|T\d{4}(\.\d{3})?)$")
    name: str | None = Field(None, max_length=120)


class ThreatSpec(BaseModel):
    tactics: list[MitreRef] = Field(default_factory=list, max_length=15)
    techniques: list[MitreRef] = Field(default_factory=list, max_length=20)


class RuleMeta(BaseModel):
    code: str | None = Field(None, max_length=20, description="탐지 룰 ID (예: DET-001)")
    engine: str | None = Field(None, max_length=20, description="설계서 엔진 표기 (BKT/DOC/PY/SA)")
    status: Literal["draft", "test", "prod", "disabled"] = "test"
    data_sources: list[str] = Field(default_factory=list, max_length=20)
    data_ready: bool = Field(True, description="필요 로그가 현재 수집되는지")
    data_note: str | None = Field(None, max_length=500)
    false_positives: str | None = Field(None, max_length=1000)
    response: str | None = Field(None, max_length=2000)
    builtin_library: bool = Field(False, description="내장 탐지 라이브러리에서 생성됨")
    library_version: str | None = None


class SequenceSpec(BaseModel):
    steps: list[SequenceStep] = Field(min_length=2, max_length=5)
    within_minutes: int = Field(10, ge=1, le=1440, description="첫 단계부터 마지막 단계까지 허용 시간")


class RuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(None, max_length=2000)
    enabled: bool = True
    severity: Severity = Severity.medium
    tags: list[str] = Field(default_factory=list, max_length=20)
    type: Literal["threshold", "sequence", "builtin"]
    index: IndexPattern = "logs-*"
    time_field: FieldName = "@timestamp"
    group_by: list[FieldName] = Field(min_length=1, max_length=3, description="상관 키 (예: source.ip)")
    interval_seconds: int = Field(60, ge=30, le=86400, description="평가 주기")
    window_minutes: int = Field(5, ge=1, le=1440, description="threshold 집계 구간")
    suppress_minutes: int = Field(30, ge=0, le=10080, description="동일 키 재알림 억제 시간")
    threshold: ThresholdSpec | None = None
    sequence: SequenceSpec | None = None
    builtin: BuiltinSpec | None = None
    threat: ThreatSpec | None = Field(None, description="MITRE ATT&CK 매핑")
    meta: RuleMeta | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.type == "threshold" and not self.threshold:
            raise ValueError("threshold spec required for type=threshold")
        if self.type == "sequence" and not self.sequence:
            raise ValueError("sequence spec required for type=sequence")
        if self.type == "builtin" and not self.builtin:
            raise ValueError("builtin spec required for type=builtin")
        return self

    model_config = {"json_schema_extra": {"examples": [{
        "name": "SSH 무차별 대입", "severity": "high", "type": "threshold", "index": "logs-*",
        "group_by": ["source.ip"], "window_minutes": 5,
        "threshold": {"query": "event.category:authentication AND event.outcome:failure", "count": 10},
    }]}}


class RuleState(BaseModel):
    last_run_at: str | None = None
    last_status: str | None = None
    last_error: str | None = None
    last_match_count: int | None = None
    last_alert_count: int | None = None
    last_duration_ms: int | None = None


class Rule(RuleIn):
    id: str
    created_at: str | None = None
    updated_at: str | None = None
    state: RuleState = Field(default_factory=RuleState)


class Match(BaseModel):
    group_key: str
    group_fields: dict[str, Any]
    count: int
    distinct_count: int | None = None
    sum_value: float | None = None
    detail: dict[str, Any] | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    steps: list[dict[str, Any]] | None = None
    evidence: list[dict[str, str]] = []


class RuleTestResult(BaseModel):
    matches: list[Match]
    took_ms: int
    lookback_minutes: int


class AlertUpdate(BaseModel):
    status: Literal["open", "acknowledged", "closed", "false_positive"]
    note: str | None = Field(None, max_length=2000)
