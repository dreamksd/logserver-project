from typing import Any, Literal

from pydantic import BaseModel, Field

from .common import FieldName, IndexPattern, QuerySpec, TimeExpr


class Widget(QuerySpec):
    id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    title: str = Field(max_length=200)
    type: Literal["count", "metric", "terms", "timeseries", "table"]
    index: IndexPattern = "logs-*"
    time_field: FieldName = "@timestamp"
    field: FieldName | None = Field(None, description="terms 필드 / metric 대상 필드")
    metric: Literal["avg", "max", "min", "sum", "cardinality"] | None = None
    size: int = Field(10, ge=1, le=100)
    interval: str | None = Field(None, pattern=r"^\d+[smhdwMy]$")
    split_by: FieldName | None = Field(None, description="timeseries 를 terms 로 분할 (상위 5)")
    columns: list[FieldName] | None = None
    layout: dict[str, Any] = Field(default_factory=dict, description="x/y/w/h 등 프론트엔드 배치 정보")
    options: dict[str, Any] = Field(default_factory=dict, description="차트 옵션 (프론트엔드 소유)")


class DashboardIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(None, max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=20)
    time_from: TimeExpr = "now-24h"
    time_to: TimeExpr = "now"
    refresh_seconds: int | None = Field(None, ge=5, le=3600)
    widgets: list[Widget] = Field(default_factory=list, max_length=50)


class Dashboard(DashboardIn):
    id: str
    created_at: str | None = None
    updated_at: str | None = None


class WidgetQuery(BaseModel):
    widget: Widget
    time_from: TimeExpr = "now-24h"
    time_to: TimeExpr = "now"
