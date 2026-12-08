import re
from typing import Literal

from pydantic import BaseModel, Field, IPvAnyAddress, model_validator

MASK = "********"
_LABEL = r"^[\w .:/()\-]{0,64}$"
_SECRET = r"^[^\x00-\x1f\x7f]{1,128}$"


class SyslogCfg(BaseModel):
    enabled: bool = Field(True, description="Syslog 수신 예상 장비 여부 (미수신 시 health=silent)")
    silent_minutes: int = Field(60, ge=5, le=10080, description="이 시간 동안 로그 없으면 silent")


class SnmpCfg(BaseModel):
    enabled: bool = True
    version: Literal[1, 2, 3] = 2
    port: int = Field(161, ge=1, le=65535)
    community: str | None = Field(None, pattern=_SECRET)
    sec_name: str | None = Field(None, pattern=_SECRET)
    sec_level: Literal["noAuthNoPriv", "authNoPriv", "authPriv"] | None = None
    auth_protocol: Literal["MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"] | None = None
    auth_password: str | None = Field(None, pattern=_SECRET)
    priv_protocol: Literal["DES", "AES", "AES192", "AES256", "AES192C", "AES256C"] | None = None
    priv_password: str | None = Field(None, pattern=_SECRET)
    interval_seconds: int = Field(60, ge=10, le=3600)
    timeout_seconds: int = Field(5, ge=1, le=60)
    retries: int = Field(2, ge=0, le=10)
    collect_interfaces: bool = True

    @model_validator(mode="after")
    def _check(self):
        if not self.enabled:
            return self
        if self.version in (1, 2) and not self.community:
            raise ValueError("community required for SNMP v1/v2c")
        if self.version == 3:
            if not self.sec_name or not self.sec_level:
                raise ValueError("sec_name and sec_level required for SNMP v3")
            if self.sec_level in ("authNoPriv", "authPriv") and not (self.auth_protocol and self.auth_password):
                raise ValueError("auth_protocol/auth_password required")
            if self.sec_level == "authPriv" and not (self.priv_protocol and self.priv_password):
                raise ValueError("priv_protocol/priv_password required")
        return self


class IcmpCfg(BaseModel):
    enabled: bool = True
    interval_seconds: int = Field(30, ge=5, le=3600)
    count: int = Field(3, ge=1, le=10)
    timeout_seconds: float = Field(2.0, ge=0.5, le=10)


# ───────────── 장비별 Syslog 파싱 ─────────────
# 매핑 대상(ECS) 필드와 값 형식. ip/int 는 형식이 맞을 때만 저장 (OpenSearch 매핑 오류 방지)
TARGET_TYPES = {
    "source.ip": "ip", "source.port": "int", "destination.ip": "ip", "destination.port": "int",
    "user.name": "str", "event.action": "str", "event.outcome": "str", "event.category": "str",
    "event.severity_name": "str", "network.protocol": "str", "network.application": "str",
    "rule.name": "str", "url.original": "str", "threat.name": "str", "host.name": "str",
    "source.nat.ip": "ip", "destination.nat.ip": "ip",
}
_KEY = r"^[A-Za-z0-9_@$\-.:]{1,64}$"
_TEXT = r"^[^\x00-\x1f\x7f]{0,200}$"
RESERVED_RAW = {"@timestamp", "message", "event", "log", "host", "process", "source", "destination", "user",
                "device", "tags", "network", "rule", "url", "threat"}


class FieldMap(BaseModel):
    target: Literal[tuple(TARGET_TYPES)]  # type: ignore[valid-type]
    source: str = Field(pattern=_KEY, description="kv 키 / CSV 컬럼명 / 정규식 그룹명 / JSON 경로(a.b)")


class ParserCfg(BaseModel):
    type: Literal["auto", "kv", "csv", "json", "regex"] = Field(
        "auto", description="auto=공통 파서만(syslog·sshd·srcip= kv 자동 인식)")
    input: Literal["message", "after_host"] = Field(
        "message", description="message=syslog 본문(태그 제외) / after_host=호스트명 뒤 전체(태그 없는 장비: PAN-OS CSV, ASA 등)")
    match: str | None = Field(None, pattern=_TEXT, description="파싱 입력에 이 문자열이 있을 때만 적용 (비우면 항상)")
    kv_split: str = Field("=", min_length=1, max_length=3, pattern=_TEXT)
    kv_field_split: str = Field(" ", min_length=1, max_length=3, pattern=_TEXT)
    csv_delimiter: str = Field(",", min_length=1, max_length=1, pattern=_TEXT)
    csv_columns: list[str] = Field(default_factory=list, max_length=300)
    regex: str | None = Field(None, max_length=2000, pattern=r"^[^\x00-\x08\x0a-\x1f\x7f]*$",
                              description="이름 있는 그룹 (?P<name>...) 사용")
    mapping: list[FieldMap] = Field(default_factory=list, max_length=40)
    event_category: str | None = Field(None, pattern=r"^[a-z_]{1,32}$", description="고정 event.category (예: network)")
    success_values: list[str] = Field(default_factory=list, max_length=20, description="event.action 이 이 값이면 outcome=success")
    failure_values: list[str] = Field(default_factory=list, max_length=20, description="… outcome=failure")
    raw_target: str = Field("parsed", pattern=r"^[a-z][a-z0-9_]{0,31}$", description="파싱한 원본 필드 전체를 넣을 객체명")

    @model_validator(mode="after")
    def _check(self):
        if self.raw_target in RESERVED_RAW:
            raise ValueError(f"raw_target '{self.raw_target}' is reserved")
        if self.type == "csv":
            if not self.csv_columns:
                raise ValueError("csv_columns required for csv parser")
            for c in self.csv_columns:
                if not re.match(_KEY, c):
                    raise ValueError(f"invalid csv column name: {c!r} (영문·숫자·_-.:@$ 만)")
        if self.type == "regex":
            if not self.regex or "(?P<" not in self.regex and "(?<" not in self.regex:
                raise ValueError("regex with named groups (?P<name>...) required")
        for v in self.success_values + self.failure_values:
            if not re.match(r"^[^\x00-\x1f\x7f]{1,64}$", v):
                raise ValueError("invalid outcome value")
        return self


class AssetCfg(BaseModel):
    """자산 정보 (설계서 17.3 assets) — PostgreSQL assets 테이블로 동기화, 경보 우선순위(14.3)에 사용."""
    product: str | None = Field(None, pattern=_LABEL, description="모델/제품명 (예: PA-3220, FG-100F)")
    os_version: str | None = Field(None, pattern=_LABEL, description="OS/펌웨어 버전 (예: PAN-OS 11.1.4)")
    criticality: Literal["critical", "high", "medium", "low"] = "medium"
    owner_dept: str | None = Field(None, pattern=_LABEL, description="담당 부서")
    hostname: str | None = Field(None, pattern=r"^[A-Za-z0-9._\-]{0,253}$")
    timezone: str = Field("Asia/Seoul", pattern=r"^[A-Za-z_]+(?:/[A-Za-z_+\-0-9]+){0,2}$")


class DeviceIn(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9._\-]{1,64}$")
    ip: IPvAnyAddress
    vendor: str | None = Field(None, pattern=_LABEL)
    site: str | None = Field(None, pattern=_LABEL)
    device_type: str | None = Field(None, pattern=_LABEL, description="firewall/waf/server/windows/switch ...")
    description: str | None = Field(None, max_length=500)
    enabled: bool = True
    collect_method: Literal["syslog", "agent"] = Field(
        "syslog", description="syslog=장비가 직접 syslog 전송 / agent=에이전트(NXLog·Fluent Bit 등)가 syslog 로 전달")
    parser_id: str | None = Field(None, pattern=r"^[a-z0-9\-]{1,40}$",
                                  description="내장 파서 ID (GET /collect/parsers). parser(사용자 지정)보다 우선")
    asset: AssetCfg = Field(default_factory=AssetCfg)
    syslog: SyslogCfg = Field(default_factory=SyslogCfg)
    snmp: SnmpCfg | None = None
    icmp: IcmpCfg | None = None
    parser: ParserCfg | None = None

    @model_validator(mode="after")
    def _check_parser_id(self):
        if self.parser_id:
            from ..services import parser_library  # 순환 import 방지
            if not parser_library.get(self.parser_id):
                raise ValueError(f"unknown parser_id '{self.parser_id}' (GET /collect/parsers 참고)")
        return self

    model_config = {"json_schema_extra": {"examples": [{
        "name": "core-sw01", "ip": "192.0.2.10", "vendor": "cisco", "site": "idc-1", "device_type": "switch",
        "syslog": {"enabled": True},
        "snmp": {"enabled": True, "version": 2, "community": "CHANGE_ME"},
        "icmp": {"enabled": True, "interval_seconds": 30},
    }]}}


class Device(DeviceIn):
    id: str
    created_at: str | None = None
    updated_at: str | None = None


class ApplyResult(BaseModel):
    devices: int
    telegraf: dict
    vector: dict
    asset_db: dict | None = None


class DeviceHealth(BaseModel):
    id: str
    name: str
    ip: str
    syslog: dict
    icmp: dict
    snmp: dict


class CollectTestResult(BaseModel):
    ok: bool
    kind: Literal["snmp", "icmp"]
    lines: list[str]
    error: str | None = None


class ParsePreviewIn(BaseModel):
    ip: IPvAnyAddress = Field(description="장비 IP (log.source.ip)")
    name: str = Field("preview", pattern=r"^[A-Za-z0-9._\-]{1,64}$")
    parser_id: str | None = Field(None, pattern=r"^[a-z0-9\-]{1,40}$", description="내장 파서 (지정 시 parser 무시)")
    parser: ParserCfg = Field(default_factory=ParserCfg)
    samples: list[str] = Field(min_length=1, max_length=20, description="원본 syslog 줄 (헤더 포함/미포함 모두 가능)")
