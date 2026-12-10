"""환경설정 — /etc/log-platform/api.env (systemd EnvironmentFile) 에서 주입."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    # OpenSearch
    os_url: str = "http://__SIEM_IP__:9200"
    os_user: str | None = None          # Security 플러그인 활성화 후 사용
    os_password: str | None = None
    os_verify_certs: bool = True
    os_ca_certs: str | None = None      # 사설 CA PEM 경로 (예: /etc/siem/root-ca.pem)
    osd_url: str = "http://__SIEM_IP__:5601"
    osd_public_url: str = "https://__SIEM_IP__"
    osd_workspace_path: str = "/w/__OSD_WS__"        # OSD workspace.enabled — 대시보드 링크는 워크스페이스 경로 필요   # 사용자 브라우저용 Dashboards 주소 (Nginx 443)

    # API 인증 (쉼표로 여러 개)
    admin_api_keys: str = ""            # 프론트엔드/관리용
    ingest_api_keys: str = ""           # REST 수집 전용 (외부 시스템에 배포)
    cors_origins: str = ""              # 예: http://__SIEM_IP__:3000

    # 검색
    max_result_window: int = 10000

    # 수집 설정 생성/반영
    gen_dir: str = "/var/lib/log-platform"
    telegraf_bin: str = "/usr/bin/telegraf"
    vector_bin: str = "/usr/bin/vector"
    telegraf_main_conf: str = "/etc/telegraf/telegraf.conf"
    reload_telegraf_cmd: str = "sudo -n /usr/bin/systemctl reload telegraf"
    reload_vector_cmd: str = "sudo -n /usr/bin/systemctl reload vector"
    apply_on_change: bool = True

    # SOC DB (PostgreSQL, 로컬 소켓 peer 인증)
    pg_dsn: str = "dbname=siem host=/run/postgresql"

    # 경보·사고 대응 (설계서 14장)
    soc_enabled: bool = True
    idx_incidents: str = "siem-incidents"
    idx_health_prefix: str = "siem-health"           # 화면 12 헬스 수집 (siem-health-YYYY.MM.dd)
    # 운영 경보 DET-OPS-* · 일일 운영 점검 (11-operations 20장)
    ops_alerts_enabled: bool = True
    ops_host_name: str = "__SIEM_HOST__"
    ops_daily_time: str = "09:00"
    breakglass_users: str = "breakglass_admin"
    ops_cert_endpoints: str = "__SIEM_IP__:9200,127.0.0.1:443"
    ops_cert_files: str = "/etc/siem/root-ca.pem"
    # ⑤ 인증 (설계서 15.5) — JWT RS256 키 디렉터리, LDAP(선택: 비우면 local 계정만)
    jwt_key_dir: str = "/etc/log-platform/jwt"
    ldap_url: str = ""                       # 예: ldaps://ad01.corp.local:636
    ldap_ca_file: str = ""                   # 사내 AD CA PEM
    ldap_user_template: str = "{username}@corp.local"   # UPN bind (또는 "CN={username},OU=Users,DC=corp,DC=local")
    idx_audit_api_prefix: str = "siem-audit-api"         # SOC API 감사 (siem-audit-api-YYYY.MM)
    ui_base_url: str = "https://__SIEM_IP__/soc/"   # Nginx 443 경유 (API 8000 은 127.0.0.1 전용)
    soc_timezone: str = "Asia/Seoul"
    business_hours: str = "09:00-18:00"          # 비업무시간 가중치·일일보고 기준 (평일)
    daily_report_time: str = "09:00"
    smtp_host: str = ""                          # 비어 있으면 이메일 채널 비활성
    smtp_port: int = 587
    smtp_starttls: bool = True
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "siem@localhost"

    # 상관분석 엔진
    engine_enabled: bool = True
    engine_tick_seconds: int = 15

    # 내부 인덱스
    idx_devices: str = "platform-collect-devices"
    idx_rules: str = "platform-correlation-rules"
    idx_dashboards: str = "platform-dashboards"
    idx_saved_searches: str = "platform-saved-searches"
    alerts_prefix: str = "alerts-correlation"

    @staticmethod
    def _split(v: str) -> list[str]:
        return [x.strip() for x in v.split(",") if x.strip()]

    @property
    def admin_keys(self) -> list[str]:
        return self._split(self.admin_api_keys)

    @property
    def ingest_keys(self) -> list[str]:
        return self._split(self.ingest_api_keys)

    @property
    def cors_list(self) -> list[str]:
        return self._split(self.cors_origins)


@lru_cache
def get_settings() -> Settings:
    return Settings()
