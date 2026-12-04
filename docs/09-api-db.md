# 제17장. API 및 데이터베이스 설계

## 17.1 SOC 애플리케이션 구성

```mermaid
flowchart TB
    subgraph API["siem-api (FastAPI)"]
        R1["auth 라우터"]
        R2["alerts 라우터"]
        R3["incidents 라우터"]
        R4["rules 라우터"]
        R5["parsers / assets / suppressions"]
        R6["reports 라우터"]
        R7["search proxy (템플릿 쿼리)"]
        R8["admin / audit / health"]
        SVC["Service Layer<br/>dedup · priority · assignment · notifier"]
        REPO["Repository Layer<br/>SQLAlchemy / opensearch-py"]
    end
    W1["siem-correlator<br/>(Python 워커)"]
    W2["siem-worker<br/>(보고서·알림·TI 수집 배치)"]
    PG[("PostgreSQL")]
    OS[("OpenSearch")]
    RD[("Redis/Valkey [선택]")]
    R1 & R2 & R3 & R4 & R5 & R6 & R7 & R8 --> SVC --> REPO
    REPO --> PG
    REPO --> OS
    SVC --> RD
    W1 --> OS
    W1 --> API
    W2 --> PG
    W2 --> OS
```

### 17.1.1 소스 구조

```text
siem-api/
├── app/
│   ├── main.py                 # FastAPI 앱, 미들웨어(감사, CORS, 요청ID)
│   ├── config.py               # pydantic-settings (환경변수)
│   ├── security/               # LDAP 인증, JWT, API Key, 권한 의존성
│   ├── routers/                # auth, alerts, incidents, rules, parsers, assets, suppressions, reports, search, admin
│   ├── schemas/                # Pydantic 모델 (요청/응답)
│   ├── models/                 # SQLAlchemy ORM
│   ├── services/               # dedup, priority, assignment, notifier, report, rule_deployer
│   ├── clients/                # opensearch.py, ldap.py, smtp.py, teams.py, slack.py
│   └── audit/                  # 감사 미들웨어
├── alembic/                    # DB 마이그레이션
├── correlator/                 # 상관분석 엔진 (rules/*.py)
├── tests/                      # pytest (단위/통합)
└── pyproject.toml
siem-content/                   # 별도 Git 저장소 (Detection/Config as Code)
├── parsers/                    # Data Prepper 파이프라인 조각 + 샘플 로그 + 기대 결과
├── opensearch/                 # templates, ism, ingest, snapshot JSON
├── detections/                 # monitors/*.json, sigma/*.yml, py/*.py, 메타 YAML
├── dashboards/                 # Saved Objects NDJSON
└── ci/                         # 파서 테스트, 룰 린트, 배포 스크립트
```

## 17.2 REST API 설계

공통: Base path `/api/v1`, JSON, UTC ISO-8601 시각, 페이지네이션 `?page=&size=`(최대 200), 오류 형식 `{"error": {"code": "...", "message": "...", "request_id": "..."}}`. OpenAPI 문서는 `/api/docs`(관리자만 접근).

| 영역 | Method | Endpoint | 설명 | 권한 |
|---|---|---|---|---|
| 인증 | POST | `/auth/login` | LDAP 인증 → Access/Refresh JWT | 공개 |
| | POST | `/auth/refresh` | 토큰 갱신 | 로그인 |
| | POST | `/auth/logout` | 토큰 폐기 | 로그인 |
| | GET | `/auth/me` | 내 정보·권한 | 로그인 |
| 경보 | POST | `/alerts/ingest` | 탐지 엔진 Webhook 수신 (단건/배열) | API Key `alerts:ingest` |
| | GET | `/alerts` | 경보 목록(필터: severity, status, rule_id, entity, 기간) | `alert:read` |
| | GET | `/alerts/{id}` | 경보 상세 + 원본 이벤트 링크 | `alert:read` |
| | PATCH | `/alerts/{id}` | 상태 변경(ack, false_positive) | `alert:update` |
| | POST | `/alerts/{id}/incident` | 티켓 생성 또는 기존 티켓 연결 | `incident:create` |
| 사고/티켓 | GET | `/incidents` | 목록(상태, 우선순위, 담당자, SLA 위반) | `incident:read` |
| | POST | `/incidents` | 수동 생성 | `incident:create` |
| | GET | `/incidents/{id}` | 상세(경보, 타임라인, 이력, 첨부) | `incident:read` |
| | PATCH | `/incidents/{id}` | 상태·우선순위·담당자 변경 | `incident:update` |
| | POST | `/incidents/{id}/comments` | 메모 추가 | `incident:update` |
| | POST | `/incidents/{id}/attachments` | 증거 첨부(해시 저장) | `incident:update` |
| | POST | `/incidents/{id}/close` | 종결 요청/승인 | `incident:close` |
| | GET | `/incidents/{id}/report` | 사고 보고서 PDF/HTML | `report:read` |
| 탐지 룰 | GET/POST | `/rules` | 룰 목록/등록(draft) | `rule:read` / `rule:write` |
| | PUT | `/rules/{id}` | 룰 수정(새 버전 생성) | `rule:write` |
| | POST | `/rules/{id}/approve` | 승인 → 배포 대상 | `rule:approve` |
| | POST | `/rules/{id}/deploy` | OpenSearch(모니터/Detector) 또는 Correlator 배포 | `rule:deploy` |
| | POST | `/rules/{id}/test` | 과거 N시간 데이터로 드라이런 결과 반환 | `rule:write` |
| 억제 | GET/POST/DELETE | `/suppressions` | 예외(화이트리스트) 관리, 만료일 필수 | `suppression:*` |
| 파서 | GET/POST | `/parsers` | 파서 메타·버전 | `parser:*` |
| 자산 | GET/POST/PUT | `/assets` | 자산 레지스트리(IP, 호스트명, 유형, 중요도, 담당, 타임존) | `asset:*` |
| | POST | `/assets/import` | CSV 일괄 등록 | `asset:write` |
| 검색 | POST | `/search/entity` | 엔티티(IP/계정/호스트) 통합 타임라인(서버측 템플릿 쿼리) | `alert:read` |
| 보고서 | GET | `/reports/daily?date=` | 일일 관제 보고 | `report:read` |
| | GET | `/reports/attack-layer` | ATT&CK Navigator 레이어 JSON | `report:read` |
| 관리 | GET/POST | `/admin/users`, `/admin/roles` | 사용자·역할(로컬 매핑) | `admin` |
| | GET/POST | `/admin/channels` | 알림 채널 | `admin` |
| | GET | `/admin/audit` | 감사 로그 조회 | `audit:read` |
| 상태 | GET | `/healthz`, `/readyz` | 헬스체크(DB/OpenSearch 연결) | 내부 |

### 17.2.1 경보 수신 스키마 (`POST /alerts/ingest`)

```json
{
  "source_engine": "alerting",
  "rule_id": "DET-001",
  "rule_name": "SSH Brute Force",
  "severity": "high",
  "detected_at": "2026-12-04T01:22:01Z",
  "window": { "start": "2026-12-04T01:17:01Z", "end": "2026-12-04T01:22:01Z" },
  "entities": { "source.ip": "203.0.113.5", "host.hostname": "web-prd-01", "user.name": null },
  "evidence": { "count": 37, "distinct_users": 4, "query_ref": "system-linux-*" },
  "mitre": [ { "tactic": "TA0006", "technique": "T1110.001" } ],
  "raw": {}
}
```

```python
# app/routers/alerts.py (발췌)
from fastapi import APIRouter, Depends
from app.schemas.alert import AlertIngest, AlertIngestResult
from app.security.deps import require_perm
from app.services import dedup, priority, incidents, notifier

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])

@router.post("/ingest", response_model=list[AlertIngestResult])
async def ingest(payload: AlertIngest | list[AlertIngest], principal=Depends(require_perm("alerts:ingest"))):
    items = payload if isinstance(payload, list) else [payload]
    results = []
    for a in items:
        if await dedup.is_suppressed(a):
            results.append(AlertIngestResult(status="suppressed")); continue
        existing = await dedup.find_open(a)                     # dedup_key + 30분
        if existing:
            await dedup.bump(existing, a)
            results.append(AlertIngestResult(status="merged", alert_id=existing.id)); continue
        score, prio = await priority.score(a)                   # 14.3절 공식
        alert = await incidents.create_alert(a, score, prio)
        incident = await incidents.group_or_create(alert)       # 14.5절 엔티티 그룹핑
        await notifier.dispatch(alert, incident)                # 우선순위별 채널
        results.append(AlertIngestResult(status="created", alert_id=alert.id, incident_id=incident.id))
    return results
```

## 17.3 데이터베이스 설계 (PostgreSQL)

### 17.3.1 ER 다이어그램

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : has
    ROLES ||--o{ USER_ROLES : granted
    ROLES ||--o{ ROLE_PERMISSIONS : includes
    USERS ||--o{ LOGIN_HISTORY : logs
    USERS ||--o{ INCIDENTS : assigned
    DETECTION_RULES ||--o{ RULE_VERSIONS : versions
    DETECTION_RULES ||--o{ ALERTS : triggers
    ALERTS }o--o{ INCIDENTS : "incident_alerts"
    INCIDENTS ||--o{ INCIDENT_HISTORY : records
    INCIDENTS ||--o{ INCIDENT_COMMENTS : has
    INCIDENTS ||--o{ ATTACHMENTS : has
    ASSETS ||--o{ ALERTS : "affected"
    SUPPRESSIONS }o--|| DETECTION_RULES : "scoped to"
    PARSERS ||--o{ PARSER_VERSIONS : versions
    NOTIFICATION_CHANNELS ||--o{ NOTIFICATION_LOG : sends
    SHIFTS }o--|| USERS : "on duty"
    API_KEYS }o--|| USERS : "owned by"

    USERS {
        uuid id PK
        text username UK
        text display_name
        text email
        text source
        bool active
        timestamptz last_login
    }
    ROLES {
        int id PK
        text name UK
        text description
    }
    DETECTION_RULES {
        text id PK
        text name
        text engine
        text severity
        text status
        text_array mitre_techniques
        int current_version
    }
    ALERTS {
        bigint id PK
        text rule_id FK
        text dedup_key
        text severity
        int priority_score
        text priority
        text status
        jsonb entities
        int occurrence_count
        timestamptz first_seen
        timestamptz last_seen
    }
    INCIDENTS {
        bigint id PK
        text ticket_no UK
        text title
        text priority
        text status
        uuid assignee FK
        timestamptz sla_ack_due
        timestamptz sla_resolve_due
        timestamptz acked_at
        timestamptz closed_at
    }
    INCIDENT_HISTORY {
        bigint id PK
        bigint incident_id FK
        uuid actor
        text action
        jsonb before
        jsonb after
        timestamptz at
    }
    ASSETS {
        bigint id PK
        inet ip
        text hostname
        text asset_type
        text vendor
        text product
        text criticality
        text owner_dept
        text timezone
        text devgroup
    }
    SUPPRESSIONS {
        bigint id PK
        text rule_id FK
        jsonb match
        text reason
        uuid requested_by
        uuid approved_by
        timestamptz expires_at
    }
```

### 17.3.2 DDL (핵심 테이블)

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username      text UNIQUE NOT NULL,
  display_name  text,
  email         text,
  source        text NOT NULL DEFAULT 'ldap' CHECK (source IN ('ldap','local')),
  active        boolean NOT NULL DEFAULT true,
  last_login    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (id serial PRIMARY KEY, name text UNIQUE NOT NULL, description text, ldap_group text);
CREATE TABLE permissions (code text PRIMARY KEY, description text);
CREATE TABLE role_permissions (role_id int REFERENCES roles(id) ON DELETE CASCADE,
                               perm text REFERENCES permissions(code), PRIMARY KEY (role_id, perm));
CREATE TABLE user_roles (user_id uuid REFERENCES users(id) ON DELETE CASCADE,
                         role_id int REFERENCES roles(id), PRIMARY KEY (user_id, role_id));

CREATE TABLE detection_rules (
  id                text PRIMARY KEY,                 -- DET-001
  name              text NOT NULL,
  description       text,
  engine            text NOT NULL CHECK (engine IN ('alerting','sa','sa_correlation','python')),
  severity          text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  status            text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','test','prod','tuning','disabled')),
  mitre_tactics     text[] NOT NULL DEFAULT '{}',
  mitre_techniques  text[] NOT NULL DEFAULT '{}',
  data_sources      text[] NOT NULL DEFAULT '{}',
  owner             uuid REFERENCES users(id),
  current_version   int NOT NULL DEFAULT 1,
  external_id       text,                            -- OpenSearch monitor_id / detector_id
  updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE rule_versions (
  rule_id     text REFERENCES detection_rules(id) ON DELETE CASCADE,
  version     int,
  definition  jsonb NOT NULL,                        -- 모니터 JSON / Sigma YAML(텍스트) / Python 모듈 경로
  git_commit  text,
  created_by  uuid REFERENCES users(id),
  approved_by uuid REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (rule_id, version)
);

CREATE TABLE assets (
  id           bigserial PRIMARY KEY,
  ip           inet,
  hostname     text,
  asset_type   text NOT NULL,                        -- firewall, server, switch ...
  vendor       text, product text, os_version text,
  devgroup     text,                                 -- rsyslog 그룹(fw, ips, network ...)
  criticality  text NOT NULL DEFAULT 'medium' CHECK (criticality IN ('critical','high','medium','low')),
  owner_dept   text,
  timezone     text NOT NULL DEFAULT 'Asia/Seoul',
  expected_silence_minutes int NOT NULL DEFAULT 15,  -- DET-025 허용 무수신 시간
  collect_enabled boolean NOT NULL DEFAULT true,
  UNIQUE (ip, hostname)
);
CREATE INDEX ON assets USING gist (ip inet_ops);

CREATE TABLE alerts (
  id               bigserial PRIMARY KEY,
  rule_id          text REFERENCES detection_rules(id),
  source_engine    text NOT NULL,
  dedup_key        text NOT NULL,
  severity         text NOT NULL,
  priority_score   int  NOT NULL,
  priority         text NOT NULL CHECK (priority IN ('P1','P2','P3','P4')),
  status           text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acked','false_positive','closed')),
  entities         jsonb NOT NULL,
  evidence         jsonb,
  mitre            jsonb,
  asset_id         bigint REFERENCES assets(id),
  occurrence_count int NOT NULL DEFAULT 1,
  first_seen       timestamptz NOT NULL,
  last_seen        timestamptz NOT NULL,
  os_doc_ref       text                              -- siem-alerts 인덱스 문서 ID
);
CREATE UNIQUE INDEX alerts_open_dedup ON alerts (dedup_key) WHERE status IN ('open','acked');
CREATE INDEX alerts_entities_gin ON alerts USING gin (entities jsonb_path_ops);
CREATE INDEX alerts_time ON alerts (last_seen DESC);

CREATE TABLE incidents (
  id               bigserial PRIMARY KEY,
  ticket_no        text UNIQUE NOT NULL,             -- INC-YYYYMMDD-NNNN
  title            text NOT NULL,
  priority         text NOT NULL,
  status           text NOT NULL DEFAULT 'NEW'
                   CHECK (status IN ('NEW','ASSIGNED','INVESTIGATING','FALSE_POSITIVE','CONTAINMENT',
                                     'ERADICATION','RECOVERY','RESOLVED','CLOSED')),
  assignee         uuid REFERENCES users(id),
  category         text,
  summary          text,
  root_cause       text,
  sla_ack_due      timestamptz,
  sla_resolve_due  timestamptz,
  acked_at         timestamptz,
  resolved_at      timestamptz,
  closed_at        timestamptz,
  closed_by        uuid REFERENCES users(id),
  created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE incident_alerts (incident_id bigint REFERENCES incidents(id) ON DELETE CASCADE,
                              alert_id bigint REFERENCES alerts(id), PRIMARY KEY (incident_id, alert_id));

CREATE TABLE incident_history (           -- append-only
  id           bigserial PRIMARY KEY,
  incident_id  bigint NOT NULL REFERENCES incidents(id),
  actor        uuid REFERENCES users(id),
  action       text NOT NULL,              -- status_change, assign, comment, attach, merge ...
  before       jsonb, after jsonb,
  at           timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE incident_comments (id bigserial PRIMARY KEY, incident_id bigint REFERENCES incidents(id),
                                author uuid REFERENCES users(id), body text NOT NULL,
                                created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE attachments (id bigserial PRIMARY KEY, incident_id bigint REFERENCES incidents(id),
                          filename text, storage_path text, sha256 char(64) NOT NULL, size_bytes bigint,
                          uploaded_by uuid REFERENCES users(id), uploaded_at timestamptz DEFAULT now());

CREATE TABLE suppressions (
  id           bigserial PRIMARY KEY,
  rule_id      text REFERENCES detection_rules(id),  -- NULL = 전체 룰
  match        jsonb NOT NULL,                       -- {"source.ip":"10.10.50.20"} 등
  reason       text NOT NULL,
  requested_by uuid REFERENCES users(id),
  approved_by  uuid REFERENCES users(id),
  expires_at   timestamptz NOT NULL,                 -- 무기한 예외 금지
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE parsers (id text PRIMARY KEY, source_type text, method text, log_type text,
                      current_version text, sample_count int, updated_at timestamptz DEFAULT now());

CREATE TABLE shifts (id bigserial PRIMARY KEY, user_id uuid REFERENCES users(id),
                     starts_at timestamptz, ends_at timestamptz, role text);

CREATE TABLE notification_channels (id serial PRIMARY KEY, name text, type text
                     CHECK (type IN ('email','slack','teams','webhook','sms')),
                     config jsonb NOT NULL, min_priority text NOT NULL DEFAULT 'P2', enabled boolean DEFAULT true);
CREATE TABLE notification_log (id bigserial PRIMARY KEY, channel_id int REFERENCES notification_channels(id),
                     alert_id bigint, incident_id bigint, status text, error text, sent_at timestamptz DEFAULT now());

CREATE TABLE api_keys (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text, key_sha256 char(64) UNIQUE,
                       scopes text[] NOT NULL, allowed_cidrs cidr[], owner uuid REFERENCES users(id),
                       expires_at timestamptz, last_used timestamptz, revoked boolean DEFAULT false);

CREATE TABLE login_history (id bigserial PRIMARY KEY, username text, ip inet, user_agent text,
                            success boolean, reason text, at timestamptz DEFAULT now());

CREATE TABLE audit_logs (           -- append-only, 1년 보관 후 아카이브
  id          bigserial PRIMARY KEY,
  at          timestamptz NOT NULL DEFAULT now(),
  actor       text, actor_roles text[], ip inet,
  method      text, path text, target_type text, target_id text,
  before      jsonb, after jsonb, result int, request_id text
);
```

append-only 보장(감사·이력 테이블 UPDATE/DELETE 금지):

```sql
CREATE OR REPLACE FUNCTION deny_mutation() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'append-only table: %', TG_TABLE_NAME; END; $$ LANGUAGE plpgsql;
CREATE TRIGGER audit_logs_ro BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION deny_mutation();
CREATE TRIGGER incident_history_ro BEFORE UPDATE OR DELETE ON incident_history FOR EACH ROW EXECUTE FUNCTION deny_mutation();
-- 애플리케이션 DB 계정(siem_app)에는 해당 테이블 INSERT/SELECT만 부여
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs, incident_history FROM siem_app;
```

### 17.3.3 PostgreSQL 운영 설정

| 항목 | 값 |
|---|---|
| 인증 | `pg_hba.conf`: `hostssl siemdb siem_app 127.0.0.1/32 scram-sha-256` |
| 암호화 | `ssl = on`, 원격 접속 시 `sslmode=verify-full` |
| 백업 | `pg_dump -Fc siemdb` 매일 01:30, WAL 아카이브(`archive_mode = on`) — PITR |
| 보존 | `alerts` 1년, `audit_logs` 1년 후 CSV 아카이브(해시) [가정] |
| 튜닝 | `shared_buffers = 25% RAM`, `effective_cache_size = 50% RAM`, `work_mem = 16MB` [가정] |

## 17.4 OpenSearch 연계 인덱스 (애플리케이션 생성)

| 인덱스 | 생성 주체 | 용도 |
|---|---|---|
| `siem-alerts-YYYY.MM` | SOC API(모든 엔진 경보 미러), Correlator | 대시보드 집계(화면 1, 3, 5, 10) |
| `siem-incidents` | SOC API(티켓 상태 미러, 단일 인덱스 upsert) | 대시보드 진행 사고 현황 |
| `siem-audit-YYYY.MM` | SOC API 감사 미들웨어 | 감사 조회 |
| `siem-health-YYYY.MM.dd` | Health 수집기 | 화면 12 |
| `siem-ti-ioc` | TI 수집기 | IOC 저장(만료일 필드), 소급 검색 |
| `siem-integrity` | 봉인 배치 | 아카이브 매니페스트 |

## 17.5 외부 연동 인터페이스

| 대상 | 방식 | 용도 |
|---|---|---|
| AD/LDAP | LDAPS | 인증·그룹 |
| ITSM(변경관리) | REST API [확인 필요: 사내 시스템] | 작업 승인 이력 조회(DET-004, 014 오탐 감소) |
| 인사 시스템 | DB 뷰/CSV 일일 동기화 | `user.department`, 퇴직자 계정 탐지 |
| 자산관리(CMDB) | REST/CSV | `assets` 동기화 |
| 메일/메신저 | SMTP, Webhook | 알림 |
| 방화벽/NAC/AD 관리 API | REST | SOAR 대응 액션[선택] |
