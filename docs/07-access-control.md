# 제15장. 사용자 인증 및 접근제어

## 15.1 접근제어 아키텍처

```mermaid
flowchart LR
    U["사용자 브라우저"] -- "HTTPS 443" --> NG["Nginx<br/>TLS 종료, 접근 IP 제한"]
    NG -- "/ → 5601" --> OSD["OpenSearch Dashboards"]
    NG -- "/soc-api → 8000 (/api/v1)" --> API["SOC API (FastAPI)"]
    OSD -- "사용자 자격 위임" --> SEC["OpenSearch Security Plugin<br/>authc: internal + LDAP<br/>authz: LDAP 그룹 → 역할"]
    API -- "LDAP bind 인증 → JWT 발급" --> AD[("Active Directory / LDAP<br/>LDAPS 636")]
    SEC -- "LDAPS 636" --> AD
    API -- "서비스 계정(최소 권한)" --> SEC
    API --> PG[("PostgreSQL<br/>users, roles, audit")]
    SEC --> AUD[("siem-audit-security-*")]
    API --> AUD2[("siem-audit-*")]
```

| 대상 | 인증(Authentication) | 인가(Authorization) |
|---|---|---|
| Dashboards/OpenSearch 사용자 | LDAP/AD(1순위), 내부 사용자 DB(비상용 break-glass 계정만) | Security 플러그인 역할(Role) ← AD 그룹(backend role) 매핑 |
| SOC Portal/API 사용자 | LDAP/AD bind → JWT(Access 30분, Refresh 8시간) | PostgreSQL RBAC (역할 → 권한) |
| 시스템 간(API Key) | API Key(해시 저장) 또는 mTLS | 키별 범위(scope) 제한 |
| 데이터 파이프라인 | 전용 내부 계정(`dataprepper_writer` 등) + TLS | 인덱스 쓰기 전용 역할 |
| OS 관리 | SSH 키 + 점프서버, sudo 감사 | 최소 권한 sudoers |

> SSO(SAML/OpenID Connect)는 Security 플러그인이 지원하므로 사내 IdP가 있으면 Dashboards에 SAML/OIDC를 적용하는 것을 권장한다[선택]. 이 경우 SOC Portal도 동일 IdP의 OIDC로 통합한다.

## 15.2 RBAC 역할 설계

| 역할 | 대상 | OpenSearch 권한 | SOC Portal 권한 |
|---|---|---|---|
| `siem_admin` (관리자) | 플랫폼 관리자 2~3명 | 클러스터 관리, 전 인덱스, Security 설정 제외 일반 관리. Security 설정은 별도 `security_manager` 역할 | 사용자·역할·룰·파서·채널·시스템 설정 전권 |
| `siem_secmgr` (보안관리자) | 보안 책임자 | 전 로그 읽기, 경보·Detector 관리, 보고서 | 룰 승인, 티켓 종결 승인, 보고서, 억제 규칙 승인 |
| `siem_analyst` (관제 담당자) | 관제요원 | 로그 인덱스 읽기, 경보 확인(Ack), Findings 조회, 대시보드 저장(Private 테넌트) | 티켓 처리·할당·메모, 억제 규칙 요청, 룰 draft 작성 |
| `siem_operator` (시스템/네트워크 운영자) | 서버·네트워크 담당 | 담당 범주 인덱스만 읽기(예: `network-*`, `fw-*` 또는 `system-*`) + DLS로 담당 자산만 | 담당 자산 관련 티켓 조회·의견 |
| `siem_viewer` (조회 사용자) | 경영진, 감사 | 대시보드 읽기 전용, `event.original` 필드 비노출(FLS), `user.name` 마스킹 | 보고서 조회 |
| `siem_auditor` (감사자) | 내부 감사 | `siem-audit-*` 읽기 (Security 감사 `siem-audit-security-*` 포함) | 감사 로그 조회 |

### 15.2.1 Security 플러그인 역할 정의 (`/etc/opensearch/opensearch-security/roles.yml`)

```yaml
_meta:
  type: "roles"
  config_version: 2

siem_analyst:
  reserved: false
  cluster_permissions:
    - "cluster_composite_ops_ro"
    - "cluster:admin/opendistro/alerting/alerts/get"
    - "cluster:admin/opendistro/alerting/alerts/ack"
    - "cluster:admin/opendistro/alerting/monitor/get"
    - "cluster:admin/opendistro/alerting/monitor/search"
  index_permissions:
    - index_patterns: ["fw-*", "security-*", "system-*", "network-*", "app-*", "unknown-syslog-*", "siem-alerts-*", "siem-parse-failed-*"]
      allowed_actions: ["read", "indices:admin/mappings/get", "indices:data/read/point_in_time/create", "indices:data/read/point_in_time/delete"]
  tenant_permissions:
    - tenant_patterns: ["global_tenant"]
      allowed_actions: ["kibana_all_read"]

siem_operator_network:
  reserved: false
  cluster_permissions: ["cluster_composite_ops_ro"]
  index_permissions:
    - index_patterns: ["network-*", "fw-*"]
      allowed_actions: ["read"]

siem_operator_server:
  reserved: false
  cluster_permissions: ["cluster_composite_ops_ro"]
  index_permissions:
    - index_patterns: ["system-*"]
      allowed_actions: ["read"]
      # 문서 단위 보안(DLS): 담당 자산 그룹만 조회
      dls: '{"terms": {"siem.asset.owner": ["${attr.ldap.department}"]}}'

siem_viewer:
  reserved: false
  cluster_permissions: ["cluster_composite_ops_ro"]
  index_permissions:
    - index_patterns: ["fw-*", "security-*", "system-*", "network-*", "app-*", "siem-alerts-*"]
      allowed_actions: ["read"]
      fls: ["~event.original"]            # 원문 필드 숨김
      masked_fields: ["user.name", "source.ip::/\\.\\d+$/::.***"]   # 계정 해시 마스킹, IP 마지막 옥텟 마스킹
  tenant_permissions:
    - tenant_patterns: ["global_tenant"]
      allowed_actions: ["kibana_all_read"]

siem_auditor:
  reserved: false
  cluster_permissions: ["cluster_composite_ops_ro"]
  index_permissions:
    - index_patterns: ["siem-audit-*"]   # siem-audit-security-*(Security 감사) + siem-audit-YYYY.MM(SOC API 감사)
      allowed_actions: ["read"]

dataprepper_writer_role:
  reserved: false
  cluster_permissions: ["cluster_monitor", "indices:admin/template/get", "indices:admin/index_template/get"]
  index_permissions:
    - index_patterns: ["fw-*", "security-*", "system-*", "network-*", "app-*", "unknown-syslog-*", "siem-parse-failed-*"]
      allowed_actions: ["crud", "create_index", "indices:admin/mapping/put"]
```

> - `masked_fields`의 정규식 치환 표기(`field::/regex/::replacement`)와 DLS의 사용자 속성 치환은 Security 플러그인 문서의 문법을 따른다.
>   **테스트 서버(OpenSearch 3.9.0) 검증 결과:** 내부 사용자 속성 `${attr.internal.department}` DLS, FLS `~event.original`, `user.name` 해시 마스킹, `source.ip` 정규식 마스킹(`10.10.10.***`)이 모두 동작함.
>   단, 마스킹된 `ip` 타입 필드에 대한 집계(terms)는 400 오류, 원값 term 검색은 0건 — 원값은 노출되지 않으나 `siem_viewer` 대시보드의 IP 집계 패널은 실패하므로 조회 사용자용 대시보드에서는 IP 집계를 빼거나 마스킹 대상에서 제외한다.
> - LDAP을 쓰지 않는 경우(15.3.1) DLS는 `${attr.internal.department}`, LDAP 연동 시 `${attr.ldap.department}` 로 바꾼다.
> - 15.2 표의 `siem_admin`(클러스터·전 인덱스 관리, Security 설정 제외)과 `siem_secmgr`(전 로그 읽기 + 경보 조회) 역할도 같은 방식으로 정의한다. Security REST API는 `plugins.security.restapi.roles_enabled`(기본 `all_access`, `security_rest_api_access`) 역할만 호출할 수 있으므로 `siem_admin`에 `cluster_all`/`indices_all`을 줘도 Security 설정은 변경할 수 없다.
> - 경보 확인·Detector 관리 권한은 Security 플러그인에 포함된 사전 정의 역할(`alerting_ack_alerts`, `alerting_full_access`, `security_analytics_read_access`, `security_analytics_full_access`, `notifications_read_access` 등)을 함께 매핑하는 방식을 우선 사용한다.

### 15.2.2 역할 매핑 (`roles_mapping.yml`)

```yaml
_meta:
  type: "rolesmapping"
  config_version: 2

all_access:
  reserved: false
  backend_roles: ["SG-SIEM-Admin"]
  users: ["breakglass_admin"]
siem_analyst:
  backend_roles: ["SG-SIEM-Analyst"]
alerting_ack_alerts:
  backend_roles: ["SG-SIEM-Analyst"]
security_analytics_read_access:
  backend_roles: ["SG-SIEM-Analyst", "SG-SIEM-SecMgr"]
alerting_full_access:
  backend_roles: ["SG-SIEM-SecMgr", "SG-SIEM-Admin"]
security_analytics_full_access:
  backend_roles: ["SG-SIEM-SecMgr", "SG-SIEM-Admin"]
siem_operator_network:
  backend_roles: ["SG-SIEM-NetOps"]
siem_operator_server:
  backend_roles: ["SG-SIEM-SysOps"]
siem_viewer:
  backend_roles: ["SG-SIEM-Viewer"]
siem_auditor:
  backend_roles: ["SG-SIEM-Auditor"]
dataprepper_writer_role:
  users: ["dataprepper_writer"]
kibana_user:
  backend_roles: ["SG-SIEM-Analyst", "SG-SIEM-SecMgr", "SG-SIEM-NetOps", "SG-SIEM-SysOps", "SG-SIEM-Viewer", "SG-SIEM-Auditor"]
```

> 운영 환경에서는 `all_access`를 일상 계정에 매핑하지 않는다. 관리자도 평소에는 `siem_admin`(Security 설정 제외)으로 작업하고, `all_access`는 break-glass 계정에 한정한다.
> 테스트 서버 구현: `SG-SIEM-Admin` → `siem_admin`(+ `alerting_full_access`, `security_analytics_full_access`, `kibana_user`). 위 예시처럼 `SG-SIEM-Admin`을 `all_access`에 매핑하지 않는다. Security 설정은 내장 `admin` 계정·관리자 인증서로만 변경한다.

## 15.3 LDAP / Active Directory 연동

`/etc/opensearch/opensearch-security/config.yml` (발췌):

```yaml
_meta:
  type: "config"
  config_version: 2
config:
  dynamic:
    http:
      anonymous_auth_enabled: false
    authc:
      internal_auth:
        http_enabled: true
        transport_enabled: true
        order: 0
        http_authenticator: { type: basic, challenge: false }
        authentication_backend: { type: intern }
      ldap_auth:
        http_enabled: true
        transport_enabled: false
        order: 1
        http_authenticator: { type: basic, challenge: false }
        authentication_backend:
          type: ldap
          config:
            enable_ssl: true
            enable_start_tls: false
            pemtrustedcas_filepath: /etc/opensearch/certs/corp-ad-ca.crt
            verify_hostnames: true
            hosts: ["ad01.corp.local:636", "ad02.corp.local:636"]
            bind_dn: "CN=svc-siem-ldap,OU=Service Accounts,DC=corp,DC=local"
            password: "CHANGE_ME"
            userbase: "OU=Users,DC=corp,DC=local"
            usersearch: "(sAMAccountName={0})"
            username_attribute: "sAMAccountName"
    authz:
      ldap_roles:
        http_enabled: true
        transport_enabled: false
        authorization_backend:
          type: ldap
          config:
            enable_ssl: true
            pemtrustedcas_filepath: /etc/opensearch/certs/corp-ad-ca.crt
            hosts: ["ad01.corp.local:636", "ad02.corp.local:636"]
            bind_dn: "CN=svc-siem-ldap,OU=Service Accounts,DC=corp,DC=local"
            password: "CHANGE_ME"
            userbase: "OU=Users,DC=corp,DC=local"
            usersearch: "(sAMAccountName={0})"
            username_attribute: "sAMAccountName"
            rolebase: "OU=SIEM Groups,DC=corp,DC=local"
            rolesearch: "(member={0})"
            userroleattribute: null
            userrolename: "disabled"
            rolename: "cn"
            resolve_nested_roles: false
            skip_users: ["admin", "kibanaserver", "dataprepper_writer", "breakglass_admin"]
```

설정 반영(관리자 인증서 사용):

```bash
sudo /usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh \
  -cd /etc/opensearch/opensearch-security/ -icl -nhnv \
  -cacert /etc/opensearch/certs/ca.crt \
  -cert /etc/opensearch/certs/admin.crt -key /etc/opensearch/certs/admin.key \
  -h siem-os01.corp.local
```

- AD 서비스 계정(`svc-siem-ldap`)은 읽기 전용, 비밀번호 만료 정책 예외 시 별도 관리 절차 수립.
- 그룹 명명: `SG-SIEM-<Role>` 으로 AD에서 관리 → 인사 이동 시 그룹 변경만으로 권한 반영.
- LDAP 장애 대비: 내부 DB의 break-glass 계정 1개(봉인 보관, 사용 시 즉시 경보 — 감사 로그 기반 탐지 룰 `DET-OPS-01`).

### 15.3.1 LDAP을 사용하지 않는 경우 (내부 계정 운영)

AD가 없거나 연동하지 않기로 한 환경(테스트 서버 결정: 2026-12-08)은 다음과 같이 운영한다.

| 구분 | 방식 |
|---|---|
| SOC Portal | 로컬 계정(PostgreSQL `users`, scrypt 해시). 초기·재설정 비밀번호는 `must_change_pw` — 변경 전에는 본인 계정 API(`/auth/me`, `/auth/password`, `/auth/logout`)만 허용 |
| OpenSearch / Dashboards | Security 플러그인 내부 사용자(`internal_users`)에 `backend_roles: ["SG-SIEM-<Role>"]`과 `attributes: {"department": "<부서>"}`를 직접 지정 → 15.2.2 역할 매핑·DLS를 그대로 사용 |
| 계정 생애주기 | 두 곳의 계정을 함께 생성·변경·삭제해야 함. 포털 '권한 재검토'(미사용 90일·잠김) 월 1회 점검 |
| 보완 통제 | 내부 계정은 MFA가 없으므로 Nginx 접근 IP 제한(15.4)을 함께 적용. OpenSearch 내부 사용자 비밀번호 정책은 운영 규정으로 관리 |
| break-glass | 사용하지 않는 경우에도 `DET-OPS-01`은 지정 계정명(`breakglass_admin`)의 사용을 감시하는 tripwire로 유지 |

## 15.4 TLS 통신 암호화

| 구간 | 프로토콜 | 인증서 |
|---|---|---|
| 사용자 ↔ Nginx | HTTPS TLS 1.2/1.3 | 사내 공인/사설 CA 서버 인증서 (`siem.corp.local`) |
| Nginx ↔ Dashboards/API | localhost (동일 서버) | — (분리 배치 시 TLS) |
| Dashboards/API/DP ↔ OpenSearch | HTTPS | SIEM 내부 CA 발급 노드 인증서 |
| OpenSearch 노드 간 | Transport TLS | 노드 인증서 (`nodes_dn` 검증) |
| Agent ↔ Collector | Fluent Forward over TLS + shared_key | Collector 서버 인증서 |
| Syslog 장비 ↔ rsyslog | TLS 6514 (지원 장비) | Collector 서버 인증서 |
| Fluent Bit/DP ↔ Kafka | SASL_SSL | 브로커 인증서 |
| API ↔ PostgreSQL | TLS (`sslmode=verify-full`) | DB 서버 인증서 |
| OpenSearch/API ↔ AD | LDAPS | 사내 AD CA |

인증서 생성 절차는 [16.13절](08-installation.md#1613-tls-인증서-구성)에 있다. 정책: RSA 3072 또는 ECDSA P-256, 유효기간 서버 1년(CA 10년), 만료 30일 전 경보.

Nginx TLS 설정(발췌):

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name siem.corp.local;
    ssl_certificate     /etc/pki/siem/siem-web.crt;
    ssl_certificate_key /etc/pki/siem/siem-web.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header X-Content-Type-Options nosniff always;

    allow 10.10.200.0/24;   # SOC 전용망
    deny  all;

    location / {
        proxy_pass http://127.0.0.1:5601;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
    # SOC API는 별도 접두어 /soc-api/ 로 노출한다. Dashboards는 /api/* (saved_objects, status 등)와
    # /api/v1/{auth,alerts,rules,configuration,...}(Security·Alerting 플러그인)를 사용하므로, 17.2절 SOC API
    # (Base /api/v1: /auth, /alerts, /rules ...)를 같은 호스트의 /api/ 아래에 두면 경로가 충돌한다.
    # 외부 /soc-api/<path> → FastAPI /api/v1/<path> (OpenAPI 문서: /soc-api/docs → 앱에서 docs_url 조정)
    # SOC API: X-Forwarded-For 는 클라이언트 값을 이어 붙이지 않고 실제 접속 IP 로 덮어쓴다
    # (API Key 허용 IP·감사 로그 출발지 위조 방지). FastAPI(uvicorn)는 127.0.0.1:8000 에만 바인딩
    location = /soc-api/auth/login {
        limit_req zone=soc_login burst=5 nodelay;      # limit_req_zone ... zone=soc_login:10m rate=5r/m;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8000/api/v1/auth/login;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
    location /soc-api/ {
        limit_req zone=soc_api burst=100 nodelay;      # rate=50r/s
        proxy_pass http://127.0.0.1:8000/api/v1/;
        proxy_set_header X-Forwarded-For $remote_addr;
        client_max_body_size 20m;
    }
    # SOC Portal UI(정적 파일) — UI 는 /soc/ 로 열렸을 때 API 를 /soc-api 로 호출
    location /soc/ {
        proxy_pass http://127.0.0.1:8000/ui/;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

## 15.5 API 인증 및 접근제어

| 항목 | 설계 |
|---|---|
| 사용자 토큰 | `POST /api/v1/auth/login`(로컬 scrypt 또는 LDAP bind) → JWT(HS256 대신 **RS256**, 키 로테이션), `sub`, `roles`, `exp`, `jti`. Access 30분 / Refresh 8시간(1회용, 사용 시 재발급). 서명키 `/etc/log-platform/jwt/*.key`(서비스 계정만 읽기, 최신 키 서명·전체 공개키 검증, `kid`=파일명) |
| 토큰 폐기 | 로그아웃 시 `jti`를 Redis/PostgreSQL 차단 목록에 등록 (구현: PostgreSQL `revoked_tokens`) |
| 데이터 범위 | `siem_operator`는 `incident:scoped` — 사고 엔터티(`ip:`/`host:`)가 담당 부서 자산(`assets.owner_dept`)과 일치하는 사고만 조회. 범위 밖은 존재 노출 없이 404 |
| 시스템 API Key | `X-API-Key` 헤더, DB에는 `sha256(key)`만 저장, scope(`alerts:ingest`, `incidents:read` 등), 만료일, 허용 IP |
| 인가 | FastAPI Dependency로 엔드포인트별 권한 검사(`require_perm("incident:update")`) |
| 입력 검증 | Pydantic 모델, 크기 제한, OpenSearch 쿼리 직접 전달 금지(서버 측 템플릿만 허용) |
| 속도 제한 | Nginx `limit_req` (로그인 5r/m, API 50r/s) |
| CORS | SOC Portal 도메인만 허용 |
| 감사 | 모든 변경 API(POST/PUT/PATCH/DELETE)는 감사 로그 기록(15.6절) |

```python
# app/security/deps.py (발췌)
from fastapi import Depends, HTTPException, Security
from fastapi.security import HTTPBearer, APIKeyHeader

bearer = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

def require_perm(perm: str):
    async def checker(cred=Security(bearer), api_key=Security(api_key_header)):
        principal = await authenticate(cred, api_key)          # JWT 검증 또는 API Key 해시 조회
        if perm not in principal.permissions:
            raise HTTPException(status_code=403, detail="forbidden")
        return principal
    return checker
```

## 15.6 감사 로그 (Audit Log)

| 대상 | 수집 방법 | 저장 |
|---|---|---|
| OpenSearch 접근·설정 변경 | Security 플러그인 Audit logging(`plugins.security.audit.type: internal_opensearch`), REST/Transport 카테고리: `FAILED_LOGIN`, `AUTHENTICATED`(선택), `MISSING_PRIVILEGES`, `GRANTED_PRIVILEGES`(관리 API 한정), `SSL_EXCEPTION`, `INDEX_EVENT`(삭제·설정 변경), Compliance: 설정 변경 기록 | `siem-audit-security-YYYY.MM.dd` (`plugins.security.audit.config.index`로 변경, ISM `siem-meta-365d`) |
| SOC API 사용자 행위 | 미들웨어: 사용자, 역할, 원격 IP, 메서드, 경로, 대상 ID, 변경 전/후(diff), 결과 | PostgreSQL `audit_logs` + `siem-audit-*` |
| OS 관리자 작업 | auditd(sudo, 설정 파일 watch), 점프서버 세션 기록 | `system-linux-audit-*` |
| 룰·파서 변경 | Git 커밋 이력 + 배포 이력 테이블 | Git, PostgreSQL `deployments` |

Audit 범위 설정(`/etc/opensearch/opensearch-security/audit.yml` 발췌):

```yaml
_meta:
  type: "audit"
  config_version: 2
config:
  enabled: true
  audit:
    enable_rest: true
    disabled_rest_categories: ["AUTHENTICATED", "GRANTED_PRIVILEGES"]
    enable_transport: false
    resolve_indices: true
    log_request_body: false
    ignore_users: ["kibanaserver", "dataprepper_writer"]
  compliance:
    enabled: true
    internal_config: true
    write_log_diffs: true
    read_watched_fields: {}
    write_watched_indices: ["siem-alerts-*"]
```

> `AUTHENTICATED`/`GRANTED_PRIVILEGES` 이벤트는 양이 매우 많아 기본 비활성화하고, 로그인 이력은 Dashboards 로그인 이벤트와 SOC API 로그인 기록으로 관리한다. 감사 범위는 규정 요구사항에 맞춰 조정한다.

## 15.7 계정 접속 이력 관리

- SOC Portal: `login_history`(사용자, 시각, IP, User-Agent, 결과, 실패 사유) — 5회 연속 실패 시 15분 잠금.
- Dashboards: Security 감사 로그의 `FAILED_LOGIN` + Nginx 액세스 로그(사용자명은 Basic/세션 기반으로 추출 불가하므로 감사 로그로 보완).
- 관리 화면: 사용자별 최근 접속, 미사용 90일 계정 자동 비활성화 대상 목록, 분기별 권한 재검토 보고서.

## 15.8 민감정보 마스킹

| 단계 | 방법 | 대상 |
|---|---|---|
| 수집·파싱(저장 전) | Data Prepper `substitute_string`(정규식 치환) | 주민등록번호, 카드번호, 계좌번호 패턴, URL 쿼리의 `password=`/`token=` 값 |
| 저장(조회 시) | Security 플러그인 **Field masking**(해시/정규식), **FLS** | `user.name`, `source.ip`(조회 사용자), `event.original` |
| 표시 | 대시보드 위젯에서 민감 필드 미노출 | — |
| 내보내기 | CSV 보고서 생성 시 역할별 마스킹 적용 | — |

마스킹 정규식(예) — 오탐·누락 검증 후 적용:

| 대상 | 정규식 | 치환 |
|---|---|---|
| 주민등록번호 | `\b\d{6}-?[1-4]\d{6}\b` | `******-*******` |
| 카드번호 | `\b(?:\d{4}[- ]?){3}\d{4}\b` | `****-****-****-****` |
| 휴대폰번호 | `\b01[016789]-?\d{3,4}-?\d{4}\b` | `010-****-****` |
| URL 비밀값 | `(?i)(password|passwd|pwd|token|secret)=([^&\s]+)` | `$1=***` |

> 테스트 서버 구현(Vector 구성): 위 정규식을 `remap` 변환(`/etc/vector/pii_mask.vrl`, 위치: GeoIP 보강 다음·인덱스 라우팅 전)으로 `message`, `event.original`, `url.*`에 적용하고, 치환된 필드 목록을 `siem.pii_masked`에 기록한다. 원문은 rsyslog 원본 아카이브(15.9 봉인)에 남으므로 조사 시 대조할 수 있다. 19자리 일련번호처럼 경계가 맞지 않는 숫자열은 카드번호로 치환되지 않음을 단위 테스트로 확인함.

> 저장 전 마스킹은 원문 복원이 불가능하므로 침해조사 시 필요한 정보(예: 공격 페이로드의 숫자열)가 손실될 수 있다. 개인정보 보호 요구와 조사 필요성을 비교해 대상 필드를 확정한다.

## 15.9 로그 위변조 방지 및 무결성 검증

> 테스트 서버 구현(2026-12-08): `/usr/local/sbin/siem-archive-seal`(매일 00:10) · `siem-integrity-verify`(매주 월 03:30, `/etc/cron.d/siem-integrity`).
> 검증 결과는 `siem-integrity` 인덱스(`integrity.type: seal|verify`)에 기록하고, `status: fail`이면 SOC API 운영 감시가 `DET-OPS-11`(Critical)로 사고를 생성한다.
> 파일 변조·체인 변조 탐지를 시험으로 확인함. WORM 전송과 HSM 서명키는 미구성(서버 파일 키, root 600).

```mermaid
flowchart LR
    RAW["원본 아카이브 파일<br/>/data/archive/.../2026-12-04.log"] --> GZ["일 마감 gzip"]
    GZ --> H["SHA-256 계산"]
    H --> CH["해시 체인<br/>H_n = SHA256(file_hash_n || H_n-1)"]
    CH --> SIG["매니페스트 서명<br/>openssl dgst -sha256 -sign"]
    SIG --> WORM[("백업 서버 WORM 영역<br/>(MinIO Object Lock 등)")]
    CH --> IDX[("siem-integrity 인덱스<br/>매니페스트 기록")]
    VER["주기 검증 배치"] --> WORM
    VER -- "불일치 시 Critical 경보" --> ALERT["SOC API"]
```

| 통제 | 구현 |
|---|---|
| 원본 보존 | rsyslog 원본 파일은 수집 즉시 기록, 파서 결과와 별개 |
| 해시 체인 | 일 마감(00:10) 배치가 파일별 SHA-256 + 직전 체인값을 결합한 체인 해시를 매니페스트에 기록 |
| 전자서명 | 매니페스트를 SIEM 서명키(HSM 또는 오프라인 보관 키)로 서명 |
| 변경 불가 저장 | MinIO **Object Lock(Compliance 모드)** 또는 WORM 스토리지에 보관[선택] |
| 이벤트 단위 | `event.id`(SHA-256 지문)로 개별 이벤트 원문 대조 가능 |
| 인덱스 보호 | Warm 단계 `read_only`, 인덱스 삭제 권한은 ISM과 `siem_admin`만, 삭제 API 감사 |
| 정기 검증 | 주 1회 매니페스트 서명·체인 재계산 검증, 결과를 감사 보고서에 포함 |

일 마감 해시 체인 스크립트(예):

```bash
#!/usr/bin/env bash
# /opt/siem/bin/archive-seal.sh  — 전일 원본 아카이브 봉인
set -euo pipefail
DAY=$(date -d yesterday +%F)
ARC=/data/archive
MAN=/data/integrity/manifest-${DAY}.txt
PREV=$(tail -n1 /data/integrity/chain.log 2>/dev/null | awk '{print $2}' || true)
PREV=${PREV:-GENESIS}

find "$ARC" -type f -name "${DAY}.log" -exec gzip -9 {} \;
: > "$MAN"
while IFS= read -r f; do
  sha256sum "$f" >> "$MAN"
done < <(find "$ARC" -type f -name "${DAY}.log.gz" | sort)

MAN_HASH=$(sha256sum "$MAN" | awk '{print $1}')
CHAIN=$(printf '%s%s' "$MAN_HASH" "$PREV" | sha256sum | awk '{print $1}')
echo "${DAY} ${CHAIN} ${MAN_HASH}" >> /data/integrity/chain.log
openssl dgst -sha256 -sign /etc/pki/siem/integrity-sign.key -out "${MAN}.sig" "$MAN"
rsync -a "$MAN" "${MAN}.sig" /data/integrity/chain.log siem-bak01:/worm/integrity/
```
