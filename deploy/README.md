# SIEM 단일 노드 배포 패키지 (방안 A, 테스트 서버 236 실구성 기준)

> **결론:** 이 디렉터리는 테스트 서버(이하 236)에 실제로 적용·검증된 설정과 코드를 2026-12-08 기준으로 그대로 옮긴 것입니다. 서버 고유값은 자리표시자(`__SIEM_IP__`, `__SIEM_HOST__`, `__OSD_WS__`)로 바꿔 두었습니다. 신규 장비에서는 **`tools/retarget.sh`로 자리표시자를 채운 뒤 아래 1~10단계를 순서대로** 진행하면 같은 구성이 됩니다.
> 비밀정보(비밀번호, API 키, JWT·서명 개인키, 인증서 키, Slack Webhook)는 **포함하지 않았습니다.** 신규 장비에서 새로 생성해야 합니다(3단계).

설계 근거는 상위 [`docs/`](../docs/) 설계서를 따르며, 장 번호(예: 07 15.9)는 각 파일 주석에 표시돼 있습니다.

## 0. 구성 요약

| 구성 요소 | 버전(236 실측) | 역할 | 이 패키지 위치 |
|---|---|---|---|
| Rocky Linux | 10.2 | OS | — |
| OpenSearch | 3.9.0 (단일 노드) | 저장·검색, Security(DLS/FLS/마스킹), ISM/SM | `opensearch/` |
| OpenSearch Dashboards | 3.9.0 (`workspace.enabled: true`) | 관제 화면 12종 | `dashboards/` |
| rsyslog (+gnutls) | 8.2604 | UDP/TCP 514 수신, 원본 아카이브, Vector 중계 | `rsyslog/` |
| Vector | 0.61.0 | 파싱·정규화·GeoIP·PII 마스킹 → OpenSearch | `vector/` |
| PostgreSQL | 16.16 | SOC 포털 DB(`siem`) | `db/` |
| SOC 포털 API (FastAPI) | Python 3.12, uvicorn | 탐지·사고·티켓·RBAC/JWT·운영 감시 | `backend/` |
| Nginx | 1.26.3 | 443 TLS 종단, `/soc/`·`/soc-api/`·OSD 프록시 | `nginx/` |
| 무결성 봉인/검증 | bash + openssl | 원본 아카이브 해시 체인·RSA 서명 | `sbin/`, `cron/` |

### 디렉터리 구조

```text
deploy/
├── backend/            # /opt/log-platform/backend (app/, requirements*, api.env.example)
├── db/                 # schema-001~004.sql(순서대로 적용), schema-full.sql(236 pg_dump -s, 참고용)
├── opensearch/         # opensearch.yml, systemd override, api/*.json(템플릿·파이프라인·ISM·SM·역할 export)
├── dashboards/         # opensearch_dashboards.yml, siem-dashboards.ndjson(130 객체: 대시보드 12 + SOC 내장용 12), gen_dash.py, check_dash.py
├── vector/             # vector.yaml, geo_enrich.vrl, pii_mask.vrl, tests/
├── rsyslog/            # 10-siem-receiver.conf(수집 서버), 90-forward-to-platform.conf(클라이언트 예시)
├── nginx/              # siem.conf
├── systemd/            # log-platform-api.service, siem-devgroup-sync.path/.service
├── cron/               # siem-integrity (봉인 매일 00:10, 검증 매주 월 03:30)
├── sbin/               # /usr/local/sbin: archive-seal, integrity-verify, devgroup-sync, geoip-update
├── scripts/            # os-apply.py, os-rbac*.py, create-account.py, 시험·도구 스크립트
└── tools/retarget.sh   # 자리표시자(IP·호스트명·워크스페이스 id) 일괄 치환
```

## 1. 전체 절차

```mermaid
flowchart TD
  A[0. 저장소 clone + retarget.sh] --> B[1. OS 준비·패키지 설치]
  B --> C[2. 디렉터리·계정 생성]
  C --> D[3. 인증서·비밀정보 생성]
  D --> E[4. OpenSearch 기동 + os-apply.py]
  E --> F[5. PostgreSQL + 스키마 001~004]
  F --> G[6. SOC 포털 API 배치·기동]
  G --> H[7. rsyslog·Vector 기동]
  H --> I[8. Dashboards·Nginx + 워크스페이스·대시보드 import]
  I --> J[9. 무결성·운영 작업 등록]
  J --> K[10. 계정 발급·검증]
```

| 단계 | 핵심 작업 | 완료 확인 |
|---|---|---|
| 0 | clone, `tools/retarget.sh <IP> <호스트명>` | `git diff`로 치환 확인 |
| 1 | 패키지 설치(위 버전) | `rpm -q opensearch vector …` |
| 2 | `logplatform` 계정, `/data/*` 디렉터리 | `ls -ld /data/*` |
| 3 | CA·노드·admin 인증서, JWT·서명키, 서비스 비밀번호 | 파일 권한 600/640 |
| 4 | opensearch.yml 배치 → securityadmin → `os-apply.py` | `[ok]`만 출력, `실패 0` |
| 5 | DB `siem`, 스키마 001→004 | `schema_migrations` 4행 |
| 6 | 코드 배치, venv, `api.env`, systemd | `curl 127.0.0.1:8000/api/v1/health` |
| 7 | rsyslog·Vector 설정, `vector test` | 시험 로그가 `siem-*` 인덱스에 적재 |
| 8 | OSD·Nginx, 워크스페이스 생성 → id로 재치환 → import | 대시보드 01~12 열림 |
| 9 | sbin·cron·devgroup-sync | `siem-integrity` 인덱스에 seal 문서 |
| 10 | `create-account.py`, RBAC 시험 | 로그인 후 비밀번호 변경 강제 |

## 2. 단계별 작업

### 0) 저장소 준비 및 자리표시자 치환

```bash
git clone https://github.com/dreamksd/logserver-project.git && cd logserver-project/deploy
tools/retarget.sh <신규IP> <신규호스트명>     # 워크스페이스 id(__OSD_WS__)는 8단계에서 치환
git diff --stat
```

자리표시자가 쓰인 곳은 다음과 같습니다.
- `__SIEM_IP__`: opensearch.yml `network.host`, 각 스크립트의 OpenSearch 주소, Nginx `server_name`, API·대시보드 링크
- `__SIEM_HOST__`: admin/node 인증서 DN(`opensearch.yml`의 `nodes_dn`), 운영 경보 호스트명

> 인증서 DN을 다른 형식으로 발급하면 `opensearch/opensearch.yml`의 `plugins.security.nodes_dn`·`authcz.admin_dn`도 직접 맞춰야 합니다.

### 1) OS 준비 및 패키지

공통 OS 설정(시간 동기화, 스왑 해제, `vm.max_map_count`, 리소스 제한)은 [docs/08-installation.md 16.3](../docs/08-installation.md)을 따릅니다.

```bash
dnf install -y postgresql-server nginx rsyslog rsyslog-gnutls python3.12 openssl jq
# OpenSearch / Dashboards 3.9.0: docs/08 16.5~16.6 의 공식 저장소 절차
# Vector 0.61.0: https://vector.dev/docs/setup/installation/ (RPM)
```

> 패키지 저장소 등록 방법과 오프라인(폐쇄망) 설치는 236 구축 시 기록하지 않았습니다. 각 벤더 설치 문서로 확인하세요(확인 필요).

### 2) 계정 및 디렉터리

```bash
useradd -r -m -d /var/lib/log-platform -s /sbin/nologin logplatform
install -d -m 750 /data/archive /data/integrity /data/lookup /data/rsyslog-spool
install -d -m 750 -o logplatform -g logplatform /var/lib/log-platform/vector /var/lib/log-platform/telegraf.d
install -d -m 750 -o opensearch -g opensearch /home/opensearch-snapshots    # snapshot repo(local-repo)
install -d -m 750 -o opensearch -g opensearch /home/opensearch-data         # OpenSearch 데이터(path.data) — 로그 인덱스 저장 위치
install -d -m 755 /var/lib/siem-geoip /etc/log-platform /etc/siem /etc/pki/siem
install -d -m 700 /root/siem-secrets /etc/log-platform/jwt /etc/vector/secrets
cat > /etc/sudoers.d/log-platform <<'EOF'
logplatform ALL=(root) NOPASSWD: /usr/bin/systemctl reload telegraf, /usr/bin/systemctl reload vector
Defaults:logplatform !requiretty
EOF
```

### 3) 인증서 및 비밀정보 생성

236에서 사용한 파일 위치는 아래와 같습니다. **값은 저장소에 없으며 신규 생성이 필요합니다.**

| 파일 | 용도 | 생성 |
|---|---|---|
| `/etc/opensearch/certs/{root-ca,node,admin}*.pem` | OpenSearch TLS, admin 인증서 인증 | docs/08 16.5, 07 15장(CN=`<호스트명>`) |
| `/etc/siem/root-ca.pem` | 클라이언트 측 CA (스크립트·API·OSD 공통) | `root-ca.pem` 복사 |
| `/etc/pki/siem/siem-web.{crt,key}`, `siem-web-chain.crt` | Nginx 443 | 사내 CA 발급 |
| `/etc/pki/siem/ca.crt`, `col01.{crt,key}` | rsyslog TLS(6514/TCP) | 사내 CA 발급 |
| `/etc/pki/siem/integrity-sign.{key,pub}` | 아카이브 매니페스트 서명 | `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out integrity-sign.key && openssl pkey -in integrity-sign.key -pubout -out integrity-sign.pub` (key 600) |
| `/etc/log-platform/jwt/siem-YYYYMM.{key,pub}` | 포털 JWT RS256 (최신 mtime `.key`로 서명) | 위와 같은 openssl 명령, `chown logplatform`, key 600 |
| `/etc/log-platform/api.env` | API 환경변수 (`backend/api.env.example` 참고) | `ADMIN_API_KEYS`·`INGEST_API_KEYS`는 `openssl rand -hex 32` |
| `/etc/vector/secrets/os_password` | Vector → OpenSearch(`vector_writer`) 비밀번호 | 4단계에서 정한 값, 600 |
| `/root/siem-secrets/opensearch-users.txt` | 관리용 스크립트가 읽는 내부 사용자 비밀번호 | `admin=…` 형식, 600 |

### 4) OpenSearch

```bash
cp opensearch/opensearch.yml /etc/opensearch/opensearch.yml
install -D -m 644 opensearch/opensearch.service.override.conf /etc/systemd/system/opensearch.service.d/override.conf
systemctl daemon-reload && systemctl enable --now opensearch
# Security 초기화(internal_users·roles 기본) — docs/08 16.5 7) securityadmin.sh 절차
python3 scripts/os-apply.py --dry-run && python3 scripts/os-apply.py
```

- `override.conf`는 기동 제한 시간을 900초로 늘리고, 실패하면 30초 뒤 자동 재시도합니다. 236에서 재부팅 직후 300초를 넘겨 OpenSearch가 강제 종료된 뒤 다시 뜨지 않았고, Dashboards도 503이 된 사례(2026-12-30)를 반영했습니다.
- 로그 인덱스는 `/home/opensearch-data`에 저장합니다(`path.data`). 236에서 `/`(70GB) 용량 부족으로 2026-12-30에 `/var/lib/opensearch`에서 옮겼습니다. `/var/lib/opensearch`는 패키지 기본 유닛의 `ReadWritePaths`와 힙 덤프 경로로 쓰이므로 지우지 않습니다.
- `os-apply.py`는 236에서 export한 **ingest pipeline 3, component template 5, index template 17, ISM 2, SM 1, snapshot repo, `siem_*` 역할 9, 역할 매핑**을 적용합니다. admin 인증서로 인증하므로 비밀번호가 필요 없습니다.
- 내부 사용자(`opensearch/api/internalusers_reference.json`)는 비밀번호가 필요해 자동 적용하지 않습니다. 아래 서비스 계정을 만들고 비밀번호를 3단계 파일에 넣으세요.
  - `vector_writer`, `telegraf_writer`, `logplatform_api`, `kibanaserver`
  - 예: `PUT _plugins/_security/api/internalusers/vector_writer {"password":"…"}`
- `opensearch.yml`의 감사 로그 인덱스는 `'siem-audit-security-'YYYY.MM.dd`입니다. 운영 감시(DET-OPS)가 이 이름을 조회합니다.
- 레거시 인덱스를 옮기는 `scripts/phase3-reindex-legacy.py`는 236에만 필요했던 작업입니다. 신규 장비에서는 실행하지 않습니다.

### 5) PostgreSQL

```bash
postgresql-setup --initdb && systemctl enable --now postgresql
sudo -u postgres createuser logplatform && sudo -u postgres createdb -O logplatform siem
for f in db/schema-00{1,2,3,4}.sql; do sudo -u logplatform psql -d siem -v ON_ERROR_STOP=1 -f $f; done
sudo -u logplatform psql -d siem -Atc "select version from schema_migrations order by 1"   # 001~004
```

API는 `dbname=siem host=/run/postgresql`(peer 인증)로 접속합니다. 역할 6종, 탐지룰, 파서는 **API 기동 시 자동 시드**되므로 데이터 SQL은 필요 없습니다.

### 6) SOC 포털 API

```bash
install -d -o logplatform -g logplatform /opt/log-platform
cp -r backend /opt/log-platform/backend && chown -R logplatform:logplatform /opt/log-platform/backend
python3.12 -m venv /opt/log-platform/venv
/opt/log-platform/venv/bin/pip install -r /opt/log-platform/backend/requirements.lock
install -m 640 -g logplatform backend/api.env.example /etc/log-platform/api.env   # 값 편집(3단계)
cp systemd/log-platform-api.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now log-platform-api
curl -s 127.0.0.1:8000/api/v1/health
```

- API는 `127.0.0.1:8000`에서만 수신합니다. 외부 접근은 Nginx `/soc/`(UI)와 `/soc-api/`(API)로 합니다.
- 설정 기본값은 `backend/app/config.py`에 있고 `api.env`로 덮어씁니다. 신규 장비에서 확인할 항목:
  - `OSD_PUBLIC_URL`, `OSD_WORKSPACE_PATH`, `UI_BASE_URL`
  - `OPS_HOST_NAME`, `OPS_CERT_ENDPOINTS`
  - `BREAKGLASS_USERS`
- Slack Webhook은 DB `notification_channels`에 저장합니다. 포털 **사고 대응 → 알림 채널**에서 등록하세요.

### 7) rsyslog · Vector

```bash
cp rsyslog/10-siem-receiver.conf /etc/rsyslog.d/ && systemctl restart rsyslog
install -m 755 sbin/siem-devgroup-sync /usr/local/sbin/
cp systemd/siem-devgroup-sync.{path,service} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now siem-devgroup-sync.path
cp vector/{vector.yaml,geo_enrich.vrl,pii_mask.vrl} /etc/vector/
install -m 755 sbin/siem-geoip-update /usr/local/sbin/ && /usr/local/sbin/siem-geoip-update   # DB-IP Lite(CC BY 4.0)
vector validate /etc/vector/vector.yaml
vector test /etc/vector/vector.yaml vector/tests/*.yaml      # GeoIP·PII 단위 시험
systemctl enable --now vector
```

- 수신 포트는 UDP/TCP 514와 TCP 6514(TLS)입니다. Vector는 내부 `127.0.0.1:5514`로 받습니다.
- 원본 로그는 `/data/archive/<devgroup>/<장비IP>/YYYY-MM-DD.log`에 남습니다.
- `rsyslog/90-forward-to-platform.conf`는 **로그를 보내는 쪽(클라이언트) 예시**입니다. 수집 서버에는 넣지 않습니다.
- 장비 등록은 포털 **수집 장비** 탭에서 합니다. 등록하면 `devices.csv`가 바뀌고, path unit이 rsyslog lookup을 자동 갱신합니다.
- `siem-geoip-update`는 236에서 수동 실행만 했습니다. 월 1회 cron 등록은 선택입니다.

### 8) Dashboards · Nginx · 워크스페이스

```bash
cp dashboards/opensearch_dashboards.yml dashboards/node.options /etc/opensearch-dashboards/
/usr/share/opensearch-dashboards/bin/opensearch-dashboards-keystore add opensearch.password --allow-root   # kibanaserver 비밀번호
systemctl enable --now opensearch-dashboards
cp nginx/siem.conf /etc/nginx/conf.d/ && nginx -t && systemctl enable --now nginx
```

1. 브라우저에서 `https://<IP>/`로 admin 로그인 → **워크스페이스 "보안관제" 생성**
2. 주소창 `/w/<id>/`의 id로 재치환하고 대시보드 NDJSON을 다시 생성합니다.
   ```bash
   tools/retarget.sh <신규IP> <신규호스트명> <워크스페이스id>
   python3 dashboards/gen_dash.py dashboards/siem-dashboards.ndjson   # 신규 인덱스 필드로 재생성(서버에서 실행)
   ```
3. 워크스페이스 경로로 import합니다. 워크스페이스 밖에 import하면 "Application Not Found"가 납니다.
   ```bash
   curl -s -u admin -H 'osd-xsrf: true' -F file=@dashboards/siem-dashboards.ndjson \
     "http://127.0.0.1:5601/w/<워크스페이스id>/api/saved_objects/_import?overwrite=true"
   python3 dashboards/check_dash.py dashboards/siem-dashboards.ndjson   # 집계 필드·참조 무결성·데이터 유무 점검
   ```
4. 6단계 API 파일 중 `backend/app/static/app.js`, `config.py`에도 같은 워크스페이스 id가 들어갔는지 확인하고 API를 재시작합니다.
5. 로그인 후 첫 화면을 "01 통합 보안관제 메인"으로 지정합니다. 전체 사용자에게 적용되는 Advanced settings `defaultRoute`입니다.
   ```bash
   curl -s -u admin -H 'osd-xsrf: true' -H 'content-type: application/json' \
     -d '{"changes":{"defaultRoute":"/w/<워크스페이스id>/app/dashboards#/view/siem-d01-main"}}' \
     http://127.0.0.1:5601/api/opensearch-dashboards/settings
   ```

### 9) 무결성 · 운영 작업

```bash
install -m 750 sbin/siem-archive-seal sbin/siem-integrity-verify /usr/local/sbin/
cp cron/siem-integrity /etc/cron.d/
/usr/local/sbin/siem-archive-seal "$(date +%F)"   # 수동 1회 봉인 시험
/usr/local/sbin/siem-integrity-verify             # verify ok
```

운영 감시 DET-OPS-01~11과 일일 운영 보고(09:00)는 API 내부 스케줄로 동작합니다. 별도 cron이 필요 없습니다.

### 10) 계정 발급 및 검증

```bash
python3 scripts/os-rbac.py                          # OpenSearch siem_* 역할 DLS/FLS/마스킹 재확인(멱등)
python3 scripts/create-account.py <username> <부서>  # 포털 siem_admin + OpenSearch SG-SIEM-Admin
cat /root/siem-secrets/<username>.txt               # 초기 비밀번호는 본인이 직접 확인(포털은 최초 로그인 시 변경 강제)
```

- `scripts/soc-rbac-test.sh`와 `scripts/os-rbac-test.py`는 시험용 임시 계정(`t-*`, `t-os-*`)으로 RBAC를 검증합니다. 236 기준 결과는 SOC 29/29, OS 13/13입니다.
- 시험이 끝나면 `create-account.py`가 임시 계정을 삭제합니다.
- 합성 로그가 필요하면 `scripts/loggen.py`와 `scripts/reg-sim-devices.py`를 씁니다. 장비는 `127.0.10.x`, 외부 IP는 RFC 5737 대역입니다.
  - 생성기는 자동 실행되지 않습니다. 실행할 때만 지정한 건수를 보내고 끝납니다.
  - 수집·파싱만 확인할 때는 `loggen.py --safe --count 200`을 씁니다. 단건으로 경보가 되는 로그를 뺀 정상 로그만 보냅니다.
  - `--scenarios`와 옵션 없는 기본 실행은 탐지 룰을 발동시킵니다. 활성화된 Slack 채널로 P2 이상 사고 알림이 나가므로 관제 담당자에게 먼저 알립니다.
  - 같은 초에 내용까지 같은 로그는 적재할 때 한 건으로 합쳐집니다. 건수는 원본 파일의 고유 줄 수와 비교합니다.

## 3. 운영 리스크 및 미검증 항목

| 구분 | 내용 |
|---|---|
| **미검증** | 이 패키지로 **새 장비에 처음부터 설치한 시험은 하지 않았습니다.** 내용은 236 실설정을 export한 것이고, `os-apply.py`는 236에서 `--dry-run`만 확인했습니다. |
| 단일 노드 | 이 구성은 OpenSearch 1노드입니다(복제본 0). 운영 HA는 [docs/10](../docs/10-capacity-ha.md)을 따릅니다. |
| WORM 백업 | `siem-archive-seal`은 로컬 봉인만 합니다. 백업 서버 Object Lock 전송은 미구성입니다. |
| Data Prepper | 설계서 일부는 Data Prepper 기준이지만, 236은 Vector로 구현했습니다(설계 반영 여부 결정 필요). |
| 고유값 | 자리표시자 외의 값은 직접 확인해야 합니다. 예: `server_name siem.corp.local`, 인증서 DN의 `O=Corp,C=KR`. |
| 비밀정보 | 저장소가 공개 저장소이므로 `api.env`, `secrets/`, `*.key`는 절대 커밋하지 않습니다(`.gitignore` 적용). `retarget.sh`로 치환한 작업 사본도 push하지 않습니다. |
