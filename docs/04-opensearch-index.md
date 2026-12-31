# 제9~10장. OpenSearch 상세 구성 및 인덱스·보존 설계

## 9. OpenSearch 상세 구성 설계

### 9.1 1 node 구성 (표준안)

| 항목 | 설정 | 근거 |
|---|---|---|
| 노드 역할 | `cluster_manager`, `data`, `ingest` 겸용 | 단일 노드 |
| 디스커버리 | `discovery.type: single-node` | 단일 노드 부트스트랩 |
| JVM Heap | 물리 메모리의 50% 이하, 최대 31 GB (64 GB 서버 → `-Xms31g -Xmx31g`) | 나머지는 OS 페이지 캐시(Lucene 파일) |
| 메모리 잠금 | `bootstrap.memory_lock: true` + systemd `LimitMEMLOCK=infinity` | 스왑 방지 |
| 데이터 경로 | `/data/opensearch` (XFS, NVMe SSD, 별도 LV) | I/O 분리 |
| 스냅샷 경로 | `path.repo: ["/backup/opensearch"]` (NFS 마운트) | 9.6절 |
| Replica | 0 | 1 노드에서는 replica 배치 불가(배치 시 Yellow) |
| 보안 | Security 플러그인 활성, TLS(Transport/HTTP), 데모 설정 미사용 | 15장 |

`/etc/opensearch/opensearch.yml`:

```yaml
cluster.name: siem-prod
node.name: siem-os01
node.roles: [ cluster_manager, data, ingest ]

path.data: /data/opensearch
path.logs: /var/log/opensearch
path.repo: ["/backup/opensearch"]

network.host: 10.10.120.11
http.port: 9200
transport.port: 9300
discovery.type: single-node

bootstrap.memory_lock: true

# ---- 디스크 워터마크 ----
cluster.routing.allocation.disk.threshold_enabled: true
cluster.routing.allocation.disk.watermark.low: 80%
cluster.routing.allocation.disk.watermark.high: 85%
cluster.routing.allocation.disk.watermark.flood_stage: 90%

# ---- 샤드/검색 보호 ----
cluster.max_shards_per_node: 1500
search.max_buckets: 65535
indices.query.bool.max_clause_count: 4096
action.destructive_requires_name: true

# ---- Security plugin (TLS) ----
plugins.security.ssl.transport.pemcert_filepath: certs/os01.crt
plugins.security.ssl.transport.pemkey_filepath: certs/os01.pk8.key
plugins.security.ssl.transport.pemtrustedcas_filepath: certs/ca.crt
plugins.security.ssl.transport.enforce_hostname_verification: true
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: certs/os01.crt
plugins.security.ssl.http.pemkey_filepath: certs/os01.pk8.key
plugins.security.ssl.http.pemtrustedcas_filepath: certs/ca.crt
plugins.security.ssl.http.enabled_protocols: ["TLSv1.3", "TLSv1.2"]
plugins.security.allow_default_init_securityindex: true
plugins.security.authcz.admin_dn:
  - "CN=siem-admin,OU=SOC,O=Corp,C=KR"
plugins.security.nodes_dn:
  - "CN=siem-os*.corp.local,OU=SOC,O=Corp,C=KR"
plugins.security.audit.type: internal_opensearch
# 기본값 security-auditlog-YYYY.MM.dd 는 로그용 security-* 템플릿·ISM(14일)에 걸리므로 이름 변경
plugins.security.audit.config.index: "'siem-audit-security-'YYYY.MM.dd"
plugins.security.enable_snapshot_restore_privilege: true
plugins.security.check_snapshot_restore_write_privileges: true
plugins.security.restapi.roles_enabled: ["all_access", "security_rest_api_access"]
plugins.security.system_indices.enabled: true
```

`/etc/opensearch/jvm.options.d/heap.options`:

```text
-Xms31g
-Xmx31g
```

> OpenSearch 3.x는 Java 21 이상이 필요하며 RPM 패키지에 JDK가 번들되어 있다. 별도 JDK를 쓰는 경우 `OPENSEARCH_JAVA_HOME`을 지정한다.

### 9.2 OpenSearch Dashboards 구성

`/etc/opensearch-dashboards/opensearch_dashboards.yml`:

```yaml
server.host: "127.0.0.1"          # Nginx 리버스 프록시 뒤에 위치
server.port: 5601
server.name: "siem-dashboards"
server.publicBaseUrl: "https://siem.corp.local"

opensearch.hosts: ["https://siem-os01.corp.local:9200"]
opensearch.ssl.verificationMode: full
opensearch.ssl.certificateAuthorities: ["/etc/opensearch-dashboards/certs/ca.crt"]
opensearch.username: "kibanaserver"
opensearch.password: "${OSD_SERVER_PASSWORD}"     # keystore 사용 권장
opensearch.requestHeadersAllowlist: ["securitytenant", "Authorization"]

opensearch_security.multitenancy.enabled: true
opensearch_security.multitenancy.tenants.preferred: ["Global", "Private"]
opensearch_security.readonly_mode.roles: ["siem_viewer"]
opensearch_security.cookie.secure: true
opensearch_security.session.ttl: 28800000          # 8시간
opensearch_security.session.keepalive: true

uiSettings:
  overrides:
    "dateFormat:tz": "Asia/Seoul"
    "theme:darkMode": true
    "timepicker:timeDefaults": "{ \"from\": \"now-24h\", \"to\": \"now\" }"
```

비밀번호는 평문 대신 keystore에 저장한다:

```bash
sudo -u opensearch-dashboards /usr/share/opensearch-dashboards/bin/opensearch-dashboards-keystore create
sudo -u opensearch-dashboards /usr/share/opensearch-dashboards/bin/opensearch-dashboards-keystore add opensearch.password
```

Dashboards에서 활용하는 기본 번들 플러그인(OpenSearch 프로젝트 배포본 기준):

| 플러그인 | SIEM 용도 |
|---|---|
| Discover / Visualize / Dashboards | 검색·시각화 |
| Security Analytics | Sigma 룰 기반 Detector, Findings, Correlation |
| Alerting | Query/Bucket/Document-level Monitor, Trigger |
| Notifications | Slack, Teams, Email(SMTP), Webhook 채널 |
| Index Management | ISM 정책, Rollover, Snapshot Management |
| Query Workbench | SQL/PPL 질의 |
| Maps | 국가/좌표 기반 공격 지도 |
| Reporting | 대시보드 PDF/PNG/CSV 보고서 예약 |
| Notebooks / Observability | 분석 노트(사고 조사 기록) |

### 9.3 Shard / Replica 정책

| 원칙 | 값 |
|---|---|
| 목표 샤드 크기 | 10~50 GB (로그 검색 기준 20~40 GB 권장) |
| 일 인덱스 primary 수 | `ceil(일일 인덱스 크기 GB / 30)`, 최소 1 |
| Replica | 1 node: 0 / 클러스터: 1 (Hot), 0~1 (Warm) |
| 노드당 샤드 수 | 힙 1 GB당 20개 이하 권장(경험칙) — 31 GB 힙 기준 ≤ 600 |
| 소형 소스 | 일 1 GB 미만 소스는 주간(weekly) 인덱스 또는 그룹 인덱스로 통합 |

1 node 표준안 샤드 예산 [가정: 2,000 EPS]:

| 인덱스 그룹 | 일 저장량 | 주기 | Primary | 30일 샤드 수 |
|---|---|---|---|---|
| fw-* (2개 벤더) | 40 GB | 일 | 1~2 | 90 |
| security-ids/waf/vpn | 10 GB | 일 | 1 | 90 |
| system-linux/-audit/-windows | 25 GB | 일 | 1 | 90 |
| network-* (4종) | 4 GB | 주 | 1 | 20 |
| app-* (5종) | 8 GB | 일/주 | 1 | 80 |
| siem-* (alerts, parse-failed, audit, health) | 1 GB | 일/주 | 1 | 60 |
| **합계** | **약 88 GB** | | | **약 430** (≤ 600 OK) |

### 9.4 검색 성능 최적화

| 영역 | 조치 |
|---|---|
| 매핑 | 집계·필터 대상은 `keyword`, 전문 검색은 `message`(text)만. `event.original`은 `index:false` |
| 동적 매핑 | `dynamic_templates`로 문자열을 `keyword`(`ignore_above: 1024`)로 강제, 미지정 하위 객체는 `dynamic: false`(예: `app.*` 원천 JSON 보존용) |
| Refresh | `refresh_interval: 15s` (실시간성 30초 목표 내). 대량 재처리 시 `-1` 후 복원 |
| 세그먼트 | Warm 전환 시 `force_merge` 1 segment, `read_only` |
| 압축 | `index.codec: best_compression` (zstd 계열 코덱은 custom-codecs 플러그인 번들 여부 확인 후 선택 [확인 필요]) |
| 쿼리 | 시간 범위 필수(대시보드 기본 24h), `wildcard`/선행 와일드카드 지양, `term`/`terms` 필터 우선, 대시보드 위젯 수 15개 이하 |
| 집계 | 고카디널리티 집계(`source.ip` Top N)는 `size` 제한, 장기 추세는 **Index Rollup**(일 단위 요약 인덱스) 사용 |
| 캐시 | 요청 캐시(request cache)는 읽기 전용(Warm) 인덱스에서 효과적 |
| 쿼리 보호 | `search.default_search_timeout: 60s`, `search.max_buckets`, 사용자별 동시 쿼리 제한은 Nginx/Dashboards 계층에서 |
| 모니터링 | Slow log: `index.search.slowlog.threshold.query.warn: 5s` |

### 9.5 대용량 로그 처리 방안

1. **Bulk 최적화**: Data Prepper `bulk_size` 5~15 MB, 워커 수 = vCPU의 50% 내외에서 시작해 실측 조정.
2. **색인 부하 분리**: 클러스터에서는 Hot 노드만 색인, Warm 노드는 검색 전용. Coordinating 노드로 대시보드 쿼리 분리.
3. **백프레셔**: OpenSearch 429 발생 시 Data Prepper 재시도 → 버퍼 → Kafka 적체로 흡수(Kafka lag 모니터링).
4. **Translog**: `index.translog.durability: request`(기본, 무손실) 유지. 성능 부족 시 `async` + `sync_interval: 5s`는 유실 위험을 수용하는 경우에만 [선택].
5. **불필요 로그 필터링**: 수집 단계에서 Debug 레벨·헬스체크 액세스 로그(`/health`, LB 프로브) 드롭 — 단, 보안상 의미 없음이 확인된 항목에 한정하고 원본 아카이브에는 남긴다.
6. **요약(Rollup) / Transform**: 방화벽 트래픽은 1분 단위 `source.ip, destination.ip, destination.port, siem.action` 집계 인덱스를 생성해 장기 추세 분석.
7. **수평 확장 경로**: 1 node → (1) Data Prepper 분리 → (2) 3노드 클러스터(replica 1) → (3) Hot/Warm 분리 → (4) 전용 Cluster Manager.

### 9.6 Snapshot 및 백업

```bash
# 백업 서버 NFS를 OpenSearch 노드에 마운트 (opensearch 사용자 UID/GID 일치 필요)
echo 'siem-bak01:/export/opensearch /backup/opensearch nfs4 defaults,_netdev,hard,noatime 0 0' | sudo tee -a /etc/fstab
sudo mkdir -p /backup/opensearch && sudo mount -a && sudo chown opensearch:opensearch /backup/opensearch
```

```json
PUT _snapshot/siem-nfs
{
  "type": "fs",
  "settings": { "location": "/backup/opensearch", "compress": true, "max_snapshot_bytes_per_sec": "200mb" }
}
```

Snapshot Management(SM) 정책 — 매일 02:30 KST 생성, 14일 보존:

```json
POST _plugins/_sm/policies/siem-daily
{
  "description": "SIEM 일일 스냅샷",
  "creation": {
    "schedule": { "cron": { "expression": "30 2 * * *", "timezone": "Asia/Seoul" } },
    "time_limit": "3h"
  },
  "deletion": {
    "schedule": { "cron": { "expression": "0 5 * * *", "timezone": "Asia/Seoul" } },
    "condition": { "max_age": "14d", "max_count": 40, "min_count": 7 }
  },
  "snapshot_config": {
    "date_format": "yyyy-MM-dd-HH:mm",
    "timezone": "Asia/Seoul",
    "indices": "fw-*,security-*,system-*,network-*,app-*,siem-*",
    "repository": "siem-nfs",
    "ignore_unavailable": "true",
    "include_global_state": "false",
    "partial": "true"
  },
  "notification": {
    "channel": { "id": "soc-email-channel" },
    "conditions": { "creation": false, "deletion": false, "failure": true }
  }
}
```

| 백업 대상 | 방법 | 주기 | 보존 |
|---|---|---|---|
| 로그 인덱스 | SM 정책 스냅샷 (증분) | 일 1회 | 14일 |
| Alerting 모니터/Detector/ISM/대시보드 | Git(Saved Objects export, 모니터 JSON) + 스냅샷(시스템 인덱스는 버전별 복원 제약 확인) | 변경 시 | 영구(Git) |
| Security 설정 | `securityadmin.sh -backup` | 변경 시 + 주 1회 | 12개월 |
| PostgreSQL | `pg_dump -Fc` + WAL 아카이브 | 일 1회 | 35일 |
| 원본 로그 아카이브 | rsyslog 파일 gzip + SHA-256 매니페스트 → 백업 서버 rsync | 일 1회 | 1년 이상[선택] |
| 설정 파일 | `/etc/opensearch`, `/etc/fluent-bit`, `/opt/data-prepper/pipelines` → Git | 변경 시 | 영구 |

## 10. 인덱스 및 데이터 보존 설계

### 10.1 Index Naming 규칙

```
<category>-<product>[-<subtype>]-<yyyy.MM.dd | yyyy.ww>
```

| 규칙 | 내용 |
|---|---|
| 문자 | 소문자, 숫자, 하이픈(-)만 사용. 언더스코어/대문자 금지 |
| category | `fw`, `security`, `system`, `network`, `app`, `siem`(시스템 내부) |
| product | 벤더/제품 또는 로그 유형 (`paloalto`, `linux`, `cisco` …) |
| 날짜 | `@timestamp`(UTC) 기준 일자 `yyyy.MM.dd`, 저용량은 ISO 주차 `xxxx.ww` |
| 별칭(Alias) | 범주 단위 조회용 alias: `logs-fw`, `logs-security`, `logs-system`, `logs-network`, `logs-app` |
| Index Pattern(Dashboards) | `fw-*`, `security-*`, `system-*`, `network-*`, `app-*`, `fw-*,security-*,system-*,network-*,app-*`(전체) |

| 인덱스명 (prefix) | 로그 유형 | 주기 | 보존 |
|---|---|---|---|
| `fw-paloalto-*` | Palo Alto 방화벽 | 일 | 14일 |
| `fw-fortigate-*` | FortiGate 방화벽 | 일 | 14일 |
| `fw-checkpoint-*` | Check Point 방화벽 | 일 | 14일 |
| `security-ids-*` | IPS/IDS (Suricata, 상용 IPS) | 일 | 14일 |
| `security-waf-*` | WAF | 일 | 14일 |
| `security-vpn-*` | IPsec/SSL VPN | 일 | 14일 |
| `security-av-*` | 백신/EPP | 주 | 14일+ |
| `security-nac-*` | NAC | 주 | 14일+ |
| `security-dlp-*` | DLP | 주 | 14일+ |
| `security-email-*` | 이메일 보안 | 일 | 14일 |
| `security-webproxy-*` | 웹 보안/프록시 | 일 | 14일 |
| `system-linux-*` | Linux syslog/secure | 일 | 14일 |
| `system-linux-audit-*` | Linux auditd | 일 | 14일 |
| `system-windows-*` | Windows 이벤트/Sysmon | 일 | 14일 |
| `system-metrics-*` | 자원 사용률 | 일 | 14일 |
| `network-cisco-*` | Cisco 스위치/라우터 | 주 | 14일+ |
| `network-hpe-*` | HPE 스위치 | 주 | 14일+ |
| `network-switch-*` | 기타 스위치(벤더 미분리 시) | 주 | 14일+ |
| `network-lb-*` | L4/L7 | 일 | 14일 |
| `network-dns-*` | DNS 질의 | 일 | 14일 |
| `network-dhcp-*` | DHCP | 주 | 14일+ |
| `app-web-*` | Apache/Nginx | 일 | 14일 |
| `app-db-*` | DB 감사 | 일 | 14일 |
| `app-k8s-*` | Kubernetes 감사/컨테이너 | 일 | 14일 |
| `app-docker-*` | Docker | 일 | 14일 |
| `app-virt-*` | 가상화 | 주 | 14일+ |
| `app-cloud-*` | 클라우드 감사 | 일 | 14일 |
| `app-biz-*` | 업무 애플리케이션 | 일 | 14일 |
| `unknown-syslog-*` | 미식별 장비 | 일 | 14일 |
| `siem-alerts-*` | 탐지 경보(자체 상관엔진 포함) | 월 | 1년[가정] |
| `siem-parse-failed-*` | 파싱 실패 | 일 | 14일 |
| `siem-audit-*` | SOC API/운영자 감사 로그 | 월 | 1년[가정] |
| `siem-health-*` | 수집 상태 하트비트·EPS | 일 | 14일 |

> "14일+" = 주간 인덱스는 인덱스 생성 후 14일에 삭제된다. 주 후반 데이터는 14일을 채우지 못하므로, 주간 인덱스를 도입할 때는 일 단위로 바꾸거나 기간을 늘린다.

### 10.2 인덱스 템플릿 (Composable Index Template)

컴포넌트 템플릿 — 공통 설정:

```json
PUT _component_template/siem-settings
{
  "template": {
    "settings": {
      "index.number_of_shards": 1,
      "index.number_of_replicas": 0,
      "index.refresh_interval": "15s",
      "index.codec": "best_compression",
      "index.mapping.total_fields.limit": 2000,
      "index.default_pipeline": "siem-common",
      "index.query.default_field": ["message"],
      "index.search.slowlog.threshold.query.warn": "5s",
      "index.indexing.slowlog.threshold.index.warn": "2s"
    }
  }
}
```

컴포넌트 템플릿 — ECS 공통 매핑 + 요구 필드명 alias:

```json
PUT _component_template/siem-ecs-mappings
{
  "template": {
    "mappings": {
      "dynamic_templates": [
        { "strings_as_keyword": {
            "match_mapping_type": "string",
            "mapping": { "type": "keyword", "ignore_above": 1024 } } }
      ],
      "properties": {
        "@timestamp":  { "type": "date" },
        "message":     { "type": "text" },
        "tags":        { "type": "keyword" },
        "event": { "properties": {
          "id":        { "type": "keyword" },
          "code":      { "type": "keyword" },
          "category":  { "type": "keyword" },
          "type":      { "type": "keyword" },
          "action":    { "type": "keyword" },
          "outcome":   { "type": "keyword" },
          "severity":  { "type": "long" },
          "created":   { "type": "date" },
          "ingested":  { "type": "date" },
          "original":  { "type": "keyword", "index": false, "doc_values": false }
        }},
        "source": { "properties": {
          "ip":   { "type": "ip", "ignore_malformed": true },
          "port": { "type": "integer", "ignore_malformed": true },
          "bytes":{ "type": "long" },
          "geo":  { "properties": {
            "country_iso_code": { "type": "keyword" },
            "country_name":     { "type": "keyword" },
            "city_name":        { "type": "keyword" },
            "location":         { "type": "geo_point" } } } } },
        "destination": { "properties": {
          "ip":   { "type": "ip", "ignore_malformed": true },
          "port": { "type": "integer", "ignore_malformed": true },
          "bytes":{ "type": "long" },
          "geo":  { "properties": {
            "country_iso_code": { "type": "keyword" },
            "location":         { "type": "geo_point" } } } } },
        "network": { "properties": {
          "transport": { "type": "keyword" },
          "protocol":  { "type": "keyword" },
          "bytes":     { "type": "long" } } },
        "user":     { "properties": { "name": { "type": "keyword" }, "domain": { "type": "keyword" } } },
        "host":     { "properties": { "hostname": { "type": "keyword" }, "ip": { "type": "ip" } } },
        "observer": { "properties": {
          "name": { "type": "keyword" }, "type": { "type": "keyword" },
          "vendor": { "type": "keyword" }, "product": { "type": "keyword" }, "ip": { "type": "ip" } } },
        "url":      { "properties": { "original": { "type": "keyword", "ignore_above": 4096,
                        "fields": { "text": { "type": "text" } } } } },
        "process":  { "properties": { "name": { "type": "keyword" },
                        "command_line": { "type": "keyword", "ignore_above": 8192,
                          "fields": { "text": { "type": "text" } } } } },
        "threat":   { "properties": {
          "tactic":    { "properties": { "id": { "type": "keyword" }, "name": { "type": "keyword" } } },
          "technique": { "properties": { "id": { "type": "keyword" }, "name": { "type": "keyword" } } } } },
        "siem": { "properties": {
          "log_type":     { "type": "keyword" },
          "severity_id":  { "type": "byte" },
          "severity":     { "type": "keyword" },
          "action":       { "type": "keyword" },
          "parser":       { "type": "keyword" },
          "parse_status": { "type": "keyword" },
          "ingest_time":  { "type": "date" },
          "asset": { "properties": { "criticality": { "type": "keyword" }, "owner": { "type": "keyword" } } } } },

        "timestamp":        { "type": "alias", "path": "@timestamp" },
        "event_id":         { "type": "alias", "path": "event.id" },
        "source_ip":        { "type": "alias", "path": "source.ip" },
        "destination_ip":   { "type": "alias", "path": "destination.ip" },
        "source_port":      { "type": "alias", "path": "source.port" },
        "destination_port": { "type": "alias", "path": "destination.port" },
        "protocol":         { "type": "alias", "path": "network.transport" },
        "username":         { "type": "alias", "path": "user.name" },
        "hostname":         { "type": "alias", "path": "host.hostname" },
        "device_name":      { "type": "alias", "path": "observer.name" },
        "device_type":      { "type": "alias", "path": "observer.type" },
        "event_type":       { "type": "alias", "path": "event.category" },
        "severity":         { "type": "alias", "path": "siem.severity" },
        "action":           { "type": "alias", "path": "siem.action" }
      }
    }
  }
}
```

> `raw_log`(→`event.original`)은 `index:false`이므로 alias 대상에서 제외했다(검색 불가 필드). `message`는 이름이 동일하므로 alias 불필요.

인덱스 템플릿:

```json
PUT _index_template/siem-logs
{
  "index_patterns": ["fw-*", "security-*", "system-*", "network-*", "app-*", "unknown-syslog-*"],
  "priority": 100,
  "composed_of": ["siem-settings", "siem-ecs-mappings"],
  "template": {
    "aliases": { "logs-all": {} }
  },
  "_meta": { "owner": "soc", "version": 1 }
}
```

고용량 인덱스는 우선순위가 더 높은 템플릿으로 샤드 수만 재정의한다:

```json
PUT _index_template/siem-fw-paloalto
{
  "index_patterns": ["fw-paloalto-*"],
  "priority": 200,
  "composed_of": ["siem-settings", "siem-ecs-mappings"],
  "template": {
    "settings": { "index.number_of_shards": 2 },
    "aliases": { "logs-all": {}, "logs-fw": {} }
  }
}
```

### 10.3 Index Lifecycle Management (ISM)

OpenSearch의 수명주기 관리는 **ISM(Index State Management)** 플러그인으로 수행한다(Elasticsearch ILM과 다른 API).

#### 10.3.1 1 node 표준안 — 14일 보존 정책

```mermaid
stateDiagram-v2
    [*] --> hot: 인덱스 생성(일 단위)
    hot --> warm: min_index_age 2d
    warm --> delete: min_index_age 14d
    delete --> [*]
    note right of hot: 쓰기/검색\nrefresh 15s
    note right of warm: read_only\nforce_merge 1 segment
```

```json
PUT _plugins/_ism/policies/siem-logs-14d
{
  "policy": {
    "description": "SIEM 로그 14일 보존 (1 node: 논리적 hot/warm)",
    "default_state": "hot",
    "states": [
      {
        "name": "hot",
        "actions": [],
        "transitions": [ { "state_name": "warm", "conditions": { "min_index_age": "2d" } } ]
      },
      {
        "name": "warm",
        "actions": [
          { "retry": { "count": 3, "backoff": "exponential", "delay": "10m" },
            "read_only": {} },
          { "retry": { "count": 3, "backoff": "exponential", "delay": "30m" },
            "force_merge": { "max_num_segments": 1 } }
        ],
        "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "14d" } } ]
      },
      {
        "name": "delete",
        "actions": [ { "delete": {} } ],
        "transitions": []
      }
    ],
    "ism_template": [
      { "index_patterns": ["fw-*", "security-*", "system-*", "network-*", "app-*",
                           "unknown-syslog-*", "siem-parse-failed-*", "siem-health-*"],
        "priority": 100 }
    ]
  }
}
```

`siem-alerts-*`, `siem-audit-*`는 별도 정책 `siem-meta-365d`(delete 365d)를 적용한다.

> - Security 플러그인 감사 로그의 기본 인덱스명 `security-auditlog-YYYY.MM.dd`는 `security-*` 패턴(로그용 템플릿, `siem-logs-14d`)과 겹쳐 14일 후 삭제된다. 그래서 9.1절에서 `plugins.security.audit.config.index`를 `'siem-audit-security-'YYYY.MM.dd`로 바꾸어 `siem-meta-365d`와 `siem_auditor` 권한(`siem-audit-*`)이 적용되게 한다. SOC API 감사 로그(`siem-audit-YYYY.MM`)와는 이름으로 구분된다.
> - `ism_template`은 인덱스 `creation_date`가 정책 등록(갱신) 시각 이후인 인덱스에만 자동 적용된다. 기존 데이터를 reindex로 이전하면서 `index.creation_date`를 과거 날짜로 지정한 인덱스는 `POST _plugins/_ism/add/<pattern>`으로 직접 정책을 붙인다. (OpenSearch 3.9.0 테스트 서버 실측)

ISM 운영 명령:

```bash
# 정책 적용 상태 확인
curl -s -u admin:$PW --cacert ca.crt "https://siem-os01:9200/_plugins/_ism/explain/fw-*?pretty" | head -50
# 이미 생성된 인덱스에 정책 수동 연결
curl -s -u admin:$PW --cacert ca.crt -XPOST "https://siem-os01:9200/_plugins/_ism/add/fw-paloalto-2026.12.*" \
  -H 'Content-Type: application/json' -d '{"policy_id":"siem-logs-14d"}'
# 실패 인덱스 재시도
curl -s -u admin:$PW --cacert ca.crt -XPOST "https://siem-os01:9200/_plugins/_ism/retry/fw-paloalto-2026.12.01"
```

> ISM 작업 주기는 기본 5분 단위 Job으로 수행되며(`plugins.index_state_management.job_interval`), Force merge는 I/O를 크게 사용하므로 업무 시간 외 실행이 바람직하다. 1 node에서 영향이 크면 warm 전환을 생략하거나 `force_merge`를 제거한다.

### 10.4 Hot / Warm / Cold Storage 설계

| 계층 | 1 node 표준안 | 분산 클러스터 | 데이터 | 스토리지 |
|---|---|---|---|---|
| **Hot** | 0~2일 인덱스(쓰기 중) | `node.attr.temp: hot` 노드 | 최근 데이터, 탐지 쿼리 집중 | NVMe SSD |
| **Warm** | 2~14일 인덱스(read-only, 병합) — **동일 노드 내 논리 구분** | `node.attr.temp: warm` 노드, ISM `allocation` 액션으로 이동 | 조사·검색 | SATA SSD 또는 고용량 HDD RAID10 |
| **Cold(오프라인)** | 14일 초과 — **스냅샷/원본 아카이브**(검색 불가, 필요 시 복원) | 동일 + (선택) Searchable Snapshot(전용 `search` 역할 노드) | 감사·법적 보관 | NFS/MinIO(S3), 테이프 |
| **Delete** | 14일(온라인), 아카이브 보존 만료 시 | 동일 | — | — |

클러스터용 ISM warm 전환 액션 예:

```json
{ "name": "warm",
  "actions": [
    { "replica_count": { "number_of_replicas": 0 } },
    { "allocation": { "require": { "temp": "warm" }, "wait_for": true } },
    { "force_merge": { "max_num_segments": 1 } },
    { "read_only": {} } ],
  "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "14d" } } ] }
```

### 10.5 로그 보존기간 설정 — 14일

> 2026-12-30 변경: 온라인 보존을 30일에서 14일로, 스냅샷 보존을 35일에서 14일로 줄였다(236 디스크 용량). 삭제는 `min_index_age` 기준이며 ISM이 자동 수행한다. 18장 용량 산정과 샤드 수 표는 30일 기준 계산을 그대로 둔 값이다.
>
> 2026-12-31 정리: 온라인 로그를 비운 뒤 옛 스냅샷 15개(일일 13개, 수동 2개)도 삭제했다. 삭제 전에 새 수동 스냅샷을 만들어 SUCCESS를 확인했다. SM 정책은 자신이 만든 `siem-daily-*`만 자동 삭제하므로, 수동 스냅샷은 필요 없어지면 직접 지워야 한다.

| 데이터 | 온라인(검색) | 오프라인 | 구현 |
|---|---|---|---|
| 일반 로그 인덱스 | 14일 | 스냅샷 14일 | ISM `siem-logs-14d` + SM `siem-daily` |
| 원본 아카이브 | 수집 서버 30일 | 백업 서버 1년 이상[선택] | cron gzip/삭제 + rsync |
| 탐지 경보/티켓 | 1년 | PostgreSQL 백업 | ISM `siem-meta-365d`, DB 보존 정책 |
| 감사 로그 | 1년 | 스냅샷 | ISM `siem-meta-365d` |

### 10.6 보존기간 관련 컴플라이언스 검토 [확인 필요]

14일 온라인 보존은 단기 관제(실시간 탐지·단기 조사) 목적에는 일반적으로 충분하나, 다음 규정은 더 긴 보관을 요구할 수 있다. **적용 여부와 기간은 법무/컴플라이언스 부서 확인 후 오프라인 보관 기간을 확정**한다.

| 규정(예) | 요지 | 설계 대응 |
|---|---|---|
| 개인정보의 안전성 확보조치 기준 (개인정보처리시스템 접속기록) | 접속기록을 최소 1년 이상 보관(일정 규모 이상·고유식별정보 처리 시 2년 이상) 및 정기 점검 — 최신 고시 원문 확인 필요 | 해당 시스템 접속 로그는 원본 아카이브 + 스냅샷을 해당 기간 보관 |
| ISMS-P 인증기준 (로그 및 접속기록 관리) | 로그 보존기간 정의, 위변조 방지 | 20장 무결성 설계 |
| 전자금융감독규정 등 업권 규정 | 업권별 보관기간 상이 | 해당 시 별도 정책 |
