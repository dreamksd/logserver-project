# 제20~23장. 운영 관리, 테스트, 개발 일정, 확장 계획

## 20. 보안 및 운영 관리 설계

### 20.1 운영 점검 주기

| 주기 | 점검 항목 | 담당 | 도구 |
|---|---|---|---|
| 상시(자동) | 클러스터 상태, 디스크, Heap, 수집 중단(DET-025), 파이프라인 오류 | 시스템 | 화면 12 + 운영 경보(DET-OPS-*) |
| 일일(09:00) | 전일 스냅샷 성공, ISM 실패 인덱스, 파싱 실패율 TOP 5, 미식별 장비, 인증서 만료 예정, P1/P2 미처리 | 운영자 | 일일 점검 스크립트 + 체크리스트 |
| 주간 | 오탐 상위 룰 튜닝, 억제 규칙 만료 검토, 원본 아카이브 무결성 검증, 용량 추세 | 보안관리자·운영자 | 주간 보고 |
| 월간 | 스냅샷 복원 테스트, 권한 재검토(미사용 계정), 패치 검토, 용량 재산정 | 운영자 | 월간 보고 |
| 분기 | DR/재구축 모의훈련, 탐지 룰 커버리지(ATT&CK) 리뷰, 침해 대응 모의훈련 | SOC 전체 | 훈련 보고서 |

### 20.2 OpenSearch 상태 점검

```bash
#!/usr/bin/env bash
# /opt/siem/bin/daily-check.sh — 일일 점검 (결과는 siem-health 인덱스 및 메일 전송)
OS=https://siem-os01.corp.local:9200
AUTH=(-s -u "monitor:${MON_PW}" --cacert /etc/opensearch/certs/ca.crt)

echo "== Cluster health";   curl "${AUTH[@]}" "$OS/_cluster/health" | jq '{status,number_of_nodes,active_shards,unassigned_shards}'
echo "== Nodes";            curl "${AUTH[@]}" "$OS/_cat/nodes?v&h=name,heap.percent,ram.percent,cpu,load_5m,disk.used_percent"
echo "== Disk allocation";  curl "${AUTH[@]}" "$OS/_cat/allocation?v"
echo "== Unassigned";       curl "${AUTH[@]}" "$OS/_cluster/allocation/explain" 2>/dev/null | jq -r '.unassigned_info.reason? // "none"'
echo "== Write rejections"; curl "${AUTH[@]}" "$OS/_cat/thread_pool/write,search?v&h=node_name,name,active,queue,rejected"
echo "== Today indices";    curl "${AUTH[@]}" "$OS/_cat/indices/*-$(date -u +%Y.%m.%d)?v&h=index,health,docs.count,store.size&s=store.size:desc"
echo "== ISM failed";       curl "${AUTH[@]}" "$OS/_plugins/_ism/explain/*" | jq -r 'to_entries[] | select(.value.info?.failed? // false) | .key' 2>/dev/null
echo "== Last snapshot";    curl "${AUTH[@]}" "$OS/_cat/snapshots/siem-nfs?h=id,status,end_time&s=end_epoch:desc" | head -1
echo "== Parse fail rate";  curl "${AUTH[@]}" -H 'Content-Type: application/json' "$OS/siem-parse-failed-*/_count" \
                               -d '{"query":{"range":{"@timestamp":{"gte":"now-1d"}}}}' | jq .count
```

### 20.3 운영 경보 (Platform Health Alerts)

| ID | 조건 | 위험도 | 조치 |
|---|---|---|---|
| DET-OPS-01 | break-glass 계정 로그인 | Critical | 사용 사유 확인 |
| DET-OPS-02 | 클러스터 status red / yellow 10분 지속 | Critical / Medium | 16.15절 절차 |
| DET-OPS-03 | 디스크 사용률 ≥ 80% (high watermark 근접) | High | 용량 확보·보존 정책 검토 |
| DET-OPS-04 | JVM Heap ≥ 85% 5분 지속, GC 시간 급증 | High | 쿼리·샤드 점검 |
| DET-OPS-05 | write 스레드풀 rejected 증가 | High | 색인 부하 분석 |
| DET-OPS-06 | Kafka consumer lag 임계 초과 / Fluent Bit 재시도 실패 | High | 파이프라인 점검 |
| DET-OPS-07 | 스냅샷 실패 (SM 알림) | High | 저장소·권한 점검 |
| DET-OPS-08 | 인증서 만료 30일 이내 | Medium | 재발급 |
| DET-OPS-09 | 파싱 실패율 ≥ 1% (장비별, 1시간) | Medium | 파서 개선 |
| DET-OPS-10 | 인덱스·보안 설정 삭제/변경 API 호출(감사 로그) | High | 변경 승인 대조 |
| DET-OPS-11 | 원본 아카이브 무결성 검증 실패(15.9) | Critical | 변조 범위 확인·침해 대응 |

Alerting의 Cluster Metrics Monitor(클러스터 API 응답 기반 모니터)로 DET-OPS-02~05를 구현할 수 있으며, 나머지는 health 수집기 결과(`siem-health-*`)에 대한 Query monitor로 구현한다.

> **테스트 서버 구현(대안):** 헬스 수집기(SOC API, 60초)가 이미 같은 지표를 수집하므로 그 결과를 SOC API 안에서 바로 평가해 보안 경보와 같은 처리 흐름(억제·중복·우선순위·사고·알림)에 넣는다 (`services/ops_monitor.py`, 같은 대상 재경보 30분 간격).
>
> | 항목 | 구현 기준 |
> |---|---|
> | DET-OPS-02 / 04 / 06 | 상태 지속 시간: red·yellow 10분, Heap 5분, 서비스 비활성 3분 |
> | DET-OPS-06 | Kafka·Fluent Bit 미사용 구성 → Vector API `/health` 실패 또는 수집·저장 서비스(systemd) 비활성 |
> | DET-OPS-07 | SM 정책 `_explain`의 최근 실행 `FAILED`/`TIME_LIMIT_EXCEEDED`, 또는 26시간 이상 미실행 |
> | DET-OPS-08 | TLS 엔드포인트(9200, 443) 서버 인증서와 CA 파일의 만료일, 1시간 주기 |
> | DET-OPS-09 | 장비별 최근 1시간 이벤트 20건 이상일 때 파싱 실패율 ≥ 1% |
> | DET-OPS-10 | Security 감사 `COMPLIANCE_INTERNAL_CONFIG_WRITE`, `INDEX_EVENT` 중 삭제·닫기·템플릿/정책/스냅샷 삭제 권한 (`plugin` 사용자 제외) |
> | DET-OPS-01 | `AUTHENTICATED` REST 감사는 서비스 계정 대량 기록 때문에 비활성 → 감사 로그에 남는 break-glass 계정의 모든 이벤트 + SOC Portal `login_history` 성공 기록 |
> | 일일 09:00 | 클러스터·디스크·Heap·서비스, 스냅샷, ISM 실패 인덱스, 파싱 실패율 TOP 5, 미식별 출처·미수신 장비, 인증서 최단 만료, P1/P2 미처리, 무결성 최근 검증, 24시간 운영 경보 → 알림 채널(Slack) |
>
> 수집기 API 계정(`siem_platform_api`)에는 `siem-audit-security-*` 읽기, SM 정책 get/explain, ISM explain 권한을 추가해야 한다.

### 20.4 로그 수집 상태 점검

| 점검 | 방법 | 기준 |
|---|---|---|
| 장비별 최종 수신 | 화면 4 / DET-025 | 장비별 `expected_silence_minutes` 이내 |
| EPS 편차 | 장비별 1시간 EPS vs 7일 동시간대 평균 | ±70% 이상 변동 시 확인 |
| 수집 지연 | `event.ingested − @timestamp` p95 | ≤ 30초 |
| 에이전트 상태 | Fluent Bit `/api/v1/health`, `/api/v1/storage`(버퍼) — 수집 서버에서 Ansible ad-hoc 또는 health 수집기 | 버퍼 증가 지속 없음 |
| rsyslog 큐 | `impstats` 모듈 출력(큐 크기, 디스크 큐 사용) | 디스크 큐 미사용(평시) |

### 20.5 인덱스 상태 점검

- 금일 인덱스 생성 여부(템플릿 적용, 샤드 수, `index.default_pipeline` 설정 확인): `GET fw-paloalto-YYYY.MM.DD/_settings`
- 매핑 폭증 감시: 인덱스별 필드 수 `GET <index>/_mapping` → 필드 수 1,500 초과 시 경고
- 샤드 크기 분포: `_cat/shards?v&s=store:desc` → 50 GB 초과 샤드 존재 시 해당 인덱스 primary 수 상향(템플릿 수정, 익일 반영)
- 소형 샤드 과다: 1 GB 미만 일 인덱스는 주간 인덱스로 전환 검토

### 20.6 디스크 / JVM / CPU / Memory 모니터링

| 지표 | 수집 | 경고 | 위험 |
|---|---|---|---|
| 디스크 사용률 | `_cat/allocation`, node_exporter | 75% | 80% (high 85%) |
| JVM Heap | `_nodes/stats/jvm` | 75% 지속 | 85% 지속 |
| Old GC 시간 | `_nodes/stats/jvm` gc.collectors.old | 분당 1초 이상 | 분당 5초 이상 |
| CPU | `_nodes/stats/os`, sysstat | 70% 지속 | 90% 지속 |
| Load | `load_5m / vCPU` | 1.0 | 2.0 |
| I/O wait | `iostat -x` | 10% | 25% |
| Circuit breaker | `_nodes/stats/breaker` tripped 증가 | 1회 이상 | 지속 |

> 외부 모니터링 시스템(Prometheus/Zabbix 등)이 이미 있다면 OpenSearch Prometheus Exporter 플러그인 또는 node_exporter를 연동한다[선택]. SIEM 자체 화면 12와 이중으로 운영해 SIEM 장애 시에도 감시가 유지되게 한다.

### 20.7 Snapshot 백업 운영

- SM 정책 상태: `GET _plugins/_sm/policies/siem-daily/_explain`
- 실패 시: 저장소 접근(`POST _snapshot/siem-nfs/_verify`), NFS 마운트, 권한(UID), 백업 서버 용량 확인
- 월 1회 복원 테스트 결과(복원 시간, 문서 수 일치)를 운영 보고서에 기록

### 20.8 장애 대응 절차

```mermaid
flowchart LR
    D["감지<br/>운영 경보/사용자 신고"] --> T["분류<br/>수집/파싱/저장/검색/탐지/알림"]
    T --> S["영향 평가<br/>관제 공백 여부"]
    S --> W{"관제 공백 > 30분 예상?"}
    W -- 예 --> M["대체 관제 전환<br/>장비 콘솔 직접 모니터링, 보안관리자 보고"]
    W -- 아니오 --> F
    M --> F["조치<br/>16.15 / 19.5 절차"]
    F --> V["검증<br/>수집 재개·지연 해소·탐지 정상"]
    V --> R["사후 보고<br/>원인·재발 방지·공백 구간 소급 탐지"]
```

- **소급 탐지**: 장애 구간 데이터 재처리 후, 해당 구간에 대해 Alerting 모니터 수동 실행(`POST _plugins/_alerting/monitors/<id>/_execute` + 기간 지정 쿼리) 또는 상관엔진 `--from --to` 재실행으로 놓친 탐지를 확인한다.

### 20.9 데이터 복구

19.4절 절차를 따른다. 복구 작업은 변경관리 티켓 발행 후 수행하고, 복구 결과(복원 인덱스, 문서 수, 공백 구간)를 기록한다.

### 20.10 버전 업그레이드

| 원칙 | 내용 |
|---|---|
| 기준선 | LTS 라인(3.6.x) 내 패치 업그레이드는 분기 1회 검토, 마이너/메이저는 연 1회 계획 |
| 호환성 | OpenSearch ↔ Dashboards 동일 버전, Data Prepper·Fluent Bit은 OpenSearch API 호환성 확인 |
| 사전 작업 | 릴리스 노트(Breaking changes) 검토, 스테이징 환경에서 템플릿·모니터·대시보드 회귀 테스트, 업그레이드 직전 수동 스냅샷 |
| 1 node | 다운타임 공지 → 수집 버퍼링 확인 → `dnf update opensearch-<ver>` → 플러그인 자동 동반 업그레이드 확인 → 기동 → health 확인 → Dashboards 업그레이드 |
| 클러스터 | Rolling upgrade: `cluster.routing.allocation.enable: primaries` → 노드별 중지·업그레이드·기동 → `all` 복원 → Green 대기 → 다음 노드 |
| 롤백 | 패키지 다운그레이드는 인덱스 호환성 문제로 불가할 수 있음 → **스냅샷 복원**이 롤백 수단 |

```bash
# 클러스터 롤링 업그레이드 1 노드 단위 (예)
curl -s $AUTH -XPUT "$OS/_cluster/settings" -H 'Content-Type: application/json' \
  -d '{"persistent":{"cluster.routing.allocation.enable":"primaries"}}'
curl -s $AUTH -XPOST "$OS/_flush"
systemctl stop opensearch && dnf -y update opensearch-3.6.1 && systemctl start opensearch
curl -s $AUTH -XPUT "$OS/_cluster/settings" -H 'Content-Type: application/json' \
  -d '{"persistent":{"cluster.routing.allocation.enable":null}}'
curl -s $AUTH "$OS/_cluster/health?wait_for_status=green&timeout=30m"
```

### 20.11 파서 및 탐지 룰 변경 관리 (Detection as Code)

```mermaid
flowchart LR
    A["변경 요청<br/>(SOC API 또는 이슈)"] --> B["브랜치 작업<br/>siem-content"]
    B --> C["CI 검증<br/>파서 단위테스트, 룰 린트, JSON 스키마, Sigma 변환"]
    C --> D["코드 리뷰<br/>2인 승인(보안관리자 포함)"]
    D --> E["스테이징 배포<br/>샘플 리플레이"]
    E --> F["운영 배포<br/>배포 스크립트 → OpenSearch API / DP 파이프라인 재시작"]
    F --> G["섀도 운영(룰)<br/>알림 미발송 2주"]
    G --> H["운영 전환<br/>배포 이력 기록"]
    F -. "문제 시" .-> R["롤백<br/>이전 태그 재배포"]
```

- 모든 배포는 Git 태그(`content-vYYYY.MM.DD-N`) 기준, 배포 이력은 PostgreSQL `deployments` 와 감사 로그에 기록.
- Data Prepper 파이프라인 변경은 재시작이 필요할 수 있으므로 Kafka 사용 시 무손실, Kafka 미사용 시 Fluent Bit 버퍼로 흡수됨을 확인하고 업무 영향이 적은 시간에 적용.

### 20.12 운영자 작업 감사

| 대상 | 기록 | 검토 |
|---|---|---|
| OpenSearch 관리 API(인덱스 삭제, 설정 변경, 보안 설정) | Security audit log | 주간, DET-OPS-10 실시간 |
| SOC Portal 변경 작업 | `audit_logs` | 월간 |
| OS 작업 | auditd + sudo 로그 → SIEM 자체 수집 | 월간 |
| 룰·파서 배포 | Git + `deployments` | 월간 |
| 데이터 조회(민감) | 감사 로그 `read_watched_fields`[선택] | 분기 |

SIEM 서버 자신의 로그(OS, OpenSearch 감사, SOC API)도 **SIEM에 수집**하되, SIEM 관리자의 감사 로그는 별도 인덱스(`siem-audit-*`)에 저장하고 `siem_auditor` 역할만 조회·관리자 삭제 불가(인덱스 권한에서 `delete` 제외)로 설정하여 직무를 분리한다.

## 21. 테스트 및 검증 계획

### 21.1 테스트 단계

| 단계 | 목적 | 환경 | 시점 |
|---|---|---|---|
| 단위 테스트 | 파서·상관 룰·API 로직 | 개발/CI | 각 Phase |
| 통합 테스트 | 수집→파싱→저장→탐지→알림 E2E | 스테이징 | Phase 3~6 |
| 탐지 검증 | 공격 시나리오 재현으로 룰 동작 확인 | 테스트망 | Phase 5 |
| 성능 테스트 | EPS·지연·검색 응답 목표 | 스테이징(운영 동일 사양) | Phase 7 |
| 장애·복구 테스트 | 무손실·RPO/RTO | 스테이징 | Phase 7 |
| 보안 테스트 | 인증·권한·취약점 | 스테이징 | Phase 7 |
| 사용자 인수 테스트(UAT) | 관제 업무 적합성 | 운영(파일럿) | Phase 7 |

### 21.2 파서 단위 테스트

각 파서 디렉터리에 `samples/*.log`(실제 샘플, 민감정보 제거)와 `expected/*.json`(기대 필드)을 두고, CI에서 Data Prepper를 컨테이너/로컬로 실행해 출력과 비교한다.

```text
parsers/linux-sshd/
├── pipeline.yaml
├── samples/failed_password.log      # "Dec  4 10:22:01 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52122 ssh2"
└── expected/failed_password.json    # {"source.ip":"203.0.113.5","user.name":"admin","event.outcome":"failure", ...}
```

| 합격 기준 | 값 |
|---|---|
| 샘플 파싱 성공률 | 100% (등록 샘플) |
| 필수 필드 채움률 | 로그 유형별 정의 필드 100% |
| 운영 데이터 리플레이 파싱 성공률 | ≥ 99% |

### 21.3 탐지 룰 검증

| 방법 | 내용 |
|---|---|
| 로그 리플레이 | 공격 로그 샘플(자체 수집·공개 데이터셋)을 테스트 인덱스에 적재 후 룰 실행 결과 비교 |
| 공격 시뮬레이션 | 테스트망에서 Atomic Red Team(ATT&CK 기법 단위 테스트), Hydra(SSH brute force), Nmap(스캔), sqlmap(SQLi), 테스트용 DGA 도메인 질의 등 **승인된 범위 내에서** 실행 |
| 커버리지 | 룰별 최소 1개 양성(Positive) + 1개 음성(Negative, 오탐 유발 정상 행위) 테스트 케이스 |

| 룰 | 시뮬레이션 예 | 기대 결과 |
|---|---|---|
| DET-001 | `hydra -l root -P list.txt ssh://test-srv` (20회 실패) | 5분 내 High 경보 1건(중복 없음) |
| DET-006 | `nmap -sS -p 1-1000 test-srv` | Medium 경보 |
| DET-011 | 테스트 웹앱에 `' OR 1=1--` 요청 | WAF/웹로그 기반 경보 |
| DET-020 | 테스트 Windows에서 `wevtutil cl Security` | Critical 경보 |
| DET-025 | 테스트 장비 Syslog 송신 중지 20분 | Medium 경보 |

합격 기준: 필수 20개 시나리오 탐지율 100%, 경보 지연 p95 ≤ 2분, 섀도 운영 2주간 룰당 일 오탐 ≤ 5건[가정, 룰별 조정].

### 21.4 성능 테스트

| 항목 | 방법 | 합격 기준 |
|---|---|---|
| 지속 부하 | 로그 생성기(Python/Fluent Bit `dummy` 입력, 실제 샘플 템플릿 기반)로 `EPS_avg` 24시간 | 429 거절 0, CPU < 70%, 지연 p95 ≤ 30초 |
| 피크 부하 | `EPS_peak` 10분 | 버퍼 흡수 후 30분 내 정상화, 유실 0 |
| 검색 부하 | 동시 사용자 `U`명 대시보드 로딩 시나리오(Playwright/JMeter) + 색인 부하 동시 | 화면 로딩 ≤ 5초 |
| 클러스터 벤치마크 | OpenSearch Benchmark(공식 도구) 로그 워크로드 | 기준 성능 기록 |
| 장시간 안정성 | 72시간 연속 | 메모리 누수·Heap 추세 이상 없음 |

유실 검증 방법: 생성기가 일련번호(`seq`)를 포함해 송신 → OpenSearch에서 `seq` 개수·최대값 비교로 유실/중복 계산.

### 21.5 장애·복구 테스트

| 시나리오 | 방법 | 합격 기준 |
|---|---|---|
| 수집 서버 재기동 | 부하 중 `systemctl restart fluent-bit rsyslog` | TCP 경로 유실 0 |
| OpenSearch 중지 30분 | 부하 중 중지 후 재기동 | 버퍼 적체 해소, 유실 0, 중복 0 |
| Data Prepper 강제 종료 | `kill -9` | Kafka 재처리, 중복은 `_id`로 흡수 |
| 디스크 워터마크 | 테스트 데이터로 85~90% 도달 | 경보 발생, 차단 해제 절차 검증 |
| 전체 재구축 | 19.4.2 절차 | RTO 4시간 이내 |
| 스냅샷 복원 | 임의 인덱스 복원 | 문서 수 일치 |

### 21.6 보안 테스트

- 권한 테스트: 역할별 접근 가능/불가 인덱스·필드(FLS/마스킹)·API 매트릭스 검증
- 인증: LDAP 장애 시 break-glass 동작, 계정 잠금, 토큰 만료·폐기
- 전송 암호화: 각 포트 TLS 버전·암호군 스캔(`openssl s_client`, `nmap --script ssl-enum-ciphers`)
- 웹 취약점: SOC Portal/API 대상 OWASP Top 10 점검(인가 우회, 인젝션, SSRF)
- 무결성: 아카이브 파일 1바이트 변조 후 검증 배치가 탐지하는지 확인

## 22. 단계별 개발 일정

### 22.1 전체 일정 (총 28주 [가정])

> 착수일은 2027-01-04로 가정했다. 인력: PM 1, 인프라 엔지니어 1, 데이터/파서 엔지니어 2, 탐지 엔지니어(보안) 1~2, 백엔드 개발 1~2, 프런트엔드 1(Phase 4~6), 관제 담당 협업 [가정].

```mermaid
gantt
    title OpenSearch SIEM 구축 일정 (가정: 2027-01-04 착수)
    dateFormat  YYYY-MM-DD
    axisFormat  %m/%d
    section Phase 1 인프라
    서버·네트워크·OS·PKI           :p1a, 2027-01-04, 2w
    OpenSearch/Dashboards 구축     :p1b, after p1a, 2w
    section Phase 2 수집
    장비 조사·샘플 확보            :p2a, 2027-01-18, 3w
    rsyslog/Fluent Bit/Kafka 구축  :p2b, after p1b, 3w
    section Phase 3 파싱
    공통 스키마·템플릿             :p3a, after p2b, 1w
    장비별 파서 개발               :p3b, after p3a, 4w
    section Phase 4 검색·대시보드
    대시보드 12종                  :p4a, after p3a, 4w
    SOC Portal 기본                :p4b, after p3a, 4w
    section Phase 5 탐지
    룰 25종·상관엔진               :p5a, after p3b, 4w
    섀도 운영·튜닝                 :p5b, after p5a, 2w
    section Phase 6 대응
    경보·티켓·알림·보고서          :p6a, after p4b, 5w
    section Phase 7 안정화
    성능·장애·보안 테스트          :p7a, after p5b, 3w
    파일럿·UAT·교육·전환           :p7b, after p7a, 2w
```

### 22.2 단계별 상세

#### Phase 1: 기본 인프라 및 OpenSearch 구축 (W1~W4)

| 항목 | 내용 |
|---|---|
| 개발 항목 | 서버/VM 준비(x86-64-v3 확인), VLAN·방화벽 정책, Rocky 10 표준 이미지·하드닝, chrony, 내부 PKI 인증서, OpenSearch 3.6 1 node(보안 플러그인 TLS), Dashboards+Nginx, LDAP 연동, 스냅샷 저장소, 기본 역할 |
| 산출물 | 서버 구성서, 방화벽 정책표, 설치 스크립트(Ansible), `opensearch.yml`·보안 설정 파일, 인증서 관리대장 |
| 선행 조건 | 하드웨어/VM 확보, IP·DNS 할당, AD 서비스 계정·그룹 생성, NTP 서버, 백업 스토리지 |
| 완료 기준 | Cluster Green, LDAP 계정으로 Dashboards 로그인·역할별 권한 확인, TLS 전 구간 적용, 스냅샷 생성/복원 성공 |

#### Phase 2: 로그 수집 및 전달 체계 구축 (W3~W7)

| 항목 | 내용 |
|---|---|
| 개발 항목 | 장비 인벤토리·로그 포맷 명세·샘플 수집, rsyslog 수신·아카이브, Fluent Bit Aggregator/에이전트(Linux/Windows) 배포, Kafka(선택), Data Prepper 기본 파이프라인(원문 적재), 장비 Syslog 설정 가이드 |
| 산출물 | 로그 소스 매트릭스(확정본), 장비별 연동 설정서, 에이전트 배포 플레이북, 수집 상태 대시보드 초안 |
| 선행 조건 | Phase 1 완료, 장비 담당자 협조(Syslog 목적지 설정 변경 작업 승인), 에이전트 설치 승인 |
| 완료 기준 | 1단계 대상 장비 100% 원문 수신, 장비별 EPS·평균 크기 실측 → 18장 모델 갱신, 수집 서버 재기동 시 유실 0 |

#### Phase 3: 로그 파싱 및 정규화 (W8~W12)

| 항목 | 내용 |
|---|---|
| 개발 항목 | 공통 스키마·인덱스 템플릿·alias, ingest pipeline(fingerprint), ISM 30일, 장비별 파서, GeoIP/자산/TI Enrichment, 마스킹, 파싱 실패 처리·재처리 도구 |
| 산출물 | 필드 사전(Field Dictionary), 파서 저장소+테스트, 템플릿/ISM JSON, 파싱 품질 대시보드 |
| 선행 조건 | Phase 2 샘플 로그, 자산 목록(CMDB), GeoIP DB 라이선스 확인 |
| 완료 기준 | 파싱 성공률 ≥ 99%, 공통 필수 필드 채움률 100%, ISM 자동 삭제 동작 확인 |

#### Phase 4: 통합 검색 및 대시보드 개발 (W9~W12)

| 항목 | 내용 |
|---|---|
| 개발 항목 | Index pattern, 저장 검색, 13장 화면 12종, Reporting 예약, SOC Portal 골격(인증, 화면 11 엔티티 타임라인) |
| 산출물 | Saved Objects NDJSON, 화면 정의서, 사용자 매뉴얼(검색 가이드: DQL/PPL) |
| 선행 조건 | Phase 3 공통 스키마 확정 |
| 완료 기준 | 12개 화면 UAT 통과(관제요원 리뷰), 24h 화면 로딩 ≤ 5초 |

#### Phase 5: 보안 이벤트 탐지 및 상관분석 (W13~W18)

| 항목 | 내용 |
|---|---|
| 개발 항목 | 탐지 룰 25종(Alerting/Security Analytics/Python), 상관엔진, 억제 규칙, MITRE 매핑, TI 수집기, 룰 CI 파이프라인 |
| 산출물 | 탐지 룰 정의서(본 문서 11장 확정본), 룰 저장소, 시뮬레이션 결과 보고서, 튜닝 이력 |
| 선행 조건 | Phase 3 완료(정규화 데이터), 테스트망·공격 시뮬레이션 승인 |
| 완료 기준 | 필수 20개 시나리오 탐지율 100%, 섀도 운영 2주 오탐 기준 충족, 보안관리자 승인 |

#### Phase 6: 경보 및 침해사고 대응 기능 개발 (W13~W17)

| 항목 | 내용 |
|---|---|
| 개발 항목 | SOC API 경보 수신·중복제거·우선순위·그룹핑, 티켓 워크플로·할당·SLA, 알림 채널(Email/Slack/Teams), 보고서, 감사 로그, SOAR 확장 인터페이스 |
| 산출물 | API 명세(OpenAPI), DB 스키마·마이그레이션, 대응 절차서(Playbook 문서), 보고서 템플릿 |
| 선행 조건 | Phase 4 SOC Portal 골격, 메일 릴레이·메신저 Webhook 사용 승인 |
| 완료 기준 | E2E(탐지→티켓→알림→종결→보고서) 테스트 통과, 알림 지연 ≤ 2분 |

#### Phase 7: 성능 테스트 및 운영 안정화 (W19~W23 + 버퍼)

| 항목 | 내용 |
|---|---|
| 개발 항목 | 21장 성능·장애·보안 테스트, 튜닝, 운영 매뉴얼, 교육(관제·운영), 파일럿 운영 2주, 운영 전환 |
| 산출물 | 테스트 결과서, 용량 산정 확정본, 운영자 매뉴얼, 장애 대응 매뉴얼, 교육 자료, 인수인계서 |
| 선행 조건 | Phase 1~6 완료 |
| 완료 기준 | 비기능 요구사항(4.2절) 전 항목 충족, 운영 조직 인수 확인 |

> 위 일정(W23 + 잔여 버퍼 5주 = 총 28주)은 장비 연동 범위·국내 벤더 파서 수·인력에 따라 크게 달라질 수 있다.

## 23. 향후 기능 확장 계획

| 단계 | 기능 | 내용 | 비고 |
|---|---|---|---|
| 단기 (운영 6개월 내) | 클러스터 전환 | 3노드 클러스터 + replica 1로 1 node SPOF 해소 | EPS 증가 또는 가용성 요구 시 |
| | Impact 전술 탐지 | 랜섬웨어 징후(대량 파일 변경, `vssadmin delete shadows`, 백업 삭제) | ATT&CK TA0040 |
| | Index Rollup·Transform | 방화벽 트래픽 요약 인덱스로 장기 추세(1년) 분석 | 저장 비용 절감 |
| | 위협 인텔리전스 고도화 | MISP 연동, IOC 신뢰도·만료 관리, Security Analytics Threat Intelligence 기능 검토 | |
| 중기 (1년 내) | UEBA / 이상 탐지 | OpenSearch Anomaly Detection 플러그인(RCF 기반)으로 사용자·호스트 행위 기준선, 로그인 시간·트래픽량 이상 | 플러그인 기능 PoC 필요 |
| | SOAR 자동 대응 | 플레이북 엔진, 방화벽·NAC·AD 커넥터, 승인 기반 차단 | 14.10절 |
| | 장기 보관 검색 | Searchable Snapshot(원격 스토리지 기반 검색) 또는 Cold 노드 | 규정 보관기간 대응 |
| | 자산·취약점 연계 | 취약점 스캐너 결과 연동 → 위험도 가중치(취약 자산 공격 시 상향) | |
| 장기 | DR 센터 | Cross-cluster replication(CCR) 또는 스냅샷 원격 복제로 재해복구 | 플러그인 지원 범위 확인 |
| | OCSF 데이터 레이크 | OCSF 변환 후 객체 스토리지 장기 보관, 외부 분석 연계 | |
| | 클라우드/K8s 확대 | 멀티클라우드 감사로그, 컨테이너 런타임 보안(Falco 등) 이벤트 연동 | |
| | AI 보조 분석 | 경보 요약·조사 가이드 생성(내부 LLM, 데이터 외부 반출 금지 원칙) | 보안·개인정보 검토 필수 |
