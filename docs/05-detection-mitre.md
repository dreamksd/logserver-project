# 제11~12장. 보안 위협 탐지·상관분석 및 MITRE ATT&CK 매핑

## 11. 보안 위협 탐지 및 상관분석 설계

### 11.1 탐지 엔진 구성 (3계층)

| 엔진 | 구현 | 적합한 탐지 | 주기/지연 | 표기 |
|---|---|---|---|---|
| **문서 단위 룰** | OpenSearch Security Analytics Detector (Sigma 룰) / Alerting Document-level Monitor | 단건 시그니처(로그 삭제, 악성코드 탐지, 웹 공격 패턴) | 1분 이내 | `SA` / `DOC` |
| **집계·임계치 룰** | Alerting Bucket-level Monitor (DSL 집계) | 횟수·고유값 임계치(Brute force, Port scan, 대량 전송) | 1~5분 | `BKT` |
| **상관·시퀀스·통계** | Python 상관분석 엔진 (`siem-correlator`) + Security Analytics Correlation Rule | 다단계 시퀀스(실패→성공→권한상승), 비콘(C2), 불가능 이동(Impossible travel), 기준선 대비 이상 | 1~5분 마이크로배치 | `PY` / `SAC` |

```mermaid
flowchart LR
    IDX[("로그 인덱스")] --> SA["Security Analytics<br/>Sigma Detector"]
    IDX --> AM["Alerting<br/>Bucket/Doc Monitor"]
    IDX --> PY["Python Correlator<br/>PIT + search_after"]
    SA --> F[("Findings<br/>.opensearch-sap-*")]
    F --> SAC["SA Correlation Rules"]
    SA -- "Trigger → Notifications" --> WH["SOC API Webhook<br/>/api/v1/alerts/ingest"]
    AM -- "Trigger → Notifications" --> WH
    SAC --> WH
    PY -- "직접 기록" --> AL[("siem-alerts-*")]
    PY --> WH
    WH --> AL
    WH --> PG[("PostgreSQL<br/>alerts / incidents")]
    TI["TI 수집기<br/>Python"] -- "IOC 파일/인덱스 갱신" --> DP["Data Prepper translate"]
    TI --> TIX[("siem-ti-ioc 인덱스")]
    PY -. "IOC 조인" .-> TIX
```

### 11.2 탐지 룰 공통 표준

| 항목 | 규칙 |
|---|---|
| 룰 ID | `DET-NNN` (본 문서), Sigma 변환 룰은 원 Sigma `id`(UUID) 병기 |
| 메타데이터 | 이름, 설명, 위험도, MITRE tactic/technique, 데이터 소스, 담당자, 버전, 상태(`draft/test/prod/disabled`) |
| 기준 시간창 | 룰별 정의. 집계 룰은 **실행 주기 < 시간창**(예: 1분 주기, 5분 창)으로 겹치게 하여 경계 누락 방지 |
| 중복 억제 | 동일 `rule_id + group_key(예: source.ip)` 는 억제 기간(기본 30분) 내 재경보 대신 카운트 증가 (14.4절) |
| 예외(화이트리스트) | PostgreSQL `suppressions` 테이블(IP/계정/호스트/만료일) → 룰 쿼리 `must_not`/상관엔진 필터로 반영 |
| 경보 출력 | `siem-alerts-*`에 ECS + `rule.*` + `threat.*` + `siem.alert.*` 필드로 저장 |

### 11.3 탐지 쿼리 표기

- **DSL**: Alerting 모니터에 그대로 사용하는 OpenSearch Query DSL.
- **PPL**: 관제요원 조사·룰 검증용(Query Workbench / Discover PPL). 실 운영 모니터는 동일 조건의 DSL로 등록한다.
- PPL 함수(`cidrmatch`, `like`, `match`, `dc`, `stddev_pop`, `DATE_SUB` 등)의 지원 여부와 문법은 OpenSearch 3.6 PPL 레퍼런스로 확인한다. 지원하지 않는 함수는 DSL로 대체한다. [확인 필요]
- 시간창은 PPL에서 `` `@timestamp` >= DATE_SUB(NOW(), INTERVAL n MINUTE) ``, DSL에서 `{{period_end}}||-nm`으로 표현한다.

### 11.4 대표 모니터 정의 예 (DET-001 SSH Brute Force)

```json
POST _plugins/_alerting/monitors
{
  "type": "monitor",
  "monitor_type": "bucket_level_monitor",
  "name": "DET-001 SSH Brute Force",
  "enabled": true,
  "schedule": { "period": { "interval": 1, "unit": "MINUTES" } },
  "inputs": [{
    "search": {
      "indices": ["system-linux-*"],
      "query": {
        "size": 0,
        "query": { "bool": {
          "filter": [
            { "range": { "@timestamp": { "gte": "{{period_end}}||-5m", "lte": "{{period_end}}", "format": "epoch_millis" } } },
            { "term": { "process.name": "sshd" } },
            { "term": { "event.outcome": "failure" } }
          ],
          "must_not": [ { "terms": { "source.ip": ["10.10.130.0/24"] } } ]
        }},
        "aggregations": {
          "by_src": {
            "composite": {
              "size": 500,
              "sources": [
                { "src_ip": { "terms": { "field": "source.ip" } } },
                { "host":   { "terms": { "field": "host.hostname" } } }
              ]
            },
            "aggs": { "users": { "cardinality": { "field": "user.name" } } }
          }
        }
      }
    }
  }],
  "triggers": [{
    "bucket_level_trigger": {
      "name": "ssh-fail-ge-10",
      "severity": "2",
      "condition": {
        "parent_bucket_path": "by_src",
        "buckets_path": { "_count": "_count", "users": "users" },
        "script": { "source": "params._count >= 10", "lang": "painless" }
      },
      "actions": [{
        "name": "soc-api-webhook",
        "destination_id": "REPLACE_WITH_NOTIFICATION_CHANNEL_ID",
        "message_template": {
          "source": "{\"rule_id\":\"DET-001\",\"rule_name\":\"{{ctx.monitor.name}}\",\"severity\":\"high\",\"mitre\":[\"T1110.001\"],\"period_end\":\"{{ctx.periodEnd}}\",\"buckets\":[{{#ctx.newAlerts}}{\"key\":{{bucket_keys}},\"count\":{{agg_alert_content.bucket._count}}},{{/ctx.newAlerts}}{}]}"
        },
        "action_execution_policy": { "action_execution_scope": { "per_alert": { "actionable_alerts": ["NEW"] } } },
        "throttle_enabled": true,
        "throttle": { "value": 30, "unit": "MINUTES" }
      }]
    }
  }]
}
```

> Alerting 트리거 `severity`는 문자열 "1"(가장 높음)~"5"를 사용한다. 본 설계 매핑: Critical="1", High="2", Medium="3", Low="4". Mustache 템플릿 변수(`ctx.newAlerts`, `bucket_keys`, `agg_alert_content`)는 OpenSearch Alerting 문서의 bucket-level 트리거 변수 목록과 대조해 검증한다. [확인 필요]

### 11.5 탐지 시나리오 (25개)

> 임계치는 모두 **[가정]** 초기값이며, Phase 5에서 2주간 운영 데이터 기준선(Baseline)을 측정해 조정한다. "엔진" 열은 11.1절 표기.

---

#### DET-001 SSH Brute Force

| 항목 | 내용 |
|---|---|
| 탐지 목적 | SSH 비밀번호 무작위 대입 공격 조기 식별 |
| 관련 로그 | `system-linux` (`/var/log/secure` sshd) |
| 탐지 조건 | 동일 `source.ip` → 동일 `host.hostname`, sshd 인증 실패 **≥ 10회 / 5분** |
| 엔진 | BKT (11.4절 정의) |
| 위험도 | **High** (내부망 출발지·Critical 자산 대상이면 Critical 상향) |
| 오탐 가능성 | 중 — 자동화 스크립트의 만료 비밀번호, 취약점 스캐너 |
| 대응 방안 | 출발지 IP 평판 확인 → 방화벽/`fail2ban` 차단 → 동일 IP의 성공 로그인(DET-002 연계) 확인 → 대상 서버 `PasswordAuthentication no` 적용 검토 |

```sql
source=system-linux-* | where `process.name`='sshd' and `event.outcome`='failure'
  and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 5 MINUTE)
| stats count() as fails, dc(`user.name`) as users by `source.ip`, `host.hostname`
| where fails >= 10 | sort - fails
```

#### DET-002 Brute Force 후 로그인 성공 (비정상 로그인)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 무작위 대입 성공(계정 탈취) 식별 |
| 관련 로그 | `system-linux`, `system-windows`(4625→4624), `security-vpn` |
| 탐지 조건 | 동일 `source.ip`에서 실패 ≥ 5회 후 **30분 이내 동일 계정 성공** |
| 엔진 | PY (시퀀스 상관, 11.6절 코드) |
| 위험도 | **Critical** |
| 오탐 가능성 | 낮음~중 — 사용자가 여러 번 틀린 후 정상 로그인 (내부 IP·업무시간이면 Medium으로 하향) |
| 대응 방안 | 즉시 계정 잠금·세션 종료, 해당 계정 이후 행위(명령, 권한상승, 원격접속) 타임라인 조사, 비밀번호 초기화, 침해사고 티켓 승격 |

```sql
source=system-linux-*,system-windows-* | where `event.category`='authentication'
  and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 30 MINUTE)
| eval ok = if(`event.outcome`='success', 1, 0), ng = if(`event.outcome`='failure', 1, 0)
| stats sum(ng) as fails, sum(ok) as succ, min(`@timestamp`) as first, max(`@timestamp`) as last
  by `source.ip`, `user.name`
| where fails >= 5 and succ >= 1
```

> PPL 집계는 순서(실패 **후** 성공)를 보장하지 않으므로 운영 탐지는 PY 엔진에서 시각 순서를 검증한다.

#### DET-003 다수의 로그인 실패 (Password Spraying)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 하나의 출발지가 다수 계정에 소수 비밀번호를 시도하는 스프레이 공격 식별 |
| 관련 로그 | `system-windows`(4625, 4771), `system-linux`, `security-vpn`, `app-biz` |
| 탐지 조건 | 동일 `source.ip`의 실패 대상 **고유 계정 ≥ 15개 / 10분** |
| 엔진 | BKT (cardinality 집계) |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 공용 NAT/프록시 출발지, SSO 장애 시 일괄 실패 |
| 대응 방안 | 출발지 차단, 대상 계정 목록의 성공 로그인 여부 확인, 계정 잠금 정책 점검, MFA 적용 확인 |

```sql
source=system-windows-*,system-linux-*,security-vpn-* | where `event.category`='authentication'
  and `event.outcome`='failure' and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
| stats dc(`user.name`) as accounts, count() as fails by `source.ip`
| where accounts >= 15
```

#### DET-004 관리자 계정 로그인

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 특권 계정(root, Administrator, Domain Admins) 사용 가시화 및 비인가 사용 탐지 |
| 관련 로그 | `system-linux`(sshd root 로그인, `su -`), `system-windows`(4624 + 4672), 네트워크 장비 로그인 |
| 탐지 조건 | `user.name ∈ 특권계정 목록` AND 로그인 성공 AND (출발지 ∉ 관리용 접근통제(PAM/점프서버) IP 또는 업무시간 외) |
| 엔진 | DOC (특권계정 목록은 PostgreSQL → 룰 배포 시 terms 갱신) |
| 위험도 | **Medium** (점프서버 미경유 시 High) |
| 오탐 가능성 | 중 — 긴급 장애 대응, 배치 작업 |
| 대응 방안 | 작업 승인 이력(ITSM) 대조, 미승인 시 계정 소유자 확인 및 세션 종료, root 직접 로그인 금지(`PermitRootLogin no`) 정책 확인 |

```sql
source=system-linux-*,system-windows-* | where `event.outcome`='success'
  and `event.category`='authentication'
  and (`user.name` in ('root','administrator','admin') or `event.code`='4672')
  and not cidrmatch(`source.ip`, '10.10.200.0/24')
| fields `@timestamp`, `host.hostname`, `user.name`, `source.ip`, `event.code`
```

#### DET-005 비정상 국가 IP 접속

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 서비스 대상 국가 외 지역에서의 인증 성공/허용 세션 탐지 |
| 관련 로그 | `security-vpn`, `system-linux`(외부 노출 SSH), `app-web`(관리자 페이지), `fw-*`(인바운드 허용) |
| 탐지 조건 | `source.geo.country_iso_code ∉ 허용국가목록(KR 등)` AND (`event.outcome=success` 또는 `siem.action=allow` + 관리 포트) |
| 엔진 | DOC |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 해외 출장자, 클라우드/CDN IP, GeoIP DB 오차 |
| 대응 방안 | 사용자 출장 여부 확인, 세션 차단, 국가 기반 접근 차단 정책(방화벽 GeoIP) 검토, GeoIP DB 최신화 |

```sql
source=security-vpn-*,system-linux-* | where `event.outcome`='success'
  and isnotnull(`source.geo.country_iso_code`)
  and `source.geo.country_iso_code` not in ('KR')
| stats count() by `user.name`, `source.ip`, `source.geo.country_iso_code`
```

#### DET-006 Port Scanning

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 수평(다수 호스트 동일 포트)/수직(단일 호스트 다수 포트) 스캔 식별 |
| 관련 로그 | `fw-*`(deny/allow 세션), `security-ids` |
| 탐지 조건 | 수직: 동일 src→동일 dst의 고유 `destination.port` **≥ 50 / 5분**. 수평: 동일 src의 고유 `destination.ip` ≥ 100 (동일 포트) / 5분 |
| 엔진 | BKT |
| 위험도 | **Medium** (내부 출발지 수평 스캔은 High — 감염 단말 가능성) |
| 오탐 가능성 | 중 — 인가된 취약점 스캐너, 자산관리 솔루션, NMS 폴링 |
| 대응 방안 | 스캐너 화이트리스트 확인, 외부 출발지 차단, 내부 출발지면 단말 격리(NAC) 및 악성코드 점검 |

```sql
source=fw-* | where `@timestamp` >= DATE_SUB(NOW(), INTERVAL 5 MINUTE)
| stats dc(`destination.port`) as ports, dc(`destination.ip`) as hosts, count() as sessions by `source.ip`
| where ports >= 50 or hosts >= 100 | sort - ports
```

#### DET-007 내부망 수평 이동 (Lateral Movement)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 내부 단말이 다수 내부 서버에 원격관리 프로토콜로 접속하는 확산 행위 식별 |
| 관련 로그 | `system-windows`(4624 LogonType 3/10, 4648), `fw-*`(내부 구간), `system-linux`(sshd) |
| 탐지 조건 | 동일 `source.ip`(내부)가 **10분 내 5대 이상 내부 호스트**에 SMB(445)/RDP(3389)/WinRM(5985/5986)/SSH(22) 접속 성공, 또는 동일 계정이 15분 내 5대 이상 호스트에 Network 로그온 |
| 엔진 | BKT + PY(계정 기준 그래프 확산) |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 관리 서버, 배포 시스템(SCCM, Ansible), 백업 서버 |
| 대응 방안 | 출발 단말 격리, 사용된 계정 비밀번호 초기화, 접속 대상 서버의 신규 서비스/프로세스(7045, 4688) 조사 |

```sql
source=fw-* | where `siem.action`='allow' and cidrmatch(`source.ip`,'10.0.0.0/8')
  and cidrmatch(`destination.ip`,'10.0.0.0/8')
  and `destination.port` in (22, 445, 3389, 5985, 5986)
  and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
| stats dc(`destination.ip`) as targets by `source.ip`, `destination.port`
| where targets >= 5
```

#### DET-008 악성 IP 통신 (Threat Intelligence 매칭)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 알려진 악성 IP/도메인과의 통신 탐지 |
| 관련 로그 | `fw-*`, `security-webproxy`, `network-dns`, `security-ids` |
| 탐지 조건 | `source.ip` 또는 `destination.ip`가 IOC 목록과 일치 (`threat.indicator.matched` 존재) |
| 엔진 | DOC (Data Prepper TI 태깅) + PY(IOC 갱신 시 과거 7일 소급 검색) |
| 위험도 | 아웃바운드 허용 **High**, 차단 Low, 인바운드 허용 Medium |
| 오탐 가능성 | 중 — 공유 호스팅/CDN IP가 IOC에 포함, 오래된 IOC |
| 대응 방안 | 내부 출발 단말 식별 → 프로세스/사용자 확인 → 격리, IOC 신뢰도·수명 확인, 방화벽 차단 정책 반영 |

```sql
source=fw-*,security-webproxy-* | where isnotnull(`threat.indicator.matched`)
| stats count() as hits, sum(`network.bytes`) as bytes by `source.ip`, `destination.ip`, `siem.action`
```

> IOC 출처: 국가·업권 위협정보 공유 체계(예: KISA C-TAS 등 가입 기관 피드), MISP 커뮤니티, abuse.ch(URLhaus/Feodo Tracker), 상용 TI. 출처별 라이선스·이용 약관 확인 필요.

#### DET-009 C2 통신 (Beaconing)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 감염 단말의 주기적 C2 서버 접속 탐지 |
| 관련 로그 | `fw-*`, `security-webproxy`, `network-dns` |
| 탐지 조건 | 동일 (src, dst, dst_port) 쌍의 연결이 1시간 내 **≥ 20회**이고 연결 간격의 변동계수(CV = 표준편차/평균) **≤ 0.2**, 세션당 바이트 편차 작음, 목적지가 비인기 도메인/IP |
| 엔진 | PY (11.6절 코드) |
| 위험도 | **High** (TI 매칭 동반 시 Critical) |
| 오탐 가능성 | 중~높음 — 업데이트 확인, 모니터링 에이전트, NTP, 헬스체크 |
| 대응 방안 | 목적지 평판/등록일 조회, 단말 프로세스(EDR/Sysmon 3번 이벤트) 확인, 격리 및 포렌식, 목적지 차단 |

```sql
source=fw-* | where `siem.action`='allow' and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
| stats count() as conns, avg(`network.bytes`) as avg_bytes, stddev_pop(`network.bytes`) as sd_bytes
  by `source.ip`, `destination.ip`, `destination.port`
| where conns >= 20 and sd_bytes < avg_bytes * 0.2
```

#### DET-010 비정상 DNS 질의 (DGA / DNS Tunneling)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | DGA 도메인, DNS 터널링(데이터 유출/C2) 탐지 |
| 관련 로그 | `network-dns` |
| 탐지 조건 | (a) 단일 클라이언트의 NXDOMAIN 응답 **≥ 50 / 10분**, (b) 질의명 길이 ≥ 60자 또는 서브도메인 엔트로피 ≥ 4.0 질의 ≥ 20건/10분, (c) TXT/NULL 레코드 질의 급증 |
| 엔진 | BKT(a,c) + PY(b, 엔트로피 계산) |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 보안제품·CDN의 긴 서브도메인, 오타 다수 |
| 대응 방안 | 질의 도메인 평판 확인, 클라이언트 프로세스 조사, DNS 싱크홀/RPZ 차단 |

```sql
source=network-dns-* | where `@timestamp` >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
| eval qlen = length(`dns.question.name`)
| stats count() as q, sum(if(`dns.response_code`='NXDOMAIN',1,0)) as nx, max(qlen) as maxlen
  by `source.ip`
| where nx >= 50 or maxlen >= 60
```

#### DET-011 웹 공격 — SQL Injection

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 웹 애플리케이션 대상 SQLi 시도 및 성공 의심 탐지 |
| 관련 로그 | `app-web`(액세스), `security-waf`, `security-ids` |
| 탐지 조건 | URL 디코딩된 `url.original`에 SQLi 패턴(`union select`, `' or 1=1`, `sleep(`, `benchmark(`, `information_schema`, `xp_cmdshell`) 포함. **WAF 미차단 + HTTP 200 + 응답 크기 급증**이면 성공 의심 |
| 엔진 | SA (Sigma `web_sql_injection` 계열 룰 커스터마이즈) + BKT(동일 IP 다수 시도) |
| 위험도 | 시도 **Medium**, 성공 의심 **Critical** |
| 오탐 가능성 | 중 — 검색어에 SQL 키워드 포함, 보안 점검 |
| 대응 방안 | WAF 차단 정책 확인·적용, 애플리케이션 로그·DB 감사로그로 실행 여부 확인, 취약 파라미터 시큐어코딩(Prepared Statement) |

```sql
source=app-web-*,security-waf-* | where match(`url.original.text`, 'union select')
  or like(`url.original`, '%information_schema%') or like(`url.original`, '%sleep(%')
  or like(`url.original`, '%25%27%20or%201%3D1%')
| stats count() as attempts, dc(`url.path`) as paths by `source.ip`, `http.response.status_code`
```

#### DET-012 XSS 공격

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 반사형/저장형 XSS 시도 탐지 |
| 관련 로그 | `app-web`, `security-waf` |
| 탐지 조건 | 디코딩된 URL/본문 로그에 `<script`, `javascript:`, `onerror=`, `onload=`, `document.cookie`, `%3Cscript` 포함 |
| 엔진 | SA / DOC |
| 위험도 | **Medium** (저장형 의심 POST 성공 시 High) |
| 오탐 가능성 | 중 — CMS 편집기, 개발 테스트 |
| 대응 방안 | WAF 룰 확인, 출력 인코딩/CSP 적용 점검, 저장형이면 해당 게시물 격리 |

```sql
source=app-web-*,security-waf-* | where like(`url.original`, '%<script%') or like(`url.original`, '%25%3Cscript%')
  or like(`url.original`, '%onerror=%') or like(`url.original`, '%javascript:%')
| stats count() by `source.ip`, `url.path`, `http.request.method`, `http.response.status_code`
```

#### DET-013 Directory Traversal

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 경로 조작으로 시스템 파일 접근 시도 탐지 |
| 관련 로그 | `app-web`, `security-waf`, `network-lb` |
| 탐지 조건 | URL에 `../`, `..%2f`, `%2e%2e%2f`, `..\\`, `/etc/passwd`, `win.ini`, `boot.ini` 포함 |
| 엔진 | SA / DOC |
| 위험도 | 시도 **Medium**, 200 응답 + 민감 파일명 **High** |
| 오탐 가능성 | 낮음 |
| 대응 방안 | 응답 코드/크기로 성공 여부 판단, 웹서버 경로 정규화·권한 점검, 출발지 차단 |

```sql
source=app-web-* | where like(`url.original`, '%../%') or like(`url.original`, '%..%2f%')
  or like(`url.original`, '%25%2e%2e%25%2f%') or like(`url.original`, '%/etc/passwd%')
| fields `@timestamp`, `source.ip`, `url.original`, `http.response.status_code`, `host.hostname`
```

#### DET-014 Firewall 정책 우회 시도

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 차단 정책 반복 위반, 비표준 포트 터널링, 방화벽 정책/설정 무단 변경 탐지 |
| 관련 로그 | `fw-*`(traffic, system/config 로그) |
| 탐지 조건 | (a) 동일 src의 deny ≥ 200 / 10분 후 동일 dst로 **다른 포트 allow** 발생, (b) 허용 포트(80/443)에서 비HTTP 애플리케이션 식별(App-ID 불일치), (c) 방화벽 정책 변경 로그가 변경관리 승인 창 밖에서 발생 |
| 엔진 | PY(a), DOC(b, c) |
| 위험도 | **High** (c는 Critical) |
| 오탐 가능성 | 중 — 애플리케이션 오설정, 정상 변경 작업 |
| 대응 방안 | 정책 변경 이력/승인 대조, 무단 변경 롤백, 우회 세션 차단 및 출발지 조사 |

```sql
source=fw-* | where `event.category`='configuration' or `event.action` in ('config-change','policy-install')
| fields `@timestamp`, `observer.name`, `user.name`, `event.action`, `message`
```

#### DET-015 VPN 비정상 접속

| 항목 | 내용 |
|---|---|
| 탐지 목적 | VPN 계정 공유·탈취(동시 접속, 불가능 이동), 비업무시간 접속 탐지 |
| 관련 로그 | `security-vpn` |
| 탐지 조건 | (a) 동일 계정 **서로 다른 국가/도시에서 동시 세션**, (b) 직전 로그인 위치와의 거리/시간으로 계산한 이동 속도 > 900 km/h (Impossible travel), (c) 업무시간 외 신규 단말 접속 |
| 엔진 | PY |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 모바일 망 IP 위치 오차, 클라우드 프록시 |
| 대응 방안 | 사용자 본인 확인, 세션 종료·계정 잠금, MFA 재등록, VPN 단말 인증서 점검 |

```sql
source=security-vpn-* | where `event.outcome`='success' and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
| stats dc(`source.geo.country_iso_code`) as countries, dc(`source.ip`) as ips by `user.name`
| where countries >= 2
```

#### DET-016 계정 권한 상승

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 비인가 권한 상승 탐지 (관리자 그룹 추가, sudo 남용) |
| 관련 로그 | `system-windows`(4728/4732/4756 관리자 그룹, 4672), `system-linux`(sudo, `usermod -aG wheel`), `system-linux-audit` |
| 탐지 조건 | (a) 특권 그룹(Domain Admins, Administrators, wheel, sudo)에 구성원 추가, (b) sudoers 미등록 사용자의 sudo 실패 ≥ 3회, (c) `/etc/sudoers` 변경(auditd watch) |
| 엔진 | DOC / SA |
| 위험도 | **Critical**(a, c) / Medium(b) |
| 오탐 가능성 | 낮음 — 계정 관리 정상 작업(변경관리 대조) |
| 대응 방안 | 변경 승인 확인, 미승인 시 즉시 그룹 제거·계정 잠금, 행위자 계정 조사 |

```sql
source=system-windows-* | where `event.code` in ('4728','4732','4756')
  and (like(`winlog.event_data.TargetUserName`, '%Admin%') or `group.name` in ('Domain Admins','Administrators','Enterprise Admins'))
| fields `@timestamp`, `host.hostname`, `user.effective.name`, `user.name`, `group.name`
```

#### DET-017 중요 시스템 접근

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 중요 자산(DB, 인사/재무, AD, 백업, 보안장비 관리 콘솔) 비인가 접근 탐지 |
| 관련 로그 | `fw-*`, `system-*`, `app-db`, `security-nac` |
| 탐지 조건 | `destination.ip ∈ 중요자산(criticality=critical)` AND `source.ip ∉ 승인 접근 경로(점프서버/업무망 허용 대역)` AND 허용 세션/로그인 성공 |
| 엔진 | DOC (자산 목록은 Data Prepper translate로 `siem.asset.criticality` 태깅) |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 자산/접근 경로 정보 미갱신 |
| 대응 방안 | 접근 경로 확인, 비인가면 세션 차단 및 계정 조사, 접근통제 정책 보완 |

```sql
source=fw-*,system-* | where `siem.asset.criticality`='critical'
  and (`siem.action`='allow' or `event.outcome`='success')
  and not cidrmatch(`source.ip`, '10.10.200.0/24')
| stats count() by `source.ip`, `destination.ip`, `destination.port`, `user.name`
```

#### DET-018 대량 데이터 전송 (Exfiltration)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 외부로의 비정상 대용량 전송 탐지 |
| 관련 로그 | `fw-*`(bytes), `security-webproxy`, `security-dlp` |
| 탐지 조건 | 내부→외부 `source.bytes` 합계가 **1시간 1 GB 이상**, 또는 해당 단말 14일 평균 대비 **10배 이상**(PY 기준선), 비업무시간이면 가중 |
| 엔진 | BKT(절대 임계) + PY(기준선 대비) |
| 위험도 | **High** (DLP 개인정보 패턴 동반 시 Critical) |
| 오탐 가능성 | 중~높음 — 백업, 클라우드 동기화, 대용량 업로드 업무 |
| 대응 방안 | 목적지(클라우드 스토리지/개인메일) 확인, 사용자 소명, DLP 로그 대조, 필요 시 세션 차단·단말 반출 통제 |

```sql
source=fw-* | where `siem.action`='allow' and cidrmatch(`source.ip`,'10.0.0.0/8')
  and not cidrmatch(`destination.ip`,'10.0.0.0/8') and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
| stats sum(`source.bytes`) as out_bytes by `source.ip`, `destination.ip`
| where out_bytes >= 1073741824 | sort - out_bytes
```

#### DET-019 악성코드 탐지 이벤트

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 백신/EDR/IPS/메일보안의 악성코드 탐지 이벤트 집중 관제 |
| 관련 로그 | `security-av`, `security-email`, `security-ids`, `system-windows`(Defender 1116/1117) |
| 탐지 조건 | `event.category=malware` AND (치료 실패/격리 실패 → Critical, 치료 성공 → Medium). 동일 악성코드명이 30분 내 ≥ 3대 단말에서 탐지되면 확산(High→Critical) |
| 엔진 | DOC + BKT(확산) |
| 위험도 | **High** (기본) |
| 오탐 가능성 | 낮음~중 — PUA, 해킹툴로 분류된 관리 도구 |
| 대응 방안 | 단말 네트워크 격리, 전체 정밀검사, 해시 기반 전사 검색(`file.hash.sha256`), 유입 경로(메일/웹/USB) 조사 |

```sql
source=security-av-*,system-windows-* | where `event.category`='malware'
  and `@timestamp` >= DATE_SUB(NOW(), INTERVAL 30 MINUTE)
| stats dc(`host.hostname`) as hosts, count() as events by `rule.name`, `event.outcome`
| where hosts >= 3 or `event.outcome`='failure'
```

#### DET-020 시스템 로그 삭제 및 변조

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 공격 흔적 제거 행위 탐지 |
| 관련 로그 | `system-windows`(Security 1102, System 104, 4719 감사정책 변경), `system-linux-audit`(로그 파일 truncate/unlink, `auditctl -D`, auditd 중지), `system-linux`(`rsyslog`/`auditd` 서비스 중지), SIEM 수집 중단(DET-025) |
| 탐지 조건 | 위 이벤트 발생 시 즉시 |
| 엔진 | SA (Sigma 룰, 11.7절 예) / DOC |
| 위험도 | **Critical** |
| 오탐 가능성 | 낮음 — 정상 로그 순환(logrotate)은 제외 조건으로 처리 |
| 대응 방안 | 즉시 침해사고 승격, 해당 호스트 메모리/디스크 증거 보존, SIEM 원본 아카이브로 삭제 전 로그 복원 및 타임라인 재구성 |

```sql
source=system-windows-*,system-linux-audit-* | where `event.code` in ('1102','104','4719')
  or (`auditd.key`='log_tamper') or like(`process.command_line`, '%auditctl -D%')
  or like(`process.command_line`, '%> /var/log/%')
| fields `@timestamp`, `host.hostname`, `user.name`, `event.code`, `process.command_line`
```

#### DET-021 신규 계정 생성 (Persistence)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 공격자의 백도어 계정 생성 탐지 |
| 관련 로그 | `system-windows`(4720), `system-linux`(useradd), `app-db`(CREATE USER) |
| 탐지 조건 | 계정 생성 이벤트 AND (업무시간 외 OR 생성자 ∉ 계정관리 담당 그룹 OR 생성 직후 특권 그룹 추가) |
| 엔진 | DOC + PY(생성→권한부여 시퀀스) |
| 위험도 | **Medium** (시퀀스 충족 시 Critical) |
| 오탐 가능성 | 중 — 정상 입사자 계정 생성 |
| 대응 방안 | 계정 생성 요청 이력 대조, 미승인 계정 비활성화, 생성 주체 계정 조사 |

```sql
source=system-windows-*,system-linux-* | where `event.code`='4720' or (`process.name`='useradd' and `event.outcome`='success')
| fields `@timestamp`, `host.hostname`, `user.effective.name`, `user.name`
```

#### DET-022 예약 작업/서비스 등록 (Persistence/Execution)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 지속성 확보를 위한 예약 작업·서비스·cron 등록 탐지 |
| 관련 로그 | `system-windows`(4698, 7045), `system-linux-audit`(`/etc/cron*`, `/var/spool/cron` watch) |
| 탐지 조건 | 예약 작업/서비스 등록 이벤트 중 실행 경로가 `\\Temp\\`, `\\AppData\\`, `\\Users\\Public\\` 또는 인코딩된 PowerShell(`-enc`) 포함 |
| 엔진 | SA / DOC |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 소프트웨어 설치/업데이트 |
| 대응 방안 | 등록 바이너리 해시·서명 확인, 미승인 시 삭제 및 호스트 격리 |

```sql
source=system-windows-* | where `event.code` in ('4698','7045')
  and (like(`message`, '%\\Temp\\%') or like(`message`, '%AppData%') or like(`message`, '%-enc%'))
| fields `@timestamp`, `host.hostname`, `user.name`, `event.code`, `message`
```

#### DET-023 의심 PowerShell 실행

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 파일리스 공격·다운로드 크래들 탐지 |
| 관련 로그 | `system-windows`(4104 Script Block, 4688, Sysmon 1) |
| 탐지 조건 | 스크립트/명령줄에 `-EncodedCommand`, `IEX`, `Invoke-Expression`, `DownloadString`, `FromBase64String`, `Invoke-Mimikatz`, `AmsiUtils` 포함 |
| 엔진 | SA (SigmaHQ `windows/powershell` 룰셋 활용) |
| 위험도 | **High** |
| 오탐 가능성 | 중 — 관리 스크립트, 배포 도구 |
| 대응 방안 | 스크립트 원문 분석, 부모 프로세스 확인, 호스트 격리·자격증명 초기화 |

```sql
source=system-windows-* | where `event.code` in ('4104','4688','1')
  and (like(`process.command_line`, '%-enc%') or like(`message`, '%DownloadString%')
       or like(`message`, '%FromBase64String%') or like(`message`, '%IEX%'))
| fields `@timestamp`, `host.hostname`, `user.name`, `process.command_line`
```

#### DET-024 웹쉘 의심 행위

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 웹서버 프로세스가 시스템 명령을 실행하거나 신규 스크립트 파일 접근 |
| 관련 로그 | `app-web`(신규 `.jsp/.php/.aspx` 최초 접근 후 POST 반복), `system-linux-audit`(웹 서버 계정의 `execve` sh/bash), Sysmon 1(w3wp.exe → cmd.exe) |
| 탐지 조건 | 웹 프로세스(`nginx`,`httpd`,`java`,`w3wp`)의 자식 프로세스가 쉘/네트워크 도구 / 최근 7일 처음 등장한 스크립트 URL에 POST ≥ 10회 |
| 엔진 | SA + PY(최초 등장 URL) |
| 위험도 | **Critical** |
| 오탐 가능성 | 낮음~중 |
| 대응 방안 | 해당 파일 확보·격리, 웹 서버 접근 차단, 업로드 경로 취약점 조사 |

```sql
source=system-linux-audit-* | where `auditd.syscall`='execve' and `user.name` in ('apache','nginx','tomcat')
  and `process.name` in ('sh','bash','curl','wget','nc','python3')
| fields `@timestamp`, `host.hostname`, `user.name`, `process.command_line`
```

#### DET-025 로그 수집 중단 (Log Source Silence)

| 항목 | 내용 |
|---|---|
| 탐지 목적 | 장비 장애 또는 공격자에 의한 로깅 중지 탐지 (관제 공백 방지) |
| 관련 로그 | 전체 인덱스 (`observer.name`/`host.hostname`별 최종 수신) |
| 탐지 조건 | 자산 레지스트리의 수집 대상 장비 중 **최근 수신 시각이 장비별 허용치(기본 15분) 초과** |
| 엔진 | PY (`siem-health` 하트비트와 자산 목록 대조) |
| 위험도 | **Medium** (보안장비·중요 서버는 High) |
| 오탐 가능성 | 중 — 저빈도 로그 장비(허용치 개별 설정으로 완화) |
| 대응 방안 | 장비·에이전트 상태 확인, 네트워크 경로 점검, DET-020과 연계 조사 |

```sql
source=logs-all | where `@timestamp` >= DATE_SUB(NOW(), INTERVAL 1 DAY)
| stats max(`@timestamp`) as last_seen, count() as cnt by `observer.name`
| sort last_seen
```

### 11.6 Python 상관분석 엔진 설계

#### 11.6.1 구조

```mermaid
flowchart TB
    SCH["Scheduler<br/>APScheduler / systemd timer"] --> RL["Rule Loader<br/>PostgreSQL detection_rules (type=py)"]
    RL --> EX["Executor Pool"]
    EX --> Q["OpenSearch Query<br/>PIT + search_after"]
    Q --> ST["State Store<br/>Redis 또는 PostgreSQL"]
    EX --> SUP["Suppression / Dedup"]
    SUP --> OUT1[("siem-alerts-*")]
    SUP --> OUT2["SOC API<br/>/api/v1/alerts/ingest"]
    EX --> M["Metrics<br/>실행시간·결과수·오류"]
```

- 각 룰은 `run(window_start, window_end) -> list[Alert]` 인터페이스를 구현한 Python 플러그인 모듈.
- 처리 지연 대비 **워터마크(Watermark)**: `window_end = now − 2분`(수집 지연 흡수), 룰별 마지막 처리 시각을 상태 저장소에 기록하여 재기동 시 누락 없이 재개.
- 결과는 `siem-alerts-*` 에 `_id = sha256(rule_id + group_key + window_bucket)` 로 기록해 재실행에도 중복 경보가 생기지 않게 한다.

#### 11.6.2 예제 — DET-002 실패 후 성공 시퀀스, DET-009 비콘

```python
# /opt/siem/correlator/rules/det_002_bruteforce_success.py
from datetime import timedelta
from opensearchpy import OpenSearch

RULE = {"id": "DET-002", "name": "Brute force 후 로그인 성공", "severity": "critical",
        "mitre": [{"tactic": "TA0006", "technique": "T1110"}, {"tactic": "TA0001", "technique": "T1078"}]}

def run(client: OpenSearch, start, end, fail_threshold=5):
    body = {
        "size": 0,
        "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": (start - timedelta(minutes=30)).isoformat(), "lt": end.isoformat()}}},
            {"term": {"event.category": "authentication"}},
            {"terms": {"event.outcome": ["success", "failure"]}}]}},
        "aggs": {"pair": {
            "composite": {"size": 1000, "sources": [
                {"src": {"terms": {"field": "source.ip"}}},
                {"user": {"terms": {"field": "user.name"}}}]},
            "aggs": {
                "fails": {"filter": {"term": {"event.outcome": "failure"}},
                          "aggs": {"first": {"min": {"field": "@timestamp"}}}},
                "succ": {"filter": {"bool": {"filter": [
                            {"term": {"event.outcome": "success"}},
                            {"range": {"@timestamp": {"gte": start.isoformat()}}}]}},
                         "aggs": {"last": {"max": {"field": "@timestamp"}}}}}}}}
    alerts, after = [], None
    while True:
        if after:
            body["aggs"]["pair"]["composite"]["after"] = after
        res = client.search(index="system-linux-*,system-windows-*,security-vpn-*", body=body)
        agg = res["aggregations"]["pair"]
        for b in agg["buckets"]:
            f, s = b["fails"], b["succ"]
            # 성공이 현재 창에 있고, 그 이전에 실패가 임계치 이상
            if f["doc_count"] >= fail_threshold and s["doc_count"] > 0 \
               and f["first"]["value"] < s["last"]["value"]:
                alerts.append({"rule": RULE, "group_key": f'{b["key"]["src"]}|{b["key"]["user"]}',
                               "source.ip": b["key"]["src"], "user.name": b["key"]["user"],
                               "fail_count": f["doc_count"]})
        after = agg.get("after_key")
        if not after:
            return alerts
```

```python
# /opt/siem/correlator/rules/det_009_beacon.py  (간격 규칙성 기반 비콘 탐지)
import statistics

def is_beacon(timestamps_ms, min_conn=20, max_cv=0.2):
    if len(timestamps_ms) < min_conn:
        return False, None
    ts = sorted(timestamps_ms)
    gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if len(gaps) < min_conn - 1:
        return False, None
    mean = statistics.mean(gaps)
    cv = statistics.pstdev(gaps) / mean if mean else 1.0
    return cv <= max_cv, {"mean_interval_s": round(mean / 1000, 1), "cv": round(cv, 3)}
# 후보 쌍(src,dst,port)은 BKT 성격의 집계(연결 ≥ 20회/1h)로 먼저 줄이고,
# 후보별 @timestamp 목록만 조회(docvalue_fields)하여 is_beacon() 계산 → 허용목록(업데이트 서버 등) 제외
```

### 11.7 Security Analytics(Sigma) 활용

- **Detector**: 로그 타입(Windows, Linux, Network, DNS, Apache access, CloudTrail 등)별 Detector를 생성하고 대상 인덱스(`system-windows-*` 등)와 필드 매핑을 지정한다. ECS 필드명을 사용하면 기본 매핑과의 차이가 줄어든다.
- **기본 룰셋**: Security Analytics에 포함된 Sigma 기반 사전 정의 룰을 활성화하되, 초기에는 High/Critical 룰만 켜고 2주 튜닝 후 확대.
- **커스텀 룰**: SigmaHQ 룰을 조직 환경에 맞게 수정하여 등록. 예 (DET-020 Windows 보안 로그 삭제):

```yaml
title: Windows Security Event Log Cleared
id: 2b6c4f1e-9e0f-4a3e-8f8d-0d1c1a2b3c4d
status: stable
description: Security 이벤트 로그 삭제(1102) 탐지
references:
  - https://attack.mitre.org/techniques/T1685/005/
tags:
  - attack.defense-impairment   # ATT&CK v20 TA0112 (구 attack.defense-evasion)
  - attack.t1685.005            # 구 T1070.001 (v20 에서 폐기 → 대체)
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
falsepositives:
  - 승인된 로그 보관 작업
level: critical
```

- **Correlation Rule**: 서로 다른 로그 타입의 Finding을 시간창(예: 10분)과 공통 필드(`source.ip`, `host.hostname`)로 연결한다. 예: `network`(Port scan Finding) → `windows`(4625 다수 Finding) → `windows`(4624 성공) 연결 시 상관 경보.

> Security Analytics의 지원 로그 타입 목록, 필드 매핑 UI/API, Correlation 엔진의 동작 방식과 제약은 OpenSearch 3.6 문서 기준으로 PoC에서 검증한다. [확인 필요]

### 11.8 탐지 룰 생명주기

```mermaid
stateDiagram-v2
    [*] --> draft: 요청/위협정보
    draft --> test: Git PR + 샘플로그 단위테스트 통과
    test --> prod: 2주 섀도 운영(알림 미발송) 후 오탐률 ≤ 기준, 보안관리자 승인
    prod --> tuning: 오탐 보고 증가
    tuning --> test
    prod --> disabled: 폐기 승인
    disabled --> [*]
```

## 12. MITRE ATT&CK 매핑

> 기술(Technique) ID는 **MITRE ATT&CK Enterprise v20.1 (2026-11-05)** 기준이다. 공식 STIX 데이터
> (https://github.com/mitre-attack/attack-stix-data `enterprise-attack.json`)의 `x-mitre-matrix` 전술 순서와
> `revoked-by` 관계로 검증했다. 버전이 올라가면 같은 방법으로 ID·명칭 변경 여부를 재확인한다.
>
> **v20 주요 변경 (본 설계 반영)**
>
> | 이전 | v20.1 | 영향 룰 |
> |---|---|---|
> | TA0005 Defense Evasion | **TA0005 Stealth**(명칭 변경) + **TA0112 Defense Impairment**(신설, 방어 수단 무력화 기법 이관) | 014, 020, 023, 025 |
> | T1562 Impair Defenses | T1685 Disable or Modify Tools | 025 |
> | T1562.004 Disable or Modify System Firewall | T1686 Disable or Modify System Firewall (네트워크 장비: T1686.002) | 014 |
> | T1070.001 Clear Windows Event Logs | T1685.005 | 020 |
> | T1070.002 Clear Linux or Mac System Logs | T1685.006 | 020 |
> | T1562.002 Disable Windows Event Logging | T1685.001 Disable or Modify Windows Event Log | 020 |
> | T1562.012 Disable or Modify Linux Audit System | T1685.004 Disable or Modify Linux Audit System Log | 020 |
>
> 폐기(revoked) ID는 탐지 룰 저장 시 공식 대체 ID로 자동 변환한다. Sigma 룰의 `attack.*` 태그 명칭은 SigmaHQ 규약의 v20 반영 여부를 확인 후 맞춘다. [확인 필요]

### 12.1 시나리오별 매핑

| 룰 ID | 시나리오 | Tactic | Technique | 위험도 | 엔진 |
|---|---|---|---|---|---|
| DET-001 | SSH Brute Force | Credential Access (TA0006) | T1110.001 Password Guessing | High | BKT |
| DET-002 | 실패 후 로그인 성공 | Credential Access (TA0006), Initial Access (TA0001) | T1110 Brute Force, T1078 Valid Accounts | Critical | PY |
| DET-003 | Password Spraying | Credential Access (TA0006) | T1110.003 Password Spraying | High | BKT |
| DET-004 | 관리자 계정 로그인 | Privilege Escalation (TA0004), Persistence (TA0003) | T1078.002 Domain Accounts, T1078.003 Local Accounts | Medium | DOC |
| DET-005 | 비정상 국가 IP 접속 | Initial Access (TA0001) | T1133 External Remote Services, T1078 Valid Accounts | High | DOC |
| DET-006 | Port Scanning | Discovery (TA0007), Reconnaissance (TA0043) | T1046 Network Service Discovery, T1595.001 Scanning IP Blocks | Medium | BKT |
| DET-007 | 수평 이동 | Lateral Movement (TA0008) | T1021.001 RDP, T1021.002 SMB/Windows Admin Shares, T1021.004 SSH, T1021.006 WinRM | High | BKT+PY |
| DET-008 | 악성 IP 통신 | Command and Control (TA0011) | T1071 Application Layer Protocol | High | DOC |
| DET-009 | C2 Beaconing | Command and Control (TA0011) | T1071.001 Web Protocols, T1573 Encrypted Channel | High | PY |
| DET-010 | 비정상 DNS | Command and Control (TA0011), Exfiltration (TA0010) | T1071.004 DNS, T1568.002 Domain Generation Algorithms, T1048 Exfiltration Over Alternative Protocol | High | BKT+PY |
| DET-011 | SQL Injection | Initial Access (TA0001) | T1190 Exploit Public-Facing Application | Medium/Critical | SA |
| DET-012 | XSS | Initial Access (TA0001), Execution (TA0002) | T1190, T1059.007 JavaScript | Medium | SA |
| DET-013 | Directory Traversal | Initial Access (TA0001), Discovery (TA0007) | T1190, T1083 File and Directory Discovery | Medium | SA |
| DET-014 | 방화벽 정책 우회/변경 | Defense Impairment (TA0112) | T1686 Disable or Modify System Firewall (T1686.002 Network Device Firewall), T1572 Protocol Tunneling | High | PY+DOC |
| DET-015 | VPN 비정상 접속 | Initial Access (TA0001) | T1133 External Remote Services, T1078 Valid Accounts | High | PY |
| DET-016 | 권한 상승 | Privilege Escalation (TA0004), Persistence (TA0003) | T1098 Account Manipulation, T1548.003 Sudo and Sudo Caching | Critical | DOC |
| DET-017 | 중요 시스템 접근 | Lateral Movement (TA0008), Collection (TA0009) | T1021 Remote Services, T1078 Valid Accounts | High | DOC |
| DET-018 | 대량 데이터 전송 | Exfiltration (TA0010) | T1048 Exfiltration Over Alternative Protocol, T1567 Exfiltration Over Web Service, T1030 Data Transfer Size Limits | High | BKT+PY |
| DET-019 | 악성코드 탐지 | Execution (TA0002) | T1204 User Execution, T1566 Phishing(메일 유입 시) | High | DOC+BKT |
| DET-020 | 로그 삭제/변조 | Defense Impairment (TA0112) | T1685.005 Clear Windows Event Logs, T1685.006 Clear Linux or Mac System Logs, T1685.001 Disable or Modify Windows Event Log, T1685.004 Disable or Modify Linux Audit System Log | Critical | SA |
| DET-021 | 신규 계정 생성 | Persistence (TA0003) | T1136.001 Local Account, T1136.002 Domain Account | Medium | DOC+PY |
| DET-022 | 예약 작업/서비스 등록 | Persistence (TA0003), Execution (TA0002) | T1053.005 Scheduled Task, T1053.003 Cron, T1543.003 Windows Service | High | SA |
| DET-023 | 의심 PowerShell | Execution (TA0002), Stealth (TA0005) | T1059.001 PowerShell, T1027 Obfuscated Files or Information | High | SA |
| DET-024 | 웹쉘 | Persistence (TA0003) | T1505.003 Web Shell | Critical | SA+PY |
| DET-025 | 로그 수집 중단 | Defense Impairment (TA0112) | T1685 Disable or Modify Tools (탐지 공백 관점) | Medium | PY |

### 12.2 Tactic별 커버리지

| Tactic | 룰 수 | 룰 ID |
|---|---|---|
| Reconnaissance | 1 | 006 |
| Initial Access | 6 | 002, 005, 011, 012, 013, 015 |
| Execution | 4 | 012, 019, 022, 023 |
| Persistence | 5 | 004, 016, 021, 022, 024 |
| Privilege Escalation | 2 | 004, 016 |
| Stealth (TA0005) | 1 | 023 |
| Defense Impairment (TA0112) | 3 | 014, 020, 025 |
| Credential Access | 3 | 001, 002, 003 |
| Discovery | 2 | 006, 013 |
| Lateral Movement | 2 | 007, 017 |
| Collection | 1 | 017 |
| Command and Control | 3 | 008, 009, 010 |
| Exfiltration | 2 | 010, 018 |
| Resource Development | 0 | (SIEM 로그로 관측 어려움 — 외부 위협정보 영역) |
| Impact | 0 | (향후: T1486 랜섬웨어 대량 파일 변경, T1490 백업 삭제 `vssadmin delete shadows` — 23장) |

> v20.1 Enterprise 매트릭스는 15개 전술이다 (Reconnaissance → Resource Development → Initial Access → Execution → Persistence → Privilege Escalation → Stealth → Defense Impairment → Credential Access → Discovery → Lateral Movement → Collection → Command and Control → Exfiltration → Impact).

```mermaid
flowchart LR
    R["Reconnaissance<br/>006"] --> IA["Initial Access<br/>002 005 011 012 013 015"]
    IA --> EX["Execution<br/>012 019 022 023"]
    EX --> PE["Persistence<br/>004 016 021 022 024"]
    PE --> PR["Privilege Escalation<br/>004 016"]
    PR --> ST["Stealth<br/>023"]
    ST --> DI2["Defense Impairment<br/>014 020 025"]
    DI2 --> CA["Credential Access<br/>001 002 003"]
    CA --> DI["Discovery<br/>006 013"]
    DI --> LM["Lateral Movement<br/>007 017"]
    LM --> CO["Collection<br/>017"]
    CO --> C2["Command and Control<br/>008 009 010"]
    C2 --> EF["Exfiltration<br/>010 018"]
    EF --> IM["Impact<br/>(확장 예정)"]
```

### 12.3 경보 문서의 ATT&CK 필드

모든 경보(`siem-alerts-*`)에는 다음 필드를 기록하여 13장 MITRE 대시보드(화면 10)의 히트맵 집계에 사용한다.

```json
{
  "threat": {
    "framework": "MITRE ATT&CK",
    "tactic":    { "id": ["TA0006"], "name": ["Credential Access"] },
    "technique": { "id": ["T1110"], "name": ["Brute Force"],
                   "subtechnique": { "id": ["T1110.001"], "name": ["Password Guessing"] } }
  }
}
```
