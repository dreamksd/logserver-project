# 제13~14장. 통합 관제 대시보드 및 경보·침해사고 대응 설계

## 13. 통합 관제 대시보드 설계

### 13.1 UI 구성 원칙

| 원칙 | 내용 |
|---|---|
| 구현 수단 | 화면 1~12는 **OpenSearch Dashboards 대시보드**(Saved Objects)로 구현. 티켓 처리·룰 관리·보고서는 **SOC Portal**(FastAPI + 경량 웹 UI)로 구현하고 Dashboards와 상호 링크 |
| 공통 레이아웃 | 상단: 전역 필터 바(기간, 위험도, 장비유형, 자산그룹, 출발지/목적지 IP) / 1행: KPI 지표 카드 / 2행: 추세 차트 / 3행: Top N 표·지도 / 하단: 원본 이벤트 표(Discover 저장검색 임베드) |
| 색상 규칙 | Critical 빨강, High 주황, Medium 노랑, Low 파랑, Info 회색 — 전 화면 동일 |
| 드릴다운 | 모든 Top N 항목 클릭 → 필터 적용(같은 화면) / URL 드릴다운 → 화면 11(상세 분석) 또는 Discover |
| 갱신 주기 | 실시간 화면 30초, 현황 화면 1~5분 자동 새로고침 |
| 멀티테넌시 | `Global` 테넌트에 표준 화면 배포(읽기 전용), 개인 분석은 `Private` 테넌트 |
| 형상 관리 | Saved Objects를 `_dashboards/api/saved_objects/_export`로 NDJSON 내보내 Git 관리 |

### 13.2 화면 목록 및 데이터 소스

| # | 화면 | 주 사용자 | 데이터 소스(Index Pattern) | 새로고침 |
|---|---|---|---|---|
| 1 | 통합 보안관제 메인 | 관제요원, 관리자 | `siem-alerts-*`, `logs-all` | 30초 |
| 2 | 실시간 로그 모니터링 | 관제요원 | `logs-all` | 30초 |
| 3 | 보안 이벤트 현황 | 관제요원 | `siem-alerts-*`, `security-*`, `fw-*` | 1분 |
| 4 | 장비별 로그 수집 현황 | 운영자, 네트워크 관리자 | `logs-all`, `siem-health-*` | 1분 |
| 5 | 위험도별 이벤트 현황 | 관리자 | `siem-alerts-*` | 1분 |
| 6 | 공격 IP 및 국가별 현황 | 관제요원 | `fw-*`, `security-*`, `siem-alerts-*` | 1분 |
| 7 | 방화벽 및 IPS 이벤트 분석 | 관제요원, 네트워크 관리자 | `fw-*`, `security-ids-*` | 1분 |
| 8 | 서버 보안 이벤트 분석 | 관제요원, 시스템 운영자 | `system-*` | 1분 |
| 9 | 사용자 로그인 분석 | 관제요원, 보안관리자 | `system-*`, `security-vpn-*`, `app-*` | 5분 |
| 10 | MITRE ATT&CK 기반 공격 현황 | 보안관리자 | `siem-alerts-*` | 5분 |
| 11 | 탐지 이벤트 상세 분석 | 관제요원 | `siem-alerts-*` + 연관 원본 | 수동 |
| 12 | 장애 및 로그 수집 상태 | 운영자 | `siem-health-*`, OpenSearch `_cluster`/`_nodes` API, Fluent Bit/DP 메트릭 | 1분 |

### 13.3 화면별 상세 설계

#### 화면 1. 통합 보안관제 메인

```mermaid
flowchart TB
    subgraph R0["필터 바: 기간(기본 24h) | 위험도 | 자산그룹 | 장비유형"]
    end
    subgraph R1["KPI 카드"]
        K1["미처리 경보<br/>(Critical/High)"]
        K2["금일 경보 수<br/>(전일 대비 %)"]
        K3["현재 EPS"]
        K4["수집 이상 장비 수"]
        K5["진행 중 사고 티켓"]
    end
    subgraph R2["추세"]
        T1["시간대별 경보 추이<br/>위험도 스택 영역차트"]
        T2["로그 유형별 수집량<br/>라인차트"]
    end
    subgraph R3["Top N / 지도"]
        M1["공격 출발 국가 지도"]
        M2["Top 10 탐지 룰"]
        M3["Top 10 공격 IP"]
        M4["Top 10 피해 자산"]
    end
    subgraph R4["최근 Critical/High 경보 목록 (클릭 → 화면 11)"]
    end
    R0 --> R1 --> R2 --> R3 --> R4
```

| 구분 | 내용 |
|---|---|
| 주요 위젯 | Metric(KPI 5종), 위험도 스택 Area chart, Line chart, Region/Coordinate Map, Data table(Top N), Saved search(최근 경보) |
| 표시 데이터 | 경보 수(위험도/상태별), EPS(`logs-all` 1분 카운트/60), 수집 이상 장비(`siem-health` 미수신 플래그), 진행 사고(SOC API → `siem-incidents` 미러 인덱스) |
| 검색·필터 | 전역 필터, 위험도 범례 클릭 필터, 자산그룹(`siem.asset.group`) |
| 상세 분석 | 경보 행 클릭 → 화면 11, 국가 클릭 → 화면 6 필터 적용 |
| UI 구성 | 대형 관제 모니터(상황판) 1920×1080 기준 3열 그리드, 다크 테마 |

#### 화면 2. 실시간 로그 모니터링

| 구분 | 내용 |
|---|---|
| 화면 구성 | 상단 로그 유형 탭(전체/FW/IPS/서버/네트워크/앱) + 초당 유입 스파크라인 + 하단 실시간 로그 테이블 |
| 주요 위젯 | Discover 저장 검색(컬럼: 시각, 장비, 유형, 출발지, 목적지, 사용자, 액션, 위험도, 메시지), EPS 스파크라인 |
| 표시 데이터 | 최근 15분 정규화 로그(30초 자동 갱신, 최신순) |
| 검색·필터 | DQL(`source.ip:203.0.113.5 and siem.action:deny`), PPL, 필드 값 클릭 필터(+/−), 저장 검색 |
| 상세 분석 | 행 확장 → 전체 필드 + `event.original` 원문, "주변 문서 보기"(Surrounding documents)로 전후 문맥 |
| UI 구성 | 컬럼 고정, 위험도 색상 뱃지, IP 클릭 시 컨텍스트 메뉴(화면 6/11 이동, TI 조회 링크) |

#### 화면 3. 보안 이벤트 현황

| 구분 | 내용 |
|---|---|
| 화면 구성 | 이벤트 유형별 카드(인증, 악성코드, 웹공격, 정책위반, 이상트래픽) + 시계열 + 처리 상태 |
| 주요 위젯 | 유형별 Metric, 히트맵(요일×시간), 처리상태 Pie(신규/확인/조치중/종결/오탐), Top 탐지 룰 표 |
| 표시 데이터 | `siem-alerts-*`의 `rule.category`, `siem.alert.status`, 시간 분포 |
| 검색·필터 | 룰, 상태, 담당자, 위험도 |
| 상세 분석 | 룰 클릭 → 해당 룰 경보 목록, 히트맵 셀 클릭 → 해당 시간대 필터 |
| UI 구성 | 2열 그리드, 전일·전주 대비 증감 표시 |

#### 화면 4. 장비별 로그 수집 현황

| 구분 | 내용 |
|---|---|
| 화면 구성 | 장비 유형별 수집량 막대 + 장비 목록 상태표 + 미식별/미수신 장비 |
| 주요 위젯 | 막대(장비유형별 건수), 표(장비명, IP, 유형, 최근 수신, 24h 건수, 평균 EPS, 수집 지연 p95, 파싱 실패율, 상태), `unknown-syslog` 송신 IP Top |
| 표시 데이터 | `logs-all`의 `observer.name`/`host.hostname`별 terms + max(`@timestamp`), `siem-parse-failed-*` 비율, 자산 레지스트리 대비 미수신 |
| 검색·필터 | 장비유형, 위치(센터/층), 상태(정상/지연/중단) |
| 상세 분석 | 장비 클릭 → 시계열 수집량(평시 대비 급감/급증 표시), 파싱 실패 샘플 |
| UI 구성 | 상태 신호등(정상 녹색 / 15분 이상 지연 노랑 / 1시간 이상 미수신 빨강) |

#### 화면 5. 위험도별 이벤트 현황

| 구분 | 내용 |
|---|---|
| 화면 구성 | 위험도 4단계 카드 + 위험도별 시계열 + 위험도×자산그룹 매트릭스 |
| 주요 위젯 | Metric(위험도별 건수/미처리), Stacked bar(일별), Heat map(자산그룹×위험도), 평균 처리시간(MTTA/MTTR) Gauge |
| 표시 데이터 | `siem.severity`, `siem.alert.status`, `siem.alert.ack_time - @timestamp`(MTTA), `closed_time - @timestamp`(MTTR) |
| 검색·필터 | 기간(일/주/월), 자산그룹, 룰 |
| 상세 분석 | 매트릭스 셀 클릭 → 해당 경보 목록 |
| UI 구성 | 관리자 보고용(PDF Reporting 예약 대상) |

#### 화면 6. 공격 IP 및 국가별 현황

| 구분 | 내용 |
|---|---|
| 화면 구성 | 세계 지도(출발지 국가 Choropleth + 좌표 점) + 공격 IP Top 20 + 국가별 표 |
| 주요 위젯 | Maps(국가 집계 / `source.geo.location` geo_point), Data table(IP, 국가, ASN, 이벤트 수, 차단율, TI 매칭, 최초/최근 시각), Tag cloud(공격 유형) |
| 표시 데이터 | 외부 출발지(`not cidrmatch(source.ip, RFC1918)`)의 deny/alert 이벤트, 경보 |
| 검색·필터 | 국가, ASN, TI 매칭 여부, 액션(allow/deny) |
| 상세 분석 | IP 클릭 → 해당 IP 통합 타임라인(화면 11 IP 모드), "허용된 세션" 필터로 실제 유입 여부 확인 |
| UI 구성 | 지도 60% / 표 40%, 지도 타일은 폐쇄망이면 내부 타일 서버 또는 기본 벡터 지도 설정 [확인 필요] |

#### 화면 7. 방화벽 및 IPS 이벤트 분석

| 구분 | 내용 |
|---|---|
| 화면 구성 | 방화벽 영역(허용/차단 추이, 정책별 히트, 포트 Top) + IPS 영역(시그니처 Top, 위험도, 공격 대상) |
| 주요 위젯 | Line(allow/deny), Data table(정책명 `rule.name` 히트 수 / 미사용 정책 후보), Bar(목적지 포트 Top 20), IPS 시그니처 Top 20, Sankey 성격의 출발지→목적지 관계(Vega 시각화 [선택]) |
| 표시 데이터 | `fw-*`(`siem.action`, `rule.name`, `destination.port`, `network.bytes`), `security-ids-*`(`rule.name`, `siem.severity`) |
| 검색·필터 | 장비(`observer.name`), 존(from/to zone), 정책, 시그니처, 액션 |
| 상세 분석 | 시그니처 클릭 → 해당 공격 출발지/목적지 목록과 방화벽 허용 여부 교차(IPS 탐지 + FW 허용 = 우선 확인) |
| UI 구성 | 좌 FW / 우 IPS 분할 |

#### 화면 8. 서버 보안 이벤트 분석

| 구분 | 내용 |
|---|---|
| 화면 구성 | OS별(Linux/Windows) 탭: 인증 실패, 권한 상승, 계정 변경, 서비스/예약작업 생성, 로그 삭제, 프로세스 실행 이상 |
| 주요 위젯 | Metric(이벤트 유형별), Data table(호스트별 이벤트 수), Bar(Windows EventID Top), Linux sudo 명령 Top, auditd key별 건수 |
| 표시 데이터 | `system-linux-*`, `system-linux-audit-*`, `system-windows-*` |
| 검색·필터 | 호스트, 자산그룹, 사용자, EventID, auditd key |
| 상세 분석 | 호스트 클릭 → 호스트 타임라인(로그인→명령→네트워크) |
| UI 구성 | 탭 2개, 중요 자산 우선 정렬 |

#### 화면 9. 사용자 로그인 분석

| 구분 | 내용 |
|---|---|
| 화면 구성 | 로그인 성공/실패 추이, 시간대 분포, 계정별 실패 Top, 특권 계정 사용, 해외/비업무시간 로그인 |
| 주요 위젯 | Line(성공/실패), Heat map(시간×요일), Data table(계정, 실패 수, 출발지 수, 최근 성공, 국가), 특권계정 로그인 목록 |
| 표시 데이터 | `event.category:authentication` 통합(서버/VPN/앱/네트워크 장비) |
| 검색·필터 | 계정, 부서(자산/인사 연동 필드 `user.department` [선택]), 출발지, 결과, 인증 방식 |
| 상세 분석 | 계정 클릭 → 계정 360° 뷰(최근 로그인 위치, 사용 단말, 관련 경보) |
| UI 구성 | 개인정보 최소화: 조회 사용자 역할(`siem_viewer`)은 `user.name` 마스킹(15장 필드 마스킹) |

#### 화면 10. MITRE ATT&CK 기반 공격 현황

| 구분 | 내용 |
|---|---|
| 화면 구성 | Tactic(열) × Technique(행) 히트맵, Tactic별 경보 수, 킬체인 진행 자산 |
| 주요 위젯 | Heat map(`threat.tactic.name` × `threat.technique.id`), Bar(Tactic별), Data table("2개 이상 Tactic 경보가 발생한 호스트" — 공격 진행 의심), 탐지 커버리지 표(룰 보유 Technique 대비 발생 Technique) |
| 표시 데이터 | `siem-alerts-*`의 `threat.*` |
| 검색·필터 | 기간, 자산그룹, Tactic |
| 상세 분석 | 셀 클릭 → 해당 Technique 경보 목록, 호스트 클릭 → 화면 11 |
| UI 구성 | ATT&CK Navigator 레이어 JSON 내보내기(SOC API `/api/v1/reports/attack-layer`) [선택] |

#### 화면 11. 탐지 이벤트 상세 분석

| 구분 | 내용 |
|---|---|
| 화면 구성 | 경보 요약(룰, 위험도, MITRE, 탐지 근거) + 관련 엔티티(IP/계정/호스트) 카드 + 통합 타임라인 + 원본 로그 + 대응 패널 |
| 주요 위젯 | Markdown(룰 설명·대응 가이드), 타임라인(엔티티 기준 ±1h 전 인덱스 이벤트), Data table(원본 로그), 연관 경보 목록, TI/자산 정보 |
| 표시 데이터 | 경보 문서 + `logs-all`에서 엔티티 필터 검색 결과 |
| 검색·필터 | 엔티티 선택, 시간창 조절(±15m/1h/24h), 로그 유형 |
| 상세 분석 | "티켓 생성/연결", "오탐 처리(억제 등록)", "담당자 할당" 버튼 → SOC Portal API |
| UI 구성 | SOC Portal 화면으로 구현(대시보드 임베드 iframe + API 기반 패널). Dashboards 단독 운영 시 URL 파라미터(`_g`, `_a`) 필터로 동일 효과 |

#### 화면 12. 장애 및 로그 수집 상태

| 구분 | 내용 |
|---|---|
| 화면 구성 | 클러스터 상태, 노드 자원, 파이프라인 상태, 수집 지연 |
| 주요 위젯 | Metric(클러스터 status, 미할당 샤드, 디스크 사용률, JVM heap %), Line(색인 속도, 검색 지연, 429 거절 수), Fluent Bit 출력 재시도/버퍼 크기, Data Prepper 버퍼 사용률·레코드 처리량, Kafka consumer lag, 수집 지연 p95 |
| 표시 데이터 | `siem-health-*`(헬스 수집기가 1분마다 `_cluster/health`, `_nodes/stats`, Fluent Bit `/api/v1/metrics`, Data Prepper `/metrics/prometheus`, Kafka lag을 수집해 적재) |
| 검색·필터 | 구성요소, 서버 |
| 상세 분석 | 임계 초과 항목 → 운영 매뉴얼(20장) 링크 |
| UI 구성 | 신호등 + 추세. 임계치: 디스크 75% 주의/80% 경고, Heap 75% 지속 5분 경고, Kafka lag 100만 건 경고 [가정] |

## 14. 경보 및 침해사고 대응 설계

### 14.1 경보 처리 흐름

```mermaid
flowchart LR
    D["탐지 엔진<br/>SA / Alerting / Python"] -- "Webhook JSON" --> I["SOC API<br/>POST /api/v1/alerts/ingest"]
    I --> N["정규화<br/>공통 Alert 스키마"]
    N --> S{"억제 규칙<br/>suppressions"}
    S -- 억제 --> SL[("suppressed 카운트만 증가")]
    S -- 통과 --> DD{"중복 판정<br/>dedup_key, 30분"}
    DD -- 중복 --> UP["기존 경보 count++ / last_seen 갱신"]
    DD -- 신규 --> P["우선순위 산정<br/>Priority Score"]
    P --> C{"상관 그룹핑<br/>동일 엔티티 2h"}
    C --> T["티켓 생성/연결<br/>PostgreSQL incidents"]
    T --> A["자동 할당<br/>근무조·라운드로빈"]
    A --> NT["알림<br/>P1: Teams/Slack+Email+SMS<br/>P2: Teams/Slack<br/>P3~4: 대시보드"]
    T --> MI[("siem-alerts-* / siem-incidents 미러")]
```

### 14.2 알림 채널 설계

| 채널 | 구현 | 대상 | 비고 |
|---|---|---|---|
| 이메일 | OpenSearch Notifications(SMTP 채널) + SOC API(SMTP, 템플릿) | P1~P2, 일일 요약 | 사내 메일 릴레이 사용, TLS(587 STARTTLS) |
| Slack | Notifications Slack 채널(Incoming Webhook) 또는 SOC API → Slack Webhook | 관제 채널 | 인터넷 연결 필요(프록시). 폐쇄망이면 사내 메신저 Webhook으로 대체 |
| Microsoft Teams | Notifications Microsoft Teams 채널 또는 SOC API → Teams Workflows Webhook | 관제/관리자 채널 | Teams의 Webhook 방식(Office 365 Connector 종료·Workflows 전환)은 M365 정책 확인 [확인 필요] |
| Webhook | Notifications Custom webhook → SOC API | 모든 탐지 엔진 공통 진입점 | API Key 헤더 |
| SMS/전화 [선택] | SOC API → 사내 SMS 게이트웨이 | P1 야간 | |

**설계 원칙**: 탐지 엔진은 **SOC API Webhook 단일 채널**로 경보를 보내고, 중복제거·우선순위·채널 선택은 SOC API가 담당한다(엔진별 알림 정책 분산 방지). SOC API 장애에 대비해 Critical 룰에만 Notifications의 **Email 백업 액션**을 추가한다.

Notifications 채널 생성 예 (Webhook):

```json
POST _plugins/_notifications/configs
{
  "config_id": "soc-api-webhook",
  "config": {
    "name": "SOC API Alert Ingest",
    "description": "모든 탐지 경보의 단일 진입점",
    "config_type": "webhook",
    "is_enabled": true,
    "webhook": {
      "url": "https://siem-mgt01.corp.local/api/v1/alerts/ingest",
      "header_params": { "Content-Type": "application/json", "X-API-Key": "REPLACE_ME" },
      "method": "POST"
    }
  }
}
```

알림 메시지 템플릿(Teams/Slack 공통 요약):

```text
[P1][Critical] DET-002 Brute force 후 로그인 성공
- 시각: 2026-12-04 10:22:01 KST
- 대상: web-prd-01 (자산등급: 상) / 계정: deploy
- 출발지: 203.0.113.5 (CN, AS4134) TI: 매칭 없음
- 근거: 실패 37회 → 성공 1회 (12분)
- MITRE: T1110, T1078
- 티켓: INC-20261204-0012 (담당: 김관제)  ▶ https://siem.corp.local/incidents/INC-20261204-0012
```

### 14.3 우선순위 분류 (Priority Scoring)

`priority_score = 룰 위험도 점수 × 자산 중요도 가중치 × 컨텍스트 가중치` (상한 100)

| 요소 | 값 |
|---|---|
| 룰 위험도 점수 | Critical 40, High 30, Medium 20, Low 10 |
| 자산 중요도 가중치 | 상(critical) 2.0, 중 1.5, 하 1.0, 미등록 1.2 |
| 컨텍스트 가중치(곱, 최대 1.25) | TI 매칭 ×1.25, 성공/허용 결과 ×1.2, 동일 엔티티 다른 Tactic 경보 존재 ×1.2, 비업무시간 ×1.1 |

| 우선순위 | 점수 | 대응 목표(SLA) [가정] | 알림 |
|---|---|---|---|
| **P1** | ≥ 70 | 확인 15분 / 초동 조치 1시간 | Teams/Slack + Email + SMS(야간) |
| **P2** | 45~69 | 확인 30분 / 조치 4시간 | Teams/Slack |
| **P3** | 25~44 | 확인 4시간 / 조치 1영업일 | 대시보드 + 일일 요약 |
| **P4** | < 25 | 주간 검토 | 대시보드 |

### 14.4 이벤트 중복 제거

| 단계 | 방법 |
|---|---|
| 엔진 단계 | Alerting `throttle`(동일 모니터·버킷 30분), Python 엔진 결정적 `_id` |
| API 단계 | `dedup_key = sha256(rule_id + 엔티티키(예: source.ip|host.hostname))` — PostgreSQL `alerts(dedup_key, status in open)` 부분 고유 인덱스 + Redis `SET NX EX 1800`[선택]. 중복이면 `occurrence_count += 1`, `last_seen` 갱신 |
| 표시 단계 | 대시보드는 경보(alert) 단위가 아닌 고유 경보 단위로 집계 |

### 14.5 이벤트 상관분석 (경보 → 사고 그룹핑)

- 동일 엔티티(호스트·계정·IP 중 하나 이상 일치)에 대해 **2시간 이내 발생한 서로 다른 룰 경보**를 하나의 사고(Incident) 후보로 묶는다.
- 서로 다른 Tactic이 2개 이상이면 사고 우선순위를 한 단계 상향(예: DET-006 Discovery → DET-002 Credential Access → DET-007 Lateral Movement).
- 그룹핑 결과는 `incident_alerts` 매핑 테이블로 관리하며, 관제요원이 수동 분리/병합할 수 있다.

### 14.6 보안 이벤트 티켓 관리 및 대응 상태

```mermaid
stateDiagram-v2
    [*] --> NEW: 경보 수신/티켓 생성
    NEW --> ASSIGNED: 담당자 할당
    ASSIGNED --> INVESTIGATING: 분석 착수(Ack)
    INVESTIGATING --> FALSE_POSITIVE: 오탐 판정
    INVESTIGATING --> CONTAINMENT: 침해 확인
    INVESTIGATING --> RESOLVED: 정상 행위 확인/경미 조치
    CONTAINMENT --> ERADICATION: 격리 완료
    ERADICATION --> RECOVERY: 원인 제거
    RECOVERY --> RESOLVED: 복구 확인
    FALSE_POSITIVE --> CLOSED: 억제 규칙 등록/승인
    RESOLVED --> CLOSED: 보안관리자 승인
    CLOSED --> [*]
    CLOSED --> INVESTIGATING: 재오픈
```

| 상태 | 설명 | 필수 입력 |
|---|---|---|
| NEW | 자동 생성 | — |
| ASSIGNED | 담당자 지정 | 담당자 |
| INVESTIGATING | 분석 중 (Ack 시각 = MTTA 기준) | 분석 메모 |
| FALSE_POSITIVE | 오탐 | 오탐 사유, 억제 규칙(선택) |
| CONTAINMENT / ERADICATION / RECOVERY | NIST SP 800-61 사고 대응 단계 | 조치 내역, 증거 |
| RESOLVED | 조치 완료 | 결과 요약, 근본 원인 |
| CLOSED | 승인 종결 | 승인자 |

### 14.7 담당자 할당

| 방식 | 규칙 |
|---|---|
| 근무조 기반 | `shifts` 테이블(주간/야간/휴일)의 현재 근무자 중 |
| 라운드로빈 + 부하 | 진행 중 티켓 수가 적은 담당자 우선 |
| 전문분야 | 룰 카테고리(네트워크/서버/웹)별 스킬 태그 일치 우선 |
| 에스컬레이션 | SLA 확인 시간 초과 시 → 근무조장 → 보안관리자 자동 재할당 및 알림 |

### 14.8 침해사고 대응 이력 관리

- 모든 상태 변경, 메모, 첨부(증거 파일: 해시 SHA-256 저장), 할당 변경을 `incident_history`(append-only) 에 기록.
- 첨부 파일은 관리 서버 파일 저장소(또는 MinIO) 저장, DB에는 메타데이터와 해시만 보관.
- 사고 타임라인: 경보·원본 로그 링크(인덱스명 + `_id`) + 대응 조치를 시간순으로 통합 표시.
- 스냅샷 보존기간(35일)이 지나도 사고 관련 원본 로그는 사고 종결 시 **증거 패키지(JSON export + 해시 매니페스트)** 로 별도 보관.

### 14.9 대응 보고서 생성

| 보고서 | 주기 | 내용 | 생성 방법 |
|---|---|---|---|
| 사고 보고서 | 사고 종결 시 | 개요, 타임라인, 영향 범위, 원인, 조치, 재발 방지 | SOC API Jinja2 템플릿 → HTML/PDF(WeasyPrint) |
| 일일 관제 보고 | 매일 09:00 | 전일 경보 통계, P1/P2 처리 현황, 수집 이상 | SOC API 배치 + Email |
| 주간/월간 보고 | 주/월 | 추세, Top 위협, MITRE 현황, SLA 준수율, 룰 튜닝 현황 | Dashboards Reporting(PDF) + SOC API 통계 |

### 14.10 SOAR 확장 구조 [선택]

```mermaid
flowchart LR
    INC["Incident / Alert"] --> PB["Playbook Engine<br/>(SOC API 내 Celery/RQ 워커 또는 외부 SOAR)"]
    PB --> E1["Enrichment<br/>TI 조회, WHOIS, 자산·인사 조회"]
    PB --> E2["Containment Action<br/>FW 차단 API, NAC 격리, AD 계정 비활성화"]
    PB --> E3["Notification<br/>담당자 승인 요청(Teams 카드)"]
    E2 --> APR{"사람 승인 필요?"}
    APR -- "Yes(기본)" --> E3
    APR -- "No(사전 승인된 저위험 액션)" --> EXE["실행 + 결과 기록"]
    E3 --> EXE
    EXE --> HIS[("incident_history")]
```

- **플레이북 정의**: YAML(트리거 조건, 단계, 커넥터, 승인 필요 여부). 커넥터는 `connectors/<vendor>.py` 인터페이스(`enrich()`, `block()`, `unblock()`)로 표준화.
- **안전장치**: 차단 액션은 기본 "승인 후 실행", 자동 실행은 사전 승인된 저위험 액션(예: 외부 IP 24시간 임시 차단)에 한정, 모든 액션은 롤백 액션과 쌍으로 정의.
- **대안**: 오픈소스 SOAR(Shuffle 등) 또는 상용 SOAR와 연동 시 SOC API의 Webhook/REST를 그대로 사용.
