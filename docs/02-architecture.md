# 제5~6장. 시스템 아키텍처 및 서버·네트워크 구성

## 5. 전체 시스템 아키텍처

### 5.1 설계 원칙

1. **수집과 분석의 분리**: 수집 계층(Collector)은 "받아서 잃지 않고 넘기는 일"만, 분석 계층(OpenSearch)은 "저장·검색·탐지"만 담당한다. 수집 서버 장애·재기동이 OpenSearch에 영향을 주지 않고, OpenSearch 장애 시에도 수집은 계속된다(버퍼링).
2. **원본 우선 보존(Raw First)**: 파싱 전에 원본을 디스크(rsyslog 아카이브 / Kafka)에 먼저 기록한다. 파서 버그가 있어도 원본에서 재처리 가능하다.
3. **스키마 우선(Schema First)**: 모든 로그는 ECS 기반 공통 스키마(8장)로 정규화하여 저장한다. 탐지 룰은 장비 종류가 아닌 공통 필드로 작성한다.
4. **최소 구성으로 시작, 단계적 확장**: 1 node 표준안에서 Kafka·Redis·Logstash는 선택이다. 확장 시 데이터 경로는 바꾸지 않고 구성요소만 추가한다.
5. **설정은 코드로(Config as Code)**: 파서, 인덱스 템플릿, ISM 정책, 탐지 룰, 대시보드 Saved Object는 Git 저장소에서 관리하고 API로 배포한다.

### 5.2 핵심 기술 구성 및 선정 근거

| # | 기술 | 역할 | 도입 필요성 | 장점 | 단점/주의 | 구분 |
|---|---|---|---|---|---|---|
| 1 | **OpenSearch** | 로그 저장·검색·집계, Alerting/Security Analytics/ISM/Security 플러그인 | SIEM의 데이터 저장소이자 탐지 엔진 | Apache 2.0, 보안 플러그인 기본 번들, Sigma 룰 기반 Security Analytics, PPL/SQL | JVM 튜닝·샤드 설계 역량 필요, 1 node는 SPOF | **필수** |
| 2 | **OpenSearch Dashboards** | 관제 화면, 시각화, 검색(Discover), 알림/탐지 UI | 관제 UI | OpenSearch 플러그인 UI 통합, 멀티테넌시 | 고도 커스텀 UI는 플러그인 개발 필요 | **필수** |
| 3 | **Data Prepper** | 파싱·정규화·Enrichment·라우팅 후 OpenSearch 적재 | 중앙 파싱 파이프라인 | OpenSearch 프로젝트 공식 컴포넌트, Kafka source, 조건부 라우팅, grok/date/geoip/translate 등 | Logstash 대비 플러그인 생태계가 작음 | **필수** |
| 4 | **Fluent Bit** | Linux/Windows 에이전트, 수집 서버의 파일 tail·전달 | 경량 에이전트 | C 기반 저메모리(수 MB~), 파일시스템 버퍼, Kafka/HTTP/Forward 출력 | 복잡한 파싱은 중앙에서 수행 권장 | **필수** |
| 5 | **rsyslog** | 네트워크/보안 장비 Syslog 수신 및 원본 아카이브 | Agentless 장비 수집 | Rocky 기본 패키지, 고성능, TLS 수신, 호스트별 파일 분리 | 파싱 기능은 제한적(파싱은 Data Prepper에서) | **필수** |
| 6 | **Kafka** | 수집↔처리 간 내구성 있는 메시지 큐 | 대용량·무손실·재처리 | 디스크 기반 보존(재처리), 소비자 확장, 백프레셔 흡수 | 운영 복잡도 증가(KRaft 3노드 권장) | **선택**(중규모 이상 권장) |
| 7 | **Logstash** | 특수 포맷/플러그인이 필요한 경우의 파싱 | Data Prepper 미지원 기능 보완 | 풍부한 플러그인(jdbc, translate, cipher 등) | JVM 메모리 사용량 큼, 이중 파이프라인 관리 부담 | **선택** |
| 8 | **Redis/Valkey** | 상관분석 상태(슬라이딩 윈도), 경보 중복제거 키, TI 캐시 | 상관엔진 확장 시 공유 상태 | 초고속 TTL 키 | 추가 운영 대상. 소규모는 PostgreSQL/메모리로 대체 | **선택** |
| 9 | **Python** | 상관분석 엔진, TI 수집, 보고서, 운영 자동화 | 플러그인으로 구현 어려운 로직 | `opensearch-py`, 풍부한 라이브러리 | 성능 민감 경로에는 부적합(배치/마이크로배치로 설계) | **필수** |
| 10 | **FastAPI** | SOC API(티켓, 룰 관리, 경보 수신 Webhook, 보고서) | 자체 개발 기능의 API 계층 | 비동기, OpenAPI 자동 문서, Pydantic 검증 | 프런트엔드 별도 개발 필요 | **필수** |
| 11 | **PostgreSQL** | 사용자·권한 매핑, 티켓, 룰 메타, 자산, 감사 | 트랜잭션 데이터 저장 | ACID, JSONB, 성숙도 | 로그 저장 용도로 사용 금지 | **필수** |

#### 대안 기술 비교

| 영역 | 채택 | 대안 | 비교 및 결정 근거 |
|---|---|---|---|
| 저장/검색 | OpenSearch | Elasticsearch, Wazuh Indexer, ClickHouse, Loki | Elasticsearch는 SSPL/ELv2/AGPL 3중 라이선스로 상업 SIEM 플러그인 일부가 유료. Wazuh Indexer는 OpenSearch 포크로 EDR 연계에 강점이나 업스트림 대비 버전 지연. ClickHouse는 집계는 빠르나 전문(Full-text) 검색·탐지 플러그인 부재. Loki는 인덱스가 라벨 기반이라 IP/계정 임의 검색에 부적합 |
| 파이프라인 | Data Prepper | Logstash, Vector, Fluentd | Data Prepper는 OpenSearch 공식 컴포넌트로 sink 호환성이 가장 높음. Vector는 성능 우수하나 OpenSearch 보안 플러그인 인증 연동은 별도 검증 필요. Logstash는 선택 구성으로 보완 |
| 에이전트 | Fluent Bit | Filebeat/Winlogbeat, NXLog CE, Vector | Beats 최신 버전은 OpenSearch로의 직접 출력을 지원하지 않음(라이선스/버전 체크). Fluent Bit은 Linux/Windows 모두 지원, 파일시스템 버퍼 |
| 메시지 큐 | Kafka | Redpanda, RabbitMQ, NATS JetStream | 로그 재처리(오프셋 재설정)와 생태계(Data Prepper/Fluent Bit 공식 지원) 기준 Kafka 채택 |
| 티켓 관리 | 자체 개발(FastAPI) | TheHive, DFIR-IRIS | 자체 RBAC·보고서 양식·국내 업무 절차 반영 위해 자체 개발. 규모 대비 개발 리소스가 부족하면 DFIR-IRIS 연동을 대안으로 검토 |

### 5.3 10단계 계층 아키텍처

| 단계 | 계층 | 구성요소 | 핵심 기능 |
|---|---|---|---|
| 1 | 로그 발생(Source) | 서버, 네트워크/보안 장비, 앱, 클라우드 | Syslog, 파일, 이벤트로그, API |
| 2 | 수집(Collection) | Fluent Bit 에이전트, rsyslog 수신, API Poller | 수신, 로컬 버퍼, 원본 아카이브 |
| 3 | 전달·중계(Forwarding) | 수집 서버 Fluent Bit → Kafka[선택] / Data Prepper HTTP | 백프레셔, 재전송, TLS |
| 4 | 파싱·정규화 | Data Prepper (Logstash 선택) | Grok/JSON/CSV/KV 파싱, ECS 매핑, GeoIP/TI/자산 Enrichment, 마스킹, 라우팅 |
| 5 | 저장(Storage) | OpenSearch | 유형별 인덱스, ISM 30일, 스냅샷 |
| 6 | 상관분석 | Security Analytics Correlation, Python 상관엔진 | 다단계/통계/시퀀스 분석 |
| 7 | 위협 탐지 | Alerting Monitor, Security Analytics Detector(Sigma) | 실시간 룰 탐지, MITRE 매핑 |
| 8 | 관제 대시보드 | OpenSearch Dashboards, SOC Portal(선택 UI) | 12개 관제 화면 |
| 9 | 경보·알림 | Notifications 플러그인, SOC API | Email/Slack/Teams/Webhook, 중복제거 |
| 10 | 침해사고 대응 | SOC API + PostgreSQL, SOAR 연동[선택] | 티켓, 할당, 이력, 보고서 |

### 5.4 전체 시스템 구성도

```mermaid
flowchart LR
    subgraph SRC["1. 로그 발생 Source"]
        LNX["Linux 서버"]
        WIN["Windows 서버"]
        NET["네트워크 장비<br/>Cisco/HPE/LB/DNS"]
        SEC["보안 장비<br/>FW/IPS/WAF/VPN/NAC/DLP"]
        APP["애플리케이션<br/>Web/DB/K8s/Docker"]
        CLD["클라우드/SaaS API"]
    end

    subgraph COL["2~3. 수집·전달 계층 (Collector Server)"]
        RSY["rsyslog<br/>UDP/TCP 514, TLS 6514"]
        ARC[("원본 아카이브<br/>/data/archive")]
        FBC["Fluent Bit Aggregator<br/>tail + forward 24224"]
        POL["API Poller<br/>Python"]
        KFK[("Kafka [선택]<br/>raw-* topics")]
    end

    subgraph PRC["4. 파싱·정규화"]
        DP["Data Prepper<br/>Grok/JSON/CSV/GeoIP/TI/Mask"]
        LS["Logstash [선택]"]
    end

    subgraph STO["5~7. 저장·분석·탐지 (OpenSearch Node)"]
        OS[("OpenSearch 3.6<br/>Indices + ISM")]
        AL["Alerting Monitor"]
        SA["Security Analytics<br/>Sigma + Correlation"]
    end

    subgraph MGT["8~10. 관제·대응 (Management Server)"]
        OSD["OpenSearch Dashboards"]
        API["SOC API<br/>FastAPI"]
        COR["상관분석 엔진<br/>Python Worker"]
        PG[("PostgreSQL")]
        RD[("Redis [선택]")]
        NTF["Email / Slack / Teams"]
    end

    LNX -- "Fluent Bit Agent" --> FBC
    WIN -- "Fluent Bit Agent (forward/TLS)" --> FBC
    NET -- Syslog --> RSY
    SEC -- Syslog/CEF/LEEF --> RSY
    APP -- "Fluent Bit Agent" --> FBC
    CLD -- REST API --> POL
    RSY --> ARC
    ARC -- tail --> FBC
    POL --> FBC
    FBC -- "Kafka 사용 시" --> KFK
    KFK --> DP
    FBC -- "Kafka 미사용 시 HTTP 2021" --> DP
    KFK -.-> LS
    DP --> OS
    LS -.-> OS
    OS --- AL
    OS --- SA
    AL -- Webhook --> API
    SA -- Webhook --> API
    COR -- "Query/Write alerts" --> OS
    COR --- RD
    API --- PG
    API --> NTF
    AL --> NTF
    OSD --> OS
```

### 5.5 데이터 흐름도 (Data Flow)

```mermaid
sequenceDiagram
    autonumber
    participant D as 보안장비(FW)
    participant R as rsyslog(Collector)
    participant F as Fluent Bit(Collector)
    participant K as Kafka [선택]
    participant P as Data Prepper
    participant O as OpenSearch
    participant M as Alerting/SA
    participant A as SOC API
    participant U as 관제요원

    D->>R: Syslog TCP/TLS (RFC5424/3164)
    R->>R: /data/archive/fw/<host>/YYYY-MM-DD.log 기록(원본 보존)
    F->>R: 파일 tail (offset DB 유지)
    F->>K: produce raw-fw (acks=all)
    K->>P: consume (consumer group dp-main)
    P->>P: Grok 파싱 → ECS 매핑 → GeoIP/TI/자산 → 마스킹 → event.hash
    alt 파싱 성공
        P->>O: bulk index fw-paloalto-YYYY.MM.DD
    else 파싱 실패
        P->>O: bulk index siem-parse-failed-YYYY.MM.DD
    end
    M->>O: 주기 쿼리(1분) / 문서 단위 룰 평가
    M->>A: Webhook(경보 JSON)
    A->>A: 중복제거 · 우선순위 · 티켓 생성(PostgreSQL)
    A->>U: Slack/Teams/Email 알림
    U->>A: 티켓 확인·할당·대응 기록
```

### 5.6 구성요소 간 연동 관계

| From → To | 프로토콜/포맷 | 인증/암호화 | 장애 시 동작 |
|---|---|---|---|
| 장비 → rsyslog | Syslog UDP/TCP 514, TLS 6514 | TLS(가능 장비) / 소스 IP ACL | UDP는 유실 가능 → TCP/TLS 우선, 장비 자체 버퍼 |
| Agent Fluent Bit → Aggregator | Fluent Forward 24224 | TLS + shared_key | 에이전트 파일시스템 버퍼 적재 후 재전송 |
| Fluent Bit → Kafka | Kafka 9093(SASL_SSL) | SASL/SCRAM + TLS | 로컬 버퍼(storage.type filesystem) |
| Fluent Bit → Data Prepper | HTTP 2021(JSON) | TLS + Basic 인증 | HTTP 4xx/5xx 시 재시도, 버퍼 |
| Kafka → Data Prepper | Kafka consumer | SASL_SSL | 오프셋 미커밋 분은 재처리 |
| Data Prepper → OpenSearch | HTTPS 9200 `_bulk` | TLS + 전용 계정(최소 권한) | 재시도 후 DLQ 파일 |
| Alerting → SOC API | HTTPS Webhook | TLS + API Key 헤더 | Notifications 재시도, API 장애 시 Email 백업 채널 |
| SOC API → PostgreSQL | TCP 5432 | TLS + scram-sha-256 | API 503, 큐 재처리 |
| Dashboards → OpenSearch | HTTPS 9200 | TLS + 사용자 위임 | — |

## 6. 서버 및 네트워크 구성 설계

### 6.1 서버별 역할 (1 node 표준안 — 소규모)

| 호스트명(예) | 역할 | 주요 SW | 사양 [가정: 2,000 EPS] | 존(Zone) |
|---|---|---|---|---|
| `siem-col01` | 수집·전달 서버 | rsyslog, Fluent Bit(Aggregator), Kafka 단일 브로커[선택], API Poller | 8 vCPU / 16 GB / OS 100 GB + 데이터 1 TB(SSD) | 수집 존 |
| `siem-os01` | 저장·분석 서버 | OpenSearch 3.6 (cluster_manager+data+ingest 겸용), Data Prepper | 16 vCPU / 64 GB / OS 100 GB + 데이터 4 TB NVMe SSD | 분석 존 |
| `siem-mgt01` | 관제·관리 서버 | OpenSearch Dashboards, FastAPI, 상관엔진, PostgreSQL, Redis[선택], Nginx(Reverse Proxy) | 8 vCPU / 32 GB / OS 100 GB + 500 GB | 관리 존 |
| `siem-bak01` | 백업 저장소 | NFS(스냅샷 repository) 또는 MinIO(S3 호환) | 4 vCPU / 8 GB / 용량은 18장 산정 | 백업 존 |

> Data Prepper를 `siem-os01`에 함께 두는 것은 1 node 표준안의 서버 수 절감을 위한 선택이다. EPS가 3,000 이상이면 Data Prepper를 `siem-col01` 또는 별도 서버로 분리한다(JVM 힙 경합 방지).

### 6.2 서버 역할 구성도

```mermaid
flowchart TB
    subgraph ZONE_SRC["업무망 / 서버팜 / DMZ"]
        S1["Linux/Windows 서버<br/>Fluent Bit Agent"]
        S2["네트워크·보안 장비"]
    end
    subgraph ZONE_COL["수집 존 VLAN 110"]
        C1["siem-col01<br/>rsyslog · Fluent Bit · Kafka(선택)"]
    end
    subgraph ZONE_ANA["분석 존 VLAN 120"]
        O1["siem-os01<br/>OpenSearch · Data Prepper"]
    end
    subgraph ZONE_MGT["관리 존 VLAN 130"]
        M1["siem-mgt01<br/>Dashboards · FastAPI · PostgreSQL · Nginx"]
    end
    subgraph ZONE_BAK["백업 존 VLAN 140"]
        B1["siem-bak01<br/>NFS / MinIO"]
    end
    SOC["관제요원 PC<br/>SOC 전용망"]

    S1 -- "24224/TLS" --> C1
    S2 -- "514, 6514" --> C1
    C1 -- "2021/TLS 또는 Kafka 9093" --> O1
    O1 -- "9200/TLS" --- M1
    O1 -- "NFS 2049 / S3 9000" --> B1
    SOC -- "443/TLS" --> M1
```

### 6.3 네트워크 통신 포트 및 프로토콜

| # | 출발지 | 목적지 | 포트/프로토콜 | 용도 | 필수 |
|---|---|---|---|---|---|
| 1 | 네트워크·보안 장비 | siem-col01 | 514/UDP, 514/TCP | Syslog 수신 | 필수 |
| 2 | TLS 지원 장비 | siem-col01 | 6514/TCP | Syslog over TLS (RFC5425) | 권장 |
| 3 | Fluent Bit 에이전트 | siem-col01 | 24224/TCP (TLS) | Forward 프로토콜 | 필수 |
| 4 | siem-col01 | siem-os01 | 2021/TCP (HTTPS) | Data Prepper HTTP source | Kafka 미사용 시 |
| 5 | siem-col01(Kafka) ← siem-os01(DP) | siem-col01 | 9093/TCP (SASL_SSL) | Kafka consume | Kafka 사용 시 |
| 6 | Kafka 브로커 간 | Kafka | 9094/TCP | KRaft Controller | 클러스터 시 |
| 7 | siem-os01 (DP) | siem-os01 (OS) | 9200/TCP (HTTPS) | Bulk 적재 | 필수 |
| 8 | siem-mgt01 | siem-os01 | 9200/TCP (HTTPS) | Dashboards/API/상관엔진 쿼리 | 필수 |
| 9 | OpenSearch 노드 간 | OpenSearch | 9300/TCP (TLS) | Transport (클러스터 시) | 클러스터 시 |
| 10 | 관제요원 | siem-mgt01 | 443/TCP | Nginx → Dashboards(5601, `/`), SOC API(8000, `/soc-api/`) | 필수 |
| 11 | siem-os01 (OpenSearch) | siem-mgt01 | 443/TCP | Alerting Webhook → SOC API | 필수 |
| 12 | siem-mgt01 | 메일 서버 | 25/587/TCP | 이메일 알림 | 필수 |
| 13 | siem-mgt01 | Slack/Teams (Proxy 경유) | 443/TCP | 메신저 알림 | 선택 |
| 14 | 전체 서버 | NTP 서버 | 123/UDP | 시간 동기화 | 필수 |
| 15 | siem-mgt01 | LDAP/AD | 636/TCP (LDAPS) | 인증 | 필수 |
| 16 | siem-os01 | siem-bak01 | 2049/TCP 또는 9000/TCP | 스냅샷 저장소 | 필수 |
| 17 | 모니터링 서버 | 각 서버 | 2020/TCP(Fluent Bit metrics), 4900/TCP(DP API), 9600/TCP(Performance Analyzer) | 상태 수집 | 선택 |

> 내부 서비스 포트(5601, 8000, 5432, 6379, 4900)는 `127.0.0.1` 또는 관리 VLAN에만 바인딩하고, 사용자 접근은 Nginx 443으로 일원화한다.

### 6.4 네트워크 통신 구조

```mermaid
flowchart LR
    subgraph FW1["내부 방화벽 정책"]
        direction TB
        P1["업무망 → 수집존: 514, 6514, 24224 만 허용"]
        P2["수집존 → 분석존: 2021 또는 9093 만 허용"]
        P3["관리존 ↔ 분석존: 9200, 443 허용"]
        P4["SOC망 → 관리존: 443 만 허용"]
        P5["분석존 → 백업존: 2049/9000 만 허용"]
    end
```

- 수집 존은 다수 장비로부터 인바운드만 받는 **경계 계층**이므로, 분석/관리 존으로의 직접 접근 경로를 최소화한다.
- 장비 → 수집 서버 구간에 NAT가 있으면 원본 장비 IP가 바뀌므로, rsyslog의 `fromhost-ip` 대신 메시지 내 hostname을 사용하도록 파서에서 보완한다.

### 6.5 단일 서버 vs 분산 클러스터 비교

| 항목 | 단일 노드(1 node) 표준안 | 분산 클러스터 |
|---|---|---|
| 구성 | OpenSearch 1대(모든 역할 겸용) | 전용 Cluster Manager 3 + Hot Data N + Warm Data M (+ Coordinating 2) |
| 권장 규모 | ≤ 3,000 EPS, 30일, 일 ≤ 150 GB 원본 [가정] | 3,000 EPS 이상 또는 무중단 요구 |
| Replica | 0 (복제 불가) | 1 이상 |
| 클러스터 상태 | replica 0 이면 Green | Green |
| 가용성 | 노드 장애 = 검색/적재 중단 (수집은 버퍼링) | 노드 1대 장애 시 무중단 |
| Hot/Warm | ISM으로 논리적 구분(Force merge·Read-only) | 노드 속성(`node.attr.temp`)으로 물리 분리 |
| 복구 | 스냅샷 + Kafka/아카이브 재처리 | 자동 Replica 재할당 |
| 비용·운영 | 낮음 | 높음 |
| 업그레이드 | 다운타임 발생 | Rolling Upgrade 가능 |

### 6.6 HA(고가용성) 구성

#### 6.6.1 1 node 표준안의 HA 보완 전략

1 node 구성은 OpenSearch 자체 HA가 불가능하므로 **"데이터는 잃지 않고, 서비스는 빠르게 복구"** 하는 전략을 쓴다.

| 계층 | 장애 | 보완 방안 |
|---|---|---|
| 에이전트 | 수집 서버 다운 | Fluent Bit `storage.type filesystem` + `storage.total_limit_size`로 로컬 디스크 버퍼 |
| Syslog 장비 | 수집 서버 다운 | TCP Syslog + 장비 자체 큐, VIP(keepalived)로 수집 서버 2대 Active-Standby[선택] |
| 수집 서버 | OpenSearch 다운 | Kafka 보존(예: 72h) 또는 Fluent Bit 파일 버퍼 + rsyslog 원본 아카이브 |
| OpenSearch | 노드 장애/디스크 손상 | 일일 스냅샷(RPO 24h) + 아카이브/Kafka 재처리로 RPO 축소, 예비 서버 Cold Standby |
| 관리 서버 | 다운 | PostgreSQL 일일 `pg_dump` + WAL 아카이브, VM 스냅샷 |

#### 6.6.2 분산 클러스터 HA 구성

```mermaid
flowchart TB
    VIP["VIP 10.10.110.10<br/>keepalived"]
    subgraph COLL["수집 계층 Active-Active"]
        C1["col01: rsyslog+FluentBit"]
        C2["col02: rsyslog+FluentBit"]
    end
    subgraph KAFKA["Kafka KRaft 3노드<br/>replication.factor=3, min.insync.replicas=2"]
        K1["kafka01"]
        K2["kafka02"]
        K3["kafka03"]
    end
    subgraph DPG["Data Prepper x2 (동일 consumer group)"]
        D1["dp01"]
        D2["dp02"]
    end
    subgraph OSC["OpenSearch Cluster"]
        CM1["cm01"]
        CM2["cm02"]
        CM3["cm03"]
        H1["hot01"]
        H2["hot02"]
        H3["hot03"]
        W1["warm01"]
        W2["warm02"]
    end
    subgraph MG["관리 계층"]
        OSD1["dashboards01"]
        OSD2["dashboards02"]
        API1["api01"]
        API2["api02"]
        PGP[("PG Primary")]
        PGS[("PG Standby<br/>Streaming Replication")]
    end
    VIP --> C1
    VIP --> C2
    C1 --> K1
    C1 --> K2
    C2 --> K2
    C2 --> K3
    K1 --> D1
    K2 --> D1
    K2 --> D2
    K3 --> D2
    D1 --> H1
    D1 --> H2
    D2 --> H2
    D2 --> H3
    H1 -. "ISM 7일 후 이동" .-> W1
    H3 -.-> W2
    OSD1 --> H1
    OSD2 --> H2
    API1 --> PGP
    API2 --> PGP
    PGP --> PGS
```

### 6.7 장애 시 데이터 유실 방지 방안

| 구간 | 유실 원인 | 방지 대책 | 설정 근거 |
|---|---|---|---|
| 장비 → rsyslog | UDP 패킷 드롭, 수신 큐 포화 | TCP/TLS 전환, `$MainMsgQueue` 디스크 보조 큐, 커널 `net.core.rmem_max` 상향 | 7.3절 |
| rsyslog → 디스크 | 디스크 풀 | `/data/archive` 별도 파티션, 사용률 80% 경보, 압축·보존 30일 | 7.3절 |
| 에이전트 → 수집 | 네트워크/수집 서버 장애 | Fluent Bit 파일시스템 버퍼, 재시도 무제한(`retry_limit no_limits`) | 7.4절 |
| 수집 → Kafka | 브로커 장애 | `acks=all`(rdkafka `request.required.acks=-1`), 클러스터 시 `min.insync.replicas=2` | 7.5절 |
| Kafka → Data Prepper | DP 크래시 | 처리 완료 후 오프셋 커밋(at-least-once), 재처리 시 중복은 `_id`(이벤트 해시)로 흡수 | 8.9절 |
| Data Prepper → OpenSearch | 429(Too Many Requests), 디스크 워터마크 | Bulk 재시도, DLQ 파일 기록, 파이프라인 버퍼 | 7.6절 |
| OpenSearch | 노드 손상 | 스냅샷, 원본 재처리 | 19장 |

### 6.8 수집 서버와 분석 서버의 역할 분리

| 구분 | 수집 서버(Collector) | 분석 서버(Analyzer) |
|---|---|---|
| 목적 | 수신·버퍼·원본 보존·전달 | 파싱·저장·검색·탐지 |
| 상태(State) | 디스크 버퍼(일시), 원본 아카이브 | 인덱스(영구), 탐지 상태 |
| 부하 특성 | 네트워크 I/O, 순차 디스크 쓰기 | CPU(파싱/색인), 랜덤 I/O, 메모리(힙·페이지 캐시) |
| 확장 방법 | 수평 확장(VIP 뒤에 추가) | 데이터 노드 추가, 샤드 재배치 |
| 보안 경계 | 다수 장비 인바운드 수용(경계) | 수집 서버와 관리 서버로부터만 접근 |
| 장애 영향 | 신규 수집 일시 지연(에이전트 버퍼) | 검색·탐지 중단(수집은 지속) |
