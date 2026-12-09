# OpenSearch 기반 통합로그 보안관제 솔루션 — 상세 개발설계서

> 문서 버전: v1.0 (초안) · 작성일: 2026-12-04 · 대상 OS: Rocky Linux 10 · 핵심 플랫폼: OpenSearch 3.6 LTS
>
> 대상 독자: 개발자, 인프라 엔지니어, 네트워크 엔지니어, 보안관제(SOC) 담당자

이 저장소는 OpenSearch 기반 자체 SIEM(Security Information and Event Management) 솔루션을 구축하기 위한 **상세 기술 개발설계서**입니다. 설계서는 장(章) 단위로 나뉘어 있으며, 아래 목차는 요구된 23개 목차와 1:1로 대응합니다.

## 목차

| 장 | 제목 | 파일 |
|---|---|---|
| 1 | 프로젝트 개요 | [docs/01-overview-requirements.md](docs/01-overview-requirements.md#1-프로젝트-개요) |
| 2 | 추진 배경 및 개발 목표 | [docs/01-overview-requirements.md](docs/01-overview-requirements.md#2-추진-배경-및-개발-목표) |
| 3 | 요구사항 정의서 | [docs/01-overview-requirements.md](docs/01-overview-requirements.md#3-요구사항-정의서) |
| 4 | 기능 및 비기능 요구사항 | [docs/01-overview-requirements.md](docs/01-overview-requirements.md#4-기능-및-비기능-요구사항) |
| 5 | 전체 시스템 아키텍처 | [docs/02-architecture.md](docs/02-architecture.md#5-전체-시스템-아키텍처) |
| 6 | 서버 및 네트워크 구성 설계 | [docs/02-architecture.md](docs/02-architecture.md#6-서버-및-네트워크-구성-설계) |
| 7 | 로그 수집 및 전달 설계 | [docs/03-collection-parsing.md](docs/03-collection-parsing.md#7-로그-수집-및-전달-설계) |
| 8 | 로그 정규화 및 파싱 설계 | [docs/03-collection-parsing.md](docs/03-collection-parsing.md#8-로그-정규화-및-파싱-설계) |
| 9 | OpenSearch 상세 구성 설계 | [docs/04-opensearch-index.md](docs/04-opensearch-index.md#9-opensearch-상세-구성-설계) |
| 10 | 인덱스 및 데이터 보존 설계 | [docs/04-opensearch-index.md](docs/04-opensearch-index.md#10-인덱스-및-데이터-보존-설계) |
| 11 | 보안 위협 탐지 및 상관분석 설계 | [docs/05-detection-mitre.md](docs/05-detection-mitre.md#11-보안-위협-탐지-및-상관분석-설계) |
| 12 | MITRE ATT&CK 매핑 | [docs/05-detection-mitre.md](docs/05-detection-mitre.md#12-mitre-attck-매핑) |
| 13 | 통합 관제 대시보드 설계 | [docs/06-dashboard-alert-response.md](docs/06-dashboard-alert-response.md#13-통합-관제-대시보드-설계) |
| 14 | 경보 및 침해사고 대응 설계 | [docs/06-dashboard-alert-response.md](docs/06-dashboard-alert-response.md#14-경보-및-침해사고-대응-설계) |
| 15 | 사용자 인증 및 접근제어 | [docs/07-access-control.md](docs/07-access-control.md) |
| 16 | Linux 설치 및 구축 절차 | [docs/08-installation.md](docs/08-installation.md) |
| 17 | API 및 데이터베이스 설계 | [docs/09-api-db.md](docs/09-api-db.md) |
| 18 | 용량 및 성능 산정 | [docs/10-capacity-ha.md](docs/10-capacity-ha.md#18-용량-및-성능-산정) |
| 19 | HA 및 백업/복구 설계 | [docs/10-capacity-ha.md](docs/10-capacity-ha.md#19-ha-및-백업복구-설계) |
| 20 | 보안 및 운영 관리 설계 | [docs/11-operations-test-roadmap.md](docs/11-operations-test-roadmap.md#20-보안-및-운영-관리-설계) |
| 21 | 테스트 및 검증 계획 | [docs/11-operations-test-roadmap.md](docs/11-operations-test-roadmap.md#21-테스트-및-검증-계획) |
| 22 | 단계별 개발 일정 | [docs/11-operations-test-roadmap.md](docs/11-operations-test-roadmap.md#22-단계별-개발-일정) |
| 23 | 향후 기능 확장 계획 | [docs/11-operations-test-roadmap.md](docs/11-operations-test-roadmap.md#23-향후-기능-확장-계획) |
| 부록 | 가정·추가 확인 항목, 출처 | [docs/99-appendix.md](docs/99-appendix.md) |

## 문서 표기 규칙

| 표기 | 의미 |
|---|---|
| **[필수]** | 기본 구성(1 node 표준안)에 반드시 포함되는 구성/기능 |
| **[선택]** | 규모·요건에 따라 도입하는 구성/기능 |
| **[가정]** | 실측값이 없어 설정한 가정값. 구축 전 실측으로 교체해야 함 |
| **[확인 필요]** | 공식 문서·실환경에서 검증이 필요한 항목 (부록 A에 일괄 정리) |
| `코드` | 실제 명령어/설정 키 |

## 기준 버전 매트릭스 (2026-12 작성 시점)

| 구성요소 | 기준 버전 | 근거 / 비고 |
|---|---|---|
| Rocky Linux | 10.x (x86_64-v3 CPU 필요) | RHEL 10 호환. 구형 CPU(x86-64-v2 이하)는 설치 불가 — [확인 필요] 하드웨어 사전 점검 |
| OpenSearch / Dashboards | **3.6.x (LTS)** | OpenSearch 최초 LTS 릴리스(최소 18개월 지원). 신규 기능이 필요하면 3.7+ 검토 |
| Data Prepper | 2.16.x (2.x 최신) | 2.13부터 OpenSearch Data Stream 네이티브 지원 |
| Fluent Bit | 4.2.x (설치 시점 최신 안정판 재확인) | 공식 설치 문서에는 Rocky/Alma 10이 명시되지 않음. 단 `packages.fluentbit.io/rockylinux/10/` 저장소 메타데이터는 존재(2026-12-07 확인) → 공식 저장소(방법 A) 사용, PoC 설치 검증 [확인 필요]. 예비: EPEL 10 |
| Apache Kafka [선택] | 4.3.x (4.x, KRaft 전용) | 4.0부터 ZooKeeper 제거 |
| Logstash [선택] | OSS 8.x + `logstash-output-opensearch` | Data Prepper로 불가능한 파싱에 한해 사용 |
| Redis/Valkey [선택] | Valkey 8.x 또는 Redis 7.2.x | 라이선스 정책 검토 후 선택 |
| PostgreSQL | Rocky 10 AppStream 기본 버전(16.x 계열 [확인 필요]) 또는 PGDG 17.x | 메타데이터/티켓 DB |
| Python / FastAPI | Python 3.12 / FastAPI 최신 안정판 | Rocky 10 기본 Python 3.12 |

> 버전은 작성 시점의 공개 릴리스 정보를 기준으로 하며, 실제 구축 직전에 각 프로젝트의 릴리스 노트를 다시 확인해야 합니다. 출처는 [부록 B](docs/99-appendix.md#부록-b-참고-출처)에 있습니다.
