# 부록

## 부록 A. 가정 및 추가 확인 항목

### A.1 주요 가정값 (실측 후 교체)

| # | 항목 | 가정값 | 교체 시점 | 관련 장 |
|---|---|---|---|---|
| A-01 | 평균/피크 EPS | 소 2,000/5,000, 중 10,000, 대 50,000 | Phase 2 종료 | 18 |
| A-02 | 평균 로그 크기 | 500~600 B | Phase 2 종료 | 18 |
| A-03 | 색인 저장 계수 `k` | 1.0 | Phase 3 (실데이터 7일 적재 후) | 18 |
| A-04 | 탐지 임계치 | 11.5절 값 | Phase 5 섀도 운영 후 | 11 |
| A-05 | SLA(P1 15분 확인 등) | 14.3절 | 운영 조직 합의 | 14 |
| A-06 | 감사·경보 보존 1년 | 365일 | 컴플라이언스 확인 | 10, 15 |
| A-07 | 에이전트 버퍼 24시간 | 2 GB/서버 | 서버별 로그량 실측 | 7 |
| A-08 | 일정 28주·인력 구성 | 22장 | 착수 시 | 22 |
| A-09 | 장비 IP 대역/호스트명/VLAN | 문서 내 예시값 | 상세 설계 | 6, 16 |

### A.2 추가 확인 항목 (공식 문서·실환경 검증 필요)

| # | 항목 | 확인 방법 | 관련 절 |
|---|---|---|---|
| V-01 | **공식 미검증 OS**: OpenSearch 호환 OS 문서(3.10 기준)의 테스트 목록은 Rocky Linux 8, Alma Linux 8, Amazon Linux 2023, Ubuntu 24.04, Windows Server 2019이며 Rocky 10은 없음 → PoC 설치 검증 필수, 실패 시 tarball 설치 대안. (참고: 테스트 서버 Rocky 10.2 + OpenSearch 3.9.0 RPM 설치·운영 확인) | OpenSearch 호환 OS 문서, 설치 테스트 | 16.1 |
| V-02 | OpenSearch 3.x RPM 설치 시 초기 admin 비밀번호·데모 설정 비활성화 환경변수 동작 | RPM 설치 문서 | 16.5 |
| V-03 | Fluent Bit 공식 저장소 Rocky 10 패키지 설치 검증 — 설치 문서 미기재, `packages.fluentbit.io/rockylinux/10/repodata` 존재 확인(2026-12-07) | packages.fluentbit.io, `dnf info fluent-bit` | 16.8 |
| V-04 | Data Prepper 배포 파일명·URL, Kafka source 인증 옵션명, `dlq_file` 지원, 동적 인덱스명+날짜 패턴 조합, `translate` 파일 맵·`geoip` 확장 설정 | Data Prepper 버전별 문서, PoC | 7.6, 16.7 |
| V-05 | ~~Ingest `fingerprint` 파라미터·출력 형식, `_id` 설정 동작~~ → 확인 완료(8.7절: `SHA-256@2.16.0`, 출력 접두 포함) | OpenSearch ingest processor 문서 | 8.7 |
| V-06 | PPL 함수(`cidrmatch`, `like`, `dc`, `stddev_pop`, `DATE_SUB` 등) 지원 범위 | PPL 레퍼런스 | 11.5 |
| V-07 | Alerting bucket-level 트리거 Mustache 변수, 액션 실행 정책 필드 | Alerting 문서 | 11.4 |
| V-08 | Security Analytics 지원 로그 타입, 필드 매핑, Correlation 동작·제약, Threat Intelligence 기능 | Security Analytics 문서 | 11.7, 23 |
| V-09 | Security 플러그인 `masked_fields` 정규식 문법, DLS 사용자 속성 치환 | Security 문서(FLS/DLS/Field masking) | 15.2 |
| V-10 | Notifications Microsoft Teams 채널 지원 방식, M365 Webhook 정책(Workflows 전환) | Notifications 문서, 사내 M365 관리자 | 14.2 |
| V-11 | `index.codec` zstd 계열 지원(custom-codecs 플러그인 번들 여부) | OpenSearch index codec 문서 | 9.4 |
| V-12 | rsyslog(Rocky 10 기본 버전)의 TLS 리스너 파라미터 조합 | rsyslog 문서, 설정 검증(`rsyslogd -N1`) | 7.3 |
| V-13 | Kafka 4.x 단일 노드 KRaft 포맷 옵션(`--standalone`, `--add-scram`), 컨트롤러 리스너 보안 | Kafka 운영 문서 | 16.9 |
| V-14 | Dashboards Maps의 폐쇄망 지도 타일 구성 | Dashboards Maps 문서 | 13.3 |
| V-15 | 개인정보 접속기록 보관기간 등 규정 적용 여부·기간 | 법무/컴플라이언스, 최신 고시 원문 | 10.6 |
| V-16 | 국내 보안장비(방화벽/IPS/NAC/DLP/백신) 로그 포맷 명세 | 벤더 기술지원 | 7.2.3 |
| V-17 | 재주입 시 `event.id` 일관성 확보 방식(offset 기반 vs 메시지 기반 지문) | 설계 결정 회의 | 8.7, 19.4 |
| V-18 | GeoIP DB(MaxMind GeoLite2 등) 라이선스 및 폐쇄망 갱신 절차 | 라이선스 검토 | 7.6 |
| V-19 | 사내 ITSM·CMDB·인사 시스템 연동 API 존재 여부 | 사내 담당 부서 | 17.5 |

### A.3 설계 결정 기록 (ADR 요약)

| # | 결정 | 이유 | 대안 |
|---|---|---|---|
| ADR-01 | 저장 스키마는 ECS, 분류/위험도는 OCSF 개념 차용 | Sigma/Security Analytics 재사용성, 향후 OCSF 연동 | 순수 OCSF(필드명 변환 비용), 자체 스키마 |
| ADR-02 | 일 단위 인덱스 + ISM 30일 삭제 | 요구 명명규칙 부합, 단순·예측 가능 | Data Stream + Rollover(샤드 크기 균일, Data Prepper 2.13+ 지원) — 클러스터 전환 시 재검토 |
| ADR-03 | 원본 아카이브(rsyslog 파일) 우선 기록 | 파서 오류·장애 시 재처리, 무결성 증빙 | Kafka만 사용(보존기간 한계) |
| ADR-04 | 탐지 엔진 → SOC API 단일 Webhook | 중복제거·우선순위·알림 정책 일원화 | 엔진별 직접 알림 |
| ADR-05 | Kafka는 선택(중규모 이상 권장) | 1 node 소규모는 Fluent Bit 파일 버퍼 + 아카이브로 충분 | 전 규모 Kafka 필수 |
| ADR-06 | OpenSearch 3.6 LTS 기준 | 최소 18개월 지원으로 운영 안정성 | 최신 3.x(기능 우선) |

## 부록 B. 참고 출처

> 아래 공식 문서와 릴리스 정보를 기준으로 작성했다. 버전·옵션은 구축 시점에 다시 확인해야 한다(부록 A.2).

### B.1 제품 공식 문서

| 대상 | URL |
|---|---|
| OpenSearch 문서(설치, 설정, 보안, ISM, Alerting, Security Analytics, Snapshot) | https://docs.opensearch.org/latest/ |
| OpenSearch RPM 설치 | https://docs.opensearch.org/latest/install-and-configure/install-opensearch/rpm/ |
| OpenSearch Dashboards RPM 설치 | https://docs.opensearch.org/latest/install-and-configure/install-dashboards/rpm/ |
| Index State Management | https://docs.opensearch.org/latest/im-plugin/ism/index/ |
| Snapshot Management | https://docs.opensearch.org/latest/tuning-your-cluster/availability-and-recovery/snapshots/snapshot-management/ |
| Security 플러그인 | https://docs.opensearch.org/latest/security/ |
| Alerting | https://docs.opensearch.org/latest/observing-your-data/alerting/index/ |
| Security Analytics | https://docs.opensearch.org/latest/security-analytics/ |
| Notifications | https://docs.opensearch.org/latest/observing-your-data/notifications/index/ |
| Data Prepper | https://docs.opensearch.org/latest/data-prepper/ |
| OpenSearch Benchmark | https://docs.opensearch.org/latest/benchmark/ |
| Fluent Bit 매뉴얼 | https://docs.fluentbit.io/manual/ |
| Fluent Bit Rocky/Alma 설치 | https://docs.fluentbit.io/manual/installation/downloads/linux/alma-rocky |
| Apache Kafka 문서 | https://kafka.apache.org/documentation/ |
| rsyslog 문서 | https://www.rsyslog.com/doc/ |
| Rocky Linux 문서 | https://docs.rockylinux.org/ |
| PostgreSQL 문서 | https://www.postgresql.org/docs/ |
| FastAPI 문서 | https://fastapi.tiangolo.com/ |
| opensearch-py | https://github.com/opensearch-project/opensearch-py |

### B.2 표준·프레임워크

| 대상 | URL |
|---|---|
| Elastic Common Schema (ECS) | https://www.elastic.co/guide/en/ecs/current/index.html |
| Open Cybersecurity Schema Framework (OCSF) | https://schema.ocsf.io/ |
| MITRE ATT&CK Enterprise | https://attack.mitre.org/ |
| Sigma 룰 (SigmaHQ) | https://github.com/SigmaHQ/sigma |
| Atomic Red Team | https://github.com/redcanaryco/atomic-red-team |
| NIST SP 800-61 (Computer Security Incident Handling Guide) | https://csrc.nist.gov/publications/detail/sp/800-61/rev-3/final |
| RFC 5424 (Syslog Protocol) / RFC 5425 (Syslog over TLS) / RFC 3164 | https://www.rfc-editor.org/rfc/rfc5424 , https://www.rfc-editor.org/rfc/rfc5425 , https://www.rfc-editor.org/rfc/rfc3164 |

### B.3 버전 기준 정보 (2026-12 확인)

| 내용 | 출처 |
|---|---|
| OpenSearch 3.6이 최초 LTS 릴리스(최소 18개월 지원) | [Linux Foundation 보도자료](https://www.linuxfoundation.org/press/opensearch-software-foundation-strengthens-enterprise-readiness-with-new-long-term-support-versions) |
| OpenSearch 릴리스 일정 | [opensearch.org Release Schedule](https://opensearch.org/releases/) |
| Amazon OpenSearch Service의 3.7 지원(2026-07) — 3.7 출시 참고 | [AWS What's New](https://aws.amazon.com/about-aws/whats-new/2026/07/amazon-opensearch-service/) |
| Data Prepper 릴리스(2.16.0, 2026-07) | [GitHub Releases](https://github.com/opensearch-project/data-prepper/releases) |
| Data Prepper 2.13 OpenSearch Data Stream 네이티브 지원 | [OpenSearch Blog](https://opensearch.org/blog/data-prepper-2-13-brings-native-opensearch-data-streams-and-prometheus-integration/) |
| Kafka 4.x KRaft 전용(ZooKeeper 제거), 4.3.0(2026-05)·4.4.0(2026-10) | [Kafka 4.0 발표](https://kafka.apache.org/blog/2025/03/18/apache-kafka-4.0.0-release-announcement/), [Kafka 릴리스 블로그](https://kafka.apache.org/blog/releases/) |
| EL10용 Fluent Bit 빌드 존재(Oracle Linux 10 EPEL) — Rocky 10 공식 경로는 미확인 | [Oracle yum repowatch](https://yum.oracle.com/repowatch/oraclelinux10.aarch64/ol10_u1_developer_EPEL/0445ae22c586847d21374dcc72cc70518c8c3440) |
