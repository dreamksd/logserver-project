# 제18~19장. 용량·성능 산정 및 HA·백업/복구 설계

## 18. 용량 및 성능 산정

> **이 장의 수치는 모두 산정 모델의 예시이며, 실측값이 없는 항목은 [가정]으로 표시했다.** Phase 2 종료 시점에 실제 장비별 EPS·평균 로그 크기를, Phase 7에서 실제 색인 압축비·검색 성능을 측정해 본 모델에 대입하고 사양을 확정한다.

### 18.1 입력 변수 및 가정값

| 변수 | 기호 | 소규모 | 중규모 | 대규모 | 근거 |
|---|---|---|---|---|---|
| 평균 EPS | `EPS_avg` | 2,000 | 10,000 | 50,000 | [가정] 장비 수 기반 추정 |
| 피크 EPS (평균 대비) | `EPS_peak` | 5,000 (×2.5) | 25,000 | 125,000 | [가정] 업무 시작·공격 시 폭증 |
| 평균 로그 크기 | `S` | 500 B | 600 B | 600 B | [가정] 방화벽 CSV 400~800B, Windows 이벤트 1~2KB 혼합 |
| 색인 저장 계수 (원본 대비) | `k` | 1.0 | 1.0 | 1.0 | [가정] best_compression + `event.original` 비색인 저장 기준. 실측 범위 0.6~1.5 예상 |
| 온라인 보존일 | `D` | 30 | 30 | 30 | 요구사항 |
| Replica | `r` | 0 | Hot 1 / Warm 0 | Hot 1 / Warm 0 | 6.5절 |
| Hot 보존일 | `D_hot` | (단일 노드) | 7 | 7 | 설계 |
| 오버헤드(병합·translog·메타) | `o` | 0.15 | 0.15 | 0.15 | [가정] |
| 디스크 여유율(워터마크 대비) | `f` | 0.25 | 0.25 | 0.25 | high watermark 85% + 운영 여유 |
| 검색 동시 사용자 | `U` | 10 | 30 | 80 | [가정] 관제요원 + 대시보드 상황판 |
| 원본 아카이브 압축률(gzip) | `c` | 0.12 | 0.12 | 0.12 | [가정] 텍스트 로그 8~10:1 |

### 18.2 산정 공식

```text
일일 이벤트 수        N      = EPS_avg × 86,400
일일 원본 용량        R      = N × S
일일 색인 용량        I      = R × k
온라인 저장 총량      T_os   = Σ(계층별) I × D_tier × (1 + r_tier) × (1 + o) ÷ (1 − f)
샤드 수(일·인덱스별)  P      = ceil(I_index ÷ 30 GB)
원본 아카이브         T_arc  = R × c × D_archive
스냅샷 저장소         T_snap ≈ I × (D + 5) × (1 + o)        # 증분 스냅샷, 일 인덱스는 force_merge 후 거의 불변
Kafka 저장소          T_kfk  = R × 0.5(lz4 압축 가정) × D_kafka(일) × RF ÷ (1 − f)
수집 네트워크 대역    B_in   = EPS_peak × S × 8 × 1.3(프로토콜/JSON 오버헤드) [bps]
검색 스레드풀 크기    ((vCPU × 3) ÷ 2) + 1                   # OpenSearch search thread pool 기본식
```

### 18.3 규모별 산정 결과

| 항목 | 소규모 | 중규모 | 대규모 |
|---|---|---|---|
| 일일 이벤트 수 `N` | 1.73억 건 | 8.64억 건 | 43.2억 건 |
| 일일 원본 `R` | 86.4 GB | 518 GB | 2.59 TB |
| 일일 색인 `I` | 86.4 GB | 518 GB | 2.59 TB |
| Hot 저장 (7일, r=1) | — | 518×7×2×1.15÷0.75 ≈ **11.1 TB** | 2.59×7×2×1.15÷0.75 ≈ **55.6 TB** |
| Warm 저장 (23일, r=0) | — | 518×23×1.15÷0.75 ≈ **18.3 TB** | 2.59×23×1.15÷0.75 ≈ **91.3 TB** |
| 온라인 총량 `T_os` | 86.4×30×1.15÷0.75 ≈ **3.97 TB** | ≈ **29.4 TB** | ≈ **147 TB** |
| 원본 아카이브 30일(수집 서버) | 86.4×0.12×30 ≈ 311 GB | 1.87 TB | 9.3 TB |
| 원본 아카이브 1년(백업)[선택] | ≈ 3.8 TB | ≈ 22.7 TB | ≈ 113 TB |
| 스냅샷 35일 `T_snap` | 86.4×35×1.15 ≈ 3.5 TB | ≈ 20.9 TB | ≈ 104 TB |
| Kafka (3일) | 1대, RF1: 86.4×0.5×3÷0.75 ≈ 173 GB | 3대, RF3: ≈ 3.1 TB(전체) | 5대, RF3: ≈ 15.5 TB(전체) |
| 수집 대역 `B_in` (피크) | 5,000×500×8×1.3 ≈ 26 Mbps | ≈ 156 Mbps | ≈ 780 Mbps |
| 노드 간(replica·Kafka 복제 포함) 권장 NIC | 10 GbE | 10 GbE | 10~25 GbE |

### 18.4 규모별 권장 구성

#### 소규모 (≤ 2,000 EPS 평균 / 5,000 피크) — **1 node 표준안**

| 역할 | 수량 | CPU | Memory | Disk |
|---|---|---|---|---|
| OpenSearch (all-in-one) + Data Prepper | 1 | 16 vCPU | 64 GB (OS Heap 31 GB, DP Heap 4~6 GB → OS Heap 26~28 GB로 조정) | NVMe 4 TB 이상(가용) |
| 수집 서버 | 1 | 8 vCPU | 16~32 GB | SSD 1 TB |
| 관리 서버 | 1 | 8 vCPU | 32 GB | SSD 500 GB |
| 백업 | 1 | 4 vCPU | 8 GB | 8 TB 이상(스냅샷 3.5 TB + 아카이브) |

> 1 node에서 Data Prepper와 OpenSearch를 함께 운영할 경우 두 JVM 힙 합계가 물리 메모리 50%를 넘지 않게 하고, 나머지는 페이지 캐시로 남긴다. 64 GB 서버라면 OpenSearch 26 GB + Data Prepper 6 GB가 상한이다.

#### 중규모 (≈ 10,000 EPS)

| 역할 | 수량 | CPU | Memory | Disk |
|---|---|---|---|---|
| Cluster Manager 전용 | 3 | 4 vCPU | 16 GB | 100 GB SSD |
| Hot Data(+ingest) | 3 | 16~32 vCPU | 64 GB | NVMe 4 TB (합 12 TB ≥ 11.1 TB) |
| Warm Data | 2 | 8~16 vCPU | 64 GB | SSD/HDD RAID10 10 TB (합 20 TB ≥ 18.3 TB) |
| Coordinating(대시보드 쿼리) | 0~2 | 8 vCPU | 32 GB | 100 GB |
| Data Prepper | 2 | 8 vCPU | 16 GB | 100 GB |
| Kafka (KRaft) | 3 | 8 vCPU | 32 GB | SSD 2 TB |
| 수집 서버(VIP) | 2 | 8 vCPU | 16 GB | SSD 2 TB |
| 관리 서버 | 2 (API/Dashboards 이중화) + PostgreSQL Primary/Standby | 8 vCPU | 32 GB | 500 GB |

#### 대규모 (≈ 50,000 EPS)

| 역할 | 수량 | CPU | Memory | Disk |
|---|---|---|---|---|
| Cluster Manager 전용 | 3 | 8 vCPU | 32 GB | 200 GB SSD |
| Hot Data | 8 | 32 vCPU | 128 GB (Heap 31 GB) | NVMe 8 TB (합 64 TB ≥ 55.6 TB) |
| Warm Data | 6 | 16 vCPU | 64~128 GB | 16 TB (합 96 TB ≥ 91.3 TB) |
| Coordinating | 2~3 | 16 vCPU | 64 GB | 200 GB |
| Data Prepper | 4~6 | 16 vCPU | 32 GB | 200 GB |
| Kafka | 5 | 16 vCPU | 64 GB | NVMe 4 TB |
| 수집 서버 | 3~4 (L4 부하분산) | 16 vCPU | 32 GB | 4 TB |
| 관리 계층 | API 2~3, Dashboards 2~3, PostgreSQL HA(Patroni 등) | — | — | — |

### 18.5 CPU / Memory / Disk / Network 요구 기준

| 자원 | 산정 기준 | 비고 |
|---|---|---|
| CPU (색인) | Hot 노드 vCPU당 지속 1,000~2,000 EPS 색인 [가정] — grok 파싱은 Data Prepper에서 별도 소비 | OpenSearch Benchmark·실데이터 리플레이로 확정 |
| CPU (파싱) | Data Prepper vCPU당 2,000~5,000 EPS [가정] (grok 복잡도에 크게 좌우) | 파서별 처리량 측정 |
| Memory | Heap ≤ 50% RAM, ≤ 31 GB. Hot 노드 메모리:디스크 비율 1:30~1:50, Warm 1:100~1:160 [가정, 업계 경험칙] | Heap 지속 75% 초과 시 증설 |
| Disk | 18.3절 `T_os` + 여유, NVMe(Hot) IOPS 수만 이상 권장 | 다중 `path.data` 대신 RAID로 묶은 단일 데이터 경로 권장 |
| Network | 노드 간 10 GbE 이상, 수집 구간 피크 대역의 3배 여유 | Replica 복제·Kafka 복제·스냅샷 트래픽 고려 |
| 검색 동시성 | 16 vCPU 노드의 search 스레드 = 25. 대시보드 1개 로딩 시 위젯 수 × 샤드 수만큼 검색 작업 발생 | 상황판 수가 많으면 Coordinating 노드·Rollup 활용 |

### 18.6 성능 목표 검증 지표

| 지표 | 목표 | 측정 방법 |
|---|---|---|
| 지속 색인 EPS | `EPS_avg` 처리 시 CPU < 70%, 429 거절 0 | `_nodes/stats/thread_pool/write` rejected |
| 피크 흡수 | `EPS_peak` 10분 지속 시 Kafka lag/버퍼 증가 후 30분 내 해소 | consumer lag, DP buffer |
| 수집→검색 지연 | p95 ≤ 30초 | `event.ingested − @timestamp` 분포 |
| 검색 응답 | 24h 범위 대시보드 ≤ 5초, 7일 필터 검색 ≤ 3초(p95) | 브라우저 측정, slow log |
| 탐지 지연 | 경보 발생 ≤ 2분 | 모니터 실행 로그, 경보 시각 차 |

## 19. HA 및 백업/복구 설계

### 19.1 가용성 목표 (RPO / RTO)

| 구성 | 장애 유형 | RPO(데이터 손실 허용) | RTO(복구 목표) |
|---|---|---|---|
| 1 node | OpenSearch 프로세스 장애 | 0 (수집 버퍼링) | 15분 (재기동) |
| 1 node | OpenSearch 디스크/서버 손상 | 0~24h: 스냅샷 이후 데이터는 Kafka(72h) 또는 원본 아카이브(30일) 재처리로 **0에 근접** | 4시간 (예비 서버 + 스냅샷 복원) + 재처리 시간 |
| 1 node | 수집 서버 장애 | 0 (에이전트 버퍼 24h, TCP Syslog 장비 버퍼) / UDP 장비는 유실 가능 | 1시간 |
| 1 node | 관리 서버 장애 | 24h (pg_dump) / WAL 아카이브 시 수 분 | 2시간 |
| 클러스터 | 데이터 노드 1대 장애 | 0 | 0 (자동 재할당) |
| 클러스터 | 데이터센터 전체 장애 | DR 미구성 시 스냅샷 기준 | DR 구성 시 23장 참조 |

### 19.2 계층별 HA 구성

| 계층 | 1 node 표준안 | 클러스터 |
|---|---|---|
| Syslog 수신 | 단일 수집 서버 + 장비 TCP 큐 | keepalived VIP Active-Standby 또는 L4 부하분산 Active-Active (rsyslog는 무상태라 Active-Active 가능, 아카이브는 서버별 저장) |
| 에이전트 전달 | Forward 단일 대상 + 파일 버퍼 | Fluent Bit `upstream`(다중 대상 부하분산/페일오버) |
| 메시지 큐 | Kafka 1대 또는 미사용 | Kafka 3대 이상, RF=3, `min.insync.replicas=2`, `unclean.leader.election.enable=false` |
| 파싱 | Data Prepper 1 | 2+ 인스턴스(동일 consumer group, 자동 분배) |
| 저장 | OpenSearch 1 | 전용 Cluster Manager 3(쿼럼), 데이터 노드 replica 1, `cluster.routing.allocation.awareness.attributes: rack_id` |
| 대시보드/API | 단일 | 2대 + Nginx/L4 부하분산(세션은 쿠키 기반이라 무상태) |
| PostgreSQL | 단일 + pg_dump/WAL | Streaming Replication(Primary/Standby) + Patroni 또는 수동 승격 절차 |

Fluent Bit upstream(에이전트 → 다중 수집 서버) 예:

```ini
# /etc/fluent-bit/upstream.conf
[UPSTREAM]
    name       siem-collectors
[NODE]
    name       col01
    host       siem-col01.corp.local
    port       24224
    tls        on
[NODE]
    name       col02
    host       siem-col02.corp.local
    port       24224
    tls        on
```

```yaml
# 출력에서 upstream 사용
outputs:
  - name: forward
    match: '*'
    upstream: /etc/fluent-bit/upstream.conf
    retry_limit: no_limits
```

### 19.3 백업 정책 요약

| 대상 | 방법 | 주기 | 보존 | 저장 위치 | 복원 검증 |
|---|---|---|---|---|---|
| 로그 인덱스 | SM 스냅샷(증분) | 매일 02:30 | 35일 | siem-bak01 NFS / MinIO | 월 1회 임의 인덱스 복원 |
| 원본 로그 | rsyslog 아카이브 gzip + 해시 체인 | 매일 00:10 봉인 | 수집서버 30일 / 백업 1년[선택] | siem-bak01 (WORM 선택) | 주 1회 해시 검증 |
| Security 설정 | `securityadmin.sh -backup` | 변경 시 + 주 1회 | 12개월 | Git(비밀값 제외) + 백업 서버 | 분기 1회 |
| 탐지·대시보드·템플릿 | Git (siem-content) | 변경 시 | 영구 | Git 서버 | CI에서 배포 테스트 |
| PostgreSQL | `pg_dump -Fc` + WAL | 매일 / 연속 | 35일 | 백업 서버 | 월 1회 복원 |
| 설정 파일 | `/etc/*`, systemd unit → Git/rsync | 변경 시 | 영구 | Git | — |
| VM 이미지[선택] | 하이퍼바이저 스냅샷 | 변경 전 | 3세대 | 가상화 스토리지 | — |

### 19.4 복구 절차

#### 19.4.1 단일 인덱스 복원 (실수로 삭제/손상)

```bash
OS=https://siem-os01.corp.local:9200; AUTH="-u admin:$PW --cacert /etc/opensearch/certs/ca.crt"
# 1) 스냅샷 목록
curl -s $AUTH "$OS/_cat/snapshots/siem-nfs?v&s=end_epoch:desc" | head
# 2) 특정 인덱스를 다른 이름으로 복원 (운영 인덱스와 충돌 방지)
curl -s $AUTH -XPOST "$OS/_snapshot/siem-nfs/siem-daily-2026-12-04-02:30.xxxx/_restore" \
  -H 'Content-Type: application/json' -d '{
    "indices": "fw-paloalto-2026.12.03",
    "rename_pattern": "(.+)",
    "rename_replacement": "restored-$1",
    "include_global_state": false,
    "index_settings": { "index.number_of_replicas": 0 }
  }'
# 3) 복원 진행 확인
curl -s $AUTH "$OS/_cat/recovery/restored-*?v&active_only=true"
```

> 복원 인덱스(`restored-*`)는 ISM 템플릿 패턴에 걸리지 않으므로 조사 완료 후 수동 삭제한다.

#### 19.4.2 OpenSearch 서버 전체 재구축 (1 node)

```mermaid
flowchart TD
    A["장애 확인<br/>디스크/서버 손상"] --> B["수집 계층 상태 확인<br/>Kafka lag·Fluent Bit 버퍼 적재 중"]
    B --> C["예비 서버에 OS·OpenSearch 동일 버전 설치<br/>16.5절, 동일 인증서·opensearch.yml"]
    C --> D["Security 설정 복원<br/>securityadmin.sh -cd backup"]
    D --> E["템플릿·ISM·Ingest pipeline 재배포<br/>Git siem-content"]
    E --> F["스냅샷 저장소 등록 → 최근 스냅샷 복원<br/>(최근 3일 우선, 이후 나머지 백그라운드)"]
    F --> G["Data Prepper 재기동<br/>Kafka/버퍼 적체분 자동 소비"]
    G --> H{"스냅샷~장애 사이 공백 존재?"}
    H -- "Kafka 보존 내" --> I["consumer group 오프셋을 공백 시작 시각으로 재설정"]
    H -- "Kafka 미사용/초과" --> J["원본 아카이브 재주입<br/>reprocess.py --from --to"]
    I --> K["중복은 event.id(_id)로 자동 흡수"]
    J --> K
    K --> L["탐지 모니터 재활성화 및 경보 정합성 확인"]
```

Kafka 오프셋 시각 기준 재설정(Data Prepper 정지 후 실행):

```bash
/opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server siem-col01:9093 \
  --command-config /opt/kafka/config/admin.properties \
  --group dp-siem --reset-offsets --all-topics \
  --to-datetime 2026-12-03T17:00:00.000 --execute
```

원본 아카이브 재주입(개념 예시):

```python
# /opt/siem/bin/reprocess.py — 아카이브 파일을 Data Prepper HTTP source로 재전송
import gzip, json, sys, requests, pathlib
DP = "https://siem-os01.corp.local:2021/log/ingest"
AUTH = ("fluentbit", "change-me")
def send(batch):
    r = requests.post(DP, json=batch, auth=AUTH, verify="/etc/pki/siem/ca.crt", timeout=30)
    r.raise_for_status()
for path in sys.argv[1:]:                      # 예: /data/archive/fw/10.20.1.5/2026-12-03.log.gz
    p = pathlib.Path(path); devgroup = p.parts[-3]
    opener = gzip.open if p.suffix == ".gz" else open
    batch = []
    with opener(p, "rt", encoding="utf-8", errors="replace") as f:
        for offset, line in enumerate(f):
            batch.append({"log": line.rstrip("\n"), "siem_tag": f"syslog.{devgroup}",
                          "log_file_path": str(p).removesuffix(".gz"), "log_offset": offset,
                          "siem_reprocessed": True})
            if len(batch) >= 2000:
                send(batch); batch = []
    if batch:
        send(batch)
```

> 재주입 시 `log_offset`이 원래 tail offset(바이트 위치)과 달라 `event.id`가 원본과 일치하지 않을 수 있다. 공백 구간만 정확히 재주입하거나, 재처리 전용 장비 그룹은 offset 대신 `observer.ip + 원본 메시지` 기반 지문을 쓰도록 한다(8.7절). [설계 결정 필요]

#### 19.4.3 PostgreSQL 복구

```bash
# 일일 덤프 복원
sudo -u postgres pg_restore -C -d postgres /backup/pg/siemdb-2026-12-04.dump
# PITR: base backup + WAL 아카이브로 특정 시각까지 복구 (postgresql.conf)
#   restore_command = 'cp /backup/pg/wal/%f %p'
#   recovery_target_time = '2026-12-04 09:55:00+09'
#   → recovery.signal 생성 후 기동
```

### 19.5 장애 시나리오별 대응표

| 장애 | 감지 | 즉시 조치 | 데이터 영향 |
|---|---|---|---|
| OpenSearch 디스크 flood stage(90%) | 화면 12, 경보 | 인덱스 쓰기 차단(read_only_allow_delete) 확인 → 오래된 인덱스 수동 삭제/스냅샷 확인 → 차단 해제 `PUT */_settings {"index.blocks.read_only_allow_delete": null}` | 수집 버퍼링, 유실 없음 |
| JVM Heap 지속 90% | 화면 12 | 고비용 대시보드/쿼리 확인, 샤드 수 점검, 힙 증설/노드 추가 | — |
| Data Prepper 중지 | DP 메트릭 없음 | 재기동, 로그 확인(파서 예외) | Kafka/Fluent Bit 버퍼 적체 |
| Kafka 디스크 풀 | 브로커 로그 | 보존시간 임시 단축, 디스크 증설 | 재처리 범위 축소 |
| 인증서 만료 | TLS 오류 | 16.13절 재발급·교체, 서비스 재기동 | 전송 중단(버퍼링) |
| 시간 동기화 실패 | `_time_skew` 태그 증가 | chrony 점검 | 시간 정확도 저하 |
