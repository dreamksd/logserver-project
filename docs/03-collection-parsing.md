# 제7~8장. 로그 수집·전달 및 정규화·파싱 설계

## 7. 로그 수집 및 전달 설계

### 7.1 수집 방식 분류

| 방식 | 사용 대상 | 구성요소 | 장점 | 단점 |
|---|---|---|---|---|
| **Agent** | Linux, Windows, 앱 서버, K8s 노드 | Fluent Bit | 파일 offset 관리, 로컬 버퍼, TLS, 메타데이터 부착 | 에이전트 배포·관리 필요 |
| **Syslog (Agentless)** | 네트워크·보안 장비, 어플라이언스 | rsyslog 수신 → 파일 → Fluent Bit tail | 장비 설정만으로 연동 | UDP 유실, 포맷 비표준 |
| **API Pull** | 클라우드, SaaS, 일부 보안 솔루션 관리 서버 | Python Poller(cron/systemd timer) → Fluent Bit HTTP/forward 또는 파일 | Syslog 미지원 소스 수집 | API Rate limit, 토큰 관리 |
| **DB/파일 배치** | 업무 앱 감사테이블, CSV 반출 로그 | Python 배치 또는 Logstash jdbc[선택] | 레거시 연동 | 실시간성 낮음 |

### 7.2 로그 소스별 수집 설계 (Log Source Matrix)

#### 7.2.1 서버 및 운영체제

| 로그 | 원천 위치 | 수집 방법 | 포맷 | 파서 | 대상 인덱스 |
|---|---|---|---|---|---|
| Linux 시스템 로그 | `/var/log/messages`, journald | Fluent Bit `tail` / `systemd` | RFC3164 텍스트 / journald JSON | `linux-syslog` (grok) | `system-linux` |
| Syslog(서버 중계) | 타 서버 rsyslog 포워딩 | rsyslog 수신 | RFC3164/5424 | `linux-syslog` | `system-linux` |
| SSH 접속 로그 | `/var/log/secure` | Fluent Bit `tail` | 텍스트 | `linux-sshd` (grok) | `system-linux` |
| 인증·계정 로그 | `/var/log/secure`(sudo, su, useradd, passwd) | Fluent Bit `tail` | 텍스트 | `linux-auth` (grok) | `system-linux` |
| 시스템 자원 | CPU/Mem/Disk/Net 메트릭 | Fluent Bit `cpu`, `mem`, `disk`, `netif`, `node_exporter_metrics` | 메트릭 JSON | `metrics-host` | `system-metrics` |
| Audit 로그 | `/var/log/audit/audit.log` | Fluent Bit `tail` | key=value | `linux-auditd` (key_value + grok) | `system-linux-audit` |
| Windows 이벤트 | Security, System, Application, Sysmon, PowerShell/Operational | Fluent Bit(Windows) `winevtlog` → forward | JSON | `windows-event` (parse_json + translate) | `system-windows` |

#### 7.2.2 네트워크 장비

| 로그 | 수집 방법 | 포맷 | 파서 | 대상 인덱스 |
|---|---|---|---|---|
| Cisco Switch/Router (IOS/IOS-XE/NX-OS) | Syslog TCP 514 (`logging host x.x.x.x transport tcp port 514`) | `%FACILITY-SEVERITY-MNEMONIC: text` | `cisco-ios` (grok) | `network-cisco` |
| HPE Switch (Aruba-OS/Comware) | Syslog | 벤더 텍스트 | `hpe-switch` (grok) | `network-hpe` |
| Firewall | Syslog TCP/TLS | 벤더별 CSV/KV/CEF | 벤더 파서(7.2.3) | `fw-<vendor>` |
| VPN (IPsec/SSL) | Syslog | 벤더 텍스트/KV | 벤더 파서 | `security-vpn` |
| IPS/IDS | Syslog (CEF/LEEF), Suricata EVE JSON(파일/agent) | CEF/JSON | `cef`, `suricata-eve` | `security-ids` |
| WAF | Syslog (CEF/JSON) | CEF/JSON | `cef`, `waf-<vendor>` | `security-waf` |
| L4/L7 Load Balancer | Syslog, HTTP 액세스 로그 | 텍스트/KV | `lb-<vendor>` | `network-lb` |
| DNS | BIND query log / Windows DNS 분석 로그 / DNS 어플라이언스 Syslog | 텍스트/ETW | `dns-bind`, `dns-windows` | `network-dns` |
| DHCP | ISC Kea/dhcpd 로그, Windows DHCP 감사 로그(CSV) | 텍스트/CSV | `dhcp-isc`, `dhcp-windows`(csv) | `network-dhcp` |

#### 7.2.3 보안 솔루션

| 로그 | 수집 방법 | 포맷 | 파서 | 대상 인덱스 |
|---|---|---|---|---|
| 방화벽 (Palo Alto) | Syslog | CSV (TRAFFIC/THREAT) | `paloalto` (csv, 타입별 column 정의) | `fw-paloalto` |
| 방화벽 (Fortinet FortiGate) | Syslog | key=value | `fortigate` (key_value) | `fw-fortigate` |
| 방화벽 (Check Point) | Syslog (Log Exporter) | key=value / CEF | `checkpoint` | `fw-checkpoint` |
| 방화벽 (국내 벤더) | Syslog | 벤더 정의 | 벤더별 grok — 로그 포맷 명세서 입수 필요 [확인 필요] | `fw-<vendor>` |
| IPS | Syslog | CEF/벤더 | `cef` | `security-ids` |
| 백신(AV/EPP) | 관리서버 Syslog 또는 DB/API 연동 | CEF/JSON | `av-<vendor>` | `security-av` |
| NAC | Syslog | 텍스트/KV | `nac-<vendor>` | `security-nac` |
| SSL VPN | Syslog | 텍스트/KV | `vpn-<vendor>` | `security-vpn` |
| DLP | Syslog/API | CEF/JSON | `dlp-<vendor>` | `security-dlp` |
| 이메일 보안 | Syslog/API | KV/JSON | `mail-<vendor>` | `security-email` |
| 웹 보안(Proxy/SWG) | Syslog / W3C 로그 | W3C/CSV | `proxy-<vendor>` | `security-webproxy` |

> 국내외 보안장비는 벤더/버전에 따라 로그 포맷이 다르다. **구축 착수 전 장비 목록(벤더·모델·OS 버전)과 로그 포맷 명세서, 실제 샘플 로그(유형별 최소 100건)를 확보**하는 것을 Phase 2 선행 조건으로 한다. 가능하면 장비 설정에서 CEF 또는 JSON 출력 옵션을 우선 선택한다.

#### 7.2.4 서버 및 애플리케이션

| 로그 | 수집 방법 | 포맷 | 파서 | 대상 인덱스 |
|---|---|---|---|---|
| Apache/Nginx 액세스 | Fluent Bit `tail` | Combined Log / JSON(권장 `log_format json`) | `web-access` | `app-web` |
| Apache/Nginx 에러 | Fluent Bit `tail` | 텍스트 | `web-error` | `app-web` |
| Database (PostgreSQL/MySQL/Oracle/MSSQL) | 감사 로그 파일 tail (pgaudit, MySQL audit plugin, Oracle Unified Audit → Syslog/파일) | 텍스트/CSV/JSON | `db-<engine>` | `app-db` |
| Kubernetes 감사 | kube-apiserver audit log 파일(JSON) tail | JSON | `k8s-audit` | `app-k8s` |
| Kubernetes 컨테이너 | Fluent Bit DaemonSet `tail /var/log/containers/*.log` + `kubernetes` filter | CRI/JSON | `k8s-container` | `app-k8s` |
| Docker | Fluent Bit `tail /var/lib/docker/containers/*/*.log` 또는 `fluentd` logging driver → forward | JSON | `docker-json` | `app-docker` |
| 가상화(VMware vSphere 등) | vCenter/ESXi Syslog | 텍스트 | `vmware` | `app-virt` |
| 클라우드(AWS CloudTrail/Azure Activity/M365 등) | API Poller(Python) 또는 S3 → Data Prepper `s3` source | JSON | `cloud-<provider>` | `app-cloud` |
| 업무 애플리케이션 | 표준 JSON 로그 가이드 배포 → Fluent Bit tail | JSON(권장) | `app-json` | `app-biz` |

### 7.3 Syslog 수신 설계 (rsyslog)

**원칙**: 장비 Syslog는 rsyslog가 받아 **호스트별·일자별 원본 파일**로 기록하고, Fluent Bit이 이를 tail하여 전달한다. 원본 파일은 무결성 해시 후 30일(또는 정책 기간) 보관한다.

`/etc/rsyslog.d/10-siem-receiver.conf`:

```conf
# ---- 모듈 ----
module(load="imudp" threads="2" timeRequery="8" batchSize="128")
module(load="imtcp" maxSessions="2000" StreamDriver.Name="gtls"
       StreamDriver.Mode="0" StreamDriver.AuthMode="anon")
# TLS 수신 리스너 (rsyslog-gnutls 패키지 필요)
global(
  DefaultNetstreamDriverCAFile="/etc/pki/siem/ca.crt"
  DefaultNetstreamDriverCertFile="/etc/pki/siem/col01.crt"
  DefaultNetstreamDriverKeyFile="/etc/pki/siem/col01.key"
  maxMessageSize="64k"
)

# ---- 메인 큐: 메모리 + 디스크 보조(Disk-Assisted) ----
main_queue(
  queue.type="LinkedList" queue.size="500000"
  queue.filename="mainq" queue.spoolDirectory="/data/rsyslog-spool"
  queue.maxDiskSpace="20g" queue.saveOnShutdown="on"
  queue.highWatermark="400000" queue.lowWatermark="100000"
)

# ---- 템플릿: 장비 그룹/호스트/일자별 파일 ----
template(name="SiemArchive" type="string"
  string="/data/archive/%$!devgroup%/%fromhost-ip%/%$year%-%$month%-%$day%.log")
# 원본 메시지를 그대로 저장 (수신시각 + 송신 IP 접두)
template(name="SiemRaw" type="string"
  string="%timegenerated:::date-rfc3339% %fromhost-ip% %rawmsg%\n")

ruleset(name="siem_in") {
  # 송신 IP 대역으로 장비 그룹 지정 (lookup_table 사용 권장)
  if ($fromhost-ip startswith "10.20.1.") then { set $!devgroup = "fw"; }
  else if ($fromhost-ip startswith "10.20.2.") then { set $!devgroup = "ips"; }
  else if ($fromhost-ip startswith "10.20.3.") then { set $!devgroup = "network"; }
  else if ($fromhost-ip startswith "10.20.4.") then { set $!devgroup = "vpn"; }
  else { set $!devgroup = "unknown"; }

  action(type="omfile" dynaFile="SiemArchive" template="SiemRaw"
         dirCreateMode="0750" fileCreateMode="0640"
         asyncWriting="on" flushInterval="1" ioBufferSize="256k")
  stop
}

input(type="imudp" port="514" ruleset="siem_in")
input(type="imtcp" port="514" ruleset="siem_in")
input(type="imtcp" port="6514" ruleset="siem_in" streamDriver.mode="1" streamDriver.authMode="anon")
```

> - `$!devgroup` 판정은 운영 단계에서 `lookup_table`(JSON 파일) 기반으로 바꾸어 장비 추가 시 rsyslog 설정 변경 없이 갱신한다.
> - TLS 리스너: 모듈 단위 `StreamDriver.Mode="0"`(평문 514) + 입력 단위 `streamDriver.mode="1"`/`authMode="anon"`(6514) 조합을 Rocky 10.2, rsyslog 8.2604(`rsyslog-gnutls` 설치 시 의존성으로 함께 업그레이드됨)에서 `rsyslogd -N1`과 `openssl s_client` 전송으로 검증함.
> - systemd `rsyslog.service`는 `ProtectHome=read-only`이므로 아카이브·스풀 경로가 `/home` 아래이면 drop-in `ReadWritePaths=`로 해당 경로를 허용한다. (`/data`가 별도 파티션이면 해당 없음)

커널 수신 버퍼 (`/etc/sysctl.d/90-siem-syslog.conf`):

```conf
net.core.rmem_max = 33554432
net.core.rmem_default = 8388608
net.core.netdev_max_backlog = 50000
```

원본 아카이브 로테이션(`/etc/logrotate.d/siem-archive`) — 일자별 파일이므로 압축·삭제만 수행:

```bash
# /etc/cron.daily/siem-archive (예)
find /data/archive -type f -name '*.log' -mtime +1 -exec gzip -9 {} \;
find /data/archive -type f -name '*.log.gz' -mtime +30 -delete
```

### 7.4 에이전트 및 수집 서버 Fluent Bit 설계

#### 7.4.1 Linux 에이전트 (`/etc/fluent-bit/fluent-bit.yaml`)

```yaml
service:
  flush: 1
  log_level: info
  http_server: on
  http_listen: 127.0.0.1
  http_port: 2020
  health_check: on
  storage.path: /var/lib/fluent-bit/storage
  storage.sync: normal
  storage.checksum: off
  storage.backlog.mem_limit: 32M
  storage.max_chunks_up: 64

pipeline:
  inputs:
    - name: tail
      tag: linux.secure
      path: /var/log/secure
      db: /var/lib/fluent-bit/tail-secure.db
      path_key: log_file_path
      offset_key: log_offset
      read_from_head: false
      storage.type: filesystem
      mem_buf_limit: 16M

    - name: tail
      tag: linux.messages
      path: /var/log/messages
      db: /var/lib/fluent-bit/tail-messages.db
      path_key: log_file_path
      offset_key: log_offset
      storage.type: filesystem

    - name: tail
      tag: linux.audit
      path: /var/log/audit/audit.log
      db: /var/lib/fluent-bit/tail-audit.db
      path_key: log_file_path
      offset_key: log_offset
      storage.type: filesystem

  filters:
    # 원천 태그를 레코드에 기록 (Data Prepper 라우팅 기준). 입력별로 하나씩 둔다.
    - name: modify
      match: 'linux.secure'
      add: siem_tag linux.secure
    - name: modify
      match: 'linux.messages'
      add: siem_tag linux.messages
    - name: modify
      match: 'linux.audit'
      add: siem_tag linux.audit
    - name: modify
      match: 'linux.*'
      add:
        - host_hostname ${HOSTNAME}
        - siem_collector fluent-bit-agent

  outputs:
    - name: forward
      match: 'linux.*'
      host: siem-col01.corp.local
      port: 24224
      tls: on
      tls.verify: on
      tls.ca_file: /etc/pki/siem/ca.crt
      shared_key: ${FB_SHARED_KEY}
      self_hostname: ${HOSTNAME}
      retry_limit: no_limits
      storage.total_limit_size: 2G
```

> Fluent Bit 단계에서는 점(.)이 없는 평면 키(`siem_tag`, `host_hostname`, `log_offset`)를 사용하고, Data Prepper에서 `rename_keys`로 ECS 중첩 필드(`siem/tag`, `host/hostname`, `log/offset`)로 변환한다. 점이 포함된 키는 Data Prepper JSON Pointer에서 중첩 경로가 아닌 단일 키로 취급되기 때문이다.
>
> `${HOSTNAME}`, `${FB_SHARED_KEY}`는 systemd `EnvironmentFile=/etc/fluent-bit/env`로 주입한다. `storage.total_limit_size: 2G`는 1,000 EPS 미만 서버에서 약 24시간 이상의 버퍼를 목표로 한 값이다 [가정: 평균 200B/건, 서버당 20 EPS].

#### 7.4.2 Windows 에이전트 (`C:\Program Files\fluent-bit\conf\fluent-bit.yaml`)

```yaml
service:
  flush: 1
  log_level: info
  storage.path: C:\ProgramData\fluent-bit\storage

pipeline:
  inputs:
    - name: winevtlog
      tag: win.event
      channels: Security,System,Application,Microsoft-Windows-Sysmon/Operational,Microsoft-Windows-PowerShell/Operational,Microsoft-Windows-Windows Defender/Operational
      interval_sec: 1
      db: C:\ProgramData\fluent-bit\winevtlog.sqlite
      render_event_as_xml: false
      string_inserts: true
      storage.type: filesystem

  filters:
    - name: modify
      match: 'win.*'
      add:
        - siem_tag win.event
        - siem_collector fluent-bit-agent-win

  outputs:
    - name: forward
      match: 'win.*'
      host: siem-col01.corp.local
      port: 24224
      tls: on
      tls.verify: on
      tls.ca_file: C:\Program Files\fluent-bit\conf\ca.crt
      shared_key: CHANGE_ME
      retry_limit: no_limits
      storage.total_limit_size: 2G
```

Windows 감사 정책 필수 설정 (GPO: 고급 감사 정책 구성):

| 범주 | 하위 범주 | 설정 | 관련 이벤트 ID |
|---|---|---|---|
| 계정 로그온 | 자격 증명 유효성 검사, Kerberos 서비스 티켓 작업 | 성공/실패 | 4776, 4769 |
| 로그온/로그오프 | 로그온, 특수 로그온, 계정 잠금 | 성공/실패 | 4624, 4625, 4672, 4740 |
| 계정 관리 | 사용자/보안 그룹 관리 | 성공/실패 | 4720, 4722, 4728, 4732, 4756 |
| 세부 추적 | 프로세스 만들기(명령줄 포함 GPO 활성화) | 성공 | 4688 |
| 정책 변경 | 감사 정책 변경 | 성공/실패 | 4719 |
| 개체 액세스 | 기타 개체 액세스(예약 작업) | 성공 | 4698 |
| 시스템 | 보안 상태 변경, 보안 시스템 확장 | 성공/실패 | 7045(System), 1102(Security 로그 지움) |
| PowerShell | 스크립트 블록 로깅 활성화(관리 템플릿) | — | 4104 |

> Sysmon(Microsoft Sysinternals) 설치를 강력 권장한다(프로세스 생성 해시, 네트워크 연결, 이미지 로드). 설정 파일은 커뮤니티 기준(예: SwiftOnSecurity sysmon-config, olafhartong sysmon-modular)을 기반으로 조직에 맞게 조정한다.

#### 7.4.3 수집 서버 Aggregator Fluent Bit (`siem-col01`)

```yaml
service:
  flush: 1
  log_level: info
  http_server: on
  http_listen: 0.0.0.0
  http_port: 2020
  storage.path: /data/fluent-bit/storage
  storage.sync: normal
  storage.backlog.mem_limit: 256M
  storage.max_chunks_up: 256

pipeline:
  inputs:
    # (1) 에이전트 Forward 수신
    - name: forward
      listen: 0.0.0.0
      port: 24224
      tls: on
      tls.verify: off
      tls.crt_file: /etc/pki/siem/col01.crt
      tls.key_file: /etc/pki/siem/col01.key
      shared_key: ${FB_SHARED_KEY}
      storage.type: filesystem
      buffer_chunk_size: 1M
      buffer_max_size: 6M

    # (2) rsyslog 원본 아카이브 tail (장비 그룹별)
    - name: tail
      tag: syslog.fw
      path: /data/archive/fw/*/*.log
      db: /data/fluent-bit/tail-fw.db
      path_key: log_file_path
      offset_key: log_offset
      refresh_interval: 5
      rotate_wait: 30
      storage.type: filesystem
      mem_buf_limit: 64M

    - name: tail
      tag: syslog.ips
      path: /data/archive/ips/*/*.log
      db: /data/fluent-bit/tail-ips.db
      path_key: log_file_path
      offset_key: log_offset
      storage.type: filesystem

    - name: tail
      tag: syslog.network
      path: /data/archive/network/*/*.log
      db: /data/fluent-bit/tail-network.db
      path_key: log_file_path
      offset_key: log_offset
      storage.type: filesystem

  filters:
    - name: modify
      match: 'syslog.fw'
      add: siem_tag syslog.fw
    - name: modify
      match: 'syslog.ips'
      add: siem_tag syslog.ips
    - name: modify
      match: 'syslog.network'
      add: siem_tag syslog.network
    - name: modify
      match: 'syslog.*'
      add: siem_collector siem-col01

  outputs:
    # [Kafka 사용 시] 원천 그룹별 Topic 분리
    - name: kafka
      match: 'syslog.fw'
      brokers: siem-col01.corp.local:9093
      topics: raw-fw
      format: json
      timestamp_key: '@ingest_ts'
      rdkafka.security.protocol: SASL_SSL
      rdkafka.sasl.mechanism: SCRAM-SHA-512
      rdkafka.sasl.username: fluentbit
      rdkafka.sasl.password: ${KAFKA_FB_PASSWORD}
      rdkafka.ssl.ca.location: /etc/pki/siem/ca.crt
      rdkafka.request.required.acks: -1
      rdkafka.compression.codec: lz4
      rdkafka.queue.buffering.max.ms: 50
      storage.total_limit_size: 50G
      retry_limit: no_limits

    # [Kafka 미사용 시] Data Prepper HTTP source로 직접 전달
    - name: http
      match: '*'
      host: siem-os01.corp.local
      port: 2021
      uri: /log/ingest
      format: json
      json_date_key: '@ingest_ts'
      json_date_format: iso8601
      tls: on
      tls.verify: on
      tls.ca_file: /etc/pki/siem/ca.crt
      http_user: fluentbit
      http_passwd: ${DP_HTTP_PASSWORD}
      retry_limit: no_limits
      storage.total_limit_size: 50G
```

> 실제 운영에서는 Kafka 출력과 HTTP 출력 중 **하나만** 활성화한다. Kafka 사용 시 Topic은 `raw-fw`, `raw-ips`, `raw-network`, `raw-linux`, `raw-windows`, `raw-app`, `raw-cloud`로 분리한다.

### 7.5 Kafka 설계 [선택]

| 항목 | 1 node 표준안(Kafka 도입 시) | 클러스터 |
|---|---|---|
| 브로커 | 1 (combined mode: broker+controller) | 3 (KRaft, combined 또는 전용 controller 3) |
| Topic 파티션 | 원천별 6 [가정] | EPS/파티션당 처리량 기준 산정(18장) |
| replication.factor | 1 | 3 |
| min.insync.replicas | 1 | 2 |
| retention.ms | 72시간 (259200000) | 72~168시간 |
| 압축 | producer lz4 | lz4/zstd |
| 보안 | SASL_SSL + SCRAM-SHA-512, ACL | 동일 |
| Consumer group | `dp-siem` (Data Prepper) | 동일, DP 인스턴스 수 ≤ 파티션 수 |

Topic 생성 예:

```bash
/opt/kafka/bin/kafka-topics.sh --bootstrap-server siem-col01:9093 \
  --command-config /opt/kafka/config/admin.properties \
  --create --topic raw-fw --partitions 6 --replication-factor 1 \
  --config retention.ms=259200000 --config compression.type=producer
```

### 7.6 Data Prepper 파이프라인 설계

파이프라인을 **입구(entry) → 원천별 파싱 → 공통 후처리 → 출구(sink)** 로 체이닝한다.

```mermaid
flowchart LR
    SRC["entry-pipeline<br/>source: kafka 또는 http"] --> R{"route<br/>siem.source_group"}
    R -- linux --> PL["linux-pipeline<br/>grok sshd/auth/audit"]
    R -- windows --> PW["windows-pipeline<br/>parse_json + translate"]
    R -- fw --> PF["fw-pipeline<br/>csv/kv by vendor"]
    R -- network --> PN["network-pipeline<br/>cisco/hpe grok"]
    R -- app --> PA["app-pipeline<br/>web/db/k8s"]
    PL --> C["common-pipeline<br/>date→UTC, geoip, TI, asset, mask,<br/>severity map, dedup"]
    PW --> C
    PF --> C
    PN --> C
    PA --> C
    C --> S1[("OpenSearch<br/>&lt;category&gt;-&lt;product&gt;-YYYY.MM.DD")]
    C -- "parse 실패 tag" --> S2[("siem-parse-failed-YYYY.MM.DD")]
```

`/opt/data-prepper/pipelines/siem.yaml` (발췌):

```yaml
entry-pipeline:
  workers: 4
  delay: 50
  buffer:
    bounded_blocking:
      buffer_size: 200000
      batch_size: 5000
  source:
    http:
      port: 2021
      path: "/log/ingest"
      ssl: true
      ssl_certificate_file: "/etc/pki/siem/os01.crt"
      ssl_key_file: "/etc/pki/siem/os01.key"
      authentication:
        http_basic:
          username: "fluentbit"
          password: "${env:DP_HTTP_PASSWORD}"
  # Kafka 사용 시 위 http source 대신 아래 사용 [확인 필요: 인증 옵션명은 DP 버전별 문서 확인]
  #  kafka:
  #    bootstrap_servers: ["siem-col01.corp.local:9093"]
  #    encryption:
  #      type: ssl
  #    authentication:
  #      sasl:
  #        plaintext:
  #          username: "dataprepper"
  #          password: "${env:KAFKA_DP_PASSWORD}"
  #    topics:
  #      - name: "raw-fw"
  #        group_id: "dp-siem"
  #      - name: "raw-linux"
  #        group_id: "dp-siem"
  processor:
    # Fluent Bit 평면 키 → ECS 중첩 필드
    - rename_keys:
        entries:
          - from_key: "siem_tag"
            to_key: "siem/tag"
          - from_key: "siem_collector"
            to_key: "siem/collector"
          - from_key: "host_hostname"
            to_key: "host/hostname"
          - from_key: "log_file_path"
            to_key: "log/file/path"
          - from_key: "log_offset"
            to_key: "log/offset"
    - add_entries:
        entries:
          - key: "siem/ingest_time"
            format: "${/@ingest_ts}"
          - key: "event/original"
            value_expression: "/log"
            overwrite_if_key_exists: false
  route:
    - linux: 'startsWith(/siem/tag, "linux.")'
    - windows: 'startsWith(/siem/tag, "win.")'
    - fw: '/siem/tag == "syslog.fw"'
    - network: '/siem/tag == "syslog.network"'
    - app: 'startsWith(/siem/tag, "app.")'
  sink:
    - pipeline: { name: "linux-pipeline" }
      routes: [linux]
    - pipeline: { name: "windows-pipeline" }
      routes: [windows]
    - pipeline: { name: "fw-pipeline" }
      routes: [fw]
    - pipeline: { name: "network-pipeline" }
      routes: [network]
    - pipeline: { name: "app-pipeline" }
      routes: [app]

linux-pipeline:
  source:
    pipeline: { name: "entry-pipeline" }
  processor:
    - grok:
        match:
          event/original:
            - '%{SYSLOGTIMESTAMP:log_ts} %{SYSLOGHOST:host/hostname} sshd\[%{POSINT:process/pid}\]: %{WORD:sshd_result} %{WORD:auth_method} for (invalid user )?%{USERNAME:user/name} from %{IP:source/ip} port %{POSINT:source/port} ssh2'
            - '%{SYSLOGTIMESTAMP:log_ts} %{SYSLOGHOST:host/hostname} sudo(\[%{POSINT:process/pid}\])?: +%{USERNAME:user/name} : .*COMMAND=%{GREEDYDATA:process/command_line}'
            - '%{SYSLOGTIMESTAMP:log_ts} %{SYSLOGHOST:host/hostname} %{DATA:process/name}(\[%{POSINT:process/pid}\])?: %{GREEDYDATA:message}'
        break_on_match: true
        tags_on_match_failure: ["_parse_failed"]
    - date:
        match:
          - key: "log_ts"
            patterns: ["MMM d HH:mm:ss", "MMM  d HH:mm:ss", "MMM dd HH:mm:ss"]
        destination: "@timestamp"
        source_timezone: "Asia/Seoul"
        destination_timezone: "UTC"
        locale: "en_US"
    - add_entries:
        entries:
          - key: "event/category"
            value: "authentication"
            add_when: '/process/name == "sshd" or /sshd_result != null'
          - key: "event/outcome"
            value: "success"
            add_when: '/sshd_result == "Accepted"'
          - key: "event/outcome"
            value: "failure"
            add_when: '/sshd_result == "Failed"'
          - key: "observer/type"
            value: "host"
          - key: "siem/log_type"
            value: "system-linux"
  sink:
    - pipeline: { name: "common-pipeline" }

fw-pipeline:
  source:
    pipeline: { name: "entry-pipeline" }
  processor:
    # Palo Alto TRAFFIC 로그(CSV) 예시 — 실제 컬럼은 PAN-OS 버전별 문서 기준으로 정의 [확인 필요]
    - grok:
        match:
          event/original:
            - '^%{TIMESTAMP_ISO8601:recv_ts} %{IP:observer/ip} %{GREEDYDATA:pan_csv}'
    - csv:
        source: "pan_csv"
        column_names: ["future_use1", "receive_time", "serial", "pan_type", "pan_subtype",
                       "future_use2", "generated_time", "source/ip", "destination/ip",
                       "nat_src", "nat_dst", "rule/name", "src_user", "dst_user",
                       "network/application", "vsys", "from_zone", "to_zone",
                       "in_if", "out_if", "log_action", "future_use3", "session_id",
                       "repeat_count", "source/port", "destination/port"]
        delete_header: false
    - translate:
        mappings:
          - source: "/pan_type"
            targets:
              - target: "event/category"
                map:
                  "TRAFFIC": "network"
                  "THREAT": "intrusion_detection"
    - add_entries:
        entries:
          - key: "observer/vendor"
            value: "Palo Alto Networks"
          - key: "observer/type"
            value: "firewall"
          - key: "siem/log_type"
            value: "fw-paloalto"
  sink:
    - pipeline: { name: "common-pipeline" }

common-pipeline:
  source:
    pipeline: { name: "fw-pipeline" }    # 실제 구성은 각 원천 파이프라인 sink에서 common-pipeline 지정
  processor:
    # 1) 민감정보 마스킹 (주민등록번호, 카드번호)
    - substitute_string:
        entries:
          - source: "message"
            from: "\\b\\d{6}-?[1-4]\\d{6}\\b"
            to: "******-*******"
          - source: "event/original"
            from: "\\b(?:\\d{4}[- ]?){3}\\d{4}\\b"
            to: "****-****-****-****"
    # 2) GeoIP (외부 IP만 의미 있음) [확인 필요: geoip_service 확장 설정]
    - geoip:
        entries:
          - source: "source/ip"
            target: "source/geo"
          - source: "destination/ip"
            target: "destination/geo"
    # 3) 위협정보(TI) 매칭 - 로컬 파일 기반 IOC 맵 (Python TI 수집기가 주기 갱신)
    - translate:
        mappings:
          - source: "/destination/ip"
            targets:
              - target: "threat/indicator/matched"
                map: {}
                file:
                  name: "/opt/data-prepper/ti/ioc-ip-map.yaml"
    # 4) 재전송 중복 제거 (동일 파일·오프셋) — 5초 윈도
    - aggregate:
        identification_keys: ["host/hostname", "log/file/path", "log/offset"]
        action:
          remove_duplicates:
        group_duration: "5s"
    # 5) 불필요 임시 필드 정리
    - delete_entries:
        with_keys: ["log_ts", "pan_csv", "future_use1", "future_use2", "future_use3", "sshd_result"]
  route:
    - parse_failed: 'hasTags("_parse_failed")'
    - parsed: 'not hasTags("_parse_failed")'
  sink:
    - opensearch:
        hosts: ["https://siem-os01.corp.local:9200"]
        username: "dataprepper_writer"
        password: "${env:DP_OS_PASSWORD}"
        cert: "/etc/pki/siem/ca.crt"
        index: "${/siem/log_type}-%{yyyy.MM.dd}"
        bulk_size: 10
        max_retries: 16
        dlq_file: "/var/lib/data-prepper/dlq/siem-dlq.json"
        routes: [parsed]
    - opensearch:
        hosts: ["https://siem-os01.corp.local:9200"]
        username: "dataprepper_writer"
        password: "${env:DP_OS_PASSWORD}"
        cert: "/etc/pki/siem/ca.crt"
        index: "siem-parse-failed-%{yyyy.MM.dd}"
        routes: [parse_failed]
```

> **주의/검증 항목** [확인 필요]
> - 동적 인덱스명(`${/field}`)과 날짜 패턴(`%{yyyy.MM.dd}`)의 조합 문법, `dlq_file` 옵션의 지원 여부(최신 버전은 S3 DLQ 중심)는 사용하는 Data Prepper 버전 문서로 확인한다.
> - `translate`의 파일 맵 포맷, `geoip`의 확장(`extensions.geoip_service`) 설정은 버전별 차이가 있어 Phase 3 PoC에서 검증한다.
> - 파이프라인 간 연결은 각 원천 파이프라인의 `sink: pipeline: common-pipeline` + `common-pipeline`의 `source: pipeline`로 구성하며, Data Prepper는 하나의 파이프라인 source에 하나의 upstream만 지정하므로 원천별 파이프라인이 다수일 때는 공통 처리를 각 원천 파이프라인 말미에 포함하거나(템플릿화) 원천별 common 파이프라인을 둔다.

### 7.7 Logstash 사용 기준 [선택]

다음 경우에만 Logstash를 Kafka의 별도 consumer group으로 추가한다.

- Data Prepper에 없는 입력(예: `jdbc` 감사테이블 폴링) 또는 코덱(예: 특정 바이너리/NetFlow 코덱)이 필요할 때
- 이미 운영 중인 검증된 Logstash 파서 자산을 재사용할 때

```conf
# /etc/logstash/conf.d/legacy-db-audit.conf
input {
  jdbc {
    jdbc_driver_library => "/opt/jdbc/postgresql.jar"
    jdbc_driver_class => "org.postgresql.Driver"
    jdbc_connection_string => "jdbc:postgresql://bizdb01:5432/app"
    jdbc_user => "siem_reader"
    jdbc_password => "${BIZDB_PW}"
    schedule => "* * * * *"
    statement => "SELECT * FROM audit_log WHERE id > :sql_last_value ORDER BY id"
    use_column_value => true
    tracking_column => "id"
  }
}
filter {
  mutate { rename => { "login_id" => "[user][name]" "client_ip" => "[source][ip]" } }
  date { match => ["created_at", "ISO8601"] target => "@timestamp" }
  mutate { add_field => { "[siem][log_type]" => "app-biz" } }
}
output {
  opensearch {
    hosts => ["https://siem-os01.corp.local:9200"]
    user => "logstash_writer"
    password => "${OS_LS_PW}"
    cacert => "/etc/pki/siem/ca.crt"
    index => "app-biz-%{+YYYY.MM.dd}"
  }
}
```

## 8. 로그 정규화 및 파싱 설계

### 8.1 공통 스키마 설계 원칙

- **저장 스키마는 ECS(Elastic Common Schema) 필드명**을 기준으로 한다. ECS는 필드 사전이 상세하고, OpenSearch Security Analytics의 로그 타입 필드 매핑과 Sigma 룰 변환 관례가 ECS 계열 필드명을 많이 사용하므로 탐지 룰 재사용성이 높다.
- **이벤트 분류와 위험도는 OCSF(Open Cybersecurity Schema Framework)의 `category_uid / class_uid / severity_id`** 개념을 차용해 `siem.*` 필드에 둔다. 향후 OCSF 기반 데이터 레이크·외부 SIEM 연동 시 변환을 단순화한다.
- 요구된 평면 필드명(`source_ip` 등)은 인덱스 템플릿의 **field alias**로 제공하여, 사용자는 평면명으로도 검색할 수 있다.

### 8.2 공통 필드 정의 (Common Fields)

| 요구 필드 | 저장 필드(ECS) | OCSF 대응 | 타입 | 필수 | 설명 / 정규화 규칙 |
|---|---|---|---|---|---|
| timestamp | `@timestamp` | `time` | date | ● | 이벤트 발생 시각, **UTC 저장**. 원본 시각 미존재 시 수신 시각 사용 + `siem.time_source=ingest` |
| — | `event.created`, `siem.ingest_time` | `metadata.logged_time` | date | ● | 수집 시각 (지연 분석용) |
| event_id | `event.id` | `metadata.uid` | keyword | ● | 이벤트 고유 ID(SHA-256 지문, 8.7절) |
| — | `event.code` | `activity_id`(원천 코드 보존은 `unmapped`) | keyword | ○ | 원천 이벤트 코드 (예: Windows 4625, Cisco `%SEC-6-IPACCESSLOGP`) |
| source_ip | `source.ip` | `src_endpoint.ip` | ip | ○ | IPv4/IPv6 검증, 실패 시 `siem.anomaly` 태그 |
| destination_ip | `destination.ip` | `dst_endpoint.ip` | ip | ○ | |
| source_port | `source.port` | `src_endpoint.port` | integer | ○ | 0~65535 범위 검증 |
| destination_port | `destination.port` | `dst_endpoint.port` | integer | ○ | |
| protocol | `network.transport` / `network.protocol` | `connection_info.protocol_name` | keyword | ○ | 소문자 표준화: `tcp`,`udp`,`icmp` / `http`,`dns`,`ssh` |
| username | `user.name` | `user.name` / `actor.user.name` | keyword | ○ | 소문자화(`user.name`), 도메인은 `user.domain`으로 분리 (`CORP\kim` → `kim` + `CORP`) |
| hostname | `host.hostname` | `device.hostname` | keyword | ○ | 이벤트 대상/발생 호스트, FQDN 소문자 |
| device_name | `observer.name` | `metadata.product.name` + `device.name` | keyword | ● | 로그를 생성·보고한 장비명 (방화벽명 등) |
| device_type | `observer.type` | `device.type` | keyword | ● | `firewall`,`ids`,`waf`,`vpn`,`switch`,`router`,`lb`,`dns`,`dhcp`,`host`,`av`,`nac`,`dlp`,`mail`,`proxy`,`app`,`db`,`k8s`,`cloud` |
| event_type | `event.category`, `event.type` | `category_uid`, `class_uid` | keyword | ● | ECS 허용값 사용(`authentication`,`network`,`intrusion_detection`,`malware`,`process`,`iam`,`web`,`file`,`configuration`) |
| severity | `siem.severity_id`, `siem.severity` | `severity_id`, `severity` | byte / keyword | ● | 1 Info, 2 Low, 3 Medium, 4 High, 5 Critical (8.3절 매핑) |
| — | `event.severity` | — | long | ○ | 원천 위험도 숫자 원본 보존 |
| action | `event.action`, `event.outcome`, `siem.action` | `activity_name`, `status`, `disposition` | keyword | ● | `siem.action`: `allow`,`deny`,`drop`,`reset`,`alert`,`block`,`quarantine`,`login`,`logout`,`create`,`delete`,`modify`. `event.outcome`: `success`/`failure`/`unknown` |
| message | `message` | `message` | text | ● | 사람이 읽을 요약 메시지 |
| raw_log | `event.original` | `raw_data` | keyword(`index:false`, `doc_values:false`) | ● | 원본 로그 전문(검색 불필요, 증빙용) |

추가 필드(권장): `observer.vendor`, `observer.product`, `observer.ip`, `rule.name`, `rule.id`, `url.original`, `url.path`, `http.request.method`, `http.response.status_code`, `user_agent.original`, `dns.question.name`, `dns.response_code`, `process.name`, `process.command_line`, `file.path`, `file.hash.sha256`, `network.bytes`, `source.bytes`, `destination.bytes`, `source.geo.country_iso_code`, `threat.indicator.*`, `threat.tactic.id`, `threat.technique.id`, `siem.log_type`, `siem.parser`, `siem.parse_status`, `siem.asset.criticality`, `tags`.

### 8.3 위험도(Severity) 정규화 매핑

| 원천 | 원천 값 | `siem.severity_id` | `siem.severity` |
|---|---|---|---|
| Syslog severity | 0 Emergency, 1 Alert, 2 Critical | 5 | critical |
| | 3 Error | 4 | high |
| | 4 Warning | 3 | medium |
| | 5 Notice | 2 | low |
| | 6 Info, 7 Debug | 1 | informational |
| CEF Severity | 9~10 / 7~8 / 4~6 / 0~3 | 5 / 4 / 3 / 2 | critical/high/medium/low |
| Palo Alto THREAT | critical / high / medium / low / informational | 5 / 4 / 3 / 2 / 1 | 동일 |
| Windows Level | 1 Critical, 2 Error, 3 Warning, 4/0 Information | 5, 4, 3, 1 | |
| 탐지 경보(룰) | 룰 정의 위험도 | 룰 값 그대로 | Critical/High/Medium/Low |

### 8.4 파싱 방식별 설계

#### 8.4.1 Syslog 파싱 (RFC3164 / RFC5424)

| 형식 | 예 | Grok 패턴 |
|---|---|---|
| RFC3164 | `<34>Dec  4 10:22:01 fw01 kernel: msg` | `<%{POSINT:syslog_pri}>%{SYSLOGTIMESTAMP:log_ts} %{SYSLOGHOST:observer/name} %{DATA:process/name}(?:\[%{POSINT:process/pid}\])?: %{GREEDYDATA:message}` |
| RFC5424 | `<165>1 2026-12-04T10:22:01.003+09:00 sw01 app 1234 ID47 [sd] msg` | `<%{POSINT:syslog_pri}>%{NONNEGINT:syslog_ver} %{TIMESTAMP_ISO8601:log_ts} %{HOSTNAME:observer/name} %{NOTSPACE:process/name} %{NOTSPACE:process/pid} %{NOTSPACE:syslog_msgid} (?:-|%{SYSLOG5424SD:syslog_sd}) ?%{GREEDYDATA:message}` |

- PRI 디코딩: `facility = PRI / 8`, `severity = PRI % 8` (Data Prepper에서는 `add_entries`의 `value_expression` 산술식 지원 범위를 확인하고, 미지원 시 `translate` 맵으로 0~191 테이블 매핑) [확인 필요]
- RFC3164는 **연도와 타임존이 없음** → 수집 서버 타임존(Asia/Seoul)으로 해석하고 연말·연초 경계(12/31 → 1/1)는 수신 시각과 비교해 연도를 보정한다(8.8절).

#### 8.4.2 JSON 로그 파싱

```yaml
- parse_json:
    source: "message"
    destination: "app"        # 원천 JSON은 하위 객체로 보존 후 필요한 필드만 ECS로 복사
    pointer: ""               # 필요 시 하위 경로 지정
- copy_values:
    entries:
      - from_key: "app/client_ip"
        to_key: "source/ip"
      - from_key: "app/user_id"
        to_key: "user/name"
```

- 업무 애플리케이션에는 **SIEM 연동 로그 표준 가이드**(필수 키: `ts`(ISO8601+TZ), `level`, `event`, `user_id`, `client_ip`, `result`, `trace_id`)를 배포하여 파서 개발을 최소화한다.
- JSON 깊이 제한(예: 5단계)과 필드 수 제한(`index.mapping.total_fields.limit`)을 두어 매핑 폭증(Mapping explosion)을 방지한다.

#### 8.4.3 CSV 로그 파싱

```yaml
- csv:
    source: "message"
    delimiter: ","
    quote_character: "\""
    column_names: ["date", "time", "event_id", "description", "ip", "hostname", "mac", "user"]
```

- 장비 펌웨어 업그레이드로 컬럼이 추가되면 파싱이 어긋나므로, **로그 타입+버전별 컬럼 정의**를 파서 저장소에서 관리하고 컬럼 수 검증(예상 개수 불일치 시 `_parse_failed`)을 수행한다.

#### 8.4.4 Key=Value 및 CEF 파싱

```yaml
# FortiGate: date=2026-12-04 time=10:00:01 devname="FGT01" srcip=10.1.1.5 dstip=8.8.8.8 action="deny"
- key_value:
    source: "message"
    field_split_characters: " "
    value_split_characters: "="
    remove_brackets: false
    destination: "fgt"
# CEF: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
- grok:
    match:
      message:
        - 'CEF:%{INT:cef_ver}\|%{DATA:observer/vendor}\|%{DATA:observer/product}\|%{DATA:observer/version}\|%{DATA:event/code}\|%{DATA:rule/name}\|%{INT:event/severity}\|%{GREEDYDATA:cef_ext}'
- key_value:
    source: "cef_ext"
    field_split_characters: " "
    value_split_characters: "="
    destination: "cef"
```

> CEF 확장 필드 값에 공백이 포함될 수 있어 단순 공백 분리로는 부정확하다. 운영 품질이 부족하면 해당 소스만 Logstash `cef` 코덱 또는 Python 전처리로 처리한다.

#### 8.4.5 정규식(Regex) 기반 파싱 가이드

- 패턴은 **앵커(`^`)를 사용하고 `GREEDYDATA`는 마지막에만** 사용해 백트래킹 비용을 줄인다.
- 장비별 패턴을 `pattern_definitions`/패턴 파일로 분리하고, 각 패턴에 **샘플 로그 기반 단위 테스트**(21장)를 둔다.
- Grok 타임아웃(`timeout_millis`)을 설정하여 비정상 장문 로그로 인한 파이프라인 정체를 방지한다.

### 8.5 장비별 파서 설계 (Parser Registry)

파서는 Git 저장소 `siem-content/parsers/` 아래에서 관리하고, PostgreSQL `parsers` 테이블에 메타데이터를 등록한다.

| parser_id | 원천 | 방식 | 매칭 조건 | 출력 log_type | 버전 |
|---|---|---|---|---|---|
| `linux-sshd` | OpenSSH | grok | `process.name == sshd` | system-linux | 1.0 |
| `linux-auth` | sudo/su/useradd | grok | process.name ∈ {sudo, su, useradd, usermod, passwd} | system-linux | 1.0 |
| `linux-auditd` | auditd | key_value | file path `audit.log` | system-linux-audit | 1.0 |
| `windows-event` | Windows | parse_json + translate | tag `win.event` | system-windows | 1.0 |
| `cisco-ios` | Cisco IOS/NX-OS | grok | `%[A-Z0-9_]+-\d-[A-Z0-9_]+:` | network-cisco | 1.0 |
| `hpe-switch` | HPE Comware/AOS | grok | devgroup=network + vendor 맵 | network-hpe | 1.0 |
| `paloalto` | PAN-OS | grok + csv | devgroup=fw + vendor=paloalto | fw-paloalto | 1.0 |
| `fortigate` | FortiOS | key_value | `devname=` 포함 | fw-fortigate | 1.0 |
| `checkpoint` | Check Point | key_value/CEF | vendor=checkpoint | fw-checkpoint | 1.0 |
| `suricata-eve` | Suricata | parse_json | `event_type` 키 존재 | security-ids | 1.0 |
| `cef` | CEF 공통 | grok + key_value | `CEF:` 접두 | 장비별 | 1.0 |
| `web-access` | Apache/Nginx | grok(COMBINEDAPACHELOG) / JSON | tag `app.web` | app-web | 1.0 |
| `k8s-audit` | kube-apiserver | parse_json | `kind == "Event"` | app-k8s | 1.0 |

장비 식별 우선순위: ① rsyslog `devgroup` + 송신 IP의 **자산 레지스트리(PostgreSQL `assets`)** 조회 결과(vendor/product) → ② 메시지 시그니처 패턴 → ③ 미식별 시 `siem.log_type = unknown-syslog`로 저장하고 미식별 장비 현황 대시보드에 노출.

### 8.6 Windows 이벤트 정규화 예

| Windows 필드 | ECS 필드 |
|---|---|
| `EventID` | `event.code` |
| `TimeCreated` | `@timestamp` |
| `Computer` | `host.hostname` |
| `TargetUserName` | `user.name` |
| `TargetDomainName` | `user.domain` |
| `SubjectUserName` | `user.effective.name` (행위 주체) |
| `IpAddress` | `source.ip` |
| `IpPort` | `source.port` |
| `LogonType` | `winlog.logon.type` (`translate`: 2 Interactive, 3 Network, 10 RemoteInteractive) |
| `Status`/`SubStatus` | `winlog.event_data.Status` (0xC000006A 잘못된 비밀번호 등) |

| EventID | event.category | event.type | event.outcome |
|---|---|---|---|
| 4624 | authentication | start | success |
| 4625 | authentication | start | failure |
| 4720 | iam | user, creation | success |
| 4728/4732/4756 | iam | group, change | success |
| 1102 | configuration | deletion | success |

### 8.7 중복 로그 제거 (Deduplication)

| 중복 유형 | 원인 | 제거 방법 |
|---|---|---|
| 전송 재시도 중복 | Fluent Bit/Kafka at-least-once 재전송 | `event.id = SHA-256(host + log.file.path + log.offset + event.original)` 를 OpenSearch 문서 `_id`로 사용 → 동일 문서는 덮어씀(멱등) |
| 단기 중복 | 동일 배치 내 재처리 | Data Prepper `aggregate` + `remove_duplicates` (5초 윈도) |
| 장비 이중 송신 | 장비가 2개 수집 서버로 동시 송신(이중화) | `event.id`를 `log.offset` 대신 `observer.ip + 원본 메시지 + 원본 timestamp`로 계산하는 장비 그룹 지정 |
| 의미적 반복(정상) | 동일 이벤트 반복(예: 동일 차단 반복) | **제거하지 않음**(탐지 카운트에 필요). 대시보드에서 집계로 축약 |

`event.id` 계산은 OpenSearch **Ingest Pipeline의 `fingerprint` 프로세서**(OpenSearch 2.16+)로 수행하고, 인덱스 설정 `index.default_pipeline`으로 지정한다.

```json
PUT _ingest/pipeline/siem-common
{
  "description": "event.id fingerprint + _id 지정 + 수집시각",
  "processors": [
    { "fingerprint": {
        "fields": ["host.hostname", "log.file.path", "log.offset", "event.original"],
        "target_field": "event.id",
        "hash_method": "SHA-256@2.16.0",
        "ignore_missing": true } },
    { "set": { "field": "_id", "value": "{{{event.id}}}" } },
    { "set": { "field": "event.ingested", "value": "{{{_ingest.timestamp}}}" } }
  ]
}
```

> `fingerprint` 프로세서의 `hash_method`는 `MD5@2.16.0`, `SHA-1@2.16.0`(기본), `SHA-256@2.16.0`, `SHA3-256@2.16.0`만 허용한다(`SHA-256`은 거부됨, 3.9.0 실측). 출력은 `SHA-256@2.16.0:<Base64>` 형식으로 접두 문자열이 붙는다. `set`으로 `_id`를 지정하면 문서 ID로 사용되어 중복이 하나로 합쳐짐을 확인함.

### 8.8 시간 동기화 (Time Synchronization)

1. **전 서버 chrony 필수**: 사내 NTP 서버(Stratum 2) 2대 이상을 지정, 장비도 동일 NTP 사용.
2. **저장은 UTC, 표시는 Asia/Seoul**: Dashboards `dateFormat:tz = Asia/Seoul`.
3. **타임존 미표기 로그**: 장비 그룹별 `source_timezone` 지정(기본 Asia/Seoul). 해외 거점 장비는 자산 레지스트리의 `timezone` 값 사용.
4. **시각 이상 판정**: `|@timestamp − siem.ingest_time| > 10분` 이면 `tags: ["_time_skew"]` 부여, 미래 시각(> ingest + 5분)은 `@timestamp = ingest_time`으로 대체하고 원본 시각을 `siem.original_time`에 보존.
5. **수집 지연 지표**: `siem.ingest_time − @timestamp`의 p95를 장비별로 대시보드(12번 화면)에 표시.

```bash
# chrony 설정 확인
chronyc sources -v
chronyc tracking | egrep 'Reference|System time|Leap'
```

### 8.9 비정상 로그 처리 (Anomalous Logs)

| 유형 | 판정 기준 | 처리 |
|---|---|---|
| 초대형 메시지 | > 64 KB | rsyslog `maxMessageSize`로 절단, `tags: _truncated` |
| 인코딩 오류 | UTF-8 디코딩 실패 (EUC-KR 장비 등) | 장비 그룹별 Fluent Bit tail `parser`/인코딩 변환 설정, 실패 시 원문 보존 + `_encoding_error` |
| 필드 타입 불일치 | IP 필드에 비IP 값 | 매핑에서 `ignore_malformed: true`(해당 필드만) + `_malformed_field` 태그 |
| 시각 이상 | 8.8절 | `_time_skew` |
| 로그 폭주 | 단일 장비 EPS가 평시 대비 10배 | Fluent Bit `throttle` 필터 [선택], 수집 이상 경보 |
| 미식별 장비 | 자산 미등록 송신 IP | `unknown-syslog` 저장 + 장비 등록 요청 알림 |

### 8.10 파싱 실패 로그 관리

```mermaid
flowchart LR
    A["파서 실패<br/>_parse_failed"] --> B[("siem-parse-failed-*<br/>원문 + 실패 파서ID + 오류")]
    B --> C["파싱 품질 대시보드<br/>실패율·장비·패턴 TOP"]
    C --> D["파서 개선<br/>Git PR + 단위 테스트"]
    D --> E["배포 후 재처리<br/>reindex 또는 Kafka offset 재설정 / 아카이브 재주입"]
    E --> F[("정상 인덱스")]
```

- 파싱 실패 인덱스 보존: 30일(정상과 동일), 실패율이 1%를 넘는 장비는 일일 점검 대상.
- 재처리 방법: ① 실패 인덱스에서 `event.original`을 추출해 Data Prepper HTTP source로 재주입하는 Python 스크립트 `reprocess.py`, ② Kafka 보존기간 내라면 consumer group 오프셋을 시점 기준으로 재설정, ③ rsyslog 원본 아카이브 파일 재주입.
