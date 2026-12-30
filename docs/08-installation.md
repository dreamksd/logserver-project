# 제16장. Linux 설치 및 구축 절차

> 이 장의 명령어는 Rocky Linux 10(x86_64) 최소 설치 기준이며 `root` 또는 `sudo` 권한으로 실행한다. 버전 문자열(`3.6.0`, `2.16.0`, `4.3.1` 등)은 구축 시점의 최신 패치 버전으로 바꾼다. 폐쇄망은 16.13절 오프라인 설치 절차를 따른다.

## 16.1 권장 Linux 배포판 및 버전

| 항목 | 권장 | 비고 |
|---|---|---|
| 배포판 | **Rocky Linux 10.x** (최신 마이너) | RHEL 10 바이너리 호환. 지원 주기 내 마이너 업데이트 유지 |
| CPU 아키텍처 | x86_64 **v3 이상**(AVX2 지원 CPU, Intel Haswell/AMD Excavator 이후) | RHEL 10 계열은 x86-64-v2 CPU를 지원하지 않음 → 가상화 환경은 CPU 모델 패스스루(host-passthrough) 확인 |
| 파일시스템 | XFS | 데이터 디스크 별도 LV |
| SELinux | Enforcing 유지 | 비표준 포트/경로는 정책 추가 (16.10절) |
| 암호화 정책 | `update-crypto-policies` DEFAULT | TLS 1.2+ |
| 대안 | RHEL 10, AlmaLinux 10, Oracle Linux 10 | OpenSearch 공식 호환 OS 목록에 Rocky/RHEL 10은 없음(공식 미검증, 부록 V-01) → PoC 설치 검증 후 확정 |

## 16.2 서버별 권장 사양

| 서버 | 규모 | CPU | Memory | Disk | NIC |
|---|---|---|---|---|---|
| OpenSearch (1 node 표준안) | 소규모 ≤ 2,000 EPS | 16 vCPU | 64 GB (Heap 31 GB) | OS 100 GB + 데이터 NVMe SSD 4 TB(RAID1 또는 RAID10) | 10 GbE |
| 수집 서버 (rsyslog + Fluent Bit [+ Kafka]) | 소규모 | 8 vCPU | 16 GB (Kafka 포함 시 32 GB) | OS 100 GB + 데이터 SSD 1 TB | 10 GbE |
| 관리 서버 (Dashboards, API, PostgreSQL) | 공통 | 8 vCPU | 32 GB | OS 100 GB + 500 GB SSD | 1~10 GbE |
| Data Prepper 분리 시 | 3,000 EPS 이상 | 8 vCPU | 16 GB (Heap 8 GB) | 100 GB | 10 GbE |
| 백업 서버 | 공통 | 4 vCPU | 8 GB | 18장 산정(스냅샷 35일 + 아카이브) | 10 GbE |

중·대규모 클러스터 사양은 [18장](10-capacity-ha.md#18-용량-및-성능-산정) 참조.

## 16.3 공통 OS 설정 (전 서버)

```bash
# 1) 호스트명 / hosts (DNS 미사용 시)
hostnamectl set-hostname siem-os01.corp.local
cat >> /etc/hosts <<'EOF'
10.10.110.11 siem-col01.corp.local siem-col01
10.10.120.11 siem-os01.corp.local  siem-os01
10.10.130.11 siem-mgt01.corp.local siem-mgt01
10.10.140.11 siem-bak01.corp.local siem-bak01
EOF

# 2) 패키지 업데이트 및 필수 패키지
dnf -y update
dnf -y install epel-release
dnf -y install chrony vim-enhanced curl wget tar unzip jq openssl lsof \
  sysstat iotop htop net-tools bind-utils tcpdump policycoreutils-python-utils \
  rsync nfs-utils python3 python3-pip

# 3) 시간 동기화 (사내 NTP)
sed -i 's/^pool .*/server ntp1.corp.local iburst\nserver ntp2.corp.local iburst/' /etc/chrony.conf
systemctl enable --now chronyd
timedatectl set-timezone Asia/Seoul
chronyc sources

# 4) 스왑 비활성화 (OpenSearch/Kafka 서버)
swapoff -a
sed -ri '/\sswap\s/s/^/#/' /etc/fstab

# 5) 커널 파라미터
cat > /etc/sysctl.d/90-siem.conf <<'EOF'
vm.max_map_count = 262144
vm.swappiness = 1
fs.file-max = 2097152
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 8192
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
EOF
sysctl --system

# 6) 리소스 제한
cat > /etc/security/limits.d/90-siem.conf <<'EOF'
opensearch  -  nofile   65535
opensearch  -  nproc    4096
opensearch  -  memlock  unlimited
kafka       -  nofile   100000
EOF

# 7) 데이터 디스크 (예: /dev/nvme1n1 → /data)
pvcreate /dev/nvme1n1
vgcreate vg_data /dev/nvme1n1
lvcreate -n lv_data -l 100%FREE vg_data
mkfs.xfs /dev/vg_data/lv_data
mkdir -p /data
echo '/dev/vg_data/lv_data /data xfs defaults,noatime 0 0' >> /etc/fstab
mount -a && df -h /data
```

> Transparent Huge Pages(THP)는 Kafka/OpenSearch 성능에 영향을 줄 수 있어 `never` 또는 `madvise` 설정을 권장한다(`tuned` 프로파일로 관리).

## 16.4 필수 패키지 요약

| 서버 | 패키지/구성요소 |
|---|---|
| 공통 | chrony, openssl, curl, jq, sysstat, policycoreutils-python-utils, firewalld |
| siem-os01 | opensearch (번들 JDK), (Data Prepper 동거 시) Data Prepper tar.gz(JDK 포함 배포본) |
| siem-col01 | rsyslog, rsyslog-gnutls, fluent-bit, (Kafka 시) java-21-openjdk-headless + Kafka tar.gz |
| siem-mgt01 | opensearch-dashboards, nginx, postgresql-server, python3.12 + venv(FastAPI, uvicorn, opensearch-py, psycopg, SQLAlchemy), (선택) valkey/redis |
| siem-bak01 | nfs-utils 또는 MinIO |

## 16.5 OpenSearch 설치 (siem-os01)

```bash
# 1) 저장소 등록 (3.x)
curl -SL https://artifacts.opensearch.org/releases/bundle/opensearch/3.x/opensearch-3.x.repo \
  -o /etc/yum.repos.d/opensearch-3.x.repo
dnf clean all && dnf list opensearch --showduplicates | tail -5

# 2) 설치 — 데모 보안 설정 비활성화(자체 인증서 사용)
#    OpenSearch 2.12+ 는 설치 시 초기 admin 비밀번호 환경변수가 필요할 수 있다. [확인 필요: 3.x RPM 동작]
export OPENSEARCH_INITIAL_ADMIN_PASSWORD='Ch@nge-Me-Str0ng-Passw0rd!'
export DISABLE_INSTALL_DEMO_CONFIG=true
dnf -y install opensearch-3.6.0

# 3) 디렉터리 및 인증서 배치
mkdir -p /data/opensearch /backup/opensearch /etc/opensearch/certs
chown -R opensearch:opensearch /data/opensearch /backup/opensearch
cp /root/pki/{ca.crt,os01.crt,os01.pk8.key,admin.crt,admin.key} /etc/opensearch/certs/   # 16.13절에서 생성
chown -R opensearch:opensearch /etc/opensearch/certs && chmod 600 /etc/opensearch/certs/*.key

# 4) 설정 파일 배치: 9.1절 opensearch.yml, heap.options
#    (opensearch.yml의 certs/ 경로는 /etc/opensearch 기준 상대경로)

# 5) memlock 허용 (systemd override)
mkdir -p /etc/systemd/system/opensearch.service.d
cat > /etc/systemd/system/opensearch.service.d/override.conf <<'EOF'
[Service]
LimitMEMLOCK=infinity
LimitNOFILE=65535
# 부팅 직후 디스크 부하로 기동이 5분을 넘을 수 있음 → 900초 + 실패 시 자동 재시도
TimeoutStartSec=900
Restart=on-failure
RestartSec=30
EOF
systemctl daemon-reload

# 6) 기동 및 자동 실행
systemctl enable --now opensearch
journalctl -u opensearch -f    # "started" 확인 후 Ctrl+C

# 7) Security 설정 초기화 (internal_users, roles, config — 15장 파일 반영)
#    internal_users.yml 비밀번호 해시 생성:
/usr/share/opensearch/plugins/opensearch-security/tools/hash.sh -p 'NewStrongPassword!'
/usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh \
  -cd /etc/opensearch/opensearch-security/ -icl -nhnv \
  -cacert /etc/opensearch/certs/ca.crt \
  -cert /etc/opensearch/certs/admin.crt -key /etc/opensearch/certs/admin.key \
  -h siem-os01.corp.local

# 8) 동작 확인
curl -s --cacert /etc/opensearch/certs/ca.crt -u admin:"$OPENSEARCH_INITIAL_ADMIN_PASSWORD" \
  https://siem-os01.corp.local:9200/_cluster/health?pretty
```

설치 후 초기 객체 배포(순서 중요):

```bash
OS=https://siem-os01.corp.local:9200
AUTH="-u admin:$OPENSEARCH_INITIAL_ADMIN_PASSWORD --cacert /etc/opensearch/certs/ca.crt"
cd /opt/siem-content/opensearch            # Git 저장소의 JSON 산출물
curl -s $AUTH -XPUT $OS/_ingest/pipeline/siem-common       -H 'Content-Type: application/json' -d @ingest/siem-common.json
curl -s $AUTH -XPUT $OS/_component_template/siem-settings  -H 'Content-Type: application/json' -d @templates/siem-settings.json
curl -s $AUTH -XPUT $OS/_component_template/siem-ecs-mappings -H 'Content-Type: application/json' -d @templates/siem-ecs-mappings.json
curl -s $AUTH -XPUT $OS/_index_template/siem-logs          -H 'Content-Type: application/json' -d @templates/siem-logs.json
curl -s $AUTH -XPUT $OS/_plugins/_ism/policies/siem-logs-30d -H 'Content-Type: application/json' -d @ism/siem-logs-30d.json
curl -s $AUTH -XPUT $OS/_snapshot/siem-nfs                 -H 'Content-Type: application/json' -d @snapshot/siem-nfs.json
curl -s $AUTH -XPOST $OS/_plugins/_sm/policies/siem-daily  -H 'Content-Type: application/json' -d @snapshot/sm-siem-daily.json
```

## 16.6 OpenSearch Dashboards 설치 (siem-mgt01)

```bash
curl -SL https://artifacts.opensearch.org/releases/bundle/opensearch-dashboards/3.x/opensearch-dashboards-3.x.repo \
  -o /etc/yum.repos.d/opensearch-dashboards-3.x.repo
dnf -y install opensearch-dashboards-3.6.0

mkdir -p /etc/opensearch-dashboards/certs
cp /root/pki/ca.crt /etc/opensearch-dashboards/certs/
chown -R opensearch-dashboards:opensearch-dashboards /etc/opensearch-dashboards/certs
# 9.2절 opensearch_dashboards.yml 배치 후 keystore에 비밀번호 저장
systemctl enable --now opensearch-dashboards
systemctl status opensearch-dashboards --no-pager
curl -sI http://127.0.0.1:5601/api/status | head -1

# Nginx (15.4절 설정)
dnf -y install nginx
cp siem.conf /etc/nginx/conf.d/siem.conf
nginx -t && systemctl enable --now nginx
setsebool -P httpd_can_network_connect 1     # Nginx → 5601/8000 프록시 허용
```

> Dashboards와 OpenSearch는 **동일한 메이저·마이너 버전**을 사용해야 한다.

## 16.7 Data Prepper 설치 (siem-os01 또는 별도 서버)

```bash
DP_VER=2.16.0
useradd -r -m -d /opt/data-prepper -s /sbin/nologin dataprepper || true
cd /tmp
curl -LO https://artifacts.opensearch.org/data-prepper/${DP_VER}/opensearch-data-prepper-jdk-${DP_VER}-linux-x64.tar.gz
# [확인 필요] 배포 파일명/경로는 opensearch.org 다운로드 페이지에서 확인 후 SHA 검증
tar -xzf opensearch-data-prepper-jdk-${DP_VER}-linux-x64.tar.gz -C /opt/data-prepper --strip-components=1
mkdir -p /opt/data-prepper/{pipelines,ti} /var/lib/data-prepper/dlq /var/log/data-prepper
chown -R dataprepper:dataprepper /opt/data-prepper /var/lib/data-prepper /var/log/data-prepper
```

`/opt/data-prepper/config/data-prepper-config.yaml`:

```yaml
ssl: true
keyStoreFilePath: "/opt/data-prepper/config/dp-keystore.p12"
keyStorePassword: "${env:DP_KEYSTORE_PASSWORD}"
privateKeyPassword: "${env:DP_KEYSTORE_PASSWORD}"
serverPort: 4900
authentication:
  http_basic:
    username: "dpadmin"
    password: "${env:DP_ADMIN_PASSWORD}"
# GeoIP 확장 [확인 필요: 버전별 키 이름]
# extensions:
#   geoip_service:
#     maxmind:
#       databases:
#         city: "/opt/geoip/GeoLite2-City.mmdb"
#         asn:  "/opt/geoip/GeoLite2-ASN.mmdb"
```

JVM 힙 및 systemd 서비스:

```bash
cat > /etc/sysconfig/data-prepper <<'EOF'
JAVA_OPTS="-Xms8g -Xmx8g -Dlog4j.configurationFile=/opt/data-prepper/config/log4j2-rolling.properties"
DP_HTTP_PASSWORD=change-me
DP_OS_PASSWORD=change-me
DP_ADMIN_PASSWORD=change-me
DP_KEYSTORE_PASSWORD=change-me
EOF
chmod 600 /etc/sysconfig/data-prepper

cat > /etc/systemd/system/data-prepper.service <<'EOF'
[Unit]
Description=OpenSearch Data Prepper
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=dataprepper
Group=dataprepper
EnvironmentFile=/etc/sysconfig/data-prepper
WorkingDirectory=/opt/data-prepper
ExecStart=/opt/data-prepper/bin/data-prepper
Restart=on-failure
RestartSec=10
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now data-prepper
curl -sk -u dpadmin:change-me https://127.0.0.1:4900/list     # 파이프라인 목록
```

> PKCS#12 키스토어 생성: `openssl pkcs12 -export -in os01.crt -inkey os01.key -certfile ca.crt -out dp-keystore.p12 -name dataprepper`. 파이프라인 파일은 `/opt/data-prepper/pipelines/*.yaml`에 둔다(7.6절).

## 16.8 Fluent Bit 설치

### 16.8.1 Linux (수집 서버 및 에이전트)

```bash
# 방법 A: 공식 저장소 — 설치 문서에 Rocky 10 명시는 없으나 rockylinux/10 저장소 메타데이터 존재(2026-12-07 확인).
#         설치 결과로 검증 [확인 필요]
cat > /etc/yum.repos.d/fluent-bit.repo <<'EOF'
[fluent-bit]
name = Fluent Bit
baseurl = https://packages.fluentbit.io/rockylinux/$releasever/
gpgcheck = 1
gpgkey = https://packages.fluentbit.io/fluentbit.key
repo_gpgcheck = 1
enabled = 1
EOF
dnf -y install fluent-bit || {
  # 방법 B: EPEL 10 패키지 (버전이 공식 최신보다 낮을 수 있음)
  dnf -y install epel-release && dnf -y install fluent-bit
}
fluent-bit --version

# YAML 설정 사용 (7.4절 파일 배치)
mkdir -p /var/lib/fluent-bit/storage
mkdir -p /etc/systemd/system/fluent-bit.service.d
BIN=$(command -v fluent-bit)
cat > /etc/systemd/system/fluent-bit.service.d/override.conf <<EOF
[Service]
EnvironmentFile=-/etc/fluent-bit/env
ExecStart=
ExecStart=${BIN} -c /etc/fluent-bit/fluent-bit.yaml
EOF
systemctl daemon-reload
fluent-bit -c /etc/fluent-bit/fluent-bit.yaml --dry-run    # 설정 문법 검증
systemctl enable --now fluent-bit
curl -s http://127.0.0.1:2020/api/v1/health
```

> `/var/log/secure`, `audit.log`는 root 소유이므로 Fluent Bit 서비스는 패키지 기본(root)으로 실행하거나, 전용 계정 사용 시 ACL(`setfacl -m u:fluent-bit:r /var/log/secure`)과 logrotate `postrotate`에서 ACL 재적용을 구성한다.

대량 배포는 Ansible 플레이북(`roles/fluent-bit-agent`)으로 수행하고, 에이전트 설정 버전을 `siem_agent_config_version` 필드로 기록한다.

### 16.8.2 Windows 에이전트

```powershell
# 공식 Windows 설치 패키지(MSI/EXE)를 내부 배포 서버에서 설치
msiexec /i fluent-bit-4.2.x-win64.msi /qn
# 설정 파일 배치 후 서비스 등록
sc.exe create fluent-bit binpath= "\"C:\Program Files\fluent-bit\bin\fluent-bit.exe\" -c \"C:\Program Files\fluent-bit\conf\fluent-bit.yaml\"" start= auto
sc.exe start fluent-bit
```

## 16.9 Kafka 설치 (선택, siem-col01)

```bash
dnf -y install java-21-openjdk-headless
useradd -r -m -d /opt/kafka -s /sbin/nologin kafka || true
KVER=4.3.1; SVER=2.13
cd /tmp && curl -LO https://downloads.apache.org/kafka/${KVER}/kafka_${SVER}-${KVER}.tgz
# [확인 필요] 최신 버전 경로 확인 및 .sha512 검증
tar -xzf kafka_${SVER}-${KVER}.tgz -C /opt/kafka --strip-components=1
mkdir -p /data/kafka && chown -R kafka:kafka /opt/kafka /data/kafka
```

`/opt/kafka/config/server.properties` (단일 노드 KRaft combined 모드, 발췌):

```properties
process.roles=broker,controller
node.id=1
controller.quorum.bootstrap.servers=siem-col01.corp.local:9094
listeners=SASL_SSL://0.0.0.0:9093,CONTROLLER://0.0.0.0:9094
advertised.listeners=SASL_SSL://siem-col01.corp.local:9093
controller.listener.names=CONTROLLER
listener.security.protocol.map=SASL_SSL:SASL_SSL,CONTROLLER:SSL
inter.broker.listener.name=SASL_SSL
sasl.enabled.mechanisms=SCRAM-SHA-512
sasl.mechanism.inter.broker.protocol=SCRAM-SHA-512
ssl.keystore.type=PKCS12
ssl.keystore.location=/opt/kafka/config/kafka.p12
ssl.keystore.password=change-me
ssl.truststore.type=PEM
ssl.truststore.location=/etc/pki/siem/ca.crt
log.dirs=/data/kafka
num.partitions=6
default.replication.factor=1
min.insync.replicas=1
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
log.retention.hours=72
log.segment.bytes=1073741824
auto.create.topics.enable=false
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
super.users=User:admin
```

```bash
# 스토리지 포맷 (최초 1회) + SCRAM 관리자 계정 부트스트랩
CID=$(sudo -u kafka /opt/kafka/bin/kafka-storage.sh random-uuid)
sudo -u kafka /opt/kafka/bin/kafka-storage.sh format --standalone -t "$CID" \
  -c /opt/kafka/config/server.properties \
  --add-scram 'SCRAM-SHA-512=[name=admin,password=change-me]'
# [확인 필요] KRaft 단일 노드 포맷 옵션(--standalone)과 컨트롤러 리스너 보안 설정은 Kafka 4.x 운영 문서 기준 검증

cat > /etc/systemd/system/kafka.service <<'EOF'
[Unit]
Description=Apache Kafka (KRaft)
After=network-online.target
[Service]
User=kafka
Environment="KAFKA_HEAP_OPTS=-Xms4g -Xmx4g"
ExecStart=/opt/kafka/bin/kafka-server-start.sh /opt/kafka/config/server.properties
ExecStop=/opt/kafka/bin/kafka-server-stop.sh
Restart=on-failure
LimitNOFILE=100000
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable --now kafka

# 클라이언트 계정 및 ACL
/opt/kafka/bin/kafka-configs.sh --bootstrap-server siem-col01:9093 --command-config /opt/kafka/config/admin.properties \
  --alter --add-config 'SCRAM-SHA-512=[password=change-me]' --entity-type users --entity-name fluentbit
/opt/kafka/bin/kafka-acls.sh --bootstrap-server siem-col01:9093 --command-config /opt/kafka/config/admin.properties \
  --add --allow-principal User:fluentbit --operation Write --topic raw- --resource-pattern-type prefixed
/opt/kafka/bin/kafka-acls.sh --bootstrap-server siem-col01:9093 --command-config /opt/kafka/config/admin.properties \
  --add --allow-principal User:dataprepper --operation Read --topic raw- --resource-pattern-type prefixed \
  --group dp-siem
```

## 16.10 rsyslog 수신 설정 (siem-col01)

```bash
dnf -y install rsyslog rsyslog-gnutls
mkdir -p /data/archive /data/rsyslog-spool /data/integrity
cp 10-siem-receiver.conf /etc/rsyslog.d/        # 7.3절
rsyslogd -N1                                     # 문법 검증
# SELinux: 비표준 경로 쓰기 허용 및 6514 포트 라벨
semanage fcontext -a -t var_log_t "/data/archive(/.*)?"
restorecon -Rv /data/archive
semanage port -l | grep syslogd_port_t           # 514, 6514 포함 여부 확인
semanage port -a -t syslogd_port_t -p tcp 6514 2>/dev/null || true
systemctl enable --now rsyslog && systemctl restart rsyslog
ss -lntup | egrep ':514|:6514'
```

## 16.11 서비스 등록 및 자동 실행 요약

| 서버 | 서비스(systemd unit) | 기동 순서 |
|---|---|---|
| siem-os01 | `opensearch` → `data-prepper` | OpenSearch Green 후 Data Prepper |
| siem-col01 | `rsyslog`, `kafka`(선택), `fluent-bit` | Kafka → Fluent Bit |
| siem-mgt01 | `postgresql`, `opensearch-dashboards`, `siem-api`, `siem-correlator`, `nginx`, `valkey`(선택) | PostgreSQL → API → Correlator |

SOC API 서비스 예:

```bash
dnf -y install postgresql-server
postgresql-setup --initdb && systemctl enable --now postgresql

python3 -m venv /opt/siem-api/venv
/opt/siem-api/venv/bin/pip install "fastapi" "uvicorn[standard]" "opensearch-py" "psycopg[binary]" \
  "sqlalchemy" "alembic" "pydantic-settings" "python-jose[cryptography]" "ldap3" "jinja2" "weasyprint"

cat > /etc/systemd/system/siem-api.service <<'EOF'
[Unit]
Description=SIEM SOC API (FastAPI)
After=network-online.target postgresql.service
[Service]
User=siemapi
EnvironmentFile=/etc/siem/api.env
WorkingDirectory=/opt/siem-api
ExecStart=/opt/siem-api/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 4 --proxy-headers
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable --now siem-api
```

## 16.12 방화벽 포트 설정 (firewalld)

```bash
# siem-col01 (수집): 장비 대역만 허용
firewall-cmd --permanent --new-zone=siem-src
firewall-cmd --permanent --zone=siem-src --add-source=10.20.0.0/16      # 장비/서버 대역
firewall-cmd --permanent --zone=siem-src --add-port={514/udp,514/tcp,6514/tcp,24224/tcp}
firewall-cmd --permanent --zone=siem-src --add-rich-rule='rule family="ipv4" source address="10.10.120.11" port port="9093" protocol="tcp" accept'

# siem-os01 (분석)
firewall-cmd --permanent --new-zone=siem-ana
firewall-cmd --permanent --zone=siem-ana --add-source=10.10.110.11/32   # col01 → DP 2021
firewall-cmd --permanent --zone=siem-ana --add-source=10.10.130.11/32   # mgt01 → 9200
firewall-cmd --permanent --zone=siem-ana --add-port={2021/tcp,9200/tcp}

# siem-mgt01 (관리)
firewall-cmd --permanent --new-zone=siem-mgt
firewall-cmd --permanent --zone=siem-mgt --add-source=10.10.200.0/24    # SOC망
firewall-cmd --permanent --zone=siem-mgt --add-service=https
firewall-cmd --permanent --zone=siem-mgt --add-rich-rule='rule family="ipv4" source address="10.10.120.11" service name="https" accept'   # Alerting webhook

firewall-cmd --reload && firewall-cmd --get-active-zones
```

## 16.13 TLS 인증서 구성

내부 사설 CA로 SIEM 구성요소 인증서를 발급한다(사내 PKI가 있으면 사내 CA 사용 권장).

```bash
mkdir -p /root/pki && cd /root/pki
# 1) Root CA (오프라인 보관 권장)
openssl genrsa -out ca.key 4096
openssl req -x509 -new -key ca.key -sha256 -days 3650 -out ca.crt \
  -subj "/C=KR/O=Corp/OU=SOC/CN=SIEM Internal Root CA"

# 2) 노드/서비스 인증서 발급 함수 (SAN 포함)
issue() {  # issue <name> <CN> <SAN>
  openssl genrsa -out $1.key 3072
  openssl req -new -key $1.key -out $1.csr -subj "/C=KR/O=Corp/OU=SOC/CN=$2"
  cat > $1.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=$3
EOF
  openssl x509 -req -in $1.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out $1.crt -days 397 -sha256 -extfile $1.ext
}
issue os01  siem-os01.corp.local  "DNS:siem-os01.corp.local,IP:10.10.120.11"
issue col01 siem-col01.corp.local "DNS:siem-col01.corp.local,IP:10.10.110.11"
issue mgt01 siem-mgt01.corp.local "DNS:siem-mgt01.corp.local,IP:10.10.130.11"
issue siem-web siem.corp.local    "DNS:siem.corp.local"

# 3) OpenSearch 관리자(securityadmin) 클라이언트 인증서 — DN이 admin_dn과 일치해야 함
openssl genrsa -out admin.key 3072
openssl req -new -key admin.key -out admin.csr -subj "/C=KR/O=Corp/OU=SOC/CN=siem-admin"
printf 'extendedKeyUsage=clientAuth\n' > admin.ext
openssl x509 -req -in admin.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out admin.crt -days 397 -sha256 -extfile admin.ext

# 4) OpenSearch는 PKCS#8 키를 요구할 수 있음 → 변환
for k in os01 admin; do openssl pkcs8 -topk8 -nocrypt -in $k.key -out $k.pk8.key; done
# opensearch.yml 의 DN 표기는 다음 명령의 출력과 일치시킨다 (RFC2253 형식)
openssl x509 -in os01.crt -noout -subject -nameopt RFC2253
openssl x509 -in admin.crt -noout -subject -nameopt RFC2253
```

> `opensearch.yml`의 `plugins.security.nodes_dn`, `authcz.admin_dn`은 위 RFC2253 출력의 **필드 순서**와 정확히 일치해야 한다(예: `CN=siem-admin,OU=SOC,O=Corp,C=KR`). 불일치 시 노드 간 통신 또는 securityadmin 실행이 거부된다.

인증서 만료 점검(cron, 매일):

```bash
for c in /etc/opensearch/certs/*.crt /etc/pki/siem/*.crt; do
  end=$(openssl x509 -enddate -noout -in "$c" | cut -d= -f2)
  days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
  [ "$days" -lt 30 ] && logger -t siem-cert "WARN $c expires in $days days"
done
```

## 16.14 서비스 상태 확인

| 구성요소 | 확인 명령 | 정상 기준 |
|---|---|---|
| OpenSearch 클러스터 | `curl -s $AUTH $OS/_cluster/health?pretty` | `status: green`, `unassigned_shards: 0` |
| 노드 자원 | `curl -s $AUTH "$OS/_cat/nodes?v&h=name,heap.percent,ram.percent,cpu,load_1m,disk.used_percent"` | heap < 75%, disk < 80% |
| 인덱스 | `curl -s $AUTH "$OS/_cat/indices/fw-*?v&s=index:desc&h=index,health,docs.count,store.size" \| head` | 금일 인덱스 존재·증가 |
| 샤드 | `curl -s $AUTH "$OS/_cat/shards?v&h=index,shard,prirep,state,unassigned.reason" \| grep -v STARTED` | 출력 없음 |
| ISM | `curl -s $AUTH "$OS/_plugins/_ism/explain/fw-*" \| jq '.. \| .failed? // empty'` | `true` 없음 |
| 스냅샷 | `curl -s $AUTH "$OS/_cat/snapshots/siem-nfs?v&s=end_epoch:desc" \| head -3` | 최근 SUCCESS |
| Dashboards | `curl -s http://127.0.0.1:5601/api/status \| jq .status.overall` | `green`/available |
| Data Prepper | `curl -sk -u dpadmin:$PW https://127.0.0.1:4900/metrics/prometheus \| grep -E 'recordsProcessed\|bulkRequestErrors'` | 처리 증가, 오류 0 |
| Fluent Bit | `curl -s http://127.0.0.1:2020/api/v1/metrics \| jq '.output'` | `retries_failed`/`errors` 증가 없음 |
| Kafka lag | `/opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server siem-col01:9093 --command-config admin.properties --describe --group dp-siem` | LAG 지속 증가 없음 |
| rsyslog | `ss -lntup \| grep 514`, `ls -lt /data/archive/*/*/ \| head` | 리스닝, 파일 갱신 |
| SOC API | `curl -s http://127.0.0.1:8000/healthz` | `{"status":"ok"}` |

## 16.15 로그 및 장애 확인 방법

| 구성요소 | 로그 위치 | 주요 확인 포인트 |
|---|---|---|
| OpenSearch | `/var/log/opensearch/siem-prod.log`, `journalctl -u opensearch` | `OutOfMemoryError`, `flood stage disk watermark`, `CircuitBreakingException`, TLS `SSLHandshakeException` |
| OpenSearch Slow log | `/var/log/opensearch/siem-prod_index_search_slowlog.json` | 느린 쿼리 |
| Dashboards | `journalctl -u opensearch-dashboards` | OpenSearch 연결 실패, 인증 오류 |
| Data Prepper | `/opt/data-prepper/logs/` 또는 `journalctl -u data-prepper` | grok 타임아웃, 429 재시도, DLQ 기록 |
| Fluent Bit | `journalctl -u fluent-bit` | `[error] [output:...] no upstream connections`, `chunk ... could not be flushed` |
| Kafka | `/opt/kafka/logs/server.log` | 디스크, ISR 축소, 인증 실패 |
| rsyslog | `journalctl -u rsyslog`, `impstats` 모듈 [선택] | 큐 포화, 디스크 큐 사용 |
| SELinux | `ausearch -m avc -ts recent`, `sealert -a /var/log/audit/audit.log` | 접근 거부 |
| 방화벽 | `firewall-cmd --list-all-zones`, `journalctl -k \| grep -i reject` | 차단 여부 |

장애 1차 판단 흐름:

```mermaid
flowchart TD
    A["대시보드에 최신 로그 없음"] --> B{"OpenSearch health?"}
    B -- red/응답없음 --> B1["OpenSearch 로그 확인<br/>디스크·힙·인증서"]
    B -- green/yellow --> C{"Data Prepper 처리량 0?"}
    C -- 예 --> C1["DP 로그·버퍼·OS 인증 확인"]
    C -- 아니오 --> D{"Kafka lag 증가?"}
    D -- 예 --> D1["DP consumer 상태, 파티션 확인"]
    D -- 아니오/미사용 --> E{"Fluent Bit 출력 오류?"}
    E -- 예 --> E1["네트워크/인증서/대상 포트 확인"]
    E -- 아니오 --> F{"rsyslog 아카이브 파일 갱신?"}
    F -- 아니오 --> F1["장비 송신 설정·방화벽·514 리스닝 확인"]
    F -- 예 --> G["파서 실패 인덱스 확인<br/>siem-parse-failed-*"]
```

## 16.16 오프라인(폐쇄망) 설치

```bash
# 인터넷 가능한 동일 OS(Rocky 10) 준비 서버에서
dnf -y install dnf-plugins-core createrepo_c
mkdir -p /repo/siem && cd /repo/siem
dnf download --resolve --alldeps opensearch-3.6.0 opensearch-dashboards-3.6.0 rsyslog rsyslog-gnutls \
  nginx postgresql-server java-21-openjdk-headless fluent-bit
createrepo_c /repo/siem
# Data Prepper / Kafka tar.gz, Python wheel(pip download -d wheels -r requirements.txt), GeoLite2 DB 함께 반출
tar -czf siem-offline-$(date +%F).tgz /repo/siem
sha256sum siem-offline-*.tgz > SHA256SUMS
```

폐쇄망 서버에서는 `/etc/yum.repos.d/siem-local.repo`에 `baseurl=file:///repo/siem`을 지정하고 동일 절차로 설치한다.
