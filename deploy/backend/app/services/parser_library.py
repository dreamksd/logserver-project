"""내장 파서 라이브러리 (설계서 8.5 Parser Registry).

각 파서는 app/content/parsers/<file>.vrl 의 VRL 블록이며 `.device.parser_id` 로 선택된다.
수집 장비 화면에서 장비마다 parser_id 를 고르면 device_parser.render() 가 사용 중인 파서만 모아
/var/lib/log-platform/vector/device_parsers.vrl 에 넣는다.

verification:
  verified   — 필드 위치/이름을 공식 문서에서 확인
  partial    — 형식은 공식 문서로 확인, 일부 로그 유형의 필드명은 확인 필요
  unverified — 공식 로그 형식 문서를 확보하지 못함(가정 형식) → 실제 장비 샘플로 검증 필요
"""
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

CONTENT = Path(__file__).resolve().parent.parent / "content" / "parsers"
VERSION = "1.3.0"


@dataclass(frozen=True)
class ParserDef:
    id: str
    name: str
    vendor: str
    device_type: str
    method: str
    log_type: str
    log_kinds: tuple[str, ...]
    verification: str
    reference: str
    file: str
    note: str = ""
    samples: tuple[str, ...] = field(default_factory=tuple)

    @property
    def vrl(self) -> str:
        return _read(self.file)


@lru_cache
def _read(file: str) -> str:
    return (CONTENT / f"{file}.vrl").read_text(encoding="utf-8")


def prelude() -> str:
    return _read("_prelude")


def epilogue() -> str:
    return _read("_epilogue")


PARSERS: dict[str, ParserDef] = {p.id: p for p in [
    ParserDef(
        id="paloalto", name="Palo Alto Networks PAN-OS", vendor="paloalto", device_type="firewall",
        method="csv", log_type="fw-paloalto", log_kinds=("TRAFFIC", "THREAT", "SYSTEM"), verification="verified",
        reference="https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions",
        file="paloalto",
        note="PAN-OS 기본 syslog CSV. Syslog Server Profile 형식 BSD/IETF 모두 가능. CONFIG/USERID/GLOBALPROTECT 로그는 원문만 저장.",
        samples=(
            "<14>1 2026-12-08T09:00:00.000+09:00 PA-VM - - - - 1,2026/12/08 09:00:00,007200009999,TRAFFIC,end,2561,2026/12/08 09:00:00,10.10.10.41,203.0.113.110,203.0.113.254,0.0.0.0,Allow-Internet,corp\\park.sy,,web-browsing,vsys1,trust,untrust,ethernet1/1,ethernet1/2,Log-to-SIEM,2026/12/08 09:00:00,2,1,55367,80,40001,0,0x400064,tcp,allow,1747672,100156,1647516,1378,2026/12/08 08:58:47,73,news,0,1694793559,0x0,10.0.0.0-10.255.255.255,United States,0,111,1267,aged-out",
            "<12>1 2026-12-08T09:00:01.000+09:00 PA-VM - - - - 1,2026/12/08 09:00:01,007200009999,THREAT,vulnerability,2561,2026/12/08 09:00:01,198.51.100.73,10.10.100.30,0.0.0.0,0.0.0.0,Allow-DMZ-Inbound,,,web-browsing,vsys1,untrust,dmz,ethernet1/2,ethernet1/3,Log-to-SIEM,2026/12/08 09:00:01,4,1,4931,443,0,0,0x80402000,tcp,reset-server,\"\",HTTP SQL Injection Attempt(38195),sql-injection,high,client-to-server,1694793560,0x2000000000000000,United States,10.0.0.0-10.255.255.255,0",
            "<12>1 2026-12-08T09:00:02.000+09:00 PA-VM - - - - 1,2026/12/08 09:00:02,007200009999,SYSTEM,auth,2561,2026/12/08 09:00:02,,auth-fail,admin,0,0,general,medium,\"failed authentication for user 'admin'. Reason: Invalid username/password. From: 198.51.100.7.\",1234,0x0,0,0,0,0,,PA-VM",
        )),
    ParserDef(
        id="fortigate", name="Fortinet FortiGate (FortiOS)", vendor="fortinet", device_type="firewall",
        method="key_value", log_type="fw-fortinet", log_kinds=("traffic", "utm(ips/webfilter/virus)", "event"),
        verification="partial",
        reference="https://docs.fortinet.com/document/fortigate/7.4.0/fortios-log-message-reference/",
        file="fortigate",
        note="traffic(logid 13)·관리자 로그인 실패(32002) 필드는 공식 필드표 확인. utm 로그 필드명(attack, attackid, catdesc, virus)은 확인 필요.",
        samples=(
            "<189>date=2026-12-08 time=09:00:01 devname=\"FGT60F\" devid=\"FGT60FTK00000001\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" srcip=10.10.20.15 srcport=51234 srcintf=\"internal\" dstip=203.0.113.50 dstport=443 dstintf=\"wan1\" sessionid=123456 proto=6 action=\"close\" policyid=3 policyname=\"LAN-to-WAN\" service=\"HTTPS\" duration=12 sentbyte=2345 rcvdbyte=56789 user=\"kim.js\"",
            "<185>date=2026-12-08 time=09:00:03 devname=\"FGT60F\" devid=\"FGT60FTK00000001\" logid=\"0419016384\" type=\"utm\" subtype=\"ips\" level=\"alert\" vd=\"root\" severity=\"critical\" srcip=198.51.100.70 srcport=40002 dstip=10.10.100.10 dstport=80 action=\"dropped\" proto=6 policyid=5 attack=\"Apache.Log4j.Error.Log.Remote.Code.Execution\" attackid=51006",
            "<185>date=2026-12-08 time=09:00:05 devname=\"FGT60F\" devid=\"FGT60FTK00000001\" logid=\"0100032002\" type=\"event\" subtype=\"system\" level=\"alert\" vd=\"root\" logdesc=\"Admin login failed\" user=\"admin\" ui=\"https(198.51.100.7)\" srcip=198.51.100.7 action=\"login\" status=\"failed\" msg=\"Administrator admin login failed from https(198.51.100.7)\"",
        )),
    ParserDef(
        id="checkpoint", name="Check Point (Log Exporter syslog)", vendor="checkpoint", device_type="firewall",
        method="key_value(:;)", log_type="fw-checkpoint", log_kinds=("firewall", "threat(IPS/AV/AB)", "url", "auth"),
        verification="partial",
        reference="https://sc1.checkpoint.com/documents/Log_Exporter/EN/CP_Log_Exporter_AdminGuide.pdf",
        file="checkpoint",
        note="본문 구조 [k:\"v\"; ...] 는 Admin Guide Format Configuration 으로 확인. src/s_port/rule_name/rule_uid/layer_name 외 필드명은 sk144192 확인 필요.",
        samples=(
            "<134>1 2026-12-08T09:00:01+09:00 cp-mgmt CheckPoint 21340 - [action:\"Accept\"; ifdir:\"outbound\"; origin:\"10.10.0.1\"; dst:\"203.0.113.40\"; layer_name:\"Network\"; product:\"VPN-1 & FireWall-1\"; proto:\"6\"; rule_name:\"Internet Access\"; rule_uid:\"1a2b3c4d\"; s_port:\"51515\"; service:\"443\"; src:\"10.10.30.17\"; xlatesrc:\"203.0.113.252\"]",
            "<134>1 2026-12-08T09:00:03+09:00 cp-mgmt CheckPoint 21340 - [action:\"Prevent\"; origin:\"10.10.0.1\"; dst:\"10.10.100.10\"; product:\"SmartDefense\"; proto:\"6\"; s_port:\"40124\"; service:\"80\"; src:\"198.51.100.71\"; attack:\"SQL Injection\"; protection_name:\"SQL Servers Injection Attempt\"; severity:\"High\"]",
        )),
    ParserDef(
        id="juniper-srx", name="Juniper SRX (structured-data syslog)", vendor="juniper", device_type="firewall",
        method="sd-syslog", log_type="fw-juniper", log_kinds=("RT_FLOW_SESSION_CREATE/CLOSE/DENY", "RT_IDP", "RT_SCREEN", "system(UI_*/CHASSISD_* 등 SD)", "other(SD 없음/BSD)", "RT_FLOW 기본(syslog) 형식"),
        verification="partial",
        reference="https://www.juniper.net/documentation/us/en/software/junos/flow-packet-processing/topics/topic-map/security-flow-session-and-error-handling.html",
        file="juniper-srx",
        note="장비 설정: set security log format sd-syslog (또는 structured-data brief). RT_FLOW 필드는 공식 문서 확인, RT_IDP/RT_SCREEN 키는 확인 필요. "
             "v1.2: 보안 로그 외 시스템 로그(UI_*/CHASSISD_*/alarmd/craftd 등)도 juniper-srx:system/other 로 파싱 — UI_LOGIN/LOGOUT→authentication, UI_COMMIT/CONFIGURATION→configuration, UI_CMDLINE→process. UI_* 키 정의는 공식 문서 확인 필요. "
             "v1.3: 기본(syslog) 형식 RT_FLOW_SESSION_CREATE/CLOSE/DENY 위치 기반 파싱(실측 샘플 기준, 버전별 필드 순서 확인 필요). "
             "집계 기준 허용=CLOSE·차단=DENY, CREATE 는 siem.action 미설정(차단 정책 session-init 에서도 발생). IDP_COMMIT_* 등 IDP 시스템 알림은 alert 제외.",
        samples=(
            "<14>1 2026-12-08T09:00:01.188+09:00 srx01 RT_FLOW - RT_FLOW_SESSION_CLOSE [junos@2636.1.1.1.2.40 reason=\"TCP FIN\" source-address=\"10.10.20.33\" source-port=\"50544\" destination-address=\"203.0.113.77\" destination-port=\"443\" service-name=\"junos-https\" nat-source-address=\"203.0.113.251\" nat-source-port=\"50544\" nat-destination-address=\"203.0.113.77\" nat-destination-port=\"443\" protocol-id=\"6\" policy-name=\"trust-to-untrust\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"81234\" packets-from-client=\"12\" bytes-from-client=\"2345\" packets-from-server=\"20\" bytes-from-server=\"34567\" elapsed-time=\"15\"] session closed TCP FIN",
            "<14>1 2026-12-08T09:00:02.001+09:00 srx01 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.40 source-address=\"198.51.100.66\" source-port=\"40555\" destination-address=\"10.10.100.10\" destination-port=\"23\" service-name=\"junos-telnet\" protocol-id=\"6\" icmp-type=\"0\" policy-name=\"default-deny\"] session denied",
            "<134>1 2026-12-11T13:38:00.702+09:00 srx-edge01 mgd 97037 UI_COMMIT_PROGRESS [junos@2636.1.1.1.2.135 message=\"commit complete\"] Commit operation in progress: commit complete",
            "<132>1 2026-12-11T13:48:15.670+09:00 srx-edge01 alarmd 17816 - - Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=IDP-SIG(29) usage requires a license",
            "<14>Dec 14 15:02:03 srx-edge01 RT_FLOW: RT_FLOW_SESSION_DENY: session denied 198.51.100.169/41093->203.0.113.29/445 0x0 junos-smb-session 6(0) ALL_Deny INTERNET DMZ UNKNOWN UNKNOWN N/A(N/A) ge-0/0/1.0 No Denied by policy 8590153174 N/A N/A -1 N/A N/A N/A N/A N/A N/A N/A N/A N/A N/A",
        )),
    ParserDef(
        id="ahnlab-trusguard", name="AhnLab TrusGuard (형식 미확인)", vendor="ahnlab", device_type="firewall",
        method="key_value(alias)", log_type="fw-ahnlab", log_kinds=("FW", "IPS"), verification="unverified",
        reference="공식 문서상 확인 불가(확인 필요) — 안랩 기술지원/관리 콘솔 로그 전송 설정에서 형식 확인",
        file="kv-alias",
        note="공통 key=value 별칭 파서(src/dst/sport/dport/action/attack_name/severity 등). 실제 샘플(유형별 100건) 확보 후 전용 파서로 교체.",
        samples=(
            "<134>Dec  8 09:00:01 TG-01 TrusGuard: type=FW action=allow proto=TCP src=10.10.10.31 sport=51111 dst=203.0.113.20 dport=443 rule_id=12",
            "<129>Dec  8 09:00:03 TG-01 TrusGuard: type=IPS action=drop proto=TCP src=198.51.100.72 sport=41000 dst=10.10.100.10 dport=80 attack_name=\"HTTP Directory Traversal\" severity=high",
        )),
    ParserDef(
        id="piolink-webfront", name="PIOLINK WEBFRONT-K (실제 샘플 기반)", vendor="piolink", device_type="waf",
        method="regex+key_value", log_type="security-waf", log_kinds=("waf_sec", "waf_access", "waf_audit"),
        verification="unverified",
        reference="공식 문서상 확인 불가(확인 필요) — 2026-12-10 운영 장비 샘플 3종 기준. 피오링크 기술지원 포털의 WEBFRONT-K 로그 매뉴얼로 필드 정의 확인 필요",
        file="piolink-webfront",
        note="'<시각+09:00> <호스트> waf_sec|waf_access|waf_audit: key=value' 형식. sig_name→threat.name/rule.name, uri→url.original, "
             "app→url.domain, admin→user.name(감사), status→http.response.status_code(접근)/event.outcome(감사). syslog PRI 유무 모두 처리.",
        samples=(
            '2026-12-08 10:03:12+09:00 webfront-k-01 waf_sec: action=BLOCK app=shop.example.com src_ip=203.0.113.45 src_port=51234 dst_ip=10.10.1.20 dst_port=443 method=POST uri=/login sig_id=100201 sig_name="SQL Injection Attempt" severity=HIGH',
            '2026-12-08 10:03:15+09:00 webfront-k-01 waf_access: src_ip=198.51.100.12 app=shop.example.com method=GET uri=/products/101 status=200 bytes=4820 user_agent="Mozilla/5.0"',
            '2026-12-08 10:00:01+09:00 webfront-k-01 waf_audit: admin=sec_admin action=UPDATE target=policy/default status=SUCCESS msg="Signature policy changed to BLOCK"',
        )),
    ParserDef(
        id="generic-kv", name="기타 key=value 장비", vendor="", device_type="",
        method="key_value(alias)", log_type="(장비 유형별)", log_kinds=("kv",), verification="unverified",
        reference="-", file="kv-alias",
        note="벤더 전용 파서가 없는 key=value 장비용 공통 별칭 파서.",
        samples=("<134>Dec  8 09:00:01 dev01 app: src=10.1.1.1 dst=10.2.2.2 dport=22 action=deny",)),
    ParserDef(
        id="linux", name="Linux (sshd/sudo/su/계정 관리)", vendor="linux", device_type="server",
        method="regex", log_type="system-linux", log_kinds=("sshd", "sudo", "su", "useradd/usermod/userdel", "passwd"),
        verification="partial",
        reference="sudo/su/shadow-utils 기본 메시지 형식 — 배포판·버전별 확인 필요",
        file="linux",
        note="rsyslog 포워딩(*.* @@SIEM:514) 또는 에이전트. sshd 로그인은 공통 단계에서 파싱.",
        samples=(
            "<86>Dec  8 09:00:01 web01 sudo:     kim : TTY=pts/0 ; PWD=/home/kim ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
            "<86>Dec  8 09:00:04 web01 useradd[2345]: new user: name=backdoor, UID=1050, GID=1050, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/0",
            "<38>Dec  8 09:00:05 web01 sshd[1201]: Failed password for invalid user oracle from 198.51.100.90 port 52311 ssh2",
        )),
    ParserDef(
        id="windows", name="Windows 이벤트 로그 (에이전트 JSON)", vendor="microsoft", device_type="windows",
        method="json", log_type="system-windows",
        log_kinds=("4624/4625/4634/4648/4740/4776", "4672", "4688", "4720~4738/4728/4732/4756", "1102", "4698", "7045", "4104"),
        verification="partial",
        reference="https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625 , https://docs.nxlog.com/refman/current/im/msvistalog.html",
        file="windows",
        note="NXLog im_msvistalog + to_json() → syslog(TCP 514) 권장. EventData 필드명은 Microsoft 문서 확인. Fluent Bit winevtlog 출력 키는 확인 필요.",
        samples=(
            "<13>1 2026-12-08T09:00:01.000+09:00 WIN-DC01 Microsoft-Windows-Security-Auditing 640 - - {\"Hostname\":\"WIN-DC01.corp.local\",\"Severity\":\"ERROR\",\"EventID\":4625,\"Channel\":\"Security\",\"Message\":\"An account failed to log on.\",\"TargetUserName\":\"administrator\",\"TargetDomainName\":\"CORP\",\"Status\":\"0xc000006d\",\"LogonType\":\"3\",\"WorkstationName\":\"ATTACKER-PC\",\"IpAddress\":\"198.51.100.90\",\"IpPort\":\"52311\"}",
            "<13>1 2026-12-08T09:00:02.000+09:00 WIN-SRV01 Microsoft-Windows-Security-Auditing 640 - - {\"Hostname\":\"WIN-SRV01.corp.local\",\"Severity\":\"INFO\",\"EventID\":4688,\"Channel\":\"Security\",\"SubjectUserName\":\"kim.js\",\"NewProcessName\":\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\",\"CommandLine\":\"powershell.exe -nop -w hidden -enc SQBFAFgA\",\"ParentProcessName\":\"C:\\\\Windows\\\\System32\\\\cmd.exe\"}",
        )),
]}


def get(pid: str) -> ParserDef | None:
    return PARSERS.get(pid)


def as_dict(p: ParserDef, with_vrl: bool = False) -> dict:
    d = {"id": p.id, "name": p.name, "vendor": p.vendor, "device_type": p.device_type, "method": p.method,
         "log_type": p.log_type, "log_kinds": list(p.log_kinds), "verification": p.verification,
         "reference": p.reference, "note": p.note, "version": VERSION, "samples": list(p.samples)}
    if with_vrl:
        d["vrl"] = p.vrl
    return d


# Vector 파이프라인용 정적 파일: 파서 파일마다 prelude+본문+epilogue (vector.yaml 의 vp_<file> remap 이 참조)
#   syslog_normalize → vendor_route(route, .device.parser_id) → vp_<file> → device_parse(사용자 지정) → siem_route
# 한 프로그램에 모두 넣으면 VRL 타입 검사 비용이 비선형으로 커져(측정: 합계 11s) 파일별 transform 으로 분리한다.
def vector_files() -> dict[str, str]:
    files: dict[str, list[str]] = {}
    for p in PARSERS.values():
        files.setdefault(p.file, []).append(p.id)
    return {f: f"# AUTO-GENERATED by log-platform API — 내장 파서 v{VERSION} ({', '.join(ids)}) — 직접 수정 금지\n"
               + "\n".join([prelude(), _read(f), epilogue()]) for f, ids in files.items()}


def route_conditions() -> dict[str, str]:
    """vector.yaml vendor_route 조건 (파일별 parser_id 목록)."""
    files: dict[str, list[str]] = {}
    for p in PARSERS.values():
        files.setdefault(p.file, []).append(p.id)
    return {f: " || ".join(f'.device.parser_id == "{i}"' for i in ids) for f, ids in files.items()}


def render(used: set[str]) -> str:
    """사용 중인 내장 파서만 포함 (같은 VRL 파일은 1번만)."""
    files: list[str] = []
    for pid in sorted(used):
        p = PARSERS.get(pid)
        if p and p.file not in files:
            files.append(p.file)
    if not files:
        return ""
    return "\n".join([prelude(), *(_read(f) for f in files), epilogue()])
