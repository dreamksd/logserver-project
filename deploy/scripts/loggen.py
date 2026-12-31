#!/usr/bin/env python3
"""SIEM 테스트용 멀티벤더 가상 로그 생성기 — 서버에서 실행, 루프백 별칭(127.0.10.x)을 송신 IP로 사용.

  python3 siem-loggen.py --count 200                 # 8개 장비 각 200건 (정상 + 위협 혼합)
  python3 siem-loggen.py --vendors pan,fgt --count 50
  python3 siem-loggen.py --scenarios                 # 탐지 검증용 공격 시나리오만 (스캔·무차별 대입·계정 생성 등)
  python3 siem-loggen.py --safe --count 200          # 경보(Slack 알림)를 만들지 않는 정상 로그만 — 수집·파싱 확인용
  python3 siem-loggen.py --pivot                     # 피벗 검색식 검증용 고정 데이터 60건 (192.0.2.x)

장비(수집 장비 화면에 site=sim 으로 등록):
  pan 127.0.10.11 PAN-OS CSV        fgt 127.0.10.12 FortiGate kv      cp  127.0.10.13 Check Point Log Exporter
  srx 127.0.10.14 Junos sd-syslog   tg  127.0.10.15 TrusGuard(가정)   wf  127.0.10.16 WEBFRONT-K(운영 샘플 형식)
  lnx 127.0.10.17 Linux syslog      win 127.0.10.18 Windows NXLog JSON
주소: 내부 10.10.0.0/16, 외부는 문서용 대역(RFC 5737 198.51.100.0/24, 203.0.113.0/24)만 사용.
TrusGuard 형식은 공식 문서를 확보하지 못해 '가정한 key=value' 형식, WEBFRONT-K 는 운영 장비 샘플(2026-12-10) 형식이다.
"""
import argparse, datetime, json, random, socket, time

KST = datetime.timezone(datetime.timedelta(hours=9))
DEV = {"pan": "127.0.10.11", "fgt": "127.0.10.12", "cp": "127.0.10.13", "srx": "127.0.10.14",
       "tg": "127.0.10.15", "wf": "127.0.10.16", "lnx": "127.0.10.17", "win": "127.0.10.18"}
INTERNAL = [f"10.10.{s}.{h}" for s in (10, 20, 30) for h in range(11, 60)]
DMZ = ["10.10.100.10", "10.10.100.20", "10.10.100.30"]
EXTERNAL = [f"198.51.100.{h}" for h in range(1, 255)] + [f"203.0.113.{h}" for h in range(1, 250)]
USERS = ["kim.js", "lee.mh", "park.sy", "choi.hw", "jung.dy"]
APPS = [("ssl", "tcp", 443), ("web-browsing", "tcp", 80), ("dns", "udp", 53), ("ms-office365", "tcp", 443),
        ("ssh", "tcp", 22), ("ms-rdp", "tcp", 3389), ("smb", "tcp", 445), ("ntp", "udp", 123)]
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443, 9200] + list(range(1000, 1045))  # DET-006 고유 포트 65개


def now():
    return datetime.datetime.now(KST)


def bsd(dt):  # RFC3164 시각 (서버 로컬 KST)
    return dt.strftime("%b ") + f"{dt.day:>2}" + dt.strftime(" %H:%M:%S")


def ietf(dt):
    return dt.isoformat(timespec="milliseconds")


def flow(direction=None):
    if (direction or random.choice(["out", "out", "out", "in"])) == "out":
        return random.choice(INTERNAL), random.choice(EXTERNAL)
    return random.choice(EXTERNAL), random.choice(DMZ)


def rport():
    return random.randint(1024, 65535)


# ───────── Palo Alto (PAN-OS 11.1 필드 위치) ─────────
def pan_traffic(dt, src=None, dst=None, dport=None, action=None, sent=None):
    if not src:
        src, dst = flow()
    app, proto, port = random.choice(APPS)
    action = action or random.choices(["allow", "deny", "drop"], [85, 10, 5])[0]
    ts = dt.strftime("%Y/%m/%d %H:%M:%S")
    out = src.startswith("10.")
    sent0 = sent
    sent, rcvd = (random.randint(300, 90000), random.randint(500, 900000)) if action == "allow" else (random.randint(60, 200), 0)
    if sent0:
        sent = sent0
    f = ["1", ts, "007200009999", "TRAFFIC", "end" if action == "allow" else action, "2561", ts, src, dst,
         "203.0.113.254" if out and action == "allow" else "0.0.0.0", "0.0.0.0",
         ("Allow-Internet" if out else "Allow-DMZ") if action == "allow" else "Deny-All",
         ("corp\\" + random.choice(USERS)) if out else "", "", app if action == "allow" else "incomplete", "vsys1",
         "trust" if out else "untrust", "untrust" if out else "dmz", "ethernet1/1", "ethernet1/2", "Log-to-SIEM", "",
         str(random.randint(10000, 99999)), "1", str(rport()), str(dport or port), "0", "0", "0x400064", proto, action,
         str(sent + rcvd), str(sent), str(rcvd), str(max(1, (sent + rcvd) // 1200)), ts, str(random.randint(0, 300)),
         "any", "0", str(random.randint(10**9, 2 * 10**9)), "0x0", "10.0.0.0-10.255.255.255", "United States", "0",
         "10", "10", random.choice(["tcp-fin", "aged-out"]) if action == "allow" else "policy-deny"]
    return f"<14>1 {ietf(dt)} PA-3220 - - - - " + ",".join(f)


PAN_THREATS = [("vulnerability", "Apache Log4j Remote Code Execution Vulnerability(91991)", "critical", "code-execution", "reset-both"),
               ("vulnerability", "HTTP SQL Injection Attempt(38195)", "high", "sql-injection", "reset-server"),
               ("spyware", "Cobalt Strike Beacon C2 Traffic Detection(86246)", "critical", "command-and-control", "reset-both"),
               ("virus", "Virus/Win32.WGeneric.test(300000001)", "high", "virus", "reset-both"),
               ("url", "malicious.example.com/payload", "informational", "malware", "block-url")]


def pan_threat(dt):
    sub, name, sev, cat, act = random.choice(PAN_THREATS)
    src, dst = flow("in" if sub == "vulnerability" else "out")
    ts = dt.strftime("%Y/%m/%d %H:%M:%S")
    misc = name if sub == "url" else ""
    tid = "(9999)" if sub == "url" else name
    f = ["1", ts, "007200009999", "THREAT", sub, "2561", ts, src, dst, "0.0.0.0", "0.0.0.0", "Allow-Internet", "", "",
         "web-browsing", "vsys1", "untrust", "dmz", "ethernet1/2", "ethernet1/3", "Log-to-SIEM", "",
         str(random.randint(10000, 99999)), "1", str(rport()), "443", "0", "0", "0x80402000", "tcp", act,
         f'"{misc}"', tid, cat, sev, "client-to-server", str(random.randint(10**9, 2 * 10**9)), "0x2000000000000000",
         "United States", "10.0.0.0-10.255.255.255", "0"]
    return f"<12>1 {ietf(dt)} PA-3220 - - - - " + ",".join(f)


def pan_system(dt, user="admin", src="198.51.100.7"):
    ts = dt.strftime("%Y/%m/%d %H:%M:%S")
    desc = f'"failed authentication for user \'{user}\'. Reason: Invalid username/password. From: {src}."'
    return f"<12>1 {ietf(dt)} PA-3220 - - - - 1,{ts},007200009999,SYSTEM,auth,2561,{ts},,auth-fail,{user},0,0,general,medium,{desc},1234,0x0"


# ───────── FortiGate ─────────
def fgt_head(dt, logid, typ, sub, level):
    return (f'date={dt:%Y-%m-%d} time={dt:%H:%M:%S} devname="FG-100F" devid="FG100FTK00000001" '
            f'eventtime={int(dt.timestamp() * 1e9)} tz="+0900" logid="{logid}" type="{typ}" subtype="{sub}" level="{level}" vd="root"')


def fgt_traffic(dt, src=None, dst=None, dport=None, action=None):
    if not src:
        src, dst = flow()
    app, proto, port = random.choice(APPS)
    action = action or random.choices(["close", "accept", "deny", "timeout"], [60, 20, 15, 5])[0]
    sent, rcvd = (random.randint(300, 90000), random.randint(500, 900000)) if action != "deny" else (0, 0)
    pr = 6 if proto == "tcp" else 17
    pol = (3, "LAN-to-WAN") if src.startswith("10.") else (7, "WAN-to-DMZ")
    if action == "deny":
        pol = (0, "implicit-deny")
    user = f' user="{random.choice(USERS)}"' if src.startswith("10.") else ""
    return (f"<189>{fgt_head(dt, '0000000013', 'traffic', 'forward', 'notice')} srcip={src} srcport={rport()} "
            f'srcintf="{"internal" if src.startswith("10.") else "wan1"}" dstip={dst} dstport={dport or port} dstintf="wan1" '
            f'sessionid={random.randint(100000, 999999)} proto={pr} action="{action}" policyid={pol[0]} policyname="{pol[1]}" '
            f'service="{app.upper()}" duration={random.randint(0, 300)} sentbyte={sent} rcvdbyte={rcvd}{user}')


def fgt_threat(dt):
    kind = random.choice(["ips", "ips", "webfilter"])
    if kind == "ips":
        att = random.choice([("Apache.Log4j.Error.Log.Remote.Code.Execution", 51006, "critical"),
                             ("HTTP.URI.SQL.Injection", 15621, "high"), ("SMB.Login.Brute.Force", 32768, "medium")])
        src, dst = flow("in")
        return (f"<185>{fgt_head(dt, '0419016384', 'utm', 'ips', 'alert')} severity=\"{att[2]}\" srcip={src} srcport={rport()} "
                f'dstip={dst} dstport=80 srcintf="wan1" dstintf="dmz" action="dropped" proto=6 policyid=7 '
                f'attack="{att[0]}" attackid={att[1]}')
    src, dst = flow("out")
    return (f"<190>{fgt_head(dt, '0316013056', 'utm', 'webfilter', 'warning')} srcip={src} srcport={rport()} dstip={dst} "
            f'dstport=443 action="blocked" hostname="phishing.example.net" url="https://phishing.example.net/login" '
            f'cat=26 catdesc="Phishing" user="{random.choice(USERS)}"')


def fgt_login_fail(dt, user="admin", src="198.51.100.7"):
    return (f"<185>{fgt_head(dt, '0100032002', 'event', 'system', 'alert')} logdesc=\"Admin login failed\" user=\"{user}\" "
            f'ui="https({src})" method="https" srcip={src} dstip=10.10.0.2 action="login" status="failed" '
            f'reason="passwd_invalid" msg="Administrator {user} login failed from https({src}) because of invalid password"')


# ───────── Check Point ─────────
def cp_line(dt, fields):
    body = "; ".join(f'{k}:"{v}"' for k, v in fields.items())
    return f"<134>1 {ietf(dt)} cp-mgmt CheckPoint 21340 - [{body}]"


def cp_fw(dt, src=None, dst=None, dport=None, action=None):
    if not src:
        src, dst = flow()
    app, proto, port = random.choice(APPS)
    action = action or random.choices(["Accept", "Drop", "Reject"], [85, 12, 3])[0]
    f = {"action": action, "ifdir": "outbound" if src.startswith("10.") else "inbound", "origin": "10.10.0.1",
         "loguid": "{0x%x,0x1,0x%x,0x%x}" % (random.getrandbits(32), random.getrandbits(32), random.getrandbits(32)),
         "time": str(int(dt.timestamp())), "dst": dst, "layer_name": "Network", "product": "VPN-1 & FireWall-1",
         "proto": "6" if proto == "tcp" else "17",
         "rule_name": ("Internet Access" if src.startswith("10.") else "DMZ Inbound") if action == "Accept" else "Cleanup rule",
         "s_port": str(rport()), "service": str(dport or port), "src": src}
    if src.startswith("10.") and action == "Accept":
        f["xlatesrc"] = "203.0.113.252"
        f["src_user_name"] = f"{random.choice(USERS)} (corp\\{random.choice(USERS)})"
    return cp_line(dt, f)


def cp_threat(dt):
    src, dst = flow("in")
    att = random.choice([("SQL Injection", "SQL Servers Injection Attempt", "High"),
                         ("Remote Code Execution", "Apache Log4j Remote Code Execution (CVE-2021-44228)", "Critical"),
                         ("Brute Force", "SSH Brute Force Login Attempt", "Medium")])
    return cp_line(dt, {"action": "Prevent", "origin": "10.10.0.1", "dst": dst, "product": "SmartDefense", "proto": "6",
                        "s_port": str(rport()), "service": "80", "src": src, "attack": att[0],
                        "protection_name": att[1], "severity": att[2], "confidence_level": "High"})


# ───────── Juniper SRX ─────────
def srx_flow(dt, src=None, dst=None, dport=None, action=None):
    if not src:
        src, dst = flow()
    app, proto, port = random.choice(APPS)
    action = action or random.choices(["close", "deny"], [88, 12])[0]
    pid = "6" if proto == "tcp" else "17"
    if action == "deny":
        sd = (f'source-address="{src}" source-port="{rport()}" destination-address="{dst}" destination-port="{dport or port}" '
              f'service-name="junos-{app}" protocol-id="{pid}" icmp-type="0" policy-name="default-deny"')
        return f"<14>1 {ietf(dt)} srx345 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.40 {sd}] session denied"
    bc, bs = random.randint(300, 90000), random.randint(500, 900000)
    nat = "203.0.113.251" if src.startswith("10.") else src
    sd = (f'reason="{random.choice(["TCP FIN", "idle Timeout", "TCP RST"])}" source-address="{src}" source-port="{rport()}" '
          f'destination-address="{dst}" destination-port="{port}" service-name="junos-{app}" nat-source-address="{nat}" '
          f'nat-source-port="0" nat-destination-address="{dst}" nat-destination-port="{port}" protocol-id="{pid}" '
          f'policy-name="{"trust-to-untrust" if src.startswith("10.") else "untrust-to-dmz"}" '
          f'source-zone-name="{"trust" if src.startswith("10.") else "untrust"}" destination-zone-name="untrust" '
          f'session-id-32="{random.randint(10000, 99999)}" packets-from-client="{bc // 1000 + 1}" bytes-from-client="{bc}" '
          f'packets-from-server="{bs // 1200 + 1}" bytes-from-server="{bs}" elapsed-time="{random.randint(0, 300)}"')
    return f"<14>1 {ietf(dt)} srx345 RT_FLOW - RT_FLOW_SESSION_CLOSE [junos@2636.1.1.1.2.40 {sd}] session closed"


# ───────── AhnLab TrusGuard (가정 형식) ─────────
def tg_fw(dt, src=None, dst=None, dport=None, action=None, sent=None):
    if not src:
        src, dst = flow()
    app, proto, port = random.choice(APPS)
    action = action or random.choices(["allow", "deny"], [88, 12])[0]
    extra = f" sent_bytes={sent or random.randint(300, 90000)} rcvd_bytes={random.randint(500, 900000)}" if action == "allow" else ""
    return (f"<134>{bsd(dt)} TG-5000 TrusGuard: type=FW action={action} proto={proto.upper()} src={src} sport={rport()} "
            f"dst={dst} dport={dport or port} rule_id={random.choice([10, 12, 20]) if action == 'allow' else 999}{extra}")


def tg_ips(dt):
    src, dst = flow("in")
    att, sev = random.choice([("HTTP Directory Traversal", "high"), ("SQL Injection Attempt", "high"), ("Nmap SYN Scan", "medium")])
    return (f'<129>{bsd(dt)} TG-5000 TrusGuard: type=IPS action=drop proto=TCP src={src} sport={rport()} dst={dst} dport=80 '
            f'attack_name="{att}" severity={sev}')


# ───────── PIOLINK WEBFRONT-K (가정 형식) ─────────
# 운영 장비 샘플 형식 (2026-12-10 제공): "<시각+09:00> <호스트> waf_sec|waf_access|waf_audit: key=value" — syslog PRI 없음
#   (sig_id·sig_name 목록은 임의 값 — 실제 시그니처 번호 체계는 피오링크 매뉴얼 확인 필요)
WEB_ATTACKS = [("SQL Injection Attempt", "/login?id=1%27%20or%201=1--", "HIGH", 100201),
               ("Cross Site Scripting", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "MEDIUM", 100305),
               ("Directory Traversal", "/download?file=../../../../etc/passwd", "HIGH", 100412),
               ("Web Shell Upload", "/upload/shell.jsp", "CRITICAL", 100520),
               ("Command Injection", "/cgi-bin/ping?host=127.0.0.1;cat%20/etc/passwd", "CRITICAL", 100233),
               ("Scanner Detection", "/.env", "LOW", 100901)]
WAF_APPS = ["shop.example.com", "www.example.com", "api.example.com"]
WAF_SERVERS = {"shop.example.com": "10.10.100.20", "www.example.com": "10.10.100.10", "api.example.com": "10.10.100.30"}
WAF_UA = ["Mozilla/5.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "curl/8.5.0", "python-requests/2.31", "sqlmap/1.8"]


def wf_head(dt, typ):
    return f"{dt:%Y-%m-%d %H:%M:%S}+09:00 webfront-k-01 {typ}:"


def wf_access(dt):
    app = random.choice(WAF_APPS)
    method, uri = random.choice([("GET", "/"), ("GET", f"/products/{random.randint(100, 199)}"), ("GET", "/cart"),
                                 ("POST", "/login"), ("GET", "/api/v1/items"), ("GET", "/static/app.js")])
    status = random.choices([200, 302, 304, 404, 500], [80, 6, 6, 6, 2])[0]
    return (f'{wf_head(dt, "waf_access")} src_ip={random.choice(EXTERNAL)} app={app} method={method} uri={uri} '
            f'status={status} bytes={random.randint(200, 60000) if status != 304 else 0} user_agent="{random.choice(WAF_UA[:3])}"')


def wf_detect(dt, src=None, att_idx=None):
    att, uri, sev, sid = WEB_ATTACKS[att_idx] if att_idx is not None else random.choice(WEB_ATTACKS)
    app = random.choice(WAF_APPS)
    action = "BLOCK" if sev != "LOW" else random.choice(["BLOCK", "DETECT"])
    return (f'{wf_head(dt, "waf_sec")} action={action} app={app} src_ip={src or random.choice(EXTERNAL)} src_port={rport()} '
            f'dst_ip={WAF_SERVERS[app]} dst_port=443 method={"POST" if "login" in uri or "upload" in uri else "GET"} '
            f'uri={uri} sig_id={sid} sig_name="{att}" severity={sev}')


def wf_audit(dt):
    admin, action, target, msg = random.choice([
        ("sec_admin", "UPDATE", "policy/default", "Signature policy changed to BLOCK"),
        ("sec_admin", "LOGIN", "system/admin", "Administrator login"),
        ("web_ops", "CREATE", "app/api.example.com", "Application added"),
        ("sec_admin", "UPDATE", "signature/100901", "Signature action changed to DETECT")])
    status = "SUCCESS" if random.random() < 0.9 else "FAIL"
    return f'{wf_head(dt, "waf_audit")} admin={admin} action={action} target={target} status={status} msg="{msg}"'


# ───────── Linux ─────────
def lnx_normal(dt):
    u = random.choice(USERS)
    return random.choice([
        f"<86>{bsd(dt)} web01 sshd[{random.randint(1000, 9999)}]: Accepted publickey for {u} from 10.10.10.{random.randint(11, 59)} port {rport()} ssh2",
        f"<86>{bsd(dt)} web01 sudo:     {u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
        f"<30>{bsd(dt)} web01 systemd[1]: Started session-{random.randint(100, 999)}.scope - Session of User {u}.",
    ])


def lnx_ssh_fail(dt, src, user="root"):
    return f"<38>{bsd(dt)} web01 sshd[{random.randint(1000, 9999)}]: Failed password for {user} from {src} port {rport()} ssh2"


# ───────── Windows (NXLog im_msvistalog + to_json) ─────────
def win_line(dt, host, eid, fields, sev="INFO", src_name="Microsoft-Windows-Security-Auditing", channel="Security", msg=""):
    j = {"EventTime": dt.strftime("%Y-%m-%d %H:%M:%S"), "Hostname": host, "Severity": sev, "EventID": eid,
         "SourceName": src_name, "Channel": channel, "Message": msg, **fields}
    return f"<13>1 {ietf(dt)} {host.split('.')[0]} {src_name} 640 - - {json.dumps(j, ensure_ascii=False)}"


def win_normal(dt):
    u = random.choice(USERS)
    return random.choice([
        win_line(dt, "WIN-SRV01.corp.local", 4624, {"TargetUserName": u, "TargetDomainName": "CORP", "LogonType": "3",
                 "IpAddress": f"10.10.20.{random.randint(11, 59)}", "IpPort": str(rport()), "WorkstationName": "PC-" + u.upper()},
                 msg="An account was successfully logged on."),
        win_line(dt, "WIN-SRV01.corp.local", 4688, {"SubjectUserName": u, "SubjectDomainName": "CORP",
                 "NewProcessName": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe report.txt",
                 "ParentProcessName": "C:\\Windows\\explorer.exe"}, msg="A new process has been created."),
    ])


def win_logon_fail(dt, src, user="administrator"):
    return win_line(dt, "WIN-DC01.corp.local", 4625, {"SubjectUserName": "-", "TargetUserName": user, "TargetDomainName": "CORP",
                    "Status": "0xc000006d", "SubStatus": "0xc000006a", "FailureReason": "%%2313", "LogonType": "3",
                    "WorkstationName": "ATTACKER-PC", "IpAddress": src, "IpPort": str(rport())},
                    sev="ERROR", msg="An account failed to log on.")


NORMAL = {"pan": lambda d: pan_threat(d) if random.random() < 0.12 else pan_traffic(d),
          "fgt": lambda d: fgt_threat(d) if random.random() < 0.12 else fgt_traffic(d),
          "cp": lambda d: cp_threat(d) if random.random() < 0.10 else cp_fw(d),
          "srx": lambda d: srx_flow(d),
          "tg": lambda d: tg_ips(d) if random.random() < 0.10 else tg_fw(d),
          "wf": lambda d: (lambda r: wf_detect(d) if r < 0.20 else wf_audit(d) if r < 0.24 else wf_access(d))(random.random()),
          "lnx": lnx_normal, "win": win_normal}


def win_safe(dt):
    u = random.choice(USERS)
    exe, cmd = random.choice([("notepad.exe", "notepad.exe report.txt"), ("calc.exe", "calc.exe"), ("mspaint.exe", "mspaint.exe")])
    return win_line(dt, "WIN-SRV01.corp.local", 4688, {"SubjectUserName": u, "SubjectDomainName": "CORP",
                    "NewProcessName": f"C:\\Windows\\System32\\{exe}", "CommandLine": cmd,
                    "ParentProcessName": "C:\\Windows\\explorer.exe"}, msg="A new process has been created.")


# --safe: 위협 탐지·정책 변경(DET-014)·중요 시스템 로그인(DET-017) 등 단건으로 경보가 되는 종류를 뺀 로그
SAFE = {"pan": pan_traffic, "fgt": fgt_traffic, "cp": cp_fw, "srx": srx_flow, "tg": tg_fw,
        "wf": wf_access, "lnx": lnx_normal, "win": win_safe}


def scenarios():
    """설계서 11.5 탐지 시나리오 검증용 (DET-001/003/006/011/016/020/021 등)."""
    s = []
    scanner = "198.51.100.66"
    for v, fn in (("pan", pan_traffic), ("fgt", fgt_traffic), ("cp", cp_fw), ("srx", srx_flow), ("tg", tg_fw)):
        for p in SCAN_PORTS:                                         # DET-006 Port Scanning
            s.append((v, lambda d, fn=fn, p=p: fn(d, src=scanner, dst="10.10.100.10", dport=p,
                                                    action={"cp": "Drop"}.get(v, "deny"))))
    bf = "198.51.100.90"
    for i in range(12):                                              # DET-001 SSH Brute Force
        s.append(("lnx", lambda d, i=i: lnx_ssh_fail(d, bf, ["root", "admin", "oracle"][i % 3])))
    s.append(("lnx", lambda d: f"<86>{bsd(d)} web01 sshd[4242]: Accepted password for root from {bf} port {rport()} ssh2"))  # DET-002
    s.append(("lnx", lambda d: f"<86>{bsd(d)} web01 useradd[4300]: new user: name=backdoor, UID=1050, GID=1050, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/0"))  # DET-021
    s.append(("lnx", lambda d: f"<86>{bsd(d)} web01 usermod[4301]: add 'backdoor' to group 'wheel'"))   # DET-016
    spray = ["administrator", "kim.js", "lee.mh", "park.sy", "choi.hw", "jung.dy", "svc_sql", "admin.lee",
             "han.sj", "yoon.ek", "kang.mj", "svc_web", "svc_backup", "test01", "guest", "hr.admin", "fin.user"]
    for i, u in enumerate(spray):                                    # 17 계정 ≥ DET-003 임계치 15
        s.append(("win", lambda d, u=u: win_logon_fail(d, "198.51.100.91", u)))   # DET-003 Password Spraying
    s.append(("win", lambda d: win_line(d, "WIN-DC01.corp.local", 4720, {"SubjectUserName": "admin.lee", "TargetUserName": "svc_backup2",
                                        "TargetDomainName": "CORP"}, msg="A user account was created.")))           # DET-021
    s.append(("win", lambda d: win_line(d, "WIN-DC01.corp.local", 4732, {"SubjectUserName": "admin.lee", "TargetUserName": "Administrators",
                                        "MemberName": "CN=svc_backup2,CN=Users,DC=corp,DC=local"}, msg="A member was added to a security-enabled local group.")))  # DET-016
    s.append(("win", lambda d: win_line(d, "WIN-SRV01.corp.local", 4688, {"SubjectUserName": "kim.js", "SubjectDomainName": "CORP",
                                        "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                        "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
                                        "ParentProcessName": "C:\\Windows\\System32\\cmd.exe"}, msg="A new process has been created.")))  # DET-023
    s.append(("win", lambda d: win_line(d, "WIN-SRV01.corp.local", 1102, {"SubjectUserName": "kim.js", "SubjectDomainName": "CORP"},
                                        src_name="Microsoft-Windows-Eventlog", msg="The audit log was cleared.")))  # DET-020
    for i in range(6):
        s.append(("fgt", lambda d: fgt_login_fail(d, "admin", "198.51.100.7")))   # 관리자 로그인 실패 반복
        s.append(("pan", lambda d: pan_system(d, "admin", "198.51.100.7")))
    for i in range(5):
        s.append(("wf", lambda d: wf_detect(d, "198.51.100.80", 0)))              # DET-011 SQL Injection
    s.append(("wf", lambda d: wf_detect(d, "198.51.100.81", 1)))                  # DET-012 XSS
    s.append(("wf", lambda d: wf_detect(d, "198.51.100.82", 2)))                  # DET-013 Directory Traversal
    s.append(("wf", lambda d: wf_detect(d, "198.51.100.83", 3)))                  # DET-024 Web Shell
    lat = "10.10.20.77"                                                           # DET-007 수평 이동 (SMB 6대)
    for h in range(11, 17):
        s.append(("tg", lambda d, h=h: tg_fw(d, src=lat, dst=f"10.10.30.{h}", dport=445, action="allow")))
    exf = "10.10.10.45"                                                           # DET-018 대량 전송 (5 × 300MB)
    for i in range(5):
        s.append(("pan", lambda d: pan_traffic(d, src=exf, dst="203.0.113.200", dport=443, action="allow",
                                               sent=300 * 1024 * 1024)))
    c2 = "10.10.10.52"                                                            # DET-009 비콘 (120s ±2s, 25회, 과거 50분)
    for i in range(25):
        s.append(("pan", lambda d, i=i: pan_traffic(d - datetime.timedelta(seconds=(25 - i) * 120 + random.uniform(-2, 2)),
                                                    src=c2, dst="203.0.113.77", dport=443, action="allow")))
    s.append(("fgt", lambda d: f'<189>{fgt_head(d, "0100044547", "event", "system", "information")} user="admin" '
                               f'ui="https(10.10.10.5)" action="Edit" cfgtid=1179649 cfgpath="firewall.policy" cfgobj="7" '
                               f'cfgattr="srcaddr[internal->all]dstaddr[web-dmz->all]service[HTTPS->ALL]" '
                               f'msg="Edit firewall.policy 7" logdesc="Object attribute configured"'))   # DET-014
    s.append(("fgt", lambda d: f'<188>{fgt_head(d, "0211008192", "utm", "virus", "warning")} srcip=10.10.10.33 srcport={rport()} '
                               f'dstip=198.51.100.120 dstport=80 srcintf="internal" dstintf="wan1" proto=6 action="blocked" '
                               f'service="HTTP" virus="EICAR_TEST_FILE" virusid=2172 url="http://198.51.100.120/eicar.com" '
                               f'user="kim.js"'))                                 # DET-019
    s.append(("win", lambda d: win_line(d, "WIN-SRV01.corp.local", 7045, {"ServiceName": "WinUpdateSvc",
                                        "ImagePath": "C:\\Users\\Public\\svchost.exe -k netsvcs", "ServiceType": "user mode service",
                                        "StartType": "auto start", "AccountName": "LocalSystem"},
                                        src_name="Service Control Manager", channel="System",
                                        msg="A service was installed in the system.")))   # DET-022
    return s


def pivot_set():
    """피벗 검색식(AND/OR/NOTAND/NOTOR) 검증용 고정 데이터 — 건수가 정해져 있어 결과를 기대값과 비교할 수 있다.
    192.0.2.0/24(RFC 5737 TEST-NET-1)는 다른 생성 로그에서 쓰지 않는 대역이다.
      A 192.0.2.10  PAN  443/deny 13 · 443/allow 7 · 22/deny 5 · 80/allow 4,  Linux Failed password root 6 · admin 3  (38)
      B 192.0.2.20  FGT  443/deny 8 · 3389/deny 4                                                                    (12)
      C 192.0.2.30  TrusGuard 443/allow 10                                                                          (10)
    """
    a, b, c, dst = "192.0.2.10", "192.0.2.20", "192.0.2.30", "10.10.100.20"
    s = []
    for n, port, act in ((13, 443, "deny"), (7, 443, "allow"), (5, 22, "deny"), (4, 80, "allow")):
        s += [("pan", lambda d, p=port, x=act: pan_traffic(d, src=a, dst=dst, dport=p, action=x))] * n
    s += [("lnx", lambda d: lnx_ssh_fail(d, a, "root"))] * 6 + [("lnx", lambda d: lnx_ssh_fail(d, a, "admin"))] * 3
    for n, port in ((8, 443), (4, 3389)):
        s += [("fgt", lambda d, p=port: fgt_traffic(d, src=b, dst=dst, dport=p, action="deny"))] * n
    s += [("tg", lambda d: tg_fw(d, src=c, dst=dst, dport=443, action="allow"))] * 10
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=100, help="장비별 정상/일반 로그 건수")
    ap.add_argument("--vendors", default=",".join(DEV), help="pan,fgt,cp,srx,tg,wf,lnx,win")
    ap.add_argument("--scenarios", action="store_true", help="공격 시나리오만 전송")
    ap.add_argument("--with-scenarios", action="store_true", help="정상 로그 + 공격 시나리오")
    ap.add_argument("--safe", action="store_true", help="경보를 만들지 않는 정상 로그만 전송 (수집·파싱 확인용)")
    ap.add_argument("--pivot", action="store_true", help="피벗 검색식 검증용 고정 데이터만 전송 (192.0.2.x, 60건)")
    ap.add_argument("--rate", type=float, default=200, help="초당 전송 건수(전체)")
    ap.add_argument("--target", default="127.0.0.1:514")
    a = ap.parse_args()
    if a.safe and (a.scenarios or a.with_scenarios or a.pivot):
        ap.error("--safe 는 --scenarios/--with-scenarios/--pivot 과 함께 쓸 수 없습니다")
    host, port = a.target.split(":")
    socks = {}
    for v, ip in DEV.items():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip, 0))
        socks[v] = s
    vendors = [v.strip() for v in a.vendors.split(",") if v.strip()]
    jobs = []
    if a.pivot:
        jobs = [j for j in pivot_set() if j[0] in vendors]
    elif not a.scenarios:
        jobs += [(v, (SAFE if a.safe else NORMAL)[v]) for v in vendors for _ in range(a.count)]
        random.shuffle(jobs)
    if a.scenarios or a.with_scenarios:
        jobs += [j for j in scenarios() if j[0] in vendors]
    stats = {}
    for v, fn in jobs:
        socks[v].sendto(fn(now()).encode(), (host, int(port)))
        stats[v] = stats.get(v, 0) + 1
        time.sleep(1 / a.rate)
    print("[전송 완료]", json.dumps(stats), "total", sum(stats.values()))


if __name__ == "__main__":
    main()
