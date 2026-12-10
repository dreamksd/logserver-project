"""시뮬레이션 장비 등록(127.0.10.x) + 기존 장비 내장 파서 지정 — 수집 장비 API 사용."""
import json, sys
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from api_preview import call

SIM = [  # name, ip, vendor, type, parser_id, method, product, os, criticality
    ("sim-pan01", "127.0.10.11", "paloalto", "firewall", "paloalto", "syslog", "PA-3220", "PAN-OS 11.1", "high"),
    ("sim-fgt01", "127.0.10.12", "fortinet", "firewall", "fortigate", "syslog", "FG-100F", "FortiOS 7.4", "high"),
    ("sim-cp01", "127.0.10.13", "checkpoint", "firewall", "checkpoint", "syslog", "Quantum 6200", "R81.20", "high"),
    ("sim-srx01", "127.0.10.14", "juniper", "firewall", "juniper-srx", "syslog", "SRX345", "Junos 23.4", "high"),
    ("sim-tg01", "127.0.10.15", "ahnlab", "firewall", "ahnlab-trusguard", "syslog", "TrusGuard", "확인 필요", "medium"),
    ("sim-wf01", "127.0.10.16", "piolink", "waf", "piolink-webfront", "syslog", "WEBFRONT-K", "확인 필요", "high"),
    ("sim-lnx01", "127.0.10.17", "linux", "server", "linux", "syslog", "Rocky Linux", "10.2", "medium"),
    ("sim-win01", "127.0.10.18", "microsoft", "windows", "windows", "agent", "Windows Server", "2022", "critical"),
]
devs = {d["name"]: d for d in call("GET", "/collect/devices")}
for name, ip, vendor, typ, pid, method, product, osv, crit in SIM:
    body = {"name": name, "ip": ip, "vendor": vendor, "site": "sim", "device_type": typ, "parser_id": pid,
            "collect_method": method, "description": "시뮬레이션 장비 (siem-loggen.py, 루프백 송신)",
            "asset": {"product": product, "os_version": osv, "criticality": crit, "owner_dept": "보안운영팀"},
            "syslog": {"enabled": True, "silent_minutes": 1440}}
    if name in devs:
        r = call("PUT", f"/collect/devices/{devs[name]['id']}", body)
    else:
        r = call("POST", "/collect/devices", body)
    print(name, "ERR " + str(r) if "_err" in r else "ok", json.dumps(r.get("apply"), ensure_ascii=False)[:200] if "_err" not in r else "")

# 기존 장비: 내장 파서 지정 (사용자 지정 CSV 파서 → paloalto 내장 파서, 이 서버 자체 → linux)
for name, pid in (("pa-vm-201-test", "paloalto"), ("lab-self", "linux")):
    d = devs.get(name)
    if not d:
        continue
    body = {k: v for k, v in d.items() if k not in ("id", "created_at", "updated_at")}
    body["parser_id"] = pid
    if body.get("snmp") and body["snmp"].get("community") == "********":
        pass  # 서버가 마스킹 값을 기존 값으로 유지
    r = call("PUT", f"/collect/devices/{d['id']}", body)
    print(name, "->", pid, "ERR " + str(r) if "_err" in r else "ok")
