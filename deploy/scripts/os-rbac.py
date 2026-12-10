#!/usr/bin/env python3
"""⑤ 07-access-control 15.2.1~15.2.2 — OpenSearch Security 역할·매핑 (REST API, 비파괴: 기존 매핑 병합)
admin 인증서로 호출. 테스트 내부 사용자 비밀번호는 /root/siem-secrets/os-test-users.txt (root 600) 에만 저장, 출력 안 함.
"""
import json, os, secrets, ssl, string, sys, urllib.request

U = "https://__SIEM_IP__:9200"
CTX = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
CTX.load_cert_chain("/etc/opensearch/certs/admin.pem", "/etc/opensearch/certs/admin-key.pem")


def api(method, path, body=None):
    req = urllib.request.Request(U + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


LOGS = ["fw-*", "security-*", "system-*", "network-*", "app-*", "unknown-syslog-*", "logs-*"]
SIEM_RO = ["siem-alerts-*", "siem-parse-failed-*", "siem-incidents*", "siem-health-*"]
READ = ["read", "indices:admin/mappings/get", "indices:data/read/point_in_time/create",
        "indices:data/read/point_in_time/delete"]
# DLS 사용자 속성: 내부 사용자 attr.internal.* (테스트) — AD 연동 시 ${attr.ldap.department} 로 교체 (15.3)
DLS_DEPT = '{"terms": {"siem.asset.owner": ["${attr.internal.department}"]}}'
ALERT_RO = ["cluster:admin/opendistro/alerting/alerts/get", "cluster:admin/opendistro/alerting/monitor/get",
            "cluster:admin/opendistro/alerting/monitor/search"]

ROLES = {
    "siem_admin": {  # 15.2: 클러스터·전 인덱스 관리 — Security 설정은 restapi 역할(all_access/security_rest_api_access) 전용이라 제외됨
        "description": "SIEM 관리자 — 클러스터/인덱스 관리 (Security 설정 제외)",
        "cluster_permissions": ["cluster_all"],
        "index_permissions": [{"index_patterns": ["*"], "allowed_actions": ["indices_all"]}],
        "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_write"]}]},
    "siem_secmgr": {
        "description": "보안관리자 — 전 로그 읽기, 경보·Detector 관리(사전정의 역할 병행 매핑), 보고서",
        "cluster_permissions": ["cluster_composite_ops_ro"] + ALERT_RO,
        "index_permissions": [{"index_patterns": LOGS + SIEM_RO + ["siem-audit-api-*"], "allowed_actions": READ}],
        "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_write"]}]},
    "siem_analyst": {
        "description": "관제 담당자 — 로그·경보 읽기, 경보 Ack, 대시보드 조회",
        "cluster_permissions": ["cluster_composite_ops_ro", "cluster:admin/opendistro/alerting/alerts/ack"] + ALERT_RO,
        "index_permissions": [{"index_patterns": LOGS + SIEM_RO, "allowed_actions": READ}],
        "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}]},
    "siem_operator_network": {
        "description": "네트워크 운영자 — network-*/fw-* 읽기 + DLS 담당 부서 자산만",
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{"index_patterns": ["network-*", "fw-*"], "allowed_actions": ["read"], "dls": DLS_DEPT}],
        "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}]},
    "siem_operator_server": {
        "description": "서버 운영자 — system-* 읽기 + DLS 담당 부서 자산만",
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{"index_patterns": ["system-*"], "allowed_actions": ["read"], "dls": DLS_DEPT}],
        "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}]},
    "siem_viewer": {
        "description": "조회 사용자 — 대시보드 읽기 전용, event.original 비노출(FLS), user.name 해시 마스킹",
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{"index_patterns": ["fw-*", "security-*", "system-*", "network-*", "app-*", "siem-alerts-*"],
                               "allowed_actions": ["read"], "fls": ["~event.original"],
                               "masked_fields": ["user.name", "source.ip::/\\.\\d+$/::.***"]}],
        "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}]},
    "siem_auditor": {
        "description": "감사자 — siem-audit-*(Security 감사 + SOC API 감사) 읽기",
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{"index_patterns": ["siem-audit-*"], "allowed_actions": READ}],
        "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}]},
}
G = {k: f"SG-SIEM-{k}" for k in ["Admin", "SecMgr", "Analyst", "NetOps", "SysOps", "Viewer", "Auditor"]}
MAP = {  # 15.2.2 — all_access 는 SG-SIEM-Admin 대신 siem_admin 에 매핑 (break-glass 만 all_access: 운영 권고)
    "siem_admin": [G["Admin"]], "siem_secmgr": [G["SecMgr"]], "siem_analyst": [G["Analyst"]],
    "siem_operator_network": [G["NetOps"]], "siem_operator_server": [G["SysOps"]],
    "siem_viewer": [G["Viewer"]], "siem_auditor": [G["Auditor"]],
    "alerting_ack_alerts": [G["Analyst"]],
    "alerting_read_access": [G["Analyst"], G["Viewer"]],
    "security_analytics_read_access": [G["Analyst"], G["SecMgr"]],
    "alerting_full_access": [G["SecMgr"], G["Admin"]],
    "security_analytics_full_access": [G["SecMgr"], G["Admin"]],
    "notifications_read_access": [G["Analyst"], G["SecMgr"]],
    "reports_read_access": [G["Analyst"], G["Viewer"], G["SecMgr"]],
    "kibana_user": [G[k] for k in ["Admin", "SecMgr", "Analyst", "NetOps", "SysOps", "Viewer", "Auditor"]],
}
TEST_USERS = {  # 테스트 내부 사용자 (AD 연동 전 검증용) — 운영 전 삭제
    "t-os-analyst": ([G["Analyst"]], {}), "t-os-viewer": ([G["Viewer"]], {}),
    "t-os-sysops": ([G["SysOps"]], {"department": "보안운영팀"}), "t-os-netops": ([G["NetOps"]], {"department": "network"}),
    "t-os-auditor": ([G["Auditor"]], {}), "t-os-secmgr": ([G["SecMgr"]], {}),
}


def pw():
    a = string.ascii_letters + string.digits + "!@#%^*-_=+"
    while True:
        p = "".join(secrets.choice(a) for _ in range(20))
        if all(any(c in s for c in p) for s in (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#%^*-_=+")):
            return p


def main():
    _, existing_roles = api("GET", "/_plugins/_security/api/roles")
    for name, body in ROLES.items():
        st, r = api("PUT", f"/_plugins/_security/api/roles/{name}", body)
        print(f"role {name:24s} {st} {r.get('status')} {'(갱신)' if name in existing_roles else '(신규)'}")
    _, cur = api("GET", "/_plugins/_security/api/rolesmapping")
    for role, groups in MAP.items():
        m = cur.get(role, {})
        if m.get("reserved") and role not in cur:
            continue
        body = {"backend_roles": sorted(set(m.get("backend_roles", [])) | set(groups)),
                "users": m.get("users", []), "hosts": m.get("hosts", [])}
        if role in cur and set(body["backend_roles"]) == set(m.get("backend_roles", [])):
            print(f"map  {role:32s} 변경 없음"); continue
        st, r = api("PUT", f"/_plugins/_security/api/rolesmapping/{role}", body)
        print(f"map  {role:32s} {st} {r.get('status')} backend_roles={body['backend_roles']} users={body['users']}")
    f = "/root/siem-secrets/os-test-users.txt"
    saved = dict(l.strip().split("=", 1) for l in open(f) if "=" in l) if os.path.exists(f) else {}
    _, users = api("GET", "/_plugins/_security/api/internalusers")
    for u, (br, attrs) in TEST_USERS.items():
        if u not in users or u not in saved:
            saved[u] = saved.get(u) or pw()
            st, r = api("PUT", f"/_plugins/_security/api/internalusers/{u}",
                        {"password": saved[u], "backend_roles": br, "attributes": attrs,
                         "description": "⑤ RBAC 검증용 테스트 계정 — 운영 전 삭제"})
            print(f"user {u:14s} {st} {r.get('status')} backend_roles={br} attrs={attrs}")
        else:
            print(f"user {u:14s} 이미 존재")
    old = os.umask(0o077)
    with open(f, "w") as fh:
        fh.writelines(f"{k}={v}\n" for k, v in saved.items())
    os.umask(old); os.chmod(f, 0o600)


if __name__ == "__main__":
    main()
