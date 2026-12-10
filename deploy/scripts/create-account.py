#!/usr/bin/env python3
"""실사용 관리자 계정 발급(포털 siem_admin + OpenSearch SG-SIEM-Admin) + 테스트 계정(t-*, t-os-*) 삭제.
사용법: python3 create-account.py <username> <부서>
비밀번호는 /root/siem-secrets/<username>.txt(root 600)에만 저장하고 화면에 출력하지 않는다."""
import base64, json, os, secrets, ssl, string, subprocess, sys, urllib.request

sys.path.insert(0, "/opt/log-platform/backend")
U = "https://__SIEM_IP__:9200"
ADM = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
ADM.load_cert_chain("/etc/opensearch/certs/admin.pem", "/etc/opensearch/certs/admin-key.pem")
if len(sys.argv) != 3:
    raise SystemExit("사용법: create-account.py <username> <부서>")
USER, DEPT = sys.argv[1], sys.argv[2]
DISP = USER
F = f"/root/siem-secrets/{USER}.txt"


def os_api(method, path, body=None, ctx=ADM, auth=None):
    h = {"Content-Type": "application/json"}
    if auth:
        h["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    req = urllib.request.Request(U + path, method=method, headers=h, data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def pw():
    a = string.ascii_letters + string.digits + "!@#%^*-_=+"
    while True:
        p = "".join(secrets.choice(a) for _ in range(20))
        if all(any(c in s for c in p) for s in (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#%^*-_=+")):
            return p


def psql(sql, *vars_):
    args = ["sudo", "-u", "logplatform", "psql", "-d", "siem", "-q", "-At", "-v", "ON_ERROR_STOP=1"]
    for i, v in enumerate(vars_):
        args += ["-v", f"v{i}={v}"]
    r = subprocess.run(args, input=sql, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr.strip())
    return r.stdout.strip()


saved = dict(l.strip().split("=", 1) for l in open(F) if "=" in l) if os.path.exists(F) else {}
portal_pw = saved.get("portal") or pw()
os_pw = saved.get("opensearch") or pw()
old = os.umask(0o077)
with open(F, "w") as fh:
    fh.write(f"# {USER} 초기 비밀번호 — 포털은 최초 로그인 시 변경 강제, OpenSearch는 Dashboards 계정 메뉴에서 변경\n"
             f"portal={portal_pw}\nopensearch={os_pw}\n")
os.umask(old); os.chmod(F, 0o600)

# 1) SOC 포털 (siem_admin, 최초 로그인 시 비밀번호 변경 강제) + 관제 인력(analysts, lead) 연결
h = subprocess.run(["sudo", "-u", "logplatform", "env", "PYTHONPATH=/opt/log-platform/backend",
                    "/opt/log-platform/venv/bin/python", "-c",
                    "import sys;from app.services.auth import hash_password;print(hash_password(sys.stdin.read()))"],
                   input=portal_pw, capture_output=True, text=True, check=True).stdout.strip()
r = psql("""INSERT INTO users (username, display, role, password_hash, department, must_change_pw, password_changed_at, created_by)
            VALUES (:'v0', :'v1', 'siem_admin', :'v2', :'v3', true, now(), 'bootstrap')
            ON CONFLICT (username) DO NOTHING RETURNING username;
            INSERT INTO analysts (username, display, role) VALUES (:'v0', :'v1', 'lead') ON CONFLICT (username) DO NOTHING;""",
         USER, DISP, h, DEPT)
print("portal user:", "created" if r else "already exists")

# 2) OpenSearch 내부 사용자 (SG-SIEM-Admin → siem_admin + alerting/security_analytics full + kibana_user)
st, res = os_api("GET", f"/_plugins/_security/api/internalusers/{USER}")
if st == 404:
    st, res = os_api("PUT", f"/_plugins/_security/api/internalusers/{USER}",
                     {"password": os_pw, "backend_roles": ["SG-SIEM-Admin"], "attributes": {"department": DEPT},
                      "description": f"{DISP} — 관리자 ({DEPT})"})
    print("opensearch user:", st, res.get("status"))
else:
    print("opensearch user: already exists")

# 3) 검증: 로그인 / 비밀번호 변경 전 권한 제한 / OpenSearch 역할
def http(method, url, body=None, token=None):
    h_ = {"Content-Type": "application/json"}
    if token:
        h_["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, method=method, headers=h_, data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(req, timeout=20) as r_:
            return r_.status, json.loads(r_.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

B = "http://127.0.0.1:8000/api/v1"
st, d = http("POST", f"{B}/auth/login", {"username": USER, "password": portal_pw})
tok = d.get("access_token")
print("portal login:", st, "must_change_pw =", d.get("user", {}).get("must_change_pw"))
print("  /auth/me:", http("GET", f"{B}/auth/me", token=tok)[0], "(허용)")
print("  /incidents (변경 전):", http("GET", f"{B}/incidents?limit=1", token=tok)[0], "(기대 403)")
print("  /auth/users (변경 전):", http("GET", f"{B}/auth/users", token=tok)[0], "(기대 403)")
if tok:
    http("POST", f"{B}/auth/logout", token=tok)
CTX = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
st, a = os_api("GET", "/_plugins/_security/authinfo", ctx=CTX, auth=f"{USER}:{os_pw}")
print("opensearch authinfo:", st, "roles =", sorted(a.get("roles", [])), "attrs =", a.get("custom_attribute_names"))

# 4) 테스트 계정 삭제 (포털 t-*, OpenSearch t-os-*)
print("portal test users deleted:", psql("""WITH d AS (DELETE FROM users WHERE username LIKE 't-%' AND created_by = 'bootstrap' RETURNING username)
                                           SELECT coalesce(string_agg(username, ','), '-') FROM d;"""))
st, users = os_api("GET", "/_plugins/_security/api/internalusers")
for u in sorted(k for k in users if k.startswith("t-os-")):
    print("opensearch test user deleted:", u, os_api("DELETE", f"/_plugins/_security/api/internalusers/{u}")[0])
if os.path.exists("/root/siem-secrets/os-test-users.txt"):
    os.remove("/root/siem-secrets/os-test-users.txt")
