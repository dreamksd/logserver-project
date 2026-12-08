#!/usr/bin/env python3
"""OpenSearch 내부 사용자 비밀번호 변경 + /root/siem-secrets/opensearch-users.txt 갱신.
사용법: python3 /root/siem-set-password.py [계정명]   (기본: admin)
 - 입력한 비밀번호는 화면/셸 기록에 남지 않는다.
 - 서비스 계정(kibanaserver, vector_writer, telegraf_writer, logplatform_api)은 서비스 설정도 바꿔야 하므로 거부한다."""
import base64, getpass, json, os, ssl, sys, tempfile, urllib.request, urllib.error

H = "https://__SIEM_IP__:9200"
SECRETS = os.environ.get("SIEM_SECRETS", "/root/siem-secrets/opensearch-users.txt")
CTX = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
# admin 인증서(plugins.security.authcz.admin_dn)로 인증 → 현재 비밀번호를 몰라도 재설정 가능
CTX.load_cert_chain("/etc/opensearch/certs/admin.pem", "/etc/opensearch/certs/admin-key.pem")
SERVICE = {"kibanaserver", "vector_writer", "telegraf_writer", "logplatform_api"}

def load():
    return dict(l.rstrip("\n").split("=", 1) for l in open(SECRETS) if "=" in l)

def call(method, path, user=None, pw=None, body=None):
    hdr = {"Content-Type": "application/json"}
    ctx = CTX
    if user:   # basic auth 확인용(새 비밀번호 로그인 검증)은 인증서 없이
        hdr["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        ctx = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(H + path, data=data, method=method, headers=hdr)
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try: return e.code, json.loads(txt)
        except Exception: return e.code, {"message": txt}

user = sys.argv[1] if len(sys.argv) > 1 else "admin"
if user in SERVICE:
    sys.exit(f"[중단] {user}는 서비스 계정입니다. 서비스 설정도 함께 바꿔야 하므로 이 스크립트로 바꾸지 않습니다.")
pw = load() if os.path.exists(SECRETS) else {}
st, _ = call("GET", "/_plugins/_security/api/internalusers/admin")
if st != 200:
    sys.exit(f"[중단] admin 인증서로 Security API 접근 실패 (HTTP {st}).")

new1 = getpass.getpass(f"{user} 새 비밀번호: ")
new2 = getpass.getpass("한 번 더 입력: ")
if new1 != new2:
    sys.exit("[중단] 두 번 입력한 값이 다릅니다.")
if len(new1) < 8:
    sys.exit("[중단] 8자 이상이어야 합니다. (대·소문자, 숫자, 특수문자를 섞은 강한 비밀번호 권장)")

# 기존 사용자 정보(backend_roles 등) 유지하며 비밀번호만 변경
st, cur = call("GET", f"/_plugins/_security/api/internalusers/{user}")
if st != 200:
    sys.exit(f"[중단] 사용자 {user}를 찾을 수 없습니다 (HTTP {st}).")
st, res = call("PATCH", f"/_plugins/_security/api/internalusers/{user}", body=
               [{"op": "add", "path": "/password", "value": new1}])
if st != 200:
    sys.exit(f"[실패] HTTP {st}: {res.get('message', res)}\n  → 'weak password'면 더 길고 복잡한 비밀번호로 다시 시도하세요.")

st, _ = call("GET", "/_plugins/_security/authinfo", user, new1)
if st != 200:
    sys.exit(f"[경고] 변경은 됐지만 새 비밀번호 로그인 확인 실패 (HTTP {st}). 파일은 갱신하지 않았습니다.")

pw[user] = new1
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(SECRETS))
with os.fdopen(fd, "w") as f:
    f.write("".join(f"{k}={v}\n" for k, v in pw.items()))
os.chmod(tmp, 0o600); os.replace(tmp, SECRETS)
print(f"[완료] {user} 비밀번호 변경, 로그인 확인, {SECRETS} 갱신")
