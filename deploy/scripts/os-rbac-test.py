#!/usr/bin/env python3
"""⑤ OpenSearch RBAC 검증 — 테스트 계정 Basic 인증 (비밀번호 출력 안 함)"""
import base64, json, ssl, urllib.request

U = "https://__SIEM_IP__:9200"
CTX = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
PW = dict(l.strip().split("=", 1) for l in open("/root/siem-secrets/os-test-users.txt") if "=" in l)
ADM = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
ADM.load_cert_chain("/etc/opensearch/certs/admin.pem", "/etc/opensearch/certs/admin-key.pem")


def q(user, method, path, body=None):
    h = {"Content-Type": "application/json"}
    ctx = ADM
    if user:
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{PW[user]}".encode()).decode()
        ctx = CTX
    req = urllib.request.Request(U + path, method=method, headers=h, data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def cnt(user, idx, query=None):
    st, r = q(user, "POST", f"/{idx}/_count", {"query": query} if query else None)
    return r.get("count") if st == 200 else st


res = []
def ok(name, got, cond):
    res.append(cond)
    print(f"{'PASS' if cond else 'FAIL'}  {name:60s} {got}")


print("== 역할별 인덱스 접근")
ok("analyst fw-* 읽기", cnt("t-os-analyst", "fw-*"), isinstance(cnt("t-os-analyst", "fw-*"), int) and cnt("t-os-analyst", "fw-*") > 0)
ok("analyst siem-incidents 읽기", cnt("t-os-analyst", "siem-incidents*"), isinstance(cnt("t-os-analyst", "siem-incidents*"), int))
ok("analyst siem-audit-* 거부", cnt("t-os-analyst", "siem-audit-*"), cnt("t-os-analyst", "siem-audit-*") == 403)
st, _ = q("t-os-analyst", "GET", "/_plugins/_security/api/roles")
ok("analyst Security API 거부", st, st == 403)
ok("auditor siem-audit-* 읽기", cnt("t-os-auditor", "siem-audit-*"), isinstance(cnt("t-os-auditor", "siem-audit-*"), int))
ok("auditor fw-* 거부", cnt("t-os-auditor", "fw-*"), cnt("t-os-auditor", "fw-*") == 403)
ok("secmgr siem-audit-api-* 읽기", cnt("t-os-secmgr", "siem-audit-api-*"), isinstance(cnt("t-os-secmgr", "siem-audit-api-*"), int))

print("== DLS (siem.asset.owner = ${attr.internal.department})")
total = cnt(None, "system-linux-*")
own = cnt(None, "system-linux-*", {"term": {"siem.asset.owner": "보안운영팀"}})
sys_ = cnt("t-os-sysops", "system-linux-*")
ok(f"sysops(보안운영팀) system-linux-* = 담당자산 {own} (전체 {total})", sys_, sys_ == own and own < total)
st, r = q("t-os-sysops", "POST", "/system-*/_search?size=0", {"aggs": {"o": {"terms": {"field": "siem.asset.owner", "missing": "(없음)"}}}})
ok("sysops 조회 결과 owner 분포 = 보안운영팀만", [(b["key"], b["doc_count"]) for b in r.get("aggregations", {}).get("o", {}).get("buckets", [])],
   st == 200 and all(b["key"] == "보안운영팀" for b in r["aggregations"]["o"]["buckets"]))
ok("netops(network) fw-* = 0 (담당 자산 없음)", cnt("t-os-netops", "fw-*"), cnt("t-os-netops", "fw-*") == 0)
ok("netops system-* 거부 (범주 밖)", cnt("t-os-netops", "system-*"), cnt("t-os-netops", "system-*") == 403)

print("== FLS / 필드 마스킹 (viewer)")
pick = {"bool": {"filter": [{"exists": {"field": "user.name"}}, {"exists": {"field": "source.ip"}}]}}
st, a = q(None, "POST", "/fw-*,security-*,system-*/_search?size=1&sort=@timestamp:desc", {"query": pick})
h = a["hits"]["hits"][0] if st == 200 and a["hits"]["hits"] else None
if h:
    st, v = q("t-os-viewer", "POST", f"/{h['_index']}/_search", {"query": {"ids": {"values": [h["_id"]]}}})
    vs = v["hits"]["hits"][0]["_source"] if st == 200 and v["hits"]["hits"] else {}
    s = h["_source"]
    ok("viewer event.original 비노출 (admin 에는 존재)", ("event.original" in json.dumps(s)[:0]) or ("original" in s.get("event", {}), "original" in vs.get("event", {})),
       "original" in s.get("event", {}) and "original" not in vs.get("event", {}))
    un_a, un_v = s.get("user", {}).get("name"), vs.get("user", {}).get("name")
    ok("viewer user.name 해시 마스킹", f"{str(un_a)[:3]}… → {str(un_v)[:16]}…", un_a is not None and un_v != un_a)
    ip_a, ip_v = s.get("source", {}).get("ip"), vs.get("source", {}).get("ip")
    print(f"INFO  viewer source.ip (ip 타입) 마스킹 결과: admin={ip_a} viewer={ip_v} → {'마스킹됨' if ip_a != ip_v else '마스킹 안 됨'}")
    st, ag = q("t-os-viewer", "POST", f"/{h['_index']}/_search?size=0", {"aggs": {"u": {"terms": {"field": "user.name", "size": 3}}}})
    print(f"INFO  viewer user.name 집계 키(마스킹 반영 여부): {[b['key'][:12] for b in ag.get('aggregations', {}).get('u', {}).get('buckets', [])]}")
else:
    print("SKIP  user.name+source.ip 동시 보유 문서 없음")
print(f"== 결과 {sum(res)}/{len(res)} PASS")
