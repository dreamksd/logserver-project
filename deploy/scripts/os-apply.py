#!/usr/bin/env python3
"""deploy/opensearch/api/*.json (236 서버에서 export 한 실설정) → 신규 OpenSearch 에 적용.

사용법: python3 os-apply.py [--dry-run]
 - 관리자 인증서(plugins.security.authcz.admin_dn)로 인증하므로 비밀번호가 필요 없다.
 - 적용 순서: snapshot repo → ingest pipeline → component template → index template → ISM → SM → security roles → rolesmapping
 - 내부 사용자(internalusers)는 비밀번호가 필요하므로 적용하지 않는다(README 4.3 참고).
 - 환경 변수: SIEM_OS(기본 https://__SIEM_IP__:9200, retarget.sh 로 치환), SIEM_CA, SIEM_ADMIN_CERT, SIEM_ADMIN_KEY
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "opensearch", "api")
OS = os.environ.get("SIEM_OS", "https://__SIEM_IP__:9200")
CTX = ssl.create_default_context(cafile=os.environ.get("SIEM_CA", "/etc/siem/root-ca.pem"))
CTX.load_cert_chain(os.environ.get("SIEM_ADMIN_CERT", "/etc/opensearch/certs/admin.pem"),
                    os.environ.get("SIEM_ADMIN_KEY", "/etc/opensearch/certs/admin-key.pem"))
DRY = "--dry-run" in sys.argv
FAIL = 0


def load(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return json.load(f)


def put(path, body, method="PUT"):
    global FAIL
    if DRY:
        print(f"[dry] {method} {path}")
        return
    req = urllib.request.Request(OS + path, method=method, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            print(f"[ok]  {method} {path} {r.status}")
    except urllib.error.HTTPError as e:
        FAIL += 1
        print(f"[ERR] {method} {path} {e.code} {e.read().decode()[:300]}")


def strip(d, *keys):
    return {k: v for k, v in d.items() if k not in keys}


for name, body in load("snapshot_repos.json").items():
    put(f"/_snapshot/{name}", strip(body, "uuid"))
for pid, body in load("ingest_pipelines.json").items():
    put(f"/_ingest/pipeline/{pid}", body)
for t in load("component_templates.json")["component_templates"]:
    put(f"/_component_template/{t['name']}", t["component_template"])
for t in load("index_templates.json")["index_templates"]:
    put(f"/_index_template/{t['name']}", t["index_template"])
for p in load("ism_policies.json")["policies"]:
    put(f"/_plugins/_ism/policies/{p['_id']}",
        {"policy": strip(p["policy"], "policy_id", "last_updated_time", "schema_version")})
for p in load("sm_policies.json")["policies"]:
    put(f"/_plugins/_sm/policies/{p['_id']}",
        strip(p["sm_policy"], "name", "schema_version", "last_updated_time", "enabled_time"))
for name, body in load("security_roles.json").items():
    put(f"/_plugins/_security/api/roles/{name}", strip(body, "reserved", "hidden", "static"))
for name, body in load("security_rolesmapping.json").items():
    if body.get("reserved") or body.get("hidden"):
        continue  # kibana_server 등 예약 매핑은 기본값 유지
    put(f"/_plugins/_security/api/rolesmapping/{name}", strip(body, "reserved", "hidden", "description"))

print("완료" if not FAIL else f"실패 {FAIL}건")
sys.exit(1 if FAIL else 0)
