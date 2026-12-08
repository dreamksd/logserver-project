#!/bin/bash
# ⑤ RBAC 검증 — 비밀번호·토큰·키 원문은 출력하지 않는다 (상태코드·비밀 아닌 필드만)
B=http://127.0.0.1:8000/api/v1
F=/root/siem-secrets/soc-admin.txt
pw() { grep "^$1=" $F | cut -d= -f2-; }
J() { python3 -c "import sys,json;d=json.load(sys.stdin);print(d$1)" 2>/dev/null; }
login() { curl -s -H 'Content-Type: application/json' $B/auth/login \
  -d "$(python3 -c 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$1" "$(pw $1)")"; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
ok() { [ "$2" = "$3" ] && r=PASS || r="FAIL(기대 $3)"; printf '%-58s %s  %s\n' "$1" "$2" "$r"; }
declare -A TK
for u in socadmin t-secmgr t-analyst t-operator t-viewer t-auditor; do TK[$u]=$(login $u | J "['access_token']"); done
H() { echo "Authorization: Bearer ${TK[$1]}"; }
INC=$(curl -s -H "$(H socadmin)" "$B/incidents?limit=1" | J "['incidents'][0]['incident_no']")
echo "== 1. 로그인/토큰 (테스트 사고 ${INC:-없음})"
for u in socadmin t-secmgr t-analyst t-operator t-viewer t-auditor; do
  printf '  %-11s ' $u; curl -s -H "$(H $u)" $B/auth/me | J "['role'], len(d['permissions'])" ; done
R=$(login t-analyst); A=$(echo "$R" | J "['access_token']"); RF=$(echo "$R" | J "['refresh_token']")
N=$(curl -s -H 'Content-Type: application/json' $B/auth/refresh -d "{\"refresh_token\":\"$RF\"}")
A2=$(echo "$N" | J "['access_token']")
ok "refresh 재발급" "$( [ -n "$A2" ] && echo 200 || echo ERR)" 200
ok "refresh 토큰 재사용(1회용) 거부" "$(code -H 'Content-Type: application/json' $B/auth/refresh -d "{\"refresh_token\":\"$RF\"}")" 401
ok "logout" "$(code -X POST -H "Authorization: Bearer $A2" $B/auth/logout)" 200
ok "logout 후 access 토큰 거부(jti 폐기)" "$(code -H "Authorization: Bearer $A2" $B/auth/me)" 401
ok "위조 토큰 거부" "$(code -H "Authorization: Bearer ${A}x" $B/auth/me)" 401
ok "인증 없음 거부" "$(code $B/incidents)" 401
echo "== 2. 역할별 권한"
ok "viewer  사고 조회 거부 (보고서·현황만)" "$(code -H "$(H t-viewer)" $B/incidents?limit=1)" 403
ok "viewer  MITRE 조회" "$(code -H "$(H t-viewer)" $B/mitre/matrix)" 200
ok "viewer  POST 메모 거부" "$(code -H "$(H t-viewer)" -H 'Content-Type: application/json' $B/incidents/$INC/notes -d '{"note":"x"}')" 403
ok "analyst CLOSED 종결 거부 (incident:close 없음)" "$(code -H "$(H t-analyst)" -H 'Content-Type: application/json' $B/incidents/$INC/transition -d '{"to":"CLOSED","note":"x"}')" 403
ok "analyst 사용자관리 거부" "$(code -H "$(H t-analyst)" $B/auth/users)" 403
ALL=$(curl -s -H "$(H socadmin)" "$B/incidents?limit=1000" | J "['incidents'].__len__()")
OPN=$(curl -s -H "$(H t-operator)" "$B/incidents?limit=1000" | J "['incidents'].__len__()")
ok "operator(network) 사고 범위 — 담당 자산 없음 → 0건 (전체 $ALL)" "$OPN" 0
ok "operator 범위 밖 사고 상세 → 404" "$(code -H "$(H t-operator)" $B/incidents/$INC)" 404
ok "operator 범위 밖 메모 → 404" "$(code -H "$(H t-operator)" -H 'Content-Type: application/json' $B/incidents/$INC/notes -d '{"note":"x"}')" 404
DEPT=$(sudo -u logplatform psql -d siem -Atc "select a.owner_dept from incidents i join assets a on ('ip:'||host(a.ip))=any(i.entities) or ('host:'||a.hostname)=any(i.entities) where a.owner_dept is not null group by 1 order by count(*) desc limit 1")
if [ -n "$DEPT" ]; then
  EXP=$(sudo -u logplatform psql -d siem -Atc "select count(*) from incidents i where exists (select 1 from assets s where s.owner_dept='$DEPT' and (('ip:'||host(s.ip))=any(i.entities) or ('host:'||s.hostname)=any(i.entities)))")
  curl -s -o /dev/null -X PATCH -H "$(H socadmin)" -H 'Content-Type: application/json' $B/auth/users/t-operator -d "{\"department\":\"$DEPT\"}"
  TK[t-operator]=$(login t-operator | J "['access_token']")
  ok "operator(부서=$DEPT) 담당 자산 사고만 조회" "$(curl -s -H "$(H t-operator)" "$B/incidents?limit=1000" | J "['incidents'].__len__()")" "$EXP"
  curl -s -o /dev/null -X PATCH -H "$(H socadmin)" -H 'Content-Type: application/json' $B/auth/users/t-operator -d '{"department":"network"}'
fi
ok "operator 헬스 조회" "$(code -H "$(H t-operator)" $B/soc/health)" 200
ok "auditor 감사로그 조회" "$(code -H "$(H t-auditor)" "$B/audit?limit=1")" 200
ok "auditor 사고 메모 거부" "$(code -H "$(H t-auditor)" -H 'Content-Type: application/json' $B/incidents/$INC/notes -d '{"note":"x"}')" 403
ok "secmgr 권한재검토 조회" "$(code -H "$(H t-secmgr)" $B/auth/review)" "$(curl -s -H "$(H t-secmgr)" $B/auth/me | python3 -c 'import sys,json;p=json.load(sys.stdin)["permissions"];print(200 if "*" in p or "user:admin" in p else 403)')"
ok "admin   사용자 목록" "$(code -H "$(H socadmin)" $B/auth/users)" 200
S=$(curl -s -H "$(H t-analyst)" -H 'Content-Type: application/json' $B/soc/suppressions -d '{"rule_id":"DET-001","field":"source.ip","value":"192.0.2.250","reason":"rbac-test-pending","expires_days":1}')
ok "analyst 억제 생성 → 승인대기(enabled=false)" "$(echo "$S" | J "['enabled']")" False
echo "== 3. API Key (scope·IP·만료)"
K=$(curl -s -H "$(H socadmin)" -H 'Content-Type: application/json' $B/auth/apikeys -d '{"name":"rbac-test-'$(date +%s)'","scopes":["incident:read"],"allowed_ips":["127.0.0.1/32"],"expires_days":1}')
KEY=$(echo "$K" | J "['api_key']"); KID=$(echo "$K" | J "['id']")
[ -z "$KEY" ] && echo "  key 발급 실패: $(echo "$K" | head -c 200)"
ok "key scope 내 GET /incidents" "$(code -H "X-API-Key: $KEY" $B/incidents?limit=1)" 200
ok "key scope 밖 POST 메모 거부" "$(code -H "X-API-Key: $KEY" -H 'Content-Type: application/json' $B/incidents/$INC/notes -d '{"note":"x"}')" 403
ok "key 허용 IP 밖(__SIEM_IP__) 거부" "$(code -H "X-API-Key: $KEY" http://__SIEM_IP__:8000/api/v1/incidents?limit=1)" 403
ok "key 폐기" "$(code -X DELETE -H "$(H socadmin)" $B/auth/apikeys/$KID)" 200
ok "폐기된 key 거부" "$(code -H "X-API-Key: $KEY" $B/incidents?limit=1)" 401
ok "기존 env 관리키 호환" "$(code -H "X-API-Key: $(grep ^ADMIN_API_KEYS= /etc/log-platform/api.env | cut -d= -f2- | tr -d "\"'" | cut -d, -f1)" $B/incidents?limit=1)" 200
echo "== 4. 계정 잠금 (5회 실패 → 15분)"
for i in 1 2 3 4 5; do c=$(code -H 'Content-Type: application/json' $B/auth/login -d '{"username":"t-viewer","password":"wrong-password"}'); done
ok "5회 실패 후 올바른 비밀번호도 잠금" "$(login t-viewer >/dev/null; code -H 'Content-Type: application/json' $B/auth/login -d "$(python3 -c 'import json,sys;print(json.dumps({"username":"t-viewer","password":sys.argv[1]}))' "$(pw t-viewer)")")" 423
ok "admin 잠금 해제" "$(code -X PATCH -H "$(H socadmin)" -H 'Content-Type: application/json' $B/auth/users/t-viewer -d '{"unlock":true}')" 200
ok "해제 후 로그인" "$(code -H 'Content-Type: application/json' $B/auth/login -d "$(python3 -c 'import json,sys;print(json.dumps({"username":"t-viewer","password":sys.argv[1]}))' "$(pw t-viewer)")")" 200
echo "== 5. 감사 기록"
sleep 2
sudo -u logplatform psql -d siem -Atc "select count(*), count(*) filter (where status in (401,403,423)) from audit_logs where at > now() - interval '5 minutes'" | awk -F'|' '{print "  PG audit_logs 최근5분: 전체 "$1", 거부 "$2}'
sudo -u logplatform psql -d siem -Atc "update audit_logs set actor='x' where id=(select max(id) from audit_logs)" 2>&1 | head -1 | sed 's/^/  PG append-only 변조 시도: /'
C="--cacert /etc/siem/root-ca.pem --cert /etc/opensearch/certs/admin.pem --key /etc/opensearch/certs/admin-key.pem"
curl -s $C "https://__SIEM_IP__:9200/siem-audit-api-*/_count" | J "['count']" | sed 's/^/  OS siem-audit-api-* 문서: /'
curl -s $C "https://__SIEM_IP__:9200/siem-audit-api-*/_search?size=1&sort=@timestamp:desc" | python3 -c 'import sys,json;h=json.load(sys.stdin)["hits"]["hits"][0]["_source"];a=h["siem"]["audit"];print("  최신 감사:",h["user"]["name"],h["event"]["action"],h["http"]["response"]["status_code"],"body:",json.dumps(a.get("body"),ensure_ascii=False)[:120])'
echo "== 6. 정리"
SID=$(echo "$S" | J "['id']"); [ -n "$SID" ] && sudo -u logplatform psql -d siem -qc "delete from suppressions where id=$SID and reason='rbac-test-pending'" && echo "  테스트 억제 삭제"
