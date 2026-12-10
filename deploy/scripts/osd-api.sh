#!/bin/bash
# 사용: osd-api.sh METHOD PATH [curl args...] — admin 비밀번호는 파일에서 읽고 출력하지 않음
PW=$(grep -E "^admin[:= ]" /root/siem-secrets/opensearch-users.txt | head -1 | sed -E "s/^admin[:= ]+//")
M=$1; P=$2; shift 2
curl -s -u "admin:$PW" -X "$M" -H "osd-xsrf: true" "http://127.0.0.1:5601$P" "$@"
