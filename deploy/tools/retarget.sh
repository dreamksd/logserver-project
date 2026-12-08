#!/usr/bin/env bash
# deploy/ 의 자리표시자(__SIEM_IP__, __SIEM_HOST__, __OSD_WS__)를 신규 서버 값으로 일괄 치환한다.
#   사용법: tools/retarget.sh <서버 IP> <호스트명> [OSD 워크스페이스 id]
#   예)     tools/retarget.sh 10.20.30.40 opensearch-40            # 0단계 (워크스페이스 생성 전)
#           tools/retarget.sh 10.20.30.40 opensearch-40 ab12cd     # 8단계 (워크스페이스 id 확인 후)
# - 워크스페이스 id 는 OSD에서 "보안관제" 워크스페이스를 만든 뒤 주소창의 /w/<id>/ 값
# - 서버에 배치할 작업 사본에서 실행하고, 치환 결과는 git diff 로 확인 (치환본은 공개 저장소에 push 금지)
set -euo pipefail
IP=${1:?서버 IP}; HOST=${2:?호스트명(인증서 CN)}; WS=${3:-}
[[ $IP =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "IP 형식 오류: $IP" >&2; exit 2; }
[[ $HOST =~ ^[A-Za-z0-9.-]+$ ]] || { echo "호스트명 형식 오류: $HOST" >&2; exit 2; }
[[ -z $WS || $WS =~ ^[A-Za-z0-9_-]+$ ]] || { echo "워크스페이스 id 형식 오류: $WS" >&2; exit 2; }
cd "$(dirname "$0")/.."
PAT='__SIEM_IP__|__SIEM_HOST__'; [ -n "$WS" ] && PAT="$PAT|__OSD_WS__"
for f in $(grep -rlIE --exclude=retarget.sh --exclude=README.md "$PAT" . || true); do
  sed -i "s/__SIEM_IP__/$IP/g; s/__SIEM_HOST__/$HOST/g" "$f"
  [ -n "$WS" ] && sed -i "s/__OSD_WS__/$WS/g" "$f"
  echo "치환: $f"
done
echo "남은 자리표시자:"; grep -rnIE --exclude=retarget.sh --exclude=README.md '__SIEM_IP__|__SIEM_HOST__|__OSD_WS__' . | cut -c1-120 || echo "  없음"
