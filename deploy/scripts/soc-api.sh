#!/bin/bash
# 사용: soc-api.sh METHOD PATH [JSON]  — 관리 키는 api.env 에서 읽고 출력하지 않음
K=$(grep ^ADMIN_API_KEYS= /etc/log-platform/api.env | cut -d= -f2- | tr -d "\"'" | cut -d, -f1)
M=$1; P=$2; shift 2
curl -s -X "$M" -H "X-API-Key: $K" -H "X-Actor: ${ACTOR:-system}" -H "Content-Type: application/json" "http://127.0.0.1:8000/api/v1$P" ${1:+-d "$1"}
