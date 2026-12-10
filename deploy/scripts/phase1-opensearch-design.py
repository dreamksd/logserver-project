#!/usr/bin/env python3
"""Phase 1: 설계서(docs/04-opensearch-index.md) 기준 pipeline/템플릿/ISM/SM/권한 적용 (무중단)."""
import json, ssl, base64, sys, os, time, urllib.request, urllib.error

H = "https://__SIEM_IP__:9200"
CA = "/etc/siem/root-ca.pem"
PW = dict(l.strip().split("=", 1) for l in open("/root/siem-secrets/opensearch-users.txt") if "=" in l)
AUTH = "Basic " + base64.b64encode(f"admin:{PW['admin']}".encode()).decode()
CTX = ssl.create_default_context(cafile=CA)
BK = sys.argv[1] if len(sys.argv) > 1 else "/root/siem-backup-phase1"
os.makedirs(BK, exist_ok=True)


def req(method, path, body=None, ok=(200, 201)):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(H + path, data=data, method=method,
                               headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, context=CTX, timeout=600) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        if e.code in ok:
            return e.code, json.loads(txt or "{}")
        raise SystemExit(f"FAIL {method} {path}: {e.code} {txt[:600]}")


def step(msg):
    print(f"[+] {msg}", flush=True)


# ---------- 0. 백업 ----------
step("0. 기존 템플릿/ISM 정책 백업 + 스냅샷")
for t in ("platform-logs", "platform-metrics", "platform-alerts"):
    _, j = req("GET", f"/_index_template/{t}")
    json.dump(j, open(f"{BK}/template-{t}.json", "w"), ensure_ascii=False, indent=1)
for p in ("logs-retention", "metrics-retention", "alerts-retention"):
    _, j = req("GET", f"/_plugins/_ism/policies/{p}")
    json.dump(j, open(f"{BK}/ism-{p}.json", "w"), ensure_ascii=False, indent=1)
snap = None
j = None

print("    snapshot: 이미 완료 (pre-reindex-20261207-1346)")

# ---------- 1. Ingest pipelines ----------
step("1. ingest pipeline siem-common / siem-api-reroute")
LEGACY = r"""
Map sm = ctx.siem; if (sm == null) { sm = new HashMap(); ctx.siem = sm; }
Map ob = ctx.observer; if (ob == null) { ob = new HashMap(); }
Map d = ctx.device;
if (d != null) {
  if (d.name != null && ob.name == null) ob.name = d.name;
  if (d.vendor != null && ob.vendor == null) ob.vendor = d.vendor;
  if (d.type != null && ob.type == null) ob.type = (d.type == 'server' ? 'host' : d.type);
}
Map lg = ctx.log;
if (lg != null && lg.source instanceof Map && lg.source.ip != null && ob.ip == null) ob.ip = lg.source.ip;
if (!ob.isEmpty()) ctx.observer = ob;
if (ctx.host instanceof Map && ctx.host.name != null && ctx.host.hostname == null) ctx.host.hostname = ctx.host.name;
if (lg != null && lg.syslog instanceof Map && lg.syslog.severity instanceof Map && lg.syslog.severity.code != null && sm.severity_id == null) {
  int c = ((Number) lg.syslog.severity.code).intValue();
  if (c <= 2) { sm.severity_id = 5; sm.severity = 'critical'; }
  else if (c == 3) { sm.severity_id = 4; sm.severity = 'high'; }
  else if (c == 4) { sm.severity_id = 3; sm.severity = 'medium'; }
  else if (c == 5) { sm.severity_id = 2; sm.severity = 'low'; }
  else { sm.severity_id = 1; sm.severity = 'informational'; }
}
if (ctx.event instanceof Map && ctx.event.action != null && sm.action == null) sm.action = ctx.event.action;
if (sm.parse_status == null) sm.parse_status = (ctx.tags instanceof List && ctx.tags.contains('device_parse_failure')) ? 'failed' : 'ok';
"""
req("PUT", "/_ingest/pipeline/siem-common", {
    "description": "설계서 8.7: event.id fingerprint + _id + 수집시각, 기존 log-platform 필드 → ECS/siem 정규화",
    "processors": [
        {"set": {"field": "event.ingested", "value": "{{{_ingest.timestamp}}}", "override": False}},
        {"set": {"field": "siem.ingest_time", "value": "{{{_ingest.timestamp}}}"}},
        {"script": {"lang": "painless", "source": LEGACY, "tag": "legacy-normalize"}},
        {"fingerprint": {"fields": ["observer.ip", "@timestamp", "event.original"],
                         "target_field": "event.id", "hash_method": "SHA-256@2.16.0",
                         "ignore_missing": True, "if": "ctx.event?.original != null"}},
        {"set": {"field": "_id", "value": "{{{event.id}}}", "if": "ctx.event?.id != null"}},
    ],
    "on_failure": [{"set": {"field": "siem.pipeline_error", "value": "{{{_ingest.on_failure_message}}}"}}],
})
req("PUT", "/_ingest/pipeline/siem-api-reroute", {
    "description": "log-platform REST 수집(logs-api-<dataset>-날짜) → 설계서 인덱스로 재지정",
    "processors": [
        {"script": {"lang": "painless", "source": r"""
String idx = ctx._index; int p = idx.lastIndexOf('-');
String date = idx.substring(p + 1); String ds = idx.substring('logs-api-'.length(), p);
String tgt;
if (ds == 'waf') tgt = 'security-waf'; else if (ds == 'app') tgt = 'app-biz';
else if (ds == 'vpn') tgt = 'security-vpn'; else if (ds == 'ids' || ds == 'ips') tgt = 'security-ids';
else tgt = 'app-' + ds;
if (ctx.siem == null) ctx.siem = new HashMap();
ctx.siem.log_type = tgt; ctx._index = tgt + '-' + date;
"""}},
        {"pipeline": {"name": "siem-common"}},
    ],
})
# 시뮬레이션 검증
_, sim = req("POST", "/_ingest/pipeline/siem-common/_simulate", {"docs": [{"_index": "system-linux-2026.12.07", "_source": {
    "@timestamp": "2026-12-07T04:00:00Z", "device": {"name": "lab-self", "type": "server", "vendor": "rocky"},
    "host": {"name": "h1"}, "log": {"source": {"ip": "127.0.0.1"}, "syslog": {"severity": {"code": 3}}},
    "event": {"original": "<27>test"}, "message": "test"}}]})
d0 = sim["docs"][0]["doc"]
print("    simulate _id:", d0.get("_id"), "| observer:", d0["_source"].get("observer"), "| siem:",
      {k: d0["_source"]["siem"].get(k) for k in ("severity_id", "severity", "parse_status")},
      "| err:", d0["_source"].get("siem", {}).get("pipeline_error"))

# ---------- 2. Component / Index templates ----------
step("2. component/index templates (설계서 10.2 + 호환 컴포넌트)")
req("PUT", "/_component_template/siem-settings", {"template": {"settings": {
    "index.number_of_shards": 1, "index.number_of_replicas": 0, "index.refresh_interval": "15s",
    "index.codec": "best_compression", "index.mapping.total_fields.limit": 2000,
    "index.default_pipeline": "siem-common", "index.query.default_field": ["message"],
    "index.search.slowlog.threshold.query.warn": "5s", "index.indexing.slowlog.threshold.index.warn": "2s"}}})

A = lambda p: {"type": "alias", "path": p}
ECS = {
    "dynamic_templates": [{"strings_as_keyword": {"match_mapping_type": "string",
                                                  "mapping": {"type": "keyword", "ignore_above": 1024}}}],
    "properties": {
        "@timestamp": {"type": "date"}, "message": {"type": "text"}, "tags": {"type": "keyword"},
        "event": {"properties": {k: {"type": "keyword"} for k in ("id", "code", "category", "type", "action", "outcome")} | {
            "severity": {"type": "long"}, "created": {"type": "date"}, "ingested": {"type": "date"},
            "original": {"type": "keyword", "index": False, "doc_values": False}}},
        "source": {"properties": {"ip": {"type": "ip", "ignore_malformed": True},
                                  "port": {"type": "integer", "ignore_malformed": True}, "bytes": {"type": "long"},
                                  "geo": {"properties": {"country_iso_code": {"type": "keyword"}, "country_name": {"type": "keyword"},
                                                         "city_name": {"type": "keyword"}, "location": {"type": "geo_point"}}}}},
        "destination": {"properties": {"ip": {"type": "ip", "ignore_malformed": True},
                                       "port": {"type": "integer", "ignore_malformed": True}, "bytes": {"type": "long"},
                                       "geo": {"properties": {"country_iso_code": {"type": "keyword"}, "location": {"type": "geo_point"}}}}},
        "network": {"properties": {"transport": {"type": "keyword"}, "protocol": {"type": "keyword"}, "bytes": {"type": "long"}}},
        "user": {"properties": {"name": {"type": "keyword"}, "domain": {"type": "keyword"}}},
        "host": {"properties": {"hostname": {"type": "keyword"}, "ip": {"type": "ip"}}},
        "observer": {"properties": {"name": {"type": "keyword"}, "type": {"type": "keyword"}, "vendor": {"type": "keyword"},
                                    "product": {"type": "keyword"}, "ip": {"type": "ip"}}},
        "url": {"properties": {"original": {"type": "keyword", "ignore_above": 4096, "fields": {"text": {"type": "text"}}}}},
        "process": {"properties": {"name": {"type": "keyword"},
                                   "command_line": {"type": "keyword", "ignore_above": 8192, "fields": {"text": {"type": "text"}}}}},
        "threat": {"properties": {"tactic": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"}}},
                                  "technique": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"}}}}},
        "siem": {"properties": {"log_type": {"type": "keyword"}, "severity_id": {"type": "byte"}, "severity": {"type": "keyword"},
                                "action": {"type": "keyword"}, "parser": {"type": "keyword"}, "parse_status": {"type": "keyword"},
                                "ingest_time": {"type": "date"}, "pipeline_error": {"type": "keyword"},
                                "asset": {"properties": {"criticality": {"type": "keyword"}, "owner": {"type": "keyword"}}}}},
        "timestamp": A("@timestamp"), "event_id": A("event.id"), "source_ip": A("source.ip"),
        "destination_ip": A("destination.ip"), "source_port": A("source.port"), "destination_port": A("destination.port"),
        "protocol": A("network.transport"), "username": A("user.name"), "hostname": A("host.hostname"),
        "device_name": A("observer.name"), "device_type": A("observer.type"), "event_type": A("event.category"),
        "severity": A("siem.severity"), "action": A("siem.action"),
    }}
req("PUT", "/_component_template/siem-ecs-mappings", {"template": {"mappings": ECS}})

# 호환 컴포넌트: 기존 log-platform API/상관룰이 쓰는 필드 타입 유지 (설계서 외 추가분)
_, pl = req("GET", "/_index_template/platform-logs")
legacy_props = pl["index_templates"][0]["index_template"]["template"]["mappings"]["properties"]
keep = {k: legacy_props[k] for k in ("device", "log", "labels", "process") if k in legacy_props}
keep["message"] = {"type": "text", "fields": {"raw": {"type": "keyword", "ignore_above": 2048}}}
keep["host"] = {"properties": {"name": {"type": "keyword"}, "hostname": {"type": "keyword"}, "ip": {"type": "ip"}}}
keep["event"] = {"properties": {"kind": {"type": "keyword"}, "dataset": {"type": "keyword"}}}
req("PUT", "/_component_template/siem-legacy-compat", {"template": {"mappings": {"properties": keep}},
                                                        "_meta": {"note": "log-platform 호환 필드(device.*, log.syslog.*, message.raw)"}})
req("PUT", "/_component_template/siem-metrics-compat", {"template": {
    "settings": {"index.refresh_interval": "10s"},
    "mappings": {"dynamic_templates": [
        {"tags_as_keyword": {"path_match": "tag.*", "mapping": {"type": "keyword", "ignore_above": 512}}},
        {"longs_as_double": {"match_mapping_type": "long", "mapping": {"type": "double"}}}],
        "properties": {"measurement_name": {"type": "keyword"}}}}})
_, pa = req("GET", "/_index_template/platform-alerts")
alert_tpl = pa["index_templates"][0]["index_template"]["template"]
req("PUT", "/_component_template/siem-alerts-mappings", {"template": {"mappings": alert_tpl["mappings"]}})

LOG_C = ["siem-settings", "siem-ecs-mappings", "siem-legacy-compat"]
def itpl(name, patterns, prio, aliases, composed=LOG_C, settings=None):
    t = {"aliases": {a: {} for a in aliases}}
    if settings:
        t["settings"] = settings
    req("PUT", f"/_index_template/{name}", {"index_patterns": patterns, "priority": prio, "composed_of": composed,
                                             "template": t, "_meta": {"owner": "soc", "version": 1, "source": "설계서 10.2"}})

itpl("siem-logs", ["fw-*", "security-*", "system-*", "network-*", "app-*", "unknown-syslog-*"], 100, ["logs-all"])
itpl("siem-syslog", ["system-linux-*", "system-windows-*", "network-*", "unknown-syslog-*"], 150,
     ["logs-all", "logs-syslog-compat"])
itpl("siem-fw", ["fw-*"], 150, ["logs-all", "logs-fw", "logs-syslog-compat"])
itpl("siem-fw-paloalto", ["fw-paloalto-*"], 200, ["logs-all", "logs-fw", "logs-syslog-compat"],
     settings={"index.number_of_shards": 2})
itpl("siem-security", ["security-*"], 150, ["logs-all", "logs-security"])
itpl("siem-app", ["app-*"], 150, ["logs-all", "logs-app"])
MC = ["siem-settings", "siem-ecs-mappings", "siem-metrics-compat"]
for ds in ("icmp", "snmp", "telegraf"):
    itpl(f"siem-metrics-{ds}", [f"system-metrics-{ds}-*"], 300, ["metrics-all", f"metrics-{ds}-compat"], composed=MC)
req("PUT", "/_index_template/siem-alerts", {"index_patterns": ["siem-alerts-*"], "priority": 200,
    "composed_of": ["siem-alerts-mappings"],
    "template": {"settings": {"index.number_of_shards": 1, "index.number_of_replicas": 0, "index.refresh_interval": "1s"},
                 "aliases": {"alerts-correlation-compat": {}}}})
# log-platform REST 수집 → 설계서 인덱스로 재지정
req("PUT", "/_index_template/siem-api-reroute", {"index_patterns": ["logs-api-*"], "priority": 300,
    "template": {"settings": {"index.default_pipeline": "siem-api-reroute", "index.number_of_shards": 1,
                              "index.number_of_replicas": 0}}})

# ---------- 3. ISM / SM ----------
step("3. ISM siem-logs-30d / siem-meta-365d, SM siem-daily")
def put_policy(pid, body):
    st, cur = req("GET", f"/_plugins/_ism/policies/{pid}", ok=(200, 404))
    q = f"?if_seq_no={cur['_seq_no']}&if_primary_term={cur['_primary_term']}" if st == 200 else ""
    req("PUT", f"/_plugins/_ism/policies/{pid}{q}", body)

put_policy("siem-logs-30d", {"policy": {
    "description": "SIEM 로그 30일 보존 (1 node: 논리적 hot/warm) — 설계서 10.3.1",
    "default_state": "hot",
    "states": [
        {"name": "hot", "actions": [], "transitions": [{"state_name": "warm", "conditions": {"min_index_age": "2d"}}]},
        {"name": "warm", "actions": [
            {"retry": {"count": 3, "backoff": "exponential", "delay": "10m"}, "read_only": {}},
            {"retry": {"count": 3, "backoff": "exponential", "delay": "30m"}, "force_merge": {"max_num_segments": 1}}],
         "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "30d"}}]},
        {"name": "delete", "actions": [{"delete": {}}], "transitions": []}],
    "ism_template": [{"index_patterns": ["fw-*", "security-*", "system-*", "network-*", "app-*",
                                         "unknown-syslog-*", "siem-parse-failed-*", "siem-health-2*"], "priority": 100}]}})  # 날짜형만: siem-health-latest 는 상시 인덱스라 read_only 금지
put_policy("siem-meta-365d", {"policy": {
    "description": "탐지 경보/감사 로그 365일 보존 — 설계서 10.5",
    "default_state": "hot",
    "states": [
        {"name": "hot", "actions": [], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "365d"}}]},
        {"name": "delete", "actions": [{"delete": {}}], "transitions": []}],
    "ism_template": [{"index_patterns": ["siem-alerts-*", "siem-audit-*"], "priority": 100}]}})

st, _ = req("GET", "/_plugins/_sm/policies/siem-daily", ok=(200, 404))
sm = {"description": "SIEM 일일 스냅샷, 35일 보관 — 설계서 9.6/10.5",
      "creation": {"schedule": {"cron": {"expression": "0 2 * * *", "timezone": "Asia/Seoul"}}},
      "deletion": {"schedule": {"cron": {"expression": "30 3 * * *", "timezone": "Asia/Seoul"}},
                   "condition": {"max_age": "35d", "min_count": 7}},
      "snapshot_config": {"date_format": "yyyy.MM.dd-HHmm", "timezone": "Asia/Seoul",
                          "indices": "fw-*,security-*,system-*,network-*,app-*,unknown-syslog-*,siem-*,platform-*,.kibana*",
                          "repository": "local-repo", "ignore_unavailable": "true", "include_global_state": "false"}}
if st == 404:
    req("POST", "/_plugins/_sm/policies/siem-daily", sm)
print("    SM siem-daily:", "created" if st == 404 else "exists")

# ---------- 4. 권한 ----------
step("4. 역할 권한 갱신 (신규 인덱스 패턴)")
NEW = ["fw-*", "security-*", "system-*", "network-*", "app-*", "unknown-syslog-*"]
req("PUT", "/_plugins/_security/api/roles/siem_log_writer", {
    "cluster_permissions": ["cluster_monitor", "cluster_composite_ops", "indices:data/write/bulk*",
                            "indices:admin/template/get", "indices:admin/index_template/get"],
    "index_permissions": [{"index_patterns": NEW + ["logs-*", "metrics-*"],
                           "allowed_actions": ["crud", "create_index", "indices:admin/mapping/put", "indices_monitor"]}]})
req("PUT", "/_plugins/_security/api/roles/siem_platform_api", {
    "cluster_permissions": ["cluster_monitor", "cluster_composite_ops", "indices:data/read/scroll*",
                            "indices:data/read/point_in_time/*", "indices:data/read/search/template*"],
    "index_permissions": [
        {"index_patterns": ["*"], "allowed_actions": ["read", "indices_monitor", "indices:admin/mappings/get",
                                                       "indices:admin/get", "indices:admin/resolve/index"]},
        {"index_patterns": ["platform-*", "alerts-*", "siem-alerts-*", "logs-api-*", "security-*", "app-*"],
         "allowed_actions": ["crud", "create_index", "indices:admin/mapping/put", "indices_monitor", "indices:admin/refresh*"]}]})
step("Phase 1 완료")
