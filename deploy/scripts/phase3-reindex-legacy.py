#!/usr/bin/env python3
"""Phase 3: syslog reroute 파이프라인 + 기존 인덱스 → 설계서 인덱스 reindex/검증.
   사용법: phase3.py prepare   (파이프라인/템플릿 + 기존 logs-syslog-* default_pipeline 지정)
           phase3.py reindex   (기존 인덱스 reindex + 검증 리포트, 삭제는 하지 않음)
           phase3.py delete    (검증 통과한 기존 인덱스/정책/템플릿 삭제)"""
import json, ssl, base64, sys, re, datetime, urllib.request, urllib.error

H = "https://__SIEM_IP__:9200"
PW = dict(l.strip().split("=", 1) for l in open("/root/siem-secrets/opensearch-users.txt") if "=" in l)
AUTH = "Basic " + base64.b64encode(f"admin:{PW['admin']}".encode()).decode()
CTX = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
STATE = "/root/siem-backup-20261207132319/phase1/reindex-report.json"


def req(method, path, body=None, ok=(200, 201)):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(H + path, data=data, method=method,
                               headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, context=CTX, timeout=1800) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        if e.code in ok:
            return e.code, json.loads(txt or "{}")
        raise SystemExit(f"FAIL {method} {path}: {e.code} {txt[:800]}")


DERIVE = r"""
String lt = null;
if (ctx.siem instanceof Map && ctx.siem.log_type != null) { lt = ctx.siem.log_type.toString(); }
if (lt == null) {
  String t = ''; String v = '';
  if (ctx.device instanceof Map) {
    if (ctx.device.type != null) t = ctx.device.type.toString().toLowerCase();
    if (ctx.device.vendor != null) v = /[^a-z0-9]/.matcher(ctx.device.vendor.toString().toLowerCase()).replaceAll('');
  }
  if (t == 'firewall') lt = (v == '' ? 'fw-unknown' : 'fw-' + v);
  else if (t == 'server' || t == 'host') lt = 'system-linux';
  else if (t == 'switch' || t == 'router' || t == 'network') lt = (v == '' ? 'network-switch' : 'network-' + v);
  else if (t == 'waf') lt = 'security-waf';
  else if (t == 'vpn') lt = 'security-vpn';
  else if (t == 'ips' || t == 'ids') lt = 'security-ids';
  else if (t == 'lb' || t == 'loadbalancer') lt = 'network-lb';
  else lt = 'unknown-syslog';
}
// 인덱스명 화이트리스트(설계서 category) — 로그 내용으로 임의 인덱스 지정 방지
if (!(/^(fw|security|system|network|app)-[a-z0-9]+(-[a-z0-9]+)?$/.matcher(lt).matches() || lt == 'unknown-syslog')) lt = 'unknown-syslog';
if (ctx.siem == null) ctx.siem = new HashMap();
ctx.siem.log_type = lt;
String idx = ctx._index;
String day = idx.substring(idx.lastIndexOf('-') + 1);
// 지연 도착 보호: 어제보다 오래된 날짜(ISM warm=read_only 대상)는 수집일 인덱스로 저장, 원래 날짜는 @timestamp에 유지
if (ctx.siem.ingest_time != null) {
  ZonedDateTime now = ZonedDateTime.parse(ctx.siem.ingest_time.toString());
  String yday = now.minusDays(1).format(DateTimeFormatter.ofPattern('yyyy.MM.dd'));
  if (day.length() == 10 && day.compareTo(yday) < 0) { day = now.format(DateTimeFormatter.ofPattern('yyyy.MM.dd')); ctx.siem.late_arrival = true; }
}
ctx._index = lt + '-' + day;
"""


def prepare():
    req("PUT", "/_ingest/pipeline/siem-syslog-reroute", {
        "description": "Vector(logs-syslog-날짜) → siem.log_type 기준 설계서 인덱스로 재지정 후 siem-common",
        "processors": [{"set": {"field": "siem.ingest_time", "value": "{{{_ingest.timestamp}}}"}}, {"script": {"lang": "painless", "source": DERIVE}}, {"pipeline": {"name": "siem-common"}}]})
    req("PUT", "/_index_template/siem-syslog-reroute", {"index_patterns": ["logs-syslog-*"], "priority": 300,
        "template": {"settings": {"index.default_pipeline": "siem-syslog-reroute",
                                  "index.number_of_shards": 1, "index.number_of_replicas": 0}}})
    # 이미 존재하는 logs-syslog-* (오늘자 포함)에도 즉시 적용 → 신규 유입분은 바로 설계서 인덱스로
    req("PUT", "/logs-syslog-*/_settings", {"index.default_pipeline": "siem-syslog-reroute"})
    print("[+] prepare 완료: siem-syslog-reroute 파이프라인/템플릿, 기존 logs-syslog-* default_pipeline 지정")


def day_ms(date_str):
    fmt = "%Y.%m.%d" if date_str.count(".") == 2 else "%Y.%m"
    d = datetime.datetime.strptime(date_str, fmt).replace(tzinfo=datetime.timezone.utc)
    return int(d.timestamp() * 1000)


def precreate(name, date_str):
    st, _ = req("HEAD", f"/{name}", ok=(200, 404))
    if st == 200:
        return "exists"
    st, j = req("PUT", f"/{name}", {"settings": {"index.creation_date": day_ms(date_str)}}, ok=(200, 400))
    if st == 400:  # creation_date 지정 불가 시 기본 생성
        req("PUT", f"/{name}", {})
        return "created(no creation_date)"
    return "created"


def reindex_one(src, dest, pipeline=None):
    body = {"source": {"index": src, "size": 2000},
            "dest": {"index": dest, "op_type": "index"},
            "script": {"lang": "painless",
                       "source": "if (ctx._source.siem == null) ctx._source.siem = new HashMap(); ctx._source.siem.migrated_from = ctx._index;"}}
    if pipeline:
        body["dest"]["pipeline"] = pipeline
    _, r = req("POST", "/_reindex?wait_for_completion=true&refresh=true", body)
    return {k: r.get(k) for k in ("total", "created", "updated", "noops", "version_conflicts")} | {"failures": len(r.get("failures", []))}


def reindex():
    _, cat = req("GET", "/_cat/indices/logs-syslog-*,logs-api-*,metrics-*,alerts-correlation-*?format=json&h=index,docs.count&expand_wildcards=open")
    report = []
    for row in sorted(cat, key=lambda x: x["index"]):
        src = row["index"]; n = int(row["docs.count"])
        m = re.match(r"^(.*)-(\d{4}\.\d{2}(?:\.\d{2})?)$", src)
        if not m:
            continue
        base, date = m.groups()
        item = {"src": src, "src_count": n}
        if base == "logs-syslog":
            # 대상 인덱스 사전 생성(creation_date=데이터 날짜 → ISM 30일 기준을 실제 날짜에 맞춤)
            _, agg = req("POST", f"/{src}/_search", {"size": 0, "aggs": {"t": {"terms": {"field": "device.type", "missing": "_", "size": 50},
                          "aggs": {"v": {"terms": {"field": "device.vendor", "missing": "_", "size": 50}}}}}})
            targets = set()
            for b in agg["aggregations"]["t"]["buckets"]:
                for v in b["v"]["buckets"]:
                    t = b["key"].lower(); vv = re.sub(r"[^a-z0-9]", "", v["key"].lower()) if v["key"] != "_" else ""
                    if t == "firewall": lt = "fw-" + (vv or "unknown")
                    elif t in ("server", "host"): lt = "system-linux"
                    elif t in ("switch", "router", "network"): lt = "network-" + (vv or "switch")
                    else: lt = "unknown-syslog"
                    targets.add(f"{lt}-{date}")
            item["targets"] = {t: precreate(t, date) for t in sorted(targets)}
            item["result"] = reindex_one(src, f"logs-syslog-migrate-{date}", pipeline="siem-syslog-reroute")
            item["verify_index"] = ",".join(sorted(targets))
        elif base.startswith("logs-api-"):
            ds = base[len("logs-api-"):]
            tgt = {"waf": "security-waf", "app": "app-biz"}.get(ds, "app-" + ds) + f"-{date}"
            item["targets"] = {tgt: precreate(tgt, date)}
            item["result"] = reindex_one(src, tgt)
            item["verify_index"] = tgt
        elif base.startswith("metrics-"):
            tgt = f"system-{base}-{date}"
            item["targets"] = {tgt: precreate(tgt, date)}
            item["result"] = reindex_one(src, tgt)
            item["verify_index"] = tgt
        elif base == "alerts-correlation":
            tgt = f"siem-alerts-{date}"
            item["targets"] = {tgt: precreate(tgt, date)}
            item["result"] = reindex_one(src, tgt)
            item["verify_index"] = tgt
        else:
            continue
        _, c = req("POST", f"/{item['verify_index']}/_count", {"query": {"term": {"siem.migrated_from": src}}})
        item["migrated_count"] = c["count"]
        r = item["result"]
        item["ok"] = (r["failures"] == 0 and r["total"] == n and (r["created"] + r["updated"]) == n
                      and item["migrated_count"] == r["created"])
        report.append(item)
        print(f"{'OK ' if item['ok'] else 'NG '} {src:34s} {n:>7} → {item['verify_index'][:60]:60s} created={r['created']} dup={r['updated']} fail={r['failures']}", flush=True)
    # 재지정 실패로 남은 임시 인덱스 확인
    st, left = req("GET", "/_cat/indices/logs-syslog-migrate-*?format=json", ok=(200, 404))
    print("leftover migrate indices:", left if st == 200 else "none")
    json.dump(report, open(STATE, "w"), ensure_ascii=False, indent=1)
    print(f"[+] reindex 완료: {sum(i['ok'] for i in report)}/{len(report)} OK  (report: {STATE})")


def delete():
    report = json.load(open(STATE))
    bad = [i["src"] for i in report if not i["ok"]]
    if bad:
        raise SystemExit(f"검증 실패 인덱스 존재 → 삭제 중단: {bad}")
    for i in report:
        # reindex 이후 원본에 문서가 추가로 들어오지 않았는지 재확인(쓰기 전환 누락 방지)
        _, c = req("GET", f"/{i['src']}/_count")
        if c["count"] != i["src_count"]:
            raise SystemExit(f"{i['src']} 문서 수 변동({i['src_count']}→{c['count']}) → 삭제 중단")
        req("DELETE", f"/{i['src']}")
    print(f"[+] 기존 인덱스 {len(report)}개 삭제")
    for p in ("logs-retention", "metrics-retention", "alerts-retention"):
        req("DELETE", f"/_plugins/_ism/policies/{p}", ok=(200, 404))
    for t in ("platform-metrics", "platform-alerts"):
        req("DELETE", f"/_index_template/{t}", ok=(200, 404))
    print("[+] 기존 ISM 정책 3개, 템플릿 platform-metrics/platform-alerts 삭제 (platform-logs는 logs-* 기본값으로 유지)")


{"prepare": prepare, "reindex": reindex, "delete": delete}[sys.argv[1]]()
