#!/usr/bin/env python3
"""대시보드 NDJSON 정적 검증: 집계 필드 존재·집계 가능 여부, 쿼리 필드 존재, 패널 참조 무결성, 필드별 데이터 유무."""
import json, re, ssl, sys, urllib.request
CTX = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
CTX.load_cert_chain("/etc/opensearch/certs/admin.pem", "/etc/opensearch/certs/admin-key.pem")
objs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
byid = {o["id"]: o for o in objs}
ips = {o["id"]: o for o in objs if o["type"] == "index-pattern"}
def fields(ipid):
    return {f["name"]: f for f in json.loads(ips[ipid]["attributes"]["fields"])}
def has_data(title, field):
    body = json.dumps({"query": {"exists": {"field": field}}}).encode()
    req = urllib.request.Request(f"https://__SIEM_IP__:9200/{title}/_count?ignore_unavailable=true&allow_no_indices=true",
                                 data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=20) as r:
        return json.load(r)["count"]
problems, nodata = [], set()
KQL_FIELD = re.compile(r"([A-Za-z_@][\w.@]*)\s*(?::|<|>|<=|>=)")
for o in objs:
    if o["type"] == "dashboard":
        for r in o["references"]:
            if r["id"] not in byid: problems.append(f"{o['id']}: missing panel {r['id']}")
        continue
    if o["type"] not in ("visualization", "search"): continue
    a = o["attributes"]
    ss = json.loads(a["kibanaSavedObjectMeta"]["searchSourceJSON"])
    refs = {r["name"]: r["id"] for r in o["references"]}
    ipid = refs.get("kibanaSavedObjectMeta.searchSourceJSON.index")
    vs = json.loads(a.get("visState", "{}")) if o["type"] == "visualization" else {}
    if vs.get("type") == "input_control_vis":
        for c in vs["params"]["controls"]:
            ip = refs[c["indexPatternRefName"]]; f = fields(ip).get(c["fieldName"])
            if not f or not f["aggregatable"]: problems.append(f"{o['id']}: control field {c['fieldName']} not aggregatable in {ip}")
        continue
    if not ipid: continue
    fl = fields(ipid); title = ips[ipid]["attributes"]["title"]
    used = []
    for ag in vs.get("aggs", []):
        fn = ag["params"].get("field")
        if fn:
            used.append(fn)
            f = fl.get(fn)
            if not f: problems.append(f"{o['id']}: agg field {fn} missing in {title}")
            elif not f["aggregatable"]: problems.append(f"{o['id']}: agg field {fn} not aggregatable in {title}")
        for flt in ag["params"].get("filters", []) or []:
            for fn2 in KQL_FIELD.findall(flt["input"]["query"]):
                if fn2 not in fl: problems.append(f"{o['id']}: filter field {fn2} missing in {title}")
    q = ss.get("query", {}).get("query", "")
    for fn in KQL_FIELD.findall(q):
        if fn not in fl: problems.append(f"{o['id']}: query field {fn} missing in {title}")
    for fn in a.get("columns", []):
        if fn not in fl: problems.append(f"{o['id']}: column {fn} missing in {title}")
    for fn in used:
        if fn in fl and not fl[fn].get("scripted") and not has_data(title, fn):
            nodata.add(f"{title} :: {fn}")
print("PROBLEMS", len(problems)); [print("  ", p) for p in problems]
print("NO-DATA FIELDS", len(nodata)); [print("  ", p) for p in sorted(nodata)]
