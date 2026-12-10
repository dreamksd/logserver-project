import json, sys, urllib.request, re
K = next(l.split("=",1)[1].strip().split(",")[0] for l in open("/etc/log-platform/api.env") if re.match(r"^ADMIN_API_KEYS?=", l))
B = "http://127.0.0.1:8000/api/v1"
def call(m, p, b=None):
    r = urllib.request.Request(B+p, data=json.dumps(b).encode() if b is not None else None, method=m,
                               headers={"X-API-Key": K, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=60) as x: return json.load(x)
    except urllib.error.HTTPError as e: return {"_err": e.code, "detail": e.read().decode()[:800]}
if __name__ == "__main__":
    for p in call("GET", "/collect/parsers"):
        r = call("POST", "/collect/parse-preview", {"ip": "127.0.10.9", "parser_id": p["id"], "samples": p["samples"]})
        if "_err" in r: print(p["id"], "ERR", r); continue
        for ev in r["events"]:
            s = ev.get("siem", {})
            print(f'{p["id"]:17s} {ev.get("log",{}).get("parser","-"):22s} act={s.get("action","-"):6s} sev={s.get("severity","-"):13s} src={ev.get("source",{}).get("ip","-"):15s} user={ev.get("user",{}).get("name","-")} tags={ev.get("tags",[])}')
