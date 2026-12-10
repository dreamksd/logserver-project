#!/usr/bin/env python3
"""설계서 13장 통합 관제 대시보드 12종 → OpenSearch Dashboards Saved Objects NDJSON 생성.

서버에서 실행: python3 gen_dash.py OUT.ndjson
 - 인덱스 패턴 필드 목록은 OpenSearch _field_caps 로 생성(관리자 인증서, 출력 없음)
 - 결과 NDJSON 은 _dashboards/api/saved_objects/_import?overwrite=true 로 적용하고 Git 으로 형상관리(13.1)
"""
import json
import ssl
import sys
import urllib.request

OS = "https://__SIEM_IP__:9200"
PORTAL = "https://__SIEM_IP__/soc/"   # Nginx 경유 (API 8000 은 127.0.0.1 전용)
OSD_WS = "/w/__OSD_WS__"                   # OSD workspace.enabled — 대시보드 경로는 워크스페이스 접두어 필요
CTX = ssl.create_default_context(cafile="/etc/siem/root-ca.pem")
CTX.load_cert_chain("/etc/opensearch/certs/admin.pem", "/etc/opensearch/certs/admin-key.pem")

SEV_COLORS = {"critical": "#BD271E", "high": "#F5A700", "medium": "#D6BF57", "low": "#6092C0",
              "informational": "#98A2B3", "info": "#98A2B3",
              "Critical": "#BD271E", "High": "#F5A700", "Medium": "#D6BF57", "Low": "#6092C0"}
PRIO_COLORS = {"P1": "#BD271E", "P2": "#F5A700", "P3": "#D6BF57", "P4": "#6092C0"}
ACT_COLORS = {"허용": "#54B399", "차단": "#E7664C", "성공": "#54B399", "실패": "#E7664C", "allow": "#54B399"}
INTERNAL = '(source.ip:"10.0.0.0/8" or source.ip:"172.16.0.0/12" or source.ip:"192.168.0.0/16" or source.ip:"127.0.0.0/8")'
DENY = "siem.action:(deny or block or drop or reset-both or reset-client or reset-server)"

OS_TYPES = {"keyword": "string", "text": "string", "match_only_text": "string", "wildcard": "string",
            "constant_keyword": "string", "long": "number", "integer": "number", "short": "number", "byte": "number",
            "double": "number", "float": "number", "half_float": "number", "scaled_float": "number",
            "unsigned_long": "number", "date": "date", "date_nanos": "date", "ip": "ip", "boolean": "boolean",
            "geo_point": "geo_point", "geo_shape": "geo_shape"}


def field_caps(pattern):
    req = urllib.request.Request(f"{OS}/{pattern}/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=true")
    with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
        caps = json.load(r)["fields"]
    out = []
    for name, types in sorted(caps.items()):
        if name.startswith("_") and name not in ("_id", "_index", "_score", "_source", "_type"):
            continue
        tnames = [t for t in types if t not in ("object", "nested", "unmapped")]
        if not tnames and name not in ("_source",):
            continue
        if name in ("_id", "_index", "_score", "_source", "_type"):
            out.append({"name": name, "type": {"_source": "_source", "_score": "number"}.get(name, "string"),
                        "esTypes": [name], "searchable": name in ("_id", "_index"),
                        "aggregatable": name in ("_id", "_index"), "readFromDocValues": False, "count": 0,
                        "scripted": False})
            continue
        t0 = tnames[0]
        kt = OS_TYPES.get(t0, "conflict" if len(set(OS_TYPES.get(t, t) for t in tnames)) > 1 else "string")
        if len({OS_TYPES.get(t, t) for t in tnames}) > 1:
            kt = "conflict"
        agg = any(types[t].get("aggregatable") for t in tnames)
        srch = any(types[t].get("searchable") for t in tnames)
        out.append({"name": name, "type": kt, "esTypes": tnames, "searchable": srch, "aggregatable": agg,
                    "readFromDocValues": agg and t0 not in ("text",), "count": 0, "scripted": False})
    return out


KST_HOUR = ("if (doc['@timestamp'].size() == 0) { return null; } "
            "return doc['@timestamp'].value.withZoneSameInstant(ZoneId.of('Asia/Seoul')).getHour();")
KST_DOW = ("if (doc['@timestamp'].size() == 0) { return null; } "
           "def d = ['1-월','2-화','3-수','4-목','5-금','6-토','7-일']; "
           "return d[doc['@timestamp'].value.withZoneSameInstant(ZoneId.of('Asia/Seoul')).getDayOfWeek().getValue() - 1];")


def scripted(name, script, typ):
    return {"name": name, "type": typ, "count": 0, "scripted": True, "script": script, "lang": "painless",
            "searchable": True, "aggregatable": True, "readFromDocValues": False}


objs = []


def url_fmt(tpl, label="{{value}}"):
    return {"id": "url", "params": {"urlTemplate": tpl, "labelTemplate": label, "openLinkInNewTab": False}}


def color_fmt(ranges):
    return {"id": "color", "params": {"fieldType": "number", "colors": [
        {"range": r, "regex": "", "text": "#FFFFFF", "background": bg} for r, bg in ranges]}}


TRAFFIC = color_fmt([("-Infinity:1", "#54B399"), ("1:2", "#D6BF57"), ("2:Infinity", "#BD271E")])
UPDOWN = color_fmt([("-Infinity:1", "#BD271E"), ("1:Infinity", "#54B399")])


def index_pattern(pid, title, time_field="@timestamp", extra=None, fmt=None):
    fields = field_caps(title)
    fields += extra or []
    attrs = {"title": title, "fields": json.dumps(fields, ensure_ascii=False),
             "fieldFormatMap": json.dumps(fmt or {}, ensure_ascii=False)}
    if time_field:
        attrs["timeFieldName"] = time_field
    objs.append({"type": "index-pattern", "id": pid, "attributes": attrs, "references": []})


D11 = OSD_WS + "/app/dashboards#/view/siem-d11-detail?_g=(time:(from:now-24h,to:now))&_a=(query:(language:kuery,query:'{q}'))"

index_pattern("siem-ip-alerts", "siem-alerts-*",
              extra=[scripted("kst_hour", KST_HOUR, "number"), scripted("kst_weekday", KST_DOW, "string")],
              fmt={"siem.alert.incident_no": url_fmt(PORTAL + "#tab=inc&inc={{value}}"),
                   "rule.code": url_fmt(D11.format(q='rule.code:"{{value}}"')),
                   "source.ip": url_fmt(D11.format(q='source.ip:"{{value}}"'))})
index_pattern("siem-ip-logs", "logs-all",
              extra=[scripted("kst_hour", KST_HOUR, "number"), scripted("kst_weekday", KST_DOW, "string")])
index_pattern("siem-ip-fw", "fw-*")
index_pattern("siem-ip-sec", "fw-*,security-*")
index_pattern("siem-ip-fwwaf", "fw-*,security-waf-*")   # 07: 방화벽 + 웹방화벽
index_pattern("siem-ip-sys", "system-linux-*,system-windows-*",
              extra=[scripted("kst_hour", KST_HOUR, "number"), scripted("kst_weekday", KST_DOW, "string")])
index_pattern("siem-ip-incidents", "siem-incidents*", time_field=None,
              fmt={"incident_no": url_fmt(PORTAL + "#tab=inc&inc={{value}}")})
index_pattern("siem-ip-health", "siem-health-2*")
index_pattern("siem-ip-health-latest", "siem-health-latest", time_field=None,
              fmt={"health.device.status_code": TRAFFIC, "health.cluster.status_code": TRAFFIC,
                   "health.service.active": UPDOWN})

# ───────────────────────── 시각화 빌더 ─────────────────────────
_aid = [0]


def agg(type_, schema, **params):
    _aid[0] += 1
    return {"id": str(_aid[0]), "enabled": True, "type": type_, "schema": schema, "params": params}


def count(label=None):
    return agg("count", "metric", **({"customLabel": label} if label else {}))


def metric(type_, field, label=None, schema="metric"):
    return agg(type_, schema, field=field, **({"customLabel": label} if label else {}))


def terms(field, schema, size=10, label=None, order_by="1", order="desc", missing=False):
    return agg("terms", schema, field=field, orderBy=order_by, order=order, size=size, otherBucket=False,
               otherBucketLabel="기타", missingBucket=missing, missingBucketLabel="(없음)",
               **({"customLabel": label} if label else {}))


def filters(schema, items):
    return agg("filters", schema, filters=[{"input": {"query": q, "language": "kuery"}, "label": l} for l, q in items])


def dhist(schema="segment", interval="auto"):
    return agg("date_histogram", schema, field="@timestamp", useNormalizedOpenSearchInterval=True,
               scaleMetricValues=False, interval=interval, drop_partials=False, min_doc_count=1, extended_bounds={})


def vis(vid, title, vtype, params, aggs, ip, query="", colors=None, desc=""):
    _aid[0] = 0
    ss = {"query": {"query": query, "language": "kuery"}, "filter": []}
    refs = []
    if ip:
        ss["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
        refs.append({"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": ip})
    objs.append({"type": "visualization", "id": vid, "references": refs, "attributes": {
        "title": title, "description": desc, "version": 1,
        "visState": json.dumps({"title": title, "type": vtype, "params": params, "aggs": aggs}, ensure_ascii=False),
        "uiStateJSON": json.dumps({"vis": {"colors": colors}} if colors else {}, ensure_ascii=False),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(ss, ensure_ascii=False)}}})
    return vid


def p_metric(font=40):
    return {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {
        "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "None",
        "colorsRange": [{"from": 0, "to": 10000}], "labels": {"show": True}, "invertColors": False,
        "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": font}}}


def p_xy(kind="histogram", mode="stacked", legend="right", ytitle="건수"):
    return {"type": kind, "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                              "style": {}, "scale": {"type": "linear"},
                              "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                           "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                           "title": {"text": ytitle}}],
            "seriesParams": [{"show": True, "type": kind if kind != "area" else "area", "mode": mode,
                              "data": {"label": ytitle, "id": "1"}, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": kind == "line",
                              "interpolate": "linear"}],
            "addTooltip": True, "addLegend": True, "legendPosition": legend, "times": [], "addTimeMarker": False,
            "labels": {"show": False},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}


def p_hbar():
    p = p_xy("histogram", "stacked", "right")
    p["type"] = "horizontal_bar"
    p["seriesParams"][0]["type"] = "histogram"
    p["categoryAxes"][0].update({"position": "left", "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 200}})
    p["valueAxes"][0].update({"position": "bottom", "name": "BottomAxis-1"})
    return p


def p_table(per=10):
    return {"perPage": per, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False,
            "totalFunc": "sum", "percentageCol": "", "sort": {"columnIndex": None, "direction": None}}


def p_pie(donut=True):
    return {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": donut,
            "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}}


def p_heat(schema="Reds"):
    return {"type": "heatmap", "addTooltip": True, "addLegend": True, "enableHover": False, "legendPosition": "right",
            "times": [], "colorsNumber": 5, "colorSchema": schema, "setColorRange": False, "colorsRange": [],
            "invertColors": False, "percentageMode": False,
            "valueAxes": [{"show": False, "id": "ValueAxis-1", "type": "value",
                           "scale": {"type": "linear", "defaultYExtents": False},
                           "labels": {"show": True, "rotate": 0, "overwriteColor": False, "color": "black"}}]}


def md(vid, title, text, font=12):
    return vis(vid, title, "markdown", {"fontSize": font, "openLinksInNewTab": False, "markdown": text}, [], None)


def controls(vid, title, ip, items):
    _aid[0] = 0
    ctrls = [{"id": str(i + 1), "fieldName": f, "label": l, "type": "list", "parent": "",
              "options": {"type": "terms", "multiselect": True, "dynamicOptions": True, "size": 10, "order": "desc"},
              "indexPatternRefName": f"control_{i}_index_pattern"} for i, (f, l) in enumerate(items)]
    objs.append({"type": "visualization", "id": vid,
                 "references": [{"name": f"control_{i}_index_pattern", "type": "index-pattern", "id": ip}
                                for i in range(len(items))],
                 "attributes": {"title": title, "description": "", "version": 1, "uiStateJSON": "{}",
                                "visState": json.dumps({"title": title, "type": "input_control_vis", "aggs": [],
                                                        "params": {"controls": ctrls, "updateFiltersOnChange": True,
                                                                   "useTimeFilter": True, "pinFilters": False}},
                                                       ensure_ascii=False),
                                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                                    {"query": {"query": "", "language": "kuery"}, "filter": []})}}})
    return vid


def tsvb_metric(vid, title, index, label, query="", math=None, interval="1m", color="#54B399", fmt="number"):
    metrics = [{"id": "m1", "type": "count"}]
    if math:
        metrics.append({"id": "m2", "type": "math", "variables": [{"id": "v1", "name": "c", "field": "m1"}],
                        "script": math})
    params = {"id": vid, "type": "metric", "index_pattern": index, "default_index_pattern": index,
              "time_field": "@timestamp", "default_timefield": "@timestamp", "interval": interval,
              "time_range_mode": "last_value", "drop_last_bucket": 1, "isModelInvalid": False,
              "axis_position": "left", "axis_formatter": "number", "axis_scale": "normal", "show_legend": 1,
              "show_grid": 1, "filter": {"query": "", "language": "kuery"},
              "background_color_rules": [{"id": "bg1"}],
              "series": [{"id": "s1", "color": color, "split_mode": "everything", "metrics": metrics,
                          "separate_axis": 0, "axis_position": "right", "formatter": fmt, "chart_type": "line",
                          "line_width": 1, "point_size": 1, "fill": 0.5, "stacked": "none", "label": label,
                          "override_index_pattern": 0, "series_drop_last_bucket": 1,
                          "filter": {"query": query, "language": "kuery"}}]}
    objs.append({"type": "visualization", "id": vid, "references": [], "attributes": {
        "title": title, "description": "", "version": 1, "uiStateJSON": "{}",
        "visState": json.dumps({"title": title, "type": "metrics", "params": params, "aggs": []}, ensure_ascii=False),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"},
                                                                  "filter": []})}}})
    return vid


def search(sid, title, ip, columns, query=""):
    objs.append({"type": "search", "id": sid, "references": [
        {"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": ip}],
        "attributes": {"title": title, "description": "", "hits": 0, "columns": columns,
                       "sort": [["@timestamp", "desc"]], "version": 1,
                       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                           "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index", "highlightAll": True,
                           "version": True, "query": {"query": query, "language": "kuery"}, "filter": []},
                           ensure_ascii=False)}}})
    return sid


# 관제 화면 이동 — 분류별 표 + 현재 화면 강조 (OSD 마크다운은 html:false → 표·굵게·이모지만 사용)
NAV_GROUPS = [("📊 관제 현황", [("siem-d01-main", "01 통합 보안관제 메인"), ("siem-d02-live", "02 실시간 로그 모니터링"),
                                ("siem-d03-events", "03 보안 이벤트 현황"), ("siem-d05-severity", "05 위험도별 이벤트")]),
              ("🎯 위협 분석", [("siem-d06-geo", "06 공격 IP·국가별 현황"), ("siem-d07-fw", "07 방화벽·IPS·WAF 분석"),
                                ("siem-d10-mitre", "10 MITRE ATT&CK 현황"), ("siem-d11-detail", "11 탐지 이벤트 상세")]),
              ("🖥️ 서버·계정", [("siem-d08-server", "08 서버 보안 이벤트"), ("siem-d09-login", "09 사용자 로그인 분석")]),
              ("⚙️ 수집·운영", [("siem-d04-devices", "04 장비별 로그 수집"), ("siem-d12-health", "12 장애·수집 상태")]),
              ("🚨 SOC 포털", [(PORTAL + "#tab=inc", "사고 대응"), (PORTAL + "#tab=det", "탐지 룰·MITRE")])]
NAV = "siem-v-nav"
NAV_H = 6


def nav(did):
    """대시보드별 이동 표 — 현재 화면은 링크 없이 ▶ 굵게."""
    def cell(i, t):
        if i == did:
            return f"**▶ {t}**"
        return f"[{t}]({i if i.startswith('http') else f'{OSD_WS}/app/dashboards#/view/{i}'})"
    rows = max(len(g[1]) for g in NAV_GROUPS)
    lines = ["| " + " | ".join(f"**{h}**" for h, _ in NAV_GROUPS) + " |",
             "|" + ":---|" * len(NAV_GROUPS)]
    for r in range(rows):
        lines.append("| " + " | ".join(cell(*g[1][r]) if r < len(g[1]) else " " for g in NAV_GROUPS) + " |")
    text = "\n".join(lines) + "\n\nGeoIP: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0)"
    return md(f"siem-v-nav-{did.split('-')[1]}", "관제 화면 이동", text, 12)


def dashboard(did, title, desc, panels, time_from="now-24h", refresh=60000):
    """panels: [(obj_id, type, x, y, w, h)] (그리드 48열).
    같은 구성으로 SOC 내장용(<did>-soc, 관제 화면 이동 표 제외)도 만든다 — SOC 화면이 자체 이동 버튼을 가지므로 중복 방지."""
    for oid_, title_, with_nav in ((did, "[SIEM] " + title, True),
                                   (did + "-soc", "[SIEM-SOC 내장] " + title, False)):
        pj, refs = [], []
        for oid, typ, x, y, w, h in panels:
            ec = {}
            if oid == NAV:                      # 이동 표: 화면별 객체, 높이 4→6, 패널 제목 숨김(표 머리글로 대체)
                if not with_nav:
                    continue
                oid, h, ec = nav(did), NAV_H, {"hidePanelTitles": True}
            else:
                y += (NAV_H - 4) if with_nav else -4
            n = len(pj)
            pj.append({"version": "3.9.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n + 1)},
                       "panelIndex": str(n + 1), "embeddableConfig": ec, "panelRefName": f"panel_{n}"})
            refs.append({"name": f"panel_{n}", "type": typ, "id": oid})
        objs.append({"type": "dashboard", "id": oid_, "references": refs, "attributes": {
            "title": title_, "description": desc if with_nav else "SOC 포털 대시보드 탭 내장용 (관제 화면 이동 표 제외) — " + desc,
            "version": 1, "hits": 0,
            "panelsJSON": json.dumps(pj), "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "timeRestore": True, "timeFrom": time_from, "timeTo": "now",
            "refreshInterval": {"pause": refresh is None, "value": refresh or 0},
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"},
                                                                      "filter": []})}}})


V, S = "visualization", "search"
SEV_Q = [("Critical", "rule.severity:critical"), ("High", "rule.severity:high"),
         ("Medium", "rule.severity:medium"), ("Low", "rule.severity:low")]

# ═════════ 화면 1. 통합 보안관제 메인 (30초) ═════════
d1 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v01-ctl", "필터: 위험도 · 룰 · 장비유형", "siem-ip-alerts",
              [("rule.severity", "위험도"), ("rule.code", "탐지 룰"), ("siem.alert.priority", "우선순위")]), V, 0, 4, 48, 5),
    (vis("siem-v01-k-open", "미처리 경보 (Critical/High)", "metric", p_metric(),
         [count("미처리 Critical/High")], "siem-ip-alerts", "status:open and rule.severity:(critical or high)"), V, 0, 9, 10, 7),
    (vis("siem-v01-k-alerts", "기간 내 경보 수", "metric", p_metric(), [count("경보 수")], "siem-ip-alerts"), V, 10, 9, 9, 7),
    (tsvb_metric("siem-v01-k-eps", "현재 EPS (최근 1분 평균)", "logs-all", "EPS", math="params.c / 60"), V, 19, 9, 10, 7),
    (tsvb_metric("siem-v01-k-baddev", "수집 이상 장비 수", "siem-health-2*", "지연/미수신 장비",
                 query="health.type:device and health.device.status_code >= 1", color="#E7664C"), V, 29, 9, 9, 7),
    (vis("siem-v01-k-inc", "진행 중 사고 티켓", "metric", p_metric(), [count("진행 중 사고")],
         "siem-ip-incidents", "is_open:true"), V, 38, 9, 10, 7),
    (vis("siem-v01-trend", "시간대별 경보 추이 (위험도)", "area", p_xy("area", "stacked"),
         [count("경보"), dhist(), terms("rule.severity", "group", 5, "위험도")], "siem-ip-alerts", colors=SEV_COLORS), V, 0, 16, 24, 12),
    (vis("siem-v01-logvol", "로그 유형별 수집량", "line", p_xy("line", "normal"),
         [count("로그"), dhist(), terms("siem.log_type", "group", 10, "로그 유형")], "siem-ip-logs"), V, 24, 16, 24, 12),
    (vis("siem-v01-map", "공격 출발지 지도 (외부 IP 차단)", "tile_map",
         {"colorSchema": "Yellow to Red", "mapType": "Scaled Circle Markers", "isDesaturated": True, "addTooltip": True,
          "heatClusterSize": 1.5, "legendPosition": "bottomright", "mapZoom": 2, "mapCenter": [25, 10],
          "wms": {"enabled": False, "options": {"format": "image/png", "transparent": True}}},
         [count("이벤트"), agg("geohash_grid", "segment", field="source.geo.location", autoPrecision=True, precision=2,
                              useGeocentroid=True, isFilteredByCollar=True)],
         "siem-ip-sec", f"not {INTERNAL} and {DENY}"), V, 0, 28, 16, 14),
    (vis("siem-v01-toprule", "Top 10 탐지 룰", "table", p_table(),
         [count("경보"), terms("rule.code", "bucket", 10, "룰"), terms("rule.name", "bucket", 1, "룰명")], "siem-ip-alerts"), V, 16, 28, 11, 14),
    (vis("siem-v01-topip", "Top 10 공격 IP", "table", p_table(),
         [count("경보"), terms("source.ip", "bucket", 10, "출발지 IP")], "siem-ip-alerts", "source.ip:*"), V, 27, 28, 10, 14),
    (vis("siem-v01-topasset", "Top 10 피해 자산", "table", p_table(),
         [count("경보"), terms("host.name", "bucket", 10, "호스트")], "siem-ip-alerts", "host.name:*"), V, 37, 28, 11, 14),
    (search("siem-s01-recent", "최근 Critical/High 경보", "siem-ip-alerts",
            ["rule.severity", "siem.alert.priority", "rule.code", "rule.name", "source.ip", "host.name", "user.name",
             "siem.alert.incident_no", "status"], "rule.severity:(critical or high)"), S, 0, 42, 48, 14),
]
dashboard("siem-d01-main", "01 통합 보안관제 메인",
          "설계서 13.3 화면 1 — KPI 5종, 위험도 추세, Top N, 최근 Critical/High 경보. 룰·IP 클릭 시 화면 11, 사고번호 클릭 시 SOC 포털",
          d1, "now-24h", 30000)

# ═════════ 화면 2. 실시간 로그 모니터링 (30초, 15분) ═════════
d2 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v02-ctl", "필터: 로그 유형 · 장비 · 위험도 · 액션", "siem-ip-logs",
              [("siem.log_type", "로그 유형"), ("device.name", "장비"), ("siem.severity", "위험도"), ("siem.action", "액션")]), V, 0, 4, 48, 5),
    (tsvb_metric("siem-v02-k-eps", "현재 EPS", "logs-all", "EPS", math="params.c / 60"), V, 0, 9, 10, 8),
    (vis("siem-v02-spark", "초당 유입 추이 (로그 유형)", "histogram", p_xy("histogram", "stacked"),
         [count("로그"), dhist(), terms("siem.log_type", "group", 10, "유형")], "siem-ip-logs"), V, 10, 9, 38, 8),
    (search("siem-s02-live", "실시간 로그 (최신순)", "siem-ip-logs",
            ["device.name", "siem.log_type", "source.ip", "destination.ip", "user.name", "siem.action",
             "siem.severity", "message"]), S, 0, 17, 48, 26),
]
dashboard("siem-d02-live", "02 실시간 로그 모니터링",
          "설계서 13.3 화면 2 — 최근 15분 정규화 로그, DQL 검색, 행 확장 시 event.original 원문", d2, "now-15m", 30000)

# ═════════ 화면 3. 보안 이벤트 현황 (1분) ═════════
CAT = [("인증", "rule.code:(DET-001 or DET-002 or DET-003 or DET-004 or DET-017)"),
       ("악성코드·C2", "rule.code:(DET-008 or DET-009 or DET-019)"),
       ("웹 공격", "rule.code:(DET-011 or DET-012 or DET-013 or DET-024)"),
       ("정책 위반·변경", "rule.code:(DET-014 or DET-016 or DET-020 or DET-021 or DET-022 or DET-023)"),
       ("이상 트래픽", "rule.code:(DET-006 or DET-006-H or DET-007 or DET-010 or DET-018)")]
d3 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v03-ctl", "필터: 룰 · 상태 · 위험도", "siem-ip-alerts",
              [("rule.code", "룰"), ("status", "경보 상태"), ("rule.severity", "위험도")]), V, 0, 4, 48, 5),
    (vis("siem-v03-cat", "이벤트 유형별 경보", "metric", p_metric(30), [count("경보"), filters("group", CAT)], "siem-ip-alerts"), V, 0, 9, 48, 7),
    (vis("siem-v03-heat", "요일 × 시간대 경보 분포 (KST)", "heatmap", p_heat(),
         [count("경보"), terms("kst_hour", "segment", 24, "시 (KST)", order_by="_key", order="asc"),
          terms("kst_weekday", "group", 7, "요일", order_by="_key", order="asc")], "siem-ip-alerts"), V, 0, 16, 28, 13),
    (vis("siem-v03-status", "사고 처리 상태 (전체)", "pie", p_pie(),
         [count("사고"), terms("status", "segment", 10, "상태")], "siem-ip-incidents"), V, 28, 16, 20, 13),
    (vis("siem-v03-trend", "유형별 경보 추이", "histogram", p_xy(),
         [count("경보"), dhist(), filters("group", CAT)], "siem-ip-alerts"), V, 0, 29, 24, 12),
    (vis("siem-v03-rules", "Top 탐지 룰 (위험도·경보 상태)", "table", p_table(),
         [count("경보"), terms("rule.code", "bucket", 15, "룰"), terms("rule.name", "bucket", 1, "룰명"),
          terms("rule.severity", "bucket", 1, "위험도"), metric("max", "@timestamp", "최근 발생")], "siem-ip-alerts"), V, 24, 29, 24, 12),
]
dashboard("siem-d03-events", "03 보안 이벤트 현황",
          "설계서 13.3 화면 3 — 유형별 카드, 요일×시간 히트맵, 처리 상태, Top 룰", d3, "now-24h", 60000)

# ═════════ 화면 4. 장비별 로그 수집 현황 (1분) ═════════
d4 = [
    (NAV, V, 0, 0, 48, 4),
    (vis("siem-v04-status", "현재 수집 상태 (신호등)", "pie", p_pie(),
         [count("장비"), terms("health.device.status", "segment", 3, "상태")], "siem-ip-health-latest",
         "health.type:device", colors={"ok": "#54B399", "delay": "#D6BF57", "down": "#BD271E"}), V, 0, 4, 14, 12),
    (vis("siem-v04-bytype", "장비 유형별 수집량", "histogram", p_xy(),
         [count("로그"), terms("siem.log_type", "segment", 12, "로그 유형")], "siem-ip-logs"), V, 14, 4, 34, 12),
    (vis("siem-v04-table", "장비 목록 상태표 (현재)", "table", p_table(15),
         [metric("max", "health.device.status_code", "상태(0정상/1지연/2중단)"),
          metric("max", "health.device.minutes_since", "최근 수신(분 전)"),
          metric("max", "health.device.count_24h", "24h 건수"), metric("max", "health.device.eps_1h", "평균 EPS(1h)"),
          metric("max", "health.device.lag_p95_s", "수집 지연 p95(초)"),
          metric("max", "health.device.parse_fail_pct", "파싱 실패율(%)"),
          terms("health.device.name", "bucket", 100, "장비", order_by="_key", order="asc"),
          terms("health.device.ip", "bucket", 1, "IP", missing=True),
          terms("health.device.log_type", "bucket", 1, "유형", missing=True)],
         "siem-ip-health-latest", "health.type:device"), V, 0, 16, 48, 16),
    (vis("siem-v04-devtrend", "장비별 수집량 추이 (Top 8)", "line", p_xy("line", "normal"),
         [count("로그"), dhist(), terms("device.name", "group", 8, "장비")], "siem-ip-logs"), V, 0, 32, 30, 12),
    (vis("siem-v04-unknown", "미식별 장비 (unknown-syslog 송신 IP Top)", "table", p_table(),
         [count("로그"), terms("log.source.ip", "bucket", 15, "송신 IP"), metric("max", "@timestamp", "최근 수신")],
         "siem-ip-logs", "siem.log_type:unknown-syslog"), V, 30, 32, 18, 12),
]
dashboard("siem-d04-devices", "04 장비별 로그 수집 현황",
          "설계서 13.3 화면 4 — 신호등: 정상(녹) / 15분 이상 지연(노) / 60분 이상 미수신(적). 상태표는 siem-health-latest(1분 갱신)",
          d4, "now-24h", 60000)

# ═════════ 화면 5. 위험도별 이벤트 현황 (1분, 7일) ═════════
d5 = [
    (NAV, V, 0, 0, 48, 4),
    (vis("siem-v05-sev", "위험도별 경보 수", "metric", p_metric(34), [count("경보"), filters("group", SEV_Q)], "siem-ip-alerts"), V, 0, 4, 24, 7),
    (vis("siem-v05-open", "위험도별 미처리 경보", "metric", p_metric(34), [count("미처리"), filters("group", SEV_Q)],
         "siem-ip-alerts", "status:open"), V, 24, 4, 24, 7),
    (vis("siem-v05-daily", "일별 경보 (위험도 누적)", "histogram", p_xy(),
         [count("경보"), dhist(interval="d"), terms("rule.severity", "group", 5, "위험도")], "siem-ip-alerts", colors=SEV_COLORS), V, 0, 11, 28, 13),
    (vis("siem-v05-matrix", "위험도 × 자산(호스트) 매트릭스", "heatmap", p_heat("Reds"),
         [count("경보"), terms("rule.severity", "segment", 5, "위험도"), terms("host.name", "group", 12, "호스트")],
         "siem-ip-alerts", "host.name:*"), V, 28, 11, 20, 13),
    (vis("siem-v05-mtta", "평균 처리 시간 (분) — MTTA / MTTR", "metric", p_metric(34),
         [metric("avg", "mtta_min", "MTTA (생성→확인)"), metric("avg", "mttr_min", "MTTR (생성→조치)")], "siem-ip-incidents"), V, 0, 24, 20, 8),
    (vis("siem-v05-prio", "사고 우선순위 분포 (전체)", "pie", p_pie(),
         [count("사고"), terms("priority", "segment", 4, "우선순위", order_by="_key", order="asc")], "siem-ip-incidents",
         colors=PRIO_COLORS), V, 20, 24, 28, 8),
]
dashboard("siem-d05-severity", "05 위험도별 이벤트 현황",
          "설계서 13.3 화면 5 — 관리자 보고용. MTTA/MTTR 은 siem-incidents(SOC 포털 원본) 기준", d5, "now-7d", 60000)

# ═════════ 화면 6. 공격 IP 및 국가별 현황 ═════════
d6 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v06-ctl", "필터: 국가 · 액션 · 장비", "siem-ip-sec",
              [("source.geo.country_iso_code", "국가"), ("siem.action", "액션"), ("device.name", "장비")]), V, 0, 4, 48, 5),
    (vis("siem-v06-map", "외부 출발지 지도", "tile_map",
         {"colorSchema": "Yellow to Red", "mapType": "Scaled Circle Markers", "isDesaturated": True, "addTooltip": True,
          "heatClusterSize": 1.5, "legendPosition": "bottomright", "mapZoom": 2, "mapCenter": [25, 10],
          "wms": {"enabled": False, "options": {"format": "image/png", "transparent": True}}},
         [count("이벤트"), agg("geohash_grid", "segment", field="source.geo.location", autoPrecision=True, precision=2,
                              useGeocentroid=True, isFilteredByCollar=True)],
         "siem-ip-sec", f"not {INTERNAL}"), V, 0, 9, 29, 16),
    (vis("siem-v06-country", "국가별 이벤트", "table", p_table(),
         [count("이벤트"), terms("source.geo.country_iso_code", "bucket", 20, "국가", missing=True),
          metric("cardinality", "source.ip", "IP 수")], "siem-ip-sec", f"not {INTERNAL}"), V, 29, 9, 19, 16),
    (vis("siem-v06-topip", "공격 IP Top 20 (외부)", "table", p_table(20),
         [count("이벤트"),
          terms("source.ip", "bucket", 20, "출발지 IP"), terms("source.geo.country_iso_code", "bucket", 1, "국가", missing=True),
          metric("cardinality", "destination.ip", "목적지 수"), metric("cardinality", "destination.port", "포트 수"),
          metric("min", "@timestamp", "최초"), metric("max", "@timestamp", "최근")],
         "siem-ip-sec", f"not {INTERNAL}"), V, 0, 25, 30, 16),
    (vis("siem-v06-action", "외부 출발지 허용/차단", "pie", p_pie(),
         [count("이벤트"), filters("segment", [("차단", DENY), ("허용", "siem.action:allow")])],
         "siem-ip-sec", f"not {INTERNAL}", colors=ACT_COLORS), V, 30, 25, 18, 8),
    (vis("siem-v06-geosrc", "GeoIP 출처 (db-ip / lab-rfc5737)", "pie", p_pie(),
         [count("이벤트"), terms("siem.geo.source", "segment", 3, "출처")], "siem-ip-sec", "siem.geo.source:*"), V, 0, 41, 18, 8),
    (vis("siem-v06-cloud", "외부 IP 관련 탐지 룰", "tagcloud",
         {"scale": "linear", "orientation": "single", "minFontSize": 14, "maxFontSize": 48, "showLabel": False},
         [count("경보"), terms("rule.name", "segment", 20)], "siem-ip-alerts", f"source.ip:* and not {INTERNAL}"), V, 30, 33, 18, 8),
]
dashboard("siem-d06-geo", "06 공격 IP 및 국가별 현황",
          "설계서 13.3 화면 6 — 외부 출발지(RFC1918 제외). GeoIP: Vector geo_enrich + DB-IP City Lite(월간 갱신). "
          "테스트 서버의 RFC 5737 대역은 lab 국가 배정(siem.geo.source:lab-rfc5737). 폐쇄망이면 지도 타일 서버 설정 필요 [확인 필요]", d6, "now-24h", 60000)

# ═════════ 화면 7. 방화벽 · IPS · 웹방화벽 ═════════
IPS = "event.category:intrusion_detection or threat.name:*"
FW7 = "not event.code:waf_audit"     # 웹방화벽 관리자 감사 로그는 트래픽 분석에서 제외
WAF = "siem.log_type:security-waf and event.code:waf_sec"
d7 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v07-ctl", "필터: 로그 유형 · 장비 · 액션 · 정책/시그니처 · 존", "siem-ip-fwwaf",
              [("siem.log_type", "로그 유형"), ("device.name", "장비"), ("siem.action", "액션"),
               ("rule.name", "정책/시그니처"), ("observer.ingress.zone", "From 존")]), V, 0, 4, 48, 5),
    (vis("siem-v07-allowdeny", "허용 / 차단 추이 (방화벽 + 웹방화벽)", "line", p_xy("line", "normal"),
         [count("세션"), dhist(), filters("group", [("허용", "siem.action:allow"), ("차단", DENY)])], "siem-ip-fwwaf",
         FW7, colors=ACT_COLORS), V, 0, 9, 24, 12),
    (vis("siem-v07-port", "목적지 포트 Top 20", "histogram", p_xy(),
         [count("세션"), terms("destination.port", "segment", 20, "포트"), filters("group", [("허용", "siem.action:allow"), ("차단", DENY)])],
         "siem-ip-fwwaf", FW7, colors=ACT_COLORS), V, 24, 9, 24, 12),
    (vis("siem-v07-policy", "방화벽 정책별 히트 수", "table", p_table(15),
         [count("히트"), terms("rule.name", "bucket", 30, "정책", missing=True), terms("device.name", "bucket", 3, "장비"),
          metric("max", "@timestamp", "최근 히트")], "siem-ip-fwwaf", f"not ({IPS}) and not siem.log_type:security-waf"), V, 0, 21, 24, 14),
    (vis("siem-v07-sig", "IPS · 웹방화벽 시그니처 Top 20", "table", p_table(15),
         [count("탐지"), terms("threat.name", "bucket", 20, "시그니처"), terms("device.name", "bucket", 2, "장비"),
          terms("siem.severity", "bucket", 1, "위험도"), metric("cardinality", "destination.ip", "대상 수")],
         "siem-ip-fwwaf", IPS), V, 24, 21, 24, 14),
    (vis("siem-v07-ipsallow", "IPS · 웹방화벽 탐지 후 통과 (우선 확인)", "table", p_table(),
         [count("건수"), terms("threat.name", "bucket", 10, "시그니처"), terms("source.ip", "bucket", 5, "출발지"),
          terms("destination.ip", "bucket", 3, "목적지")], "siem-ip-fwwaf", f"({IPS}) and siem.action:(allow or alert)",
         desc="차단되지 않은 위협 탐지 (방화벽 allow, 웹방화벽 탐지 전용 모드 alert)"), V, 0, 35, 24, 13),
    (vis("siem-v07-zone", "존 간 트래픽 (From → To)", "heatmap", p_heat("Blues"),
         [count("세션"), terms("observer.ingress.zone", "segment", 8, "From"), terms("observer.egress.zone", "group", 8, "To")],
         "siem-ip-fw", "observer.ingress.zone:*"), V, 24, 35, 24, 13),
    (vis("siem-v07-waf-trend", "웹방화벽 공격 유형 추이", "line", p_xy("line", "normal"),
         [count("탐지"), dhist(), terms("rule.name", "group", 8, "공격 유형")], "siem-ip-fwwaf", WAF), V, 0, 48, 24, 12),
    (vis("siem-v07-waf-target", "웹방화벽 공격 대상 Top (앱 · 경로)", "table", p_table(10),
         [count("탐지"), terms("url.domain", "bucket", 10, "앱(도메인)"), terms("url.path", "bucket", 5, "경로"),
          terms("siem.action", "bucket", 2, "액션")], "siem-ip-fwwaf", WAF), V, 24, 48, 24, 12),
    (vis("siem-v07-waf-src", "웹방화벽 공격 출발지 Top", "table", p_table(10),
         [count("탐지"), terms("source.ip", "bucket", 15, "출발지"), metric("cardinality", "rule.name", "공격 유형 수"),
          metric("max", "@timestamp", "최근 탐지")], "siem-ip-fwwaf", WAF), V, 0, 60, 24, 12),
    (vis("siem-v07-waf-status", "웹방화벽 접근 로그 응답 코드", "histogram", p_xy(),
         [count("요청"), dhist(), terms("http.response.status_code", "group", 8, "응답 코드")], "siem-ip-fwwaf",
         "siem.log_type:security-waf and event.code:waf_access"), V, 24, 60, 24, 12),
]
dashboard("siem-d07-fw", "07 방화벽 · IPS · 웹방화벽 이벤트 분석",
          "설계서 13.3 화면 7 — 좌 FW / 우 IPS, 하단 웹방화벽(security-waf). 이 서버는 별도 IPS 인덱스(security-ids-*)가 없어 "
          "방화벽 위협 로그로 대체. 웹방화벽 관리자 감사(waf_audit)는 트래픽 분석에서 제외", d7, "now-24h", 60000)

# ═════════ 화면 8. 서버 보안 이벤트 ═════════
SRV = [("인증 실패", "event.category:authentication and event.outcome:failure"),
       ("권한 상승", "siem.action:sudo or win.EventID:(4672 or 4728 or 4732)"),
       ("계정 변경", "event.category:iam or win.EventID:(4720 or 4722 or 4724 or 4738)"),
       ("서비스·예약작업", "win.EventID:(7045 or 4697 or 4698) or process.name:(crond or systemd)"),
       ("로그 삭제", "win.EventID:(1102 or 104)"),
       ("프로세스 실행", "event.category:process or win.EventID:4688")]
d8 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v08-ctl", "필터: OS · 호스트 · 사용자 · EventID", "siem-ip-sys",
              [("siem.log_type", "OS"), ("host.name", "호스트"), ("user.name", "사용자"), ("win.EventID", "EventID")]), V, 0, 4, 48, 5),
    (vis("siem-v08-cat", "이벤트 유형별", "metric", p_metric(28), [count("건수"), filters("group", SRV)], "siem-ip-sys"), V, 0, 9, 48, 7),
    (vis("siem-v08-host", "호스트별 보안 이벤트 (중요 자산 우선)", "table", p_table(),
         [count("이벤트"), terms("host.name", "bucket", 20, "호스트"), terms("siem.asset.criticality", "bucket", 1, "자산 등급", missing=True),
          metric("cardinality", "user.name", "사용자 수")], "siem-ip-sys",
         " or ".join(f"({q})" for _, q in SRV)), V, 0, 16, 24, 14),
    (vis("siem-v08-eid", "Windows EventID Top 15", "histogram", p_xy(),
         [count("건수"), terms("win.EventID", "segment", 15, "EventID")], "siem-ip-sys", "siem.log_type:system-windows"), V, 24, 16, 24, 14),
    (vis("siem-v08-sudo", "Linux sudo 명령 Top", "table", p_table(),
         [count("건수"), terms("process.command_line", "bucket", 15, "명령", missing=True), terms("user.name", "bucket", 3, "사용자")],
         "siem-ip-sys", "siem.action:sudo"), V, 0, 30, 24, 13),
    (search("siem-s08-events", "서버 보안 이벤트 (Medium 이상)", "siem-ip-sys",
            ["host.name", "siem.log_type", "event.action", "user.name", "source.ip", "win.EventID", "siem.severity", "message"],
            "siem.severity:(medium or high or critical)"), S, 24, 30, 24, 13),
]
dashboard("siem-d08-server", "08 서버 보안 이벤트 분석",
          "설계서 13.3 화면 8 — Linux/Windows. auditd(system-linux-audit-*)는 수집 구성 후 추가", d8, "now-24h", 60000)

# ═════════ 화면 9. 사용자 로그인 ═════════
AUTH = "event.category:authentication"
d9 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v09-ctl", "필터: 계정 · 결과 · 출발지 · 인증 방식", "siem-ip-logs",
              [("user.name", "계정"), ("event.outcome", "결과"), ("source.ip", "출발지"), ("auth.method", "인증 방식")]), V, 0, 4, 48, 5),
    (vis("siem-v09-trend", "로그인 성공 / 실패 추이", "line", p_xy("line", "normal"),
         [count("로그인"), dhist(), filters("group", [("성공", "event.outcome:success"), ("실패", "event.outcome:failure")])],
         "siem-ip-logs", AUTH, colors=ACT_COLORS), V, 0, 9, 28, 12),
    (vis("siem-v09-heat", "로그인 시간 × 요일 (KST)", "heatmap", p_heat("Blues"),
         [count("로그인"), terms("kst_hour", "segment", 24, "시", order_by="_key", order="asc"),
          terms("kst_weekday", "group", 7, "요일", order_by="_key", order="asc")], "siem-ip-logs", AUTH), V, 28, 9, 20, 12),
    (vis("siem-v09-fail", "계정별 실패 Top", "table", p_table(),
         [count("실패"), terms("user.name", "bucket", 20, "계정"), metric("cardinality", "source.ip", "출발지 수"),
          metric("max", "@timestamp", "최근 실패")], "siem-ip-logs", f"{AUTH} and event.outcome:failure"), V, 0, 21, 24, 14),
    (vis("siem-v09-offhours", "비업무시간 로그인 성공 (18~09시·주말)", "table", p_table(),
         [count("성공"), terms("user.name", "bucket", 15, "계정"), terms("source.ip", "bucket", 3, "출발지"),
          terms("host.name", "bucket", 3, "대상")], "siem-ip-logs",
         f"{AUTH} and event.outcome:success and (kst_hour < 9 or kst_hour >= 18 or kst_weekday:(\"6-토\" or \"7-일\"))"), V, 24, 21, 24, 14),
    (search("siem-s09-priv", "특권 계정 로그인", "siem-ip-logs",
            ["user.name", "event.outcome", "source.ip", "host.name", "auth.method", "siem.log_type", "message"],
            f"{AUTH} and user.name:(root or admin or administrator or Administrator)"), S, 0, 35, 48, 13),
]
dashboard("siem-d09-login", "09 사용자 로그인 분석",
          "설계서 13.3 화면 9 — 서버/VPN/앱/네트워크 장비 인증 통합 (event.category:authentication). "
          "siem_viewer 역할 user.name 마스킹은 ⑤단계(RBAC)에서 적용", d9, "now-7d", 300000)

# ═════════ 화면 10. MITRE ATT&CK ═════════
d10 = [
    (NAV, V, 0, 0, 48, 4),
    (controls("siem-v10-ctl", "필터: Tactic · Technique · 호스트", "siem-ip-alerts",
              [("threat.tactic.name", "Tactic"), ("threat.technique.id", "Technique"), ("host.name", "호스트")]), V, 0, 4, 48, 5),
    (vis("siem-v10-heat", "Tactic × Technique 히트맵", "heatmap", p_heat("Reds"),
         [count("경보"), terms("threat.tactic.name", "segment", 15, "Tactic"),
          terms("threat.technique.id", "group", 30, "Technique")], "siem-ip-alerts", "threat.technique.id:*"), V, 0, 9, 30, 20),
    (vis("siem-v10-tactic", "Tactic별 경보", "horizontal_bar", p_hbar(),
         [count("경보"), terms("threat.tactic.name", "segment", 15, "Tactic")], "siem-ip-alerts"), V, 30, 9, 18, 20),
    (vis("siem-v10-chain", "다중 Tactic 발생 자산 (공격 진행 의심, Tactic 수 내림차순)", "table", p_table(),
         [metric("cardinality", "threat.tactic.id", "Tactic 수"), count("경보"),
          terms("host.name", "bucket", 15, "호스트", order_by="1"), metric("max", "@timestamp", "최근")],
         "siem-ip-alerts", "host.name:* and threat.tactic.id:*"), V, 0, 29, 24, 13),
    (vis("siem-v10-chainip", "다중 Tactic 출발지 IP", "table", p_table(),
         [metric("cardinality", "threat.tactic.id", "Tactic 수"), count("경보"),
          terms("source.ip", "bucket", 15, "출발지 IP", order_by="1")], "siem-ip-alerts", "source.ip:* and threat.tactic.id:*"), V, 24, 29, 24, 13),
    (md("siem-v10-md", "탐지 커버리지 · 기준",
        "**기준**: MITRE ATT&CK Enterprise **v20.1** (2026-11-05, 공식 STIX). TA0005 = *Stealth*, TA0112 = *Defense Impairment*.  \n"
        f"룰 보유 Technique 대비 발생 현황(커버리지 매트릭스)은 SOC 포털 [탐지 · MITRE]({PORTAL}#tab=det) 탭에서 확인.  \n"
        f"히트맵 셀 클릭 → 필터 적용, 호스트 클릭 후 [화면 11]({OSD_WS}/app/dashboards#/view/siem-d11-detail)로 이동."), V, 0, 42, 48, 5),
]
dashboard("siem-d10-mitre", "10 MITRE ATT&CK 기반 공격 현황",
          "설계서 13.3 화면 10 — siem-alerts-* threat.* (ECS)", d10, "now-7d", 300000)

# ═════════ 화면 11. 탐지 이벤트 상세 (수동) ═════════
d11 = [
    (NAV, V, 0, 0, 48, 4),
    (md("siem-v11-md", "사용 방법",
        "**엔티티 기준 조사 화면** — 상단 검색창에 `source.ip:\"198.51.100.90\"` / `host.name:web01` / `user.name:root` / "
        "`rule.code:DET-002` 를 입력하거나 아래 필터를 선택하면 경보·원본 로그·타임라인이 함께 좁혀집니다. 시간창은 ±15분/1시간/24시간으로 조정.  \n"
        f"**대응**: 티켓 생성·연결, 오탐 처리(억제 등록), 담당자 할당은 SOC 포털 [사고 대응]({PORTAL}#tab=inc)에서 수행 "
        "(경보 표의 사고번호 클릭 시 바로 이동)."), V, 0, 4, 48, 5),
    (controls("siem-v11-ctl", "엔티티 선택 (경보)", "siem-ip-alerts",
              [("rule.code", "룰"), ("source.ip", "출발지 IP"), ("host.name", "호스트"), ("user.name", "계정")]), V, 0, 9, 48, 5),
    (search("siem-s11-alerts", "경보 (룰·위험도·MITRE·사고)", "siem-ip-alerts",
            ["rule.code", "rule.name", "rule.severity", "siem.alert.priority", "siem.alert.priority_score",
             "threat.technique.id", "siem.alert.incident_no", "source.ip", "host.name", "user.name", "message"]), S, 0, 14, 48, 14),
    (vis("siem-v11-timeline", "통합 타임라인 (로그 유형별)", "histogram", p_xy(),
         [count("이벤트"), dhist(), terms("siem.log_type", "group", 10, "로그 유형")], "siem-ip-logs"), V, 0, 28, 30, 12),
    (vis("siem-v11-related", "연관 경보 (그룹 키)", "table", p_table(),
         [count("경보"), terms("group.key", "bucket", 15, "그룹 키"), terms("rule.code", "bucket", 3, "룰")], "siem-ip-alerts"), V, 30, 28, 18, 12),
    (search("siem-s11-raw", "원본 로그 (전 인덱스, event.original 포함)", "siem-ip-logs",
            ["device.name", "siem.log_type", "source.ip", "destination.ip", "user.name", "siem.action", "event.action", "message"]), S, 0, 40, 48, 16),
]
dashboard("siem-d11-detail", "11 탐지 이벤트 상세 분석",
          "설계서 13.3 화면 11 — Dashboards 단독 운영 모드(URL _a 쿼리 필터). 대응 패널은 SOC 포털", d11, "now-24h", None)

# ═════════ 화면 12. 장애 및 로그 수집 상태 (1분) ═════════
d12 = [
    (NAV, V, 0, 0, 48, 4),
    (vis("siem-v12-cluster", "클러스터 상태 (0=green 1=yellow 2=red)", "metric", p_metric(32),
         [metric("max", "health.cluster.status_code", "클러스터"), metric("max", "health.cluster.unassigned_shards", "미할당 샤드"),
          metric("max", "health.cluster.active_shards", "활성 샤드")], "siem-ip-health-latest", "health.type:cluster"), V, 0, 4, 20, 8),
    (vis("siem-v12-node", "노드 자원 (현재)", "metric", p_metric(32),
         [metric("max", "health.node.disk_used_pct", "디스크 %"), metric("max", "health.node.heap_pct", "JVM Heap %"),
          metric("max", "health.node.cpu_pct", "CPU %")], "siem-ip-health-latest", "health.type:node"), V, 20, 4, 28, 8),
    (vis("siem-v12-svc", "서비스 상태 (1=정상 0=중단)", "table", p_table(12),
         [metric("max", "health.service.active", "상태"), terms("health.component", "bucket", 20, "구성요소", order_by="_key", order="asc")],
         "siem-ip-health-latest", "health.type:(service or pipeline)"), V, 0, 12, 14, 14),
    (vis("siem-v12-res", "자원 사용률 추이 (%)", "line", p_xy("line", "normal", ytitle="%"),
         [metric("max", "health.node.heap_pct", "Heap %"), metric("max", "health.node.disk_used_pct", "디스크 %"),
          metric("avg", "health.node.cpu_pct", "CPU %"), dhist()], "siem-ip-health", "health.type:node"), V, 14, 12, 34, 14),
    (vis("siem-v12-rate", "색인 속도 (docs/s)", "line", p_xy("line", "normal", ytitle="docs/s"),
         [metric("avg", "health.node.index_rate", "색인/초"), dhist()], "siem-ip-health", "health.type:node"), V, 0, 26, 16, 12),
    (vis("siem-v12-lat", "검색 지연 (ms/query)", "line", p_xy("line", "normal", ytitle="ms"),
         [metric("avg", "health.node.search_latency_ms", "평균 지연"), dhist()], "siem-ip-health", "health.type:node"), V, 16, 26, 16, 12),
    (vis("siem-v12-rej", "쓰기 거절 (429) 증가분", "histogram", p_xy(ytitle="건"),
         [metric("sum", "health.node.write_rejected_delta", "거절"), dhist()], "siem-ip-health", "health.type:node"), V, 32, 26, 16, 12),
    (vis("siem-v12-lag", "장비별 수집 지연 p95 (초, 현재)", "horizontal_bar", p_hbar(),
         [metric("max", "health.device.lag_p95_s", "지연 p95(초)"), terms("health.device.name", "segment", 15, "장비", order_by="1")],
         "siem-ip-health-latest", "health.type:device and health.device.lag_p95_s:*"), V, 0, 38, 24, 12),
    (md("siem-v12-md", "임계치 · 대체 지표",
        "**임계치 [가정]**: 디스크 75% 주의 / 80% 경고, Heap 75% 5분 지속 경고, 수집 15분 지연(노랑)·60분 미수신(빨강).  \n"
        "**대체 지표**: 설계서의 Fluent Bit·Data Prepper·Kafka 지표는 이 서버 구성(rsyslog → Vector → OpenSearch)에 없으므로 "
        "Vector API /health, systemd 서비스 상태, 노드 색인 속도로 대체.  \n"
        "**수집**: SOC API 헬스 수집기가 1분마다 `siem-health-YYYY.MM.dd`(추세)와 `siem-health-latest`(현재) 적재. "
        "임계 초과 시 조치는 운영 매뉴얼(설계서 20장) 참조."), V, 24, 38, 24, 12),
]
dashboard("siem-d12-health", "12 장애 및 로그 수집 상태",
          "설계서 13.3 화면 12 — 클러스터·노드·서비스·수집 지연", d12, "now-6h", 60000)

out = sys.argv[1] if len(sys.argv) > 1 else "siem-dashboards.ndjson"
with open(out, "w", encoding="utf-8") as f:
    for o in objs:
        f.write(json.dumps(o, ensure_ascii=False) + "\n")
print(f"{len(objs)} objects → {out}",
      {t: sum(1 for o in objs if o["type"] == t) for t in ("index-pattern", "visualization", "search", "dashboard")})
