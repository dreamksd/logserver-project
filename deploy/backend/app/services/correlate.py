"""대화형 상관검색 엔진.

1차: 각 쿼리별 키 집합(terms) + 고유키 수(cardinality) 조회
     - all/sequence: 고유키가 가장 적은 포함 쿼리를 기준(driver)으로 후보 선정
     - any: 포함 쿼리 키의 합집합
2차: 후보 키로 모든 쿼리를 다시 필터링해 키별 건수/최초/최종 시각(+시각 샘플) 정확히 산출
판정: 제외(NOT) 쿼리 → 모드(all/any/sequence) → 시간창(window)
"""
import ipaddress
import re
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from ..models.correlate import CorrelateRequest, CorrQuery, PivotRequest, TimelineRequest
from ..os_client import get_client
from . import pivot_query as pq
from .query_builder import build_query, check_shards

TS_SAMPLE = 50
NUMERIC = {"long", "integer", "short", "byte", "double", "float", "half_float", "scaled_float", "unsigned_long"}


def _iso(ms: float | None) -> str | None:
    if ms is None:
        return None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _norm(v: Any, mode: str) -> str:
    s = str(v)
    return s.lower() if mode == "lower" else s


def _add_filter(q: dict, clause: dict) -> dict:
    if "bool" in q:
        q["bool"].setdefault("filter", []).append(clause)
        return q
    return {"bool": {"filter": [clause]}}


def _base(q: CorrQuery, t_from: str, t_to: str) -> dict:
    dsl = build_query(q.query, q.filters, q.time_field, t_from, t_to)
    return _add_filter(dsl, {"exists": {"field": q.join_field}})


def _field_types(queries: list[CorrQuery]) -> dict[str, list[str]]:
    c = get_client()
    out = {}
    for q in queries:
        try:
            caps = c.field_caps(index=q.index, fields=q.join_field, ignore_unavailable=True, allow_no_indices=True)
            out[q.id] = sorted(caps.get("fields", {}).get(q.join_field, {}).keys())
        except Exception:
            out[q.id] = []
    return out


def _compatible(values: list[str], types: list[str]) -> list[str]:
    """ip/숫자 필드에 형식이 맞지 않는 값으로 terms 질의 시 오류가 나므로 사전 필터링."""
    if "ip" in types:
        ok = []
        for v in values:
            try:
                ipaddress.ip_address(v)
                ok.append(v)
            except ValueError:
                pass
        return ok
    if types and set(types) <= NUMERIC:
        ok = []
        for v in values:
            try:
                float(v)
                ok.append(v)
            except ValueError:
                pass
        return ok
    return values


def _key_term(field: str, key: str, types: list[str], normalize: str) -> dict | None:
    if not _compatible([key], types):
        return None
    if normalize == "lower" and (not types or "keyword" in types):
        return {"term": {field: {"value": key, "case_insensitive": True}}}
    return {"term": {field: key}}


def correlate(req: CorrelateRequest) -> dict:
    t0 = time.monotonic()
    c = get_client()
    warnings: list[str] = []
    qs = req.queries
    inc = [q for q in qs if not q.exclude]
    exc = [q for q in qs if q.exclude]
    need_ts = req.mode == "sequence" or req.window_minutes is not None
    types = _field_types(qs)

    # ── 1차: 키 집합 ──
    lines = []
    for q in qs:
        lines += [{"index": q.index, "ignore_unavailable": True, "allow_no_indices": True},
                  {"size": 0, "track_total_hits": True, "query": _base(q, req.time_from, req.time_to),
                   "aggs": {"card": {"cardinality": {"field": q.join_field, "precision_threshold": 3000}},
                            "keys": {"terms": {"field": q.join_field, "size": req.max_keys}}}}]
    res1 = c.msearch(body=lines)["responses"]
    p1: dict[str, dict] = {}
    variants: dict[str, set[str]] = {}
    for q, r in zip(qs, res1):
        if "error" in r:
            raise ValueError(f"[{q.label}] {r['error'].get('root_cause', [{}])[0].get('reason', r['error'])}")
        try:
            warnings += [f"[{q.label}] 일부 인덱스 검색 실패: {w}" for w in check_shards(r)]
        except ValueError as e:
            raise ValueError(f"[{q.label}] {e}")
        aggs = r.get("aggregations") or {}            # 일치 인덱스 없음(allow_no_indices) → aggregations 미포함
        if not aggs:
            warnings.append(f"[{q.label}] 검색 대상 인덱스가 없습니다 ({q.index}). 인덱스 패턴을 확인하세요.")
        keys = aggs.get("keys") or {"buckets": []}
        norm_keys = set()
        for b in keys["buckets"]:
            raw = str(b.get("key_as_string", b["key"]))
            n = _norm(raw, req.normalize)
            norm_keys.add(n)
            variants.setdefault(n, set()).add(raw)
        p1[q.id] = {"total": r["hits"]["total"]["value"], "card": int((aggs.get("card") or {}).get("value") or 0),
                    "keys": norm_keys, "truncated": keys.get("sum_other_doc_count", 0) > 0}
        if p1[q.id]["truncated"]:
            warnings.append(f"[{q.label}] 고유 키가 max_keys({req.max_keys})를 초과해 일부만 비교했습니다. 조건을 좁히세요.")

    if req.mode in ("all", "sequence"):
        driver = min(inc, key=lambda q: p1[q.id]["card"])
        cands = set(p1[driver.id]["keys"])
        for q in inc:
            if not p1[q.id]["truncated"]:
                cands &= p1[q.id]["keys"]
    else:
        cands = set().union(*(p1[q.id]["keys"] for q in inc))
    cands_list = sorted(cands)[:10000]
    if len(cands) > 10000:
        warnings.append("후보 키가 10,000개를 넘어 일부만 판정했습니다.")

    stats_out = [{"id": q.id, "label": q.label, "exclude": q.exclude, "total_hits": p1[q.id]["total"],
                  "distinct_keys": p1[q.id]["card"], "truncated": p1[q.id]["truncated"],
                  "join_field_types": types.get(q.id, [])} for q in qs]
    if not cands_list:
        return {"took_ms": int((time.monotonic() - t0) * 1000), "mode": req.mode, "candidates": 0,
                "matched_keys": 0, "excluded_keys": 0, "rows": [], "stats": stats_out, "warnings": warnings}

    raw_values = sorted({v for k in cands_list for v in (variants.get(k) or {k})})
    if req.normalize == "lower":
        raw_values = sorted(set(raw_values) | set(cands_list))

    # ── 2차: 후보 키 상세 ──
    lines, active = [], []
    for q in qs:
        vals = _compatible(raw_values, types.get(q.id, []))
        if not vals:
            continue
        aggs: dict[str, Any] = {"first": {"min": {"field": q.time_field}}, "last": {"max": {"field": q.time_field}}}
        if need_ts:
            aggs["ts"] = {"top_hits": {"size": TS_SAMPLE, "_source": False, "sort": [{q.time_field: "asc"}],
                                       "docvalue_fields": [{"field": q.time_field, "format": "epoch_millis"}]}}
        lines += [{"index": q.index, "ignore_unavailable": True, "allow_no_indices": True},
                  {"size": 0, "query": _add_filter(_base(q, req.time_from, req.time_to), {"terms": {q.join_field: vals}}),
                   "aggs": {"keys": {"terms": {"field": q.join_field, "size": min(len(vals), 10000)}, "aggs": aggs}}}]
        active.append(q)
    res2 = c.msearch(body=lines)["responses"] if lines else []

    st: dict[str, dict[str, dict]] = {q.id: {} for q in qs}
    for q, r in zip(active, res2):
        if "error" in r:
            raise ValueError(f"[{q.label}] {r['error'].get('root_cause', [{}])[0].get('reason', r['error'])}")
        for b in ((r.get("aggregations") or {}).get("keys") or {}).get("buckets", []):
            k = _norm(b.get("key_as_string", b["key"]), req.normalize)
            if k not in cands:
                continue
            cur = st[q.id].setdefault(k, {"count": 0, "first": None, "last": None, "ts": []})
            cur["count"] += b["doc_count"]
            f, l = b["first"]["value"], b["last"]["value"]
            cur["first"] = f if cur["first"] is None else min(cur["first"], f)
            cur["last"] = l if cur["last"] is None else max(cur["last"], l)
            if need_ts:
                cur["ts"] += [float(h["fields"][q.time_field][0]) for h in b["ts"]["hits"]["hits"]
                              if h.get("fields", {}).get(q.time_field)]
    for q in qs:
        for v in st[q.id].values():
            v["ts"].sort()

    # ── 판정 ──
    w_ms = (req.window_minutes or 0) * 60_000
    rows, excluded = [], 0
    for k in cands_list:
        if any(k in st[q.id] for q in exc):
            excluded += 1
            continue
        present = [q.id for q in inc if k in st[q.id]]
        chain = None
        if req.mode == "all" and len(present) != len(inc):
            continue
        if req.mode == "any" and len(present) < req.min_match:
            continue
        if req.mode == "sequence":
            if len(present) != len(inc):
                continue
            lists = [st[q.id][k]["ts"] for q in inc]
            chain_ts = _seq_chain(lists, w_ms or 60 * 60_000)
            if not chain_ts:
                continue
            chain = [{"query_id": q.id, "label": q.label, "at": _iso(t)} for q, t in zip(inc, chain_ts)]
            matched = present
        elif w_ms:
            best = _best_window({qid: st[qid][k]["ts"] for qid in present}, w_ms)
            need = len(inc) if req.mode == "all" else req.min_match
            if len(best) < need:
                continue
            matched = [qid for qid in present if qid in best]
        else:
            matched = present
        per = {qid: {"count": st[qid][k]["count"], "first": _iso(st[qid][k]["first"]), "last": _iso(st[qid][k]["last"])}
               for qid in present}
        firsts = [st[qid][k]["first"] for qid in present]
        lasts = [st[qid][k]["last"] for qid in present]
        rows.append({"key": next(iter(variants.get(k, {k}))) if req.normalize == "none" else k,
                     "matched": matched, "queries": per,
                     "total": sum(v["count"] for v in per.values()),
                     "first_seen": _iso(min(firsts)), "last_seen": _iso(max(lasts)), "chain": chain})
    rows.sort(key=lambda r: (-len(r["matched"]), -r["total"]))
    if need_ts:
        warnings.append(f"시간 판정은 키·쿼리별 최초 {TS_SAMPLE}건 기준입니다.")
    return {"took_ms": int((time.monotonic() - t0) * 1000), "mode": req.mode, "candidates": len(cands_list),
            "matched_keys": len(rows), "excluded_keys": excluded, "rows": rows[:req.limit],
            "stats": stats_out, "warnings": warnings}


def _seq_chain(lists: list[list[float]], w_ms: int) -> list[float] | None:
    for t0 in lists[0]:
        chain, cur = [t0], t0
        for l in lists[1:]:
            nxt = next((t for t in l if t > cur), None)
            if nxt is None or nxt - t0 > w_ms:
                chain = None
                break
            chain.append(nxt)
            cur = nxt
        if chain:
            return chain
    return None


def _best_window(ts_by_q: dict[str, list[float]], w_ms: int) -> set[str]:
    best: set[str] = set()
    for _, l in ts_by_q.items():
        for t in l:
            s = {q2 for q2, l2 in ts_by_q.items() if any(abs(x - t) <= w_ms for x in l2)}
            if len(s) > len(best):
                best = s
    return best


def _summary(src: dict) -> str:
    if src.get("message"):
        return str(src["message"])[:500]
    parts = []
    for k in ("measurement_name", "event", "rule", "tag"):
        if k in src:
            parts.append(f"{k}={src[k]}")
    return " ".join(parts)[:500] or str(src)[:500]


def _get_path(src: dict, path: str):
    cur: Any = src
    for p in path.split("."):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        elif isinstance(cur, dict) and path in cur:   # 점 포함 평면 키
            return cur[path]
        else:
            return None
    return cur


def timeline(req: TimelineRequest) -> dict:
    c = get_client()
    types = _field_types(req.queries)
    lines, active = [], []
    for q in req.queries:
        term = _key_term(q.join_field, req.key, types.get(q.id, []), req.normalize)
        if term is None:
            continue
        lines += [{"index": q.index, "ignore_unavailable": True, "allow_no_indices": True},
                  {"size": req.size_per_query, "track_total_hits": True,
                   "query": _add_filter(_base(q, req.time_from, req.time_to), term),
                   "sort": [{q.time_field: "desc"}]}]
        active.append(q)
    events, totals = [], {}
    if lines:
        for q, r in zip(active, c.msearch(body=lines)["responses"]):
            if "error" in r:
                totals[q.id] = {"error": r["error"].get("root_cause", [{}])[0].get("reason")}
                continue
            totals[q.id] = {"total": r["hits"]["total"]["value"], "returned": len(r["hits"]["hits"])}
            for h in r["hits"]["hits"]:
                s = h["_source"]
                events.append({"query_id": q.id, "label": q.label, "exclude": q.exclude,
                               "index": h["_index"], "id": h["_id"],
                               "time": _get_path(s, q.time_field), "summary": _summary(s), "source": s})
    events.sort(key=lambda e: str(e["time"] or ""), reverse=True)
    return {"key": req.key, "totals": totals, "events": events}


def _flatten(d: Any, prefix: str = "") -> list[tuple[str, Any]]:
    out = []
    if isinstance(d, dict):
        for k, v in d.items():
            out += _flatten(v, f"{prefix}{k}.")
    elif isinstance(d, list):
        for v in d:
            out += _flatten(v, prefix)
    else:
        out.append((prefix[:-1], d))
    return out


def _field_caps(index: str, names: list[str]) -> dict:
    """{field: {type: [indices] | None}} — 형식이 섞인 필드만 indices 가 채워진다."""
    if not names:
        return {}
    r = get_client().field_caps(index=index, fields=",".join(names), ignore_unavailable=True, allow_no_indices=True)
    return {f: {t: (v.get("indices") or None) for t, v in types.items() if t not in ("object", "nested")}
            for f, types in (r.get("fields") or {}).items()}


_INDEX_WORD = re.compile(r"[a-z0-9][a-z0-9._-]*-[a-z0-9._*-]*")


def _bare_index_names(leaves: list) -> list[str]:
    """따옴표 없이 쓴 단어가 실제 인덱스 이름(또는 인덱스와 일치하는 와일드카드)이면 index=단어 조건으로 바꾼다.
    인덱스 이름은 문서 내용에 없으므로 전체 필드 문구 검색으로 두면 항상 0건이 된다."""
    out = []
    for lf in leaves:
        v = lf.value
        if lf.field is not None or lf.label.startswith('"') or not _INDEX_WORD.fullmatch(v):
            continue
        try:
            rows = get_client().cat.indices(index=v, format="json", h="index", expand_wildcards="open")
        except Exception:      # 없는 인덱스 → 404
            continue
        names = {r.get("index") for r in rows or []}
        if ("*" in v and names) or v in names:
            lf.field, lf.label = "_index", f"index={v}"
            out.append(f"{v} → 인덱스 이름(index={v})으로 해석")
    return out


def pivot(req: PivotRequest) -> dict:
    """검색식(필드=값, AND/OR/NOTAND/NOTOR, 괄호) 피벗 — services/pivot_query.py 문법."""
    t0 = time.monotonic()
    text = req.query if req.query is not None else pq._phrase(req.value)
    try:
        node, leaves = pq.parse(text)
    except pq.PivotSyntaxError as e:
        raise HTTPException(400, f"검색식 오류: {e}")
    idx_warn = _bare_index_names(leaves)
    caps = _field_caps(req.index, pq.fields(leaves))
    warnings = idx_warn + [f"{lf.alias_from} → {lf.field} 로 해석" for lf in leaves if lf.alias_from]
    warnings += [f"필드 없음: {f} (대상 인덱스에 없는 필드 — 결과 0건 가능)" for f in pq.fields(leaves) if not caps.get(f)]
    body = {
        "size": req.size, "track_total_hits": True, "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": req.time_from, "lte": req.time_to}}}],
                           "must": [pq.compile_query(node, caps)]}},
        "aggs": {
            "by_index": {"terms": {"field": "_index", "size": 100}},
            "by_dataset": {"terms": {"field": "event.dataset", "size": 30, "missing": "(none)"}},
            "hist": {"auto_date_histogram": {"field": "@timestamp", "buckets": 48}},
            "by_term": {"filters": {"filters": {str(lf.idx): pq.leaf_query(lf, caps) for lf in leaves}}},
        },
    }
    r = get_client().search(index=req.index, body=body, ignore_unavailable=True, allow_no_indices=True)
    fails = (r.get("_shards") or {}).get("failed", 0)
    if fails:
        reasons = {((f.get("reason") or {}).get("reason") or "")[:160] for f in r["_shards"].get("failures", [])}
        warnings.append(f"샤드 {fails}개 검색 실패: " + " / ".join(sorted(reasons))[:400])
    hl = [x.lower() for x in pq.highlights(leaves)]
    by_idx = {f"t{lf.idx}": lf for lf in leaves}
    hits, field_count = [], {}
    for h in r["hits"]["hits"]:
        s = h["_source"]
        matched = [by_idx[n] for n in sorted(h.get("matched_queries") or []) if n in by_idx]
        mf = {lf.field for lf in matched if lf.field and lf.field != "_index"}
        if any(lf.field is None for lf in matched) and hl:
            mf |= {p for p, x in _flatten(s) if x is not None and p != "event.original"
                   and any(str(x).lower() == t or (isinstance(x, str) and t in x.lower()) for t in hl)}
        for f in mf:
            field_count[f] = field_count.get(f, 0) + 1
        hits.append({"index": h["_index"], "id": h["_id"], "time": s.get("@timestamp"), "summary": _summary(s),
                     "matched_fields": sorted(mf), "matched_terms": [lf.label for lf in matched], "source": s})
    aggs = r.get("aggregations") or {}
    tb = aggs.get("by_term", {}).get("buckets", {})
    return {
        "value": text, "normalized": pq.normalized(node), "warnings": warnings, "highlights": pq.highlights(leaves),
        "took_ms": int((time.monotonic() - t0) * 1000), "total": r["hits"]["total"]["value"],
        "by_term": [{"key": lf.label, "count": tb.get(str(lf.idx), {}).get("doc_count", 0)} for lf in leaves],
        "by_index": [{"key": b["key"], "count": b["doc_count"]} for b in aggs.get("by_index", {}).get("buckets", [])],
        "by_dataset": [{"key": b["key"], "count": b["doc_count"]} for b in aggs.get("by_dataset", {}).get("buckets", [])],
        "histogram": [{"time": b["key_as_string"], "count": b["doc_count"]} for b in aggs.get("hist", {}).get("buckets", [])],
        "matched_fields": sorted(field_count.items(), key=lambda x: -x[1]),
        "hits": hits,
    }
