"""MITRE ATT&CK Enterprise 매트릭스 (공식 STIX 에서 생성한 content/mitre/enterprise-attack.json).

- 기법 ID 정규화: 폐기(revoked)된 ID 는 공식 revoked-by 관계의 대체 ID 로 바꾼다 (예: T1562.004 → T1686)
- ecs_threat(): 경보 문서의 ECS threat.* 필드 (설계서 12.3)
- matrix(): 전술 × 기법 표 + 탐지 룰 커버리지 + 경보 건수 (UI '탐지 · MITRE' 화면)
"""
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent.parent / "content" / "mitre" / "enterprise-attack.json"


@lru_cache(maxsize=1)
def data() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def _tactic_by(key: str) -> dict:
    d = data()
    return {t[key]: t for t in d["tactics"]}


def normalize(tid: str) -> str:
    """폐기 ID → 대체 ID (연쇄 폐기도 따라감)."""
    rev = data()["revoked"]
    seen = set()
    while tid in rev and tid not in seen:
        seen.add(tid)
        tid = rev[tid]["id"]
    return tid


def technique(tid: str) -> dict | None:
    tid = normalize(tid)
    techs = data()["techniques"]
    parent = techs.get(tid.split(".")[0])
    if not parent:
        return None
    if "." in tid:
        sub = next((s for s in parent["subtechniques"] if s["id"] == tid), None)
        if not sub:
            return None
        return {"id": tid, "name": sub["name"], "parent": tid.split(".")[0], "parent_name": parent["name"],
                "ko": sub.get("ko"), "tactics": parent["tactics"],
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}
    return {"id": tid, **parent}


def strategies(tid: str) -> list[dict]:
    """기법의 MITRE Detection Strategy(DET####) — 공식 STIX detects 관계 (scripts/mitre-detstrat.py 로 생성).
    SOC 자체 룰 번호(DET-0xx)와는 무관한 별도 ID 체계."""
    return data().get("detection_strategies", {}).get(normalize(tid), [])


def strategies_for(tids: list[str]) -> list[dict]:
    """여러 기법의 전략을 기법별로 묶어 반환 [{technique, strategies:[...]}]."""
    return [{"technique": normalize(t), "strategies": strategies(t)} for t in tids]


def tactic(taid: str) -> dict | None:
    return _tactic_by("id").get(taid)


def ecs_threat(threat) -> dict[str, Any]:
    """ThreatSpec → ECS threat.* (tactic/technique/subtechnique 배열)."""
    tac_ids, tac_names, tac_refs = [], [], []
    for t in threat.tactics:
        tt = tactic(t.id)
        tac_ids.append(t.id)
        tac_names.append(tt["name"] if tt else (t.name or t.id))
        tac_refs.append(tt["url"] if tt else f"https://attack.mitre.org/tactics/{t.id}/")
    te_ids, te_names, te_refs, st_ids, st_names, st_refs = [], [], [], [], [], []
    for t in threat.techniques:
        info = technique(t.id)
        tid = info["id"] if info else t.id
        if "." in tid:
            st_ids.append(tid)
            st_names.append(info["name"] if info else (t.name or tid))
            st_refs.append(info["url"] if info else None)
            pid = tid.split(".")[0]
            if pid not in te_ids:
                p = technique(pid)
                te_ids.append(pid)
                te_names.append(p["name"] if p else pid)
                te_refs.append(p["url"] if p else None)
        elif tid not in te_ids:
            te_ids.append(tid)
            te_names.append(info["name"] if info else (t.name or tid))
            te_refs.append(info["url"] if info else None)
    out: dict[str, Any] = {"framework": "MITRE ATT&CK",
                           "tactic": {"id": tac_ids, "name": tac_names, "reference": tac_refs},
                           "technique": {"id": te_ids, "name": te_names, "reference": te_refs}}
    if st_ids:
        out["technique"]["subtechnique"] = {"id": st_ids, "name": st_names, "reference": st_refs}
    return out


def check_threat(threat) -> list[str]:
    """룰 저장 시 경고: 알 수 없는 ID / 폐기 ID."""
    warn = []
    for t in threat.tactics:
        if not tactic(t.id):
            warn.append(f"unknown tactic {t.id}")
    for t in threat.techniques:
        n = normalize(t.id)
        if n != t.id:
            warn.append(f"{t.id} 는 ATT&CK v{data()['version']} 에서 폐기 → {n}")
        if not technique(n):
            warn.append(f"unknown technique {t.id}")
    return warn


def matrix(rules: list[dict], alert_counts: dict[str, int]) -> dict:
    """rules: [{id, code, name, severity, enabled, data_ready, techniques:[...], tactics:[...]}]."""
    d = data()
    cover: dict[str, list[dict]] = {}
    for r in rules:
        for tid in r.get("techniques", []):
            n = normalize(tid)
            ref = {k: r.get(k) for k in ("id", "code", "name", "severity", "enabled", "data_ready")} | {"technique": n}
            cover.setdefault(n, []).append(ref)
            if "." in n:
                cover.setdefault(n.split(".")[0], []).append(ref | {"via_sub": n})
    tactics = []
    for t in d["tactics"]:
        cells = []
        for tid in t["techniques"]:
            te = d["techniques"][tid]
            rs = cover.get(tid, [])
            subs_cov = sorted({x.get("via_sub") for x in rs if x.get("via_sub")})
            cells.append({"id": tid, "name": te["name"], "ko": te.get("ko"),
                          "rules": len({x["id"] for x in rs}),
                          "active_rules": len({x["id"] for x in rs if x.get("enabled") and x.get("data_ready")}),
                          "alerts": alert_counts.get(tid, 0), "sub_covered": subs_cov,
                          "sub_count": len(te["subtechniques"])})
        cov = sum(1 for c in cells if c["rules"])
        tactics.append({"id": t["id"], "name": t["name"], "ko": t.get("ko"), "desc_ko": t.get("desc_ko"),
                        "url": t["url"], "covered": cov, "total": len(cells),
                        "alerts": sum(c["alerts"] for c in cells), "techniques": cells})
    return {"name": d["name"], "version": d["version"], "modified": d["modified"], "source": d["source"],
            "note_ko": d["note_ko"], "tactics": tactics,
            "detection_strategies": {t: strategies(t) for t in sorted({x for r in rules for x in r.get("techniques", [])})},
            "detection_strategies_note": d.get("detection_strategies_note"),
            "summary": {"techniques": len(d["techniques"]), "covered": len({k for k in cover if "." not in k}),
                        "rules": len(rules), "alerts": sum(alert_counts.values())}}


def technique_detail(tid: str, rules: list[dict], alert_counts: dict[str, int]) -> dict | None:
    info = technique(tid)
    if not info:
        return None
    n = info["id"]
    rel = [r for r in rules if any(normalize(x) == n or normalize(x).split(".")[0] == n for x in r.get("techniques", []))]
    tac = [tactic_short(s) for s in info.get("tactics", [])]
    return info | {"tactics_detail": [t for t in tac if t], "rules": rel, "alerts": alert_counts.get(n, 0),
                   "detection_strategies": strategies(n), "version": data()["version"]}


def tactic_short(short: str) -> dict | None:
    t = _tactic_by("shortname").get(short)
    return {"id": t["id"], "name": t["name"], "ko": t.get("ko")} if t else None
