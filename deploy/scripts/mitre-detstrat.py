#!/usr/bin/env python3
"""MITRE 공식 STIX 에서 기법별 Detection Strategy(DET####)를 뽑아 content/mitre/enterprise-attack.json 에 추가한다.

  curl -LO https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
  python3 -I scripts/mitre-detstrat.py enterprise-attack-20.1.json backend/app/content/mitre/enterprise-attack.json

- 관계: relationship(detects)  x-mitre-detection-strategy → attack-pattern
- 폐기(revoked)·사용 중단(deprecated) 전략과 기법은 제외
- STIX 컬렉션 버전과 enterprise-attack.json 의 version 이 다르면 중단 (매트릭스와 전략 버전 불일치 방지)
- 참고: SOC 자체 탐지 룰 번호(DET-001 ~)와 MITRE Detection Strategy ID(DET0001 ~)는 서로 무관한 별도 체계
"""
import json
import sys

stix_path, out_path = sys.argv[1], sys.argv[2]
objs = json.load(open(stix_path, encoding="utf-8"))["objects"]
live = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
ext = lambda o: next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})

ver = next(o["x_mitre_version"] for o in objs if o["type"] == "x-mitre-collection")
tech = {o["id"]: ext(o).get("external_id") for o in objs if o["type"] == "attack-pattern" and live(o)}
strat = {o["id"]: {"id": ext(o)["external_id"], "name": o["name"], "url": ext(o)["url"]}
         for o in objs if o["type"] == "x-mitre-detection-strategy" and live(o)}

by_tech: dict[str, list[dict]] = {}
for r in objs:
    if r["type"] == "relationship" and r.get("relationship_type") == "detects" and live(r) \
            and r["source_ref"] in strat and r["target_ref"] in tech:
        by_tech.setdefault(tech[r["target_ref"]], []).append(strat[r["source_ref"]])
for v in by_tech.values():
    v.sort(key=lambda s: s["id"])

data = json.load(open(out_path, encoding="utf-8"))
if str(data.get("version")) != str(ver):
    sys.exit(f"버전 불일치: STIX {ver} / {out_path} {data.get('version')}")
data["detection_strategies"] = dict(sorted(by_tech.items()))
data["detection_strategies_note"] = (f"MITRE ATT&CK v{ver} 공식 STIX 의 detects 관계에서 생성 "
                                     f"(전략 {len(strat)}개, 기법 {len(by_tech)}개). SOC 룰 번호 DET-0xx 와는 무관.")
json.dump(data, open(out_path, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print(f"v{ver}: strategies={len(strat)} techniques_with_strategy={len(by_tech)} → {out_path}")
