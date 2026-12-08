"""PostgreSQL 자산·파서 레지스트리 동기화 (설계서 17.3 assets / parsers).

원본(Source of truth)은 수집 장비 화면(OpenSearch platform-collect-devices)이다.
장비 저장·삭제·반영(apply) 때마다 assets 를 같은 내용으로 맞추고(upsert + 삭제),
기동 시 내장 파서 라이브러리 메타데이터를 parsers 에 반영한다.
접속: 로컬 유닉스 소켓 peer 인증(서비스 계정 logplatform) — 비밀번호 없음.
"""
import logging

from ..config import get_settings
from ..models.collect import Device
from . import parser_library

log = logging.getLogger(__name__)

# rsyslog devgroup (/usr/local/sbin/siem-devgroup-sync 와 동일 규칙)
DEVGROUP = {"firewall": "fw", "ips": "ips", "ids": "ips", "switch": "network", "router": "network",
            "network": "network", "vpn": "vpn", "waf": "waf", "server": "linux", "host": "linux",
            "windows": "windows", "lb": "network", "loadbalancer": "network"}


def devgroup(device_type: str | None) -> str:
    return DEVGROUP.get((device_type or "").strip().lower(), "unknown")


def _connect():
    import psycopg  # 지연 import: DB 미구성 환경에서도 API 기동
    return psycopg.connect(get_settings().pg_dsn, connect_timeout=5, autocommit=False)


def sync_assets(devices: list[Device]) -> dict:
    rows = [(d.id, d.name, str(d.ip), d.asset.hostname, d.device_type or "unknown", d.vendor, d.asset.product,
             d.asset.os_version, devgroup(d.device_type), d.site, d.asset.criticality, d.asset.owner_dept,
             d.asset.timezone, d.syslog.silent_minutes, d.enabled, d.collect_method, d.parser_id)
            for d in devices]
    with _connect() as conn, conn.cursor() as cur:
        cur.executemany("""
            INSERT INTO assets (device_id, name, ip, hostname, asset_type, vendor, product, os_version, devgroup, site,
                                criticality, owner_dept, timezone, expected_silence_minutes, collect_enabled,
                                collect_method, parser_id, updated_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, now())
            ON CONFLICT (device_id) DO UPDATE SET
              name=EXCLUDED.name, ip=EXCLUDED.ip, hostname=EXCLUDED.hostname, asset_type=EXCLUDED.asset_type,
              vendor=EXCLUDED.vendor, product=EXCLUDED.product, os_version=EXCLUDED.os_version,
              devgroup=EXCLUDED.devgroup, site=EXCLUDED.site, criticality=EXCLUDED.criticality,
              owner_dept=EXCLUDED.owner_dept, timezone=EXCLUDED.timezone,
              expected_silence_minutes=EXCLUDED.expected_silence_minutes, collect_enabled=EXCLUDED.collect_enabled,
              collect_method=EXCLUDED.collect_method, parser_id=EXCLUDED.parser_id, updated_at=now()""", rows)
        cur.execute("DELETE FROM assets WHERE device_id IS NOT NULL AND NOT (device_id = ANY(%s))",
                    ([d.id for d in devices],))
        deleted = cur.rowcount
        conn.commit()
    return {"upserted": len(rows), "deleted": deleted}


def sync_parsers() -> int:
    rows = [(p.id, p.name, p.method, p.log_type, parser_library.VERSION, len(p.samples), p.vendor, p.device_type,
             list(p.log_kinds), p.verification, p.reference) for p in parser_library.PARSERS.values()]
    with _connect() as conn, conn.cursor() as cur:
        cur.executemany("""
            INSERT INTO parsers (id, source_type, method, log_type, current_version, sample_count, vendor, device_type,
                                 log_kinds, verification, reference, updated_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, now())
            ON CONFLICT (id) DO UPDATE SET source_type=EXCLUDED.source_type, method=EXCLUDED.method,
              log_type=EXCLUDED.log_type, current_version=EXCLUDED.current_version, sample_count=EXCLUDED.sample_count,
              vendor=EXCLUDED.vendor, device_type=EXCLUDED.device_type, log_kinds=EXCLUDED.log_kinds,
              verification=EXCLUDED.verification, reference=EXCLUDED.reference, updated_at=now()""", rows)
        cur.execute("DELETE FROM parsers WHERE NOT (id = ANY(%s))", (list(parser_library.PARSERS),))
        conn.commit()
    return len(rows)


def list_assets() -> list[dict]:
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("""SELECT id, device_id, name, host(ip) AS ip, hostname, asset_type, vendor, product, os_version, devgroup,
                              site, criticality, owner_dept, timezone, expected_silence_minutes, collect_enabled,
                              collect_method, parser_id, updated_at FROM assets ORDER BY name""")
        cols = [c.name for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]


def safe(fn, *a) -> dict:
    """동기화 실패가 수집 설정 반영을 막지 않도록 결과만 기록."""
    try:
        return {"ok": True, "result": fn(*a)}
    except Exception as e:  # DB 중지 등
        log.warning("asset db sync failed: %s", e)
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
