"""OpenSearch 클라이언트 및 내부(설정 저장용) 인덱스 초기화."""
import logging
from datetime import datetime, timezone
from functools import lru_cache

from opensearchpy import OpenSearch

from .config import get_settings

log = logging.getLogger(__name__)


@lru_cache
def get_client() -> OpenSearch:
    s = get_settings()
    auth = (s.os_user, s.os_password) if s.os_user else None
    return OpenSearch(
        hosts=[s.os_url],
        http_auth=auth,
        verify_certs=s.os_verify_certs,
        ca_certs=s.os_ca_certs if s.os_verify_certs else None,
        ssl_show_warn=s.os_verify_certs,
        http_compress=True,
        timeout=30,
        max_retries=2,
        retry_on_timeout=True,
    )


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def utcnow_iso() -> str:
    return utcnow().isoformat(timespec="milliseconds").replace("+00:00", "Z")


_SETTINGS = {"number_of_shards": 1, "number_of_replicas": 0}


def _config_indices() -> dict[str, dict]:
    s = get_settings()
    # dynamic=false: 지정 필드만 색인, 나머지(SNMP 비밀값 등)는 _source 에만 저장
    return {
        s.idx_devices: {
            "settings": _SETTINGS,
            "mappings": {"dynamic": False, "properties": {
                "name": {"type": "keyword"}, "ip": {"type": "ip"},
                "vendor": {"type": "keyword"}, "site": {"type": "keyword"},
                "device_type": {"type": "keyword"}, "enabled": {"type": "boolean"},
                "description": {"type": "text"},
                "syslog": {"properties": {"enabled": {"type": "boolean"}}},
                "snmp": {"properties": {"enabled": {"type": "boolean"}, "version": {"type": "byte"}}},
                "icmp": {"properties": {"enabled": {"type": "boolean"}}},
                "created_at": {"type": "date"}, "updated_at": {"type": "date"},
            }},
        },
        s.idx_rules: {
            "settings": _SETTINGS,
            "mappings": {"dynamic": False, "properties": {
                "name": {"type": "keyword"}, "type": {"type": "keyword"},
                "enabled": {"type": "boolean"}, "severity": {"type": "keyword"},
                "tags": {"type": "keyword"}, "index": {"type": "keyword"},
                "description": {"type": "text"},
                "created_at": {"type": "date"}, "updated_at": {"type": "date"},
                "state": {"properties": {
                    "last_run_at": {"type": "date"}, "last_status": {"type": "keyword"},
                    "last_match_count": {"type": "integer"},
                }},
            }},
        },
        s.idx_dashboards: {
            "settings": _SETTINGS,
            "mappings": {"dynamic": False, "properties": {
                "name": {"type": "keyword"}, "description": {"type": "text"},
                "tags": {"type": "keyword"},
                "created_at": {"type": "date"}, "updated_at": {"type": "date"},
            }},
        },
        s.idx_saved_searches: {
            "settings": _SETTINGS,
            "mappings": {"dynamic": False, "properties": {
                "name": {"type": "keyword"}, "description": {"type": "text"},
                "created_at": {"type": "date"}, "updated_at": {"type": "date"},
            }},
        },
    }


def ensure_config_indices() -> None:
    client = get_client()
    for name, body in _config_indices().items():
        if not client.indices.exists(index=name):
            client.indices.create(index=name, body=body)
            log.info("created index %s", name)
