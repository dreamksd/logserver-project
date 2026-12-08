-- SIEM SOC DB 스키마 001: 자산·파서 레지스트리 (설계서 17.3.2 assets / parsers 기준 + 수집 장비 연동 컬럼)
-- 적용: sudo -u postgres psql -d siem -f schema-001.sql   (멱등)
BEGIN;
-- gen_random_uuid() 는 PostgreSQL 13+ 기본 내장 (pgcrypto 불필요)

CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());

-- 설계서 assets 컬럼 + device_id(수집 장비 화면 ID)·name·site·collect_method·parser_id
CREATE TABLE IF NOT EXISTS assets (
  id           bigserial PRIMARY KEY,
  device_id    text UNIQUE,                          -- platform-collect-devices 문서 ID (수집 장비 화면이 원본)
  name         text NOT NULL,
  ip           inet,
  hostname     text,
  asset_type   text NOT NULL DEFAULT 'unknown',      -- firewall, waf, server, windows ...
  vendor       text, product text, os_version text,
  devgroup     text,                                 -- rsyslog 그룹(fw, waf, linux, windows ...)
  site         text,
  criticality  text NOT NULL DEFAULT 'medium' CHECK (criticality IN ('critical','high','medium','low')),
  owner_dept   text,
  timezone     text NOT NULL DEFAULT 'Asia/Seoul',
  expected_silence_minutes int NOT NULL DEFAULT 60,  -- DET-025 허용 무수신 시간
  collect_enabled boolean NOT NULL DEFAULT true,
  collect_method  text NOT NULL DEFAULT 'syslog' CHECK (collect_method IN ('syslog','agent')),
  parser_id    text,
  updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS assets_ip_gist ON assets USING gist (ip inet_ops);

-- 설계서 parsers 컬럼 + 벤더·제품·검증 상태
CREATE TABLE IF NOT EXISTS parsers (
  id              text PRIMARY KEY,
  source_type     text,                              -- 벤더/제품 표시명
  method          text,                              -- csv, key_value, sd-syslog, json, grok ...
  log_type        text,                              -- 출력 siem.log_type (예: fw-paloalto)
  current_version text,
  sample_count    int,
  vendor          text,
  device_type     text,
  log_kinds       text[] NOT NULL DEFAULT '{}',      -- TRAFFIC, THREAT, SYSTEM ...
  verification    text NOT NULL DEFAULT 'unverified' CHECK (verification IN ('verified','partial','unverified')),
  reference       text,                              -- 공식 문서 URL 또는 '확인 필요' 사유
  updated_at      timestamptz DEFAULT now()
);

INSERT INTO schema_migrations(version) VALUES ('001') ON CONFLICT DO NOTHING;
COMMIT;
