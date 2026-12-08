-- SIEM SOC DB 스키마 002: 탐지 룰 레지스트리 (설계서 11.2 룰 메타데이터, 11.6.1 detection_rules)
-- 원본은 OpenSearch platform-correlation-rules (API 가 시작·룰 변경 시 동기화). 적용: sudo -u postgres psql -d siem -f schema-002.sql
BEGIN;
CREATE TABLE IF NOT EXISTS detection_rules (
    id            text PRIMARY KEY,
    code          text,
    name          text NOT NULL,
    severity      text CHECK (severity IN ('low','medium','high','critical')),
    rule_type     text,
    engine        text,
    status        text NOT NULL DEFAULT 'test' CHECK (status IN ('draft','test','prod','disabled')),
    enabled       boolean NOT NULL DEFAULT true,
    data_ready    boolean NOT NULL DEFAULT true,
    tactics       text[] NOT NULL DEFAULT '{}',
    techniques    text[] NOT NULL DEFAULT '{}',
    index_pattern text,
    owner         text,
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS detection_rules_techniques ON detection_rules USING gin (techniques);
CREATE TABLE IF NOT EXISTS suppressions (            -- 설계서 11.2 예외(화이트리스트) — ③단계에서 룰 쿼리에 반영
    id          bigserial PRIMARY KEY,
    rule_id     text REFERENCES detection_rules(id) ON DELETE CASCADE,
    field       text NOT NULL,
    value       text NOT NULL,
    reason      text,
    created_by  text,
    expires_at  timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO schema_migrations (version) VALUES ('002') ON CONFLICT DO NOTHING;
COMMIT;
