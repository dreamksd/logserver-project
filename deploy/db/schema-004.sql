-- SIEM SOC DB 스키마 004: 사용자 인증·RBAC·API Key·접속 이력·감사 (설계서 15.2, 15.5~15.7, 20.12)
-- 적용: sudo -u logplatform psql -d siem -v ON_ERROR_STOP=1 -f schema-004.sql   (멱등)
BEGIN;

CREATE TABLE IF NOT EXISTS roles (                       -- 15.2 SOC Portal 권한 (역할 → 권한)
    name        text PRIMARY KEY CHECK (name ~ '^siem_[a-z_]+$'),
    description text NOT NULL,
    permissions text[] NOT NULL DEFAULT '{}',            -- 'incident:read' … / '*' = 전권
    builtin     boolean NOT NULL DEFAULT false,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id              bigserial PRIMARY KEY,
    username        text UNIQUE NOT NULL CHECK (username ~ '^[A-Za-z0-9._\-]{2,40}$'),
    display         text NOT NULL,
    email           text,
    role            text NOT NULL REFERENCES roles(name),
    auth_source     text NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local','ldap')),
    password_hash   text,                                -- local 만 (scrypt). ldap 은 NULL
    department      text,                                -- siem_operator DLS / 담당 자산 범위
    active          boolean NOT NULL DEFAULT true,
    failed_count    integer NOT NULL DEFAULT 0,
    locked_until    timestamptz,                         -- 15.7: 5회 연속 실패 → 15분 잠금
    must_change_pw  boolean NOT NULL DEFAULT false,
    last_login      timestamptz,
    password_changed_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_by      text
);

CREATE TABLE IF NOT EXISTS api_keys (                    -- 15.5 시스템 API Key (sha256 만 저장)
    id          bigserial PRIMARY KEY,
    name        text UNIQUE NOT NULL,
    key_prefix  text NOT NULL,                           -- 식별용 앞 12자
    key_hash    text UNIQUE NOT NULL,                    -- sha256 hex
    scopes      text[] NOT NULL,                         -- 'alert:ingest', 'incident:read' …
    allowed_ips cidr[] NOT NULL DEFAULT '{}',            -- 비어 있으면 제한 없음
    expires_at  timestamptz,
    active      boolean NOT NULL DEFAULT true,
    last_used   timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  text
);

CREATE TABLE IF NOT EXISTS revoked_tokens (              -- 15.5 로그아웃·강제 만료 jti 차단 목록
    jti        text PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT now(),
    reason     text
);
CREATE INDEX IF NOT EXISTS revoked_tokens_exp ON revoked_tokens (expires_at);

CREATE TABLE IF NOT EXISTS login_history (               -- 15.7 계정 접속 이력
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    username    text NOT NULL,
    ip          inet,
    user_agent  text,
    result      text NOT NULL CHECK (result IN ('success','failure','locked','refresh','logout')),
    reason      text
);
CREATE INDEX IF NOT EXISTS login_history_user ON login_history (username, at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (                  -- 15.6 SOC API 사용자 행위 (append-only)
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL,
    actor_kind  text NOT NULL,                           -- user / apikey / env-key / anonymous
    role        text,
    ip          inet,
    method      text NOT NULL,
    path        text NOT NULL,
    permission  text,
    status      integer NOT NULL,
    duration_ms integer,
    body        jsonb                                    -- 비밀값 마스킹된 요청 요약
);
CREATE INDEX IF NOT EXISTS audit_logs_at ON audit_logs (at DESC);
CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_logs is append-only'; END $$;
DROP TRIGGER IF EXISTS audit_logs_no_update ON audit_logs;
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();

-- 14.x 오탐 억제 '요청'(관제 담당자) → 보안관리자 승인 (enabled=false 로 대기)
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS approved_by text;
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS approved_at timestamptz;

INSERT INTO schema_migrations (version) VALUES ('004') ON CONFLICT DO NOTHING;
COMMIT;
