-- SIEM SOC DB 스키마 003: 경보·사고(티켓)·담당자·알림 (설계서 14.1~14.9)
-- 적용: sudo -u logplatform psql -d siem -v ON_ERROR_STOP=1 -f schema-003.sql   (멱등)
BEGIN;

-- 담당자 / 근무 (14.7)
CREATE TABLE IF NOT EXISTS analysts (
    id          bigserial PRIMARY KEY,
    username    text UNIQUE NOT NULL,
    display     text NOT NULL,
    email       text,
    role        text NOT NULL DEFAULT 'analyst' CHECK (role IN ('analyst','lead','manager')),
    skills      text[] NOT NULL DEFAULT '{}',          -- network / server / web
    on_duty     boolean NOT NULL DEFAULT true,          -- 근무조 연동 전 수동 근무 플래그
    active      boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS shifts (                     -- 근무조 (요일·시간대). 비어 있으면 on_duty 플래그 사용
    id          bigserial PRIMARY KEY,
    analyst_id  bigint NOT NULL REFERENCES analysts(id) ON DELETE CASCADE,
    weekday     smallint[] NOT NULL DEFAULT '{1,2,3,4,5}', -- ISO 1=월 ~ 7=일
    start_time  time NOT NULL DEFAULT '09:00',
    end_time    time NOT NULL DEFAULT '18:00',             -- start > end 이면 자정 넘김(야간)
    name        text
);

-- 사고(티켓) (14.5, 14.6)
CREATE SEQUENCE IF NOT EXISTS incident_seq;
CREATE TABLE IF NOT EXISTS incidents (
    id              bigserial PRIMARY KEY,
    incident_no     text UNIQUE NOT NULL,
    title           text NOT NULL,
    status          text NOT NULL DEFAULT 'NEW' CHECK (status IN ('NEW','ASSIGNED','INVESTIGATING','FALSE_POSITIVE',
                        'CONTAINMENT','ERADICATION','RECOVERY','RESOLVED','CLOSED')),
    priority        text NOT NULL CHECK (priority IN ('P1','P2','P3','P4')),
    priority_score  numeric(6,2) NOT NULL DEFAULT 0,
    severity        text,
    assignee_id     bigint REFERENCES analysts(id),
    entities        text[] NOT NULL DEFAULT '{}',       -- ip:1.2.3.4 / host:web01 / user:root
    tactics         text[] NOT NULL DEFAULT '{}',
    techniques      text[] NOT NULL DEFAULT '{}',
    rule_codes      text[] NOT NULL DEFAULT '{}',
    alert_count     integer NOT NULL DEFAULT 0,
    summary         text,
    root_cause      text,
    resolution      text,
    approver        text,
    escalation_level smallint NOT NULL DEFAULT 0,
    ack_due         timestamptz,
    resolve_due     timestamptz,
    first_seen      timestamptz,
    last_seen       timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    acknowledged_at timestamptz,
    resolved_at     timestamptz,
    closed_at       timestamptz
);
CREATE INDEX IF NOT EXISTS incidents_entities ON incidents USING gin (entities);
CREATE INDEX IF NOT EXISTS incidents_status ON incidents (status, last_seen DESC);

-- 경보 (14.4 중복 제거: open 경보의 dedup_key 부분 고유)
CREATE TABLE IF NOT EXISTS alerts (
    id               bigserial PRIMARY KEY,
    alert_uid        text UNIQUE NOT NULL,               -- siem-alerts-* 문서 _id
    alert_index      text,
    dedup_key        text NOT NULL,
    source           text NOT NULL DEFAULT 'engine',     -- engine / webhook
    rule_id          text,
    rule_code        text,
    rule_name        text,
    severity         text,
    priority         text,
    priority_score   numeric(6,2),
    score_factors    jsonb,
    status           text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed','false_positive')),
    entities         text[] NOT NULL DEFAULT '{}',
    group_fields     jsonb,
    tactics          text[] NOT NULL DEFAULT '{}',
    techniques       text[] NOT NULL DEFAULT '{}',
    message          text,
    occurrence_count integer NOT NULL DEFAULT 1,
    first_seen       timestamptz NOT NULL DEFAULT now(),
    last_seen        timestamptz NOT NULL DEFAULT now(),
    incident_id      bigint REFERENCES incidents(id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS alerts_dedup_open ON alerts (dedup_key) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS alerts_entities ON alerts USING gin (entities);
CREATE INDEX IF NOT EXISTS alerts_incident ON alerts (incident_id);

CREATE TABLE IF NOT EXISTS incident_alerts (            -- 14.5 매핑 (수동 분리/병합 이력 보존용)
    incident_id bigint NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id    bigint NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    linked_at   timestamptz NOT NULL DEFAULT now(),
    linked_by   text NOT NULL DEFAULT 'auto',
    PRIMARY KEY (incident_id, alert_id)
);

-- 14.8 대응 이력 (append-only)
CREATE TABLE IF NOT EXISTS incident_history (
    id          bigserial PRIMARY KEY,
    incident_id bigint NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL,
    action      text NOT NULL,          -- created / status / assign / note / alert_linked / escalated / notified / merged / split
    from_status text,
    to_status   text,
    note        text,
    data        jsonb
);
CREATE INDEX IF NOT EXISTS incident_history_inc ON incident_history (incident_id, at);
CREATE OR REPLACE FUNCTION incident_history_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'incident_history is append-only'; END $$;
DROP TRIGGER IF EXISTS incident_history_no_update ON incident_history;
CREATE TRIGGER incident_history_no_update BEFORE UPDATE OR DELETE ON incident_history
    FOR EACH ROW EXECUTE FUNCTION incident_history_append_only();

-- 14.2 알림 채널 / 발송 기록
CREATE TABLE IF NOT EXISTS notification_channels (
    id           bigserial PRIMARY KEY,
    name         text UNIQUE NOT NULL,
    type         text NOT NULL CHECK (type IN ('webhook','slack','teams','email')),
    target       text NOT NULL,                     -- URL 또는 수신자(쉼표)
    headers      jsonb NOT NULL DEFAULT '{}',       -- 비밀 헤더 (API 응답에서 마스킹)
    min_priority text NOT NULL DEFAULT 'P2' CHECK (min_priority IN ('P1','P2','P3','P4')),
    enabled      boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS notifications (
    id          bigserial PRIMARY KEY,
    channel_id  bigint REFERENCES notification_channels(id) ON DELETE SET NULL,
    incident_id bigint REFERENCES incidents(id) ON DELETE CASCADE,
    kind        text NOT NULL,                      -- new_incident / escalation / daily_report / test
    status      text NOT NULL,                      -- sent / failed
    http_status integer,
    error       text,
    sent_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS notification_sink (           -- 테스트용 내부 Webhook 수신함 (외부 메신저 대체)
    id          bigserial PRIMARY KEY,
    received_at timestamptz NOT NULL DEFAULT now(),
    payload     jsonb NOT NULL
);

-- 11.2 / 14.1 억제 규칙: 히트 카운트
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS hit_count integer NOT NULL DEFAULT 0;
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS last_hit timestamptz;
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS enabled boolean NOT NULL DEFAULT true;

INSERT INTO schema_migrations (version) VALUES ('003') ON CONFLICT DO NOTHING;
COMMIT;
