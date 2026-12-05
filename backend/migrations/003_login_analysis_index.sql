BEGIN;
CREATE INDEX IF NOT EXISTS security_events_login_id_idx
    ON security_events (id DESC) WHERE action = 'login';
COMMIT;
