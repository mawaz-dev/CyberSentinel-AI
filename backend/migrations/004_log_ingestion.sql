BEGIN;
ALTER TABLE security_events
    ADD COLUMN IF NOT EXISTS occurred_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS source_format TEXT
        CHECK (source_format IN ('normalized-json', 'auth-json'));
COMMIT;
