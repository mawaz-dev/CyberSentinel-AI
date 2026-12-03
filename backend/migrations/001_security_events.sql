BEGIN;
CREATE TABLE IF NOT EXISTS security_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor VARCHAR(128) NOT NULL CHECK (char_length(actor) > 0),
    action VARCHAR(64) NOT NULL CHECK (char_length(action) > 0),
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS security_events_created_at_idx
    ON security_events (created_at DESC);
COMMIT;
