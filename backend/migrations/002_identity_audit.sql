BEGIN;
CREATE TABLE IF NOT EXISTS service_identities (
    name VARCHAR(64) PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_-]{0,63}$'),
    role TEXT NOT NULL CHECK (role IN ('reader', 'writer')),
    token_digest CHAR(64) NOT NULL UNIQUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE TABLE IF NOT EXISTS event_access_audit (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal VARCHAR(80) NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('read', 'write', 'analyze')),
    event_id BIGINT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS event_access_audit_time_idx ON event_access_audit (recorded_at DESC);
COMMIT;
