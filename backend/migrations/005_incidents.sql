BEGIN;
-- Expand existing named identity roles without changing any issued credential.
ALTER TABLE service_identities DROP CONSTRAINT IF EXISTS service_identities_role_check;
ALTER TABLE service_identities ADD CONSTRAINT service_identities_role_check
    CHECK (role IN ('reader', 'writer', 'analyst'));

CREATE INDEX IF NOT EXISTS security_events_failed_login_actor_time_idx
    ON security_events (actor, created_at, id)
    WHERE action = 'login' AND outcome = 'failure';

CREATE TABLE IF NOT EXISTS incidents (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule TEXT NOT NULL CHECK (rule = 'failed-login-burst-v1'),
    actor VARCHAR(128) NOT NULL CHECK (char_length(actor) > 0),
    bucket_start TIMESTAMPTZ NOT NULL CHECK (
        date_trunc('minute', bucket_start AT TIME ZONE 'UTC') = bucket_start AT TIME ZONE 'UTC'
        AND EXTRACT(MINUTE FROM bucket_start AT TIME ZONE 'UTC')::integer % 15 = 0
    ),
    failed_logins INTEGER NOT NULL CHECK (failed_logins BETWEEN 5 AND 10000),
    evidence_event_ids BIGINT[] NOT NULL CHECK (
        cardinality(evidence_event_ids) = LEAST(failed_logins, 10)
        AND array_position(evidence_event_ids, NULL) IS NULL
    ),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'resolved', 'dismissed')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 3),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (rule, actor, bucket_start)
);
CREATE INDEX IF NOT EXISTS incidents_status_id_idx ON incidents (status, id DESC);

CREATE TABLE IF NOT EXISTS incident_audit (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT REFERENCES incidents(id),
    principal VARCHAR(80) NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('create', 'read', 'list', 'history', 'transition')),
    from_status TEXT,
    to_status TEXT,
    version INTEGER,
    reason TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (
        (operation = 'list' AND incident_id IS NULL)
        OR (operation <> 'list' AND incident_id IS NOT NULL)
    ),
    CHECK (
        (operation = 'create' AND from_status IS NULL AND to_status IS NOT NULL
            AND to_status = 'open' AND version IS NOT NULL AND version = 1 AND reason IS NULL)
        OR (operation = 'transition' AND from_status IS NOT NULL AND to_status IS NOT NULL
            AND version IS NOT NULL AND version BETWEEN 2 AND 3 AND reason IS NOT NULL
            AND ((from_status = 'open' AND to_status = 'investigating' AND reason = 'triage_started')
                OR (from_status = 'investigating' AND to_status = 'resolved' AND reason = 'confirmed_reviewed')
                OR (from_status IN ('open','investigating') AND to_status = 'dismissed'
                    AND reason IN ('benign','insufficient_evidence'))))
        OR (operation IN ('read','list','history') AND from_status IS NULL
            AND to_status IS NULL AND version IS NULL AND reason IS NULL)
    )
);
CREATE INDEX IF NOT EXISTS incident_audit_history_idx
    ON incident_audit (incident_id, id) WHERE operation IN ('create','transition');
COMMIT;
