BEGIN;
CREATE TABLE IF NOT EXISTS security_alerts (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule TEXT NOT NULL CHECK (rule = 'failed-login-burst-v1'),
    actor VARCHAR(128) NOT NULL CHECK (char_length(actor) > 0),
    bucket_start TIMESTAMPTZ NOT NULL CHECK (
        date_trunc('minute', bucket_start AT TIME ZONE 'UTC') = bucket_start AT TIME ZONE 'UTC'
        AND EXTRACT(MINUTE FROM bucket_start AT TIME ZONE 'UTC')::integer % 15 = 0
    ),
    threshold INTEGER NOT NULL CHECK (threshold BETWEEN 5 AND 10000),
    failed_logins INTEGER NOT NULL CHECK (failed_logins BETWEEN threshold AND 10000),
    evidence_event_ids BIGINT[] NOT NULL CHECK (
        cardinality(evidence_event_ids) = LEAST(failed_logins, 10)
        AND array_position(evidence_event_ids, NULL) IS NULL
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    acknowledged_at TIMESTAMPTZ,
    acknowledged_by VARCHAR(80),
    CHECK ((acknowledged_at IS NULL) = (acknowledged_by IS NULL)),
    UNIQUE (rule, actor, bucket_start)
);
CREATE INDEX IF NOT EXISTS security_alerts_unacknowledged_idx
    ON security_alerts (id DESC) WHERE acknowledged_at IS NULL;
CREATE TABLE IF NOT EXISTS alert_access_audit (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal VARCHAR(80) NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('list', 'acknowledge')),
    alert_id BIGINT REFERENCES security_alerts(id),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((operation = 'list') = (alert_id IS NULL))
);
COMMIT;
