CREATE TABLE IF NOT EXISTS deployments (
    tenant_id text NOT NULL,
    service_id text NOT NULL,
    deployment_id text NOT NULL,
    PRIMARY KEY (tenant_id, service_id, deployment_id)
);
CREATE TABLE IF NOT EXISTS event_sources (
    source_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    service_id text NOT NULL,
    deployment_id text NOT NULL,
    FOREIGN KEY (tenant_id, service_id, deployment_id) REFERENCES deployments
);
CREATE TABLE IF NOT EXISTS policy_bundles (
    version text PRIMARY KEY,
    checksum text NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_activations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_version text NOT NULL REFERENCES policy_bundles(version),
    build text NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS assessments (
    id text PRIMARY KEY,
    tenant_id text NOT NULL,
    service_id text NOT NULL,
    deployment_id text NOT NULL,
    actor_id text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash text NOT NULL,
    image_digest text NOT NULL,
    policy_version text NOT NULL REFERENCES policy_bundles,
    evaluated_at timestamptz NOT NULL,
    result jsonb NOT NULL,
    UNIQUE (tenant_id, actor_id, idempotency_key),
    FOREIGN KEY (tenant_id, service_id, deployment_id) REFERENCES deployments
);
CREATE INDEX IF NOT EXISTS assessment_history ON assessments (tenant_id, evaluated_at DESC, id DESC);
ALTER TABLE assessments ADD COLUMN IF NOT EXISTS input_snapshot jsonb NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS alerts (
    id text PRIMARY KEY,
    tenant_id text NOT NULL,
    service_id text NOT NULL,
    fingerprint text NOT NULL,
    first_seen timestamptz NOT NULL,
    body jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_correlation ON alerts (tenant_id, fingerprint, first_seen DESC);
CREATE INDEX IF NOT EXISTS alert_history ON alerts (tenant_id, first_seen DESC, id DESC);
CREATE TABLE IF NOT EXISTS runtime_events (
    source_id text NOT NULL REFERENCES event_sources,
    event_id text NOT NULL,
    tenant_id text NOT NULL,
    service_id text NOT NULL,
    deployment_id text NOT NULL,
    request_hash text NOT NULL,
    received_at timestamptz NOT NULL,
    body jsonb NOT NULL,
    alert_id text NOT NULL REFERENCES alerts,
    PRIMARY KEY (source_id, event_id),
    FOREIGN KEY (tenant_id, service_id, deployment_id) REFERENCES deployments
);
CREATE TABLE IF NOT EXISTS audit_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL,
    actor_id text NOT NULL,
    action text NOT NULL,
    resource_id text NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_history ON audit_log (tenant_id, id DESC);
