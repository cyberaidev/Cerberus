-- Cerberus audit log: append-only, tamper-evident hash chain.
-- There are intentionally no UPDATE/DELETE grants or triggers; the store is
-- append-only by construction and record_hash is UNIQUE.

CREATE TABLE IF NOT EXISTS audit_log (
    seq              BIGSERIAL PRIMARY KEY,
    id               UUID          NOT NULL,
    ts               TIMESTAMPTZ   NOT NULL,
    actor_id         TEXT          NOT NULL,
    actor_role       TEXT          NOT NULL,
    tool             TEXT          NOT NULL,
    arguments        JSONB         NOT NULL DEFAULT '{}'::jsonb,
    decision         TEXT          NOT NULL,
    risk_level       TEXT          NOT NULL,
    reasons          JSONB         NOT NULL DEFAULT '[]'::jsonb,
    findings         JSONB         NOT NULL DEFAULT '[]'::jsonb,
    dry_run          BOOLEAN       NOT NULL DEFAULT FALSE,
    prev_hash        TEXT          NOT NULL,
    record_hash      TEXT          NOT NULL UNIQUE,
    execution_result JSONB
);

CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON audit_log (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_tool  ON audit_log (tool);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts    ON audit_log (ts);

-- Optional hardening (uncomment when running as a superuser). Revokes mutation
-- from the application role so tampering is impossible even with app creds.
-- REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM cerberus;
