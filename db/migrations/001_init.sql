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

-- External head anchor (single row) used to detect tail truncation and to
-- serialize concurrent appends (they lock this row FOR UPDATE before inserting).
-- Mirrors PostgresAuditStore.init_schema so the schema is identical whether
-- created via migrations or at app startup.
CREATE TABLE IF NOT EXISTS audit_head (
    id        INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    head_seq  BIGINT NOT NULL DEFAULT 0,
    head_hash TEXT   NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
);

INSERT INTO audit_head (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- Optional hardening (uncomment when running as a superuser). Revokes mutation
-- from the application role so tampering is impossible even with app creds.
-- REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM cerberus;
