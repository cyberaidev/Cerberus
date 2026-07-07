# Database migrations

`001_init.sql` creates the append-only `audit_log` table plus the `audit_head`
anchor row used by the Postgres audit store. `audit_head` is a single-row table
that stores `(head_seq, head_hash)` for tail-truncation detection and is locked
`FOR UPDATE` at the start of every append to serialize concurrent writers.

When running via `docker compose`, the file is mounted into
`/docker-entrypoint-initdb.d/` and executed automatically the first time the
`postgres` container initializes its data volume.

The application's `PostgresAuditStore.init_schema()` runs the same
`CREATE TABLE IF NOT EXISTS` at startup, so the schema is created whether you use
Docker or point the app at an existing database.

## Tamper resistance

- `record_hash` carries a `UNIQUE` constraint.
- The store never issues `UPDATE`/`DELETE` against `audit_log`.
- For production, uncomment the `REVOKE` statement (run as a superuser) so the
  application role physically cannot mutate historical rows.
