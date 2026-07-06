# Database migrations

`001_init.sql` creates the append-only `audit_log` table used by the Postgres
audit store.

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
