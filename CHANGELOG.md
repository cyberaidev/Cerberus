# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-07-07

Security-hardening and quality pass following an adversarial review.

### Security

- **BLOCKER — approval tokens are now bound on every axis.** An approved token
  previously unlocked *any* arguments, *any* actor, forever, unlimited times — so
  an approved benign export token could be replayed with malicious arguments
  (full dataset → external host) and still execute. Tokens are now bound to (1)
  the exact approved arguments via a canonical fingerprint, (2) the authenticated
  actor, (3) an expiry (stale APPROVED tokens flip to EXPIRED), and (4)
  single-use (a new `CONSUMED` state; a token dispatches exactly once). Replaying
  an approved token with different/elevated arguments now yields
  `REQUIRE_APPROVAL` and does not dispatch.
- Approval resumption binds the authenticated role captured at request time
  instead of re-deriving it from `roles.json` (removed the fail-open `_role_for`).
- Dry-run `REQUIRE_APPROVAL` no longer persists a real, approvable request (it
  returns a preview id only).
- Constant-time API-key comparison; fail-fast on unsafe dev defaults
  (`auth_disabled` / dev keys) outside `local`/`test` environments.
- Local, policy-engine-independent sensitivity backstop in finalize: a sensitive
  action without a valid approval token always floors to `REQUIRE_APPROVAL`
  (most-restrictive-wins, so it can only tighten).

### Fixed

- **Audit store races.** DynamoDB appends now claim their seq and advance the
  chain head in one atomic compare-and-set (retry on contention), eliminating a
  racy `prev_hash` read that could forge a false "tamper". Postgres appends
  serialize on the `audit_head` singleton row lock taken *first*, fixing the
  empty-table race where two first-appends both computed seq=1/GENESIS.
- Single source of truth for the audit content dict (`build_content`) shared
  across Memory/Postgres/DynamoDB, preventing silent cross-backend hash desync.
- Cedar forbidden/sensitive sets are derived from `roles.json` (no drift from the
  local/OPA engines); a CI drift-guard test asserts the `.cedar` `forbid` set
  matches `roles.json`.
- Risk rules: `WildcardScopeRule` now catches `/*` and region/account ARN
  wildcards with correct precedence; `BulkExportRule` honors an explicit
  `limit=0`.
- Removed dead code (`FinalizeStage._run`, `coerce_role`); single-sourced the S4
  risk-approval threshold and de-duplicated the finalize reduction in `evaluate`.

### Added

- **CI** (`.github/workflows/ci.yml`): ruff lint + format check and the offline
  test suite on a Python 3.11/3.12 matrix, plus a non-blocking demo/mypy smoke
  job. README build/test badges replaced with a live CI badge.
- **Dockerfile hardening**: runs as a non-root `cerberus` user; base image
  pinned to `python:3.11-slim` to match `requires-python`.
- **docker-compose OPA** now loads `roles.json` under `data.roles` (prefix load),
  so the OPA path works instead of silently relying on the local fallback.
- ~10 new test modules covering the approval-token binding (incl. the BLOCKER
  replay regression), risk/approval/policy stages, executor dispatch gating, OPA
  and Cedar engines, telemetry, the approval store, audit endpoints, and
  concurrency regression guards for both the DynamoDB (moto HTTP server) and
  Postgres stores. Added `flask`/`flask-cors` dev deps for the moto server test.
- Docs/config: `CERBERUS_DESTINATION_ALLOWLIST` documented as JSON-array-only;
  `audit_head` added to the SQL migration; curl examples carry `X-API-Key`;
  removed the `container_image` default in Terraform; deleted the stale
  `PUBLISH.md` runbook.

## [0.1.0] - 2026-07-07

Initial release of **Cerberus** (codename *morpheus*) — a policy-enforcement
gateway that sits between an AI agent and the tools/APIs it wants to call.

### Added

- **Decision pipeline** (`CerberusEngine`) with six deterministic stages —
  schema validation, permission, policy, risk detection, approval, finalize —
  reduced with most-restrictive-wins (`DENY > REQUIRE_APPROVAL > ALLOW`).
- **Tool allow-list + JSON Schema validation** for arguments; unknown tools are
  rejected outright.
- **Authentication on by default**: server-side identity/role resolved from the
  `X-API-Key` header; the request body's `actor.role` is not trusted for
  authorization. Dev/demo opt-out via `CERBERUS_AUTH_DISABLED=true`.
- **Pluggable policy engines**: Open Policy Agent (Rego) by default and Cedar as
  an alternative, behind one `PolicyEngine` interface, with a local role-engine
  fallback when OPA is unreachable.
- **Risk detection** rules (destructive ops, secrets access, PII export, oversized
  exports) with configurable thresholds.
- **Human-in-the-loop approvals** with separation of duties: approver role
  required, self-approval rejected, recorded approver is the authenticated
  principal. Resume via `POST /v1/approvals/{id}/execute`.
- **Tamper-evident audit log**: SHA-256 hash chain with Memory / Postgres /
  DynamoDB stores, plus an external head anchor `(head_seq, head_hash)` that
  detects tail truncation in addition to tampering and reordering.
- **FastAPI service** with `/v1/evaluate`, `/v1/dry-run`, `/v1/execute`,
  approvals, audit read/verify, admin (tool catalog, policy reload), and
  health/readiness endpoints.
- **LangGraph cloud-ops assistant** (`agent/`) and an offline end-to-end demo
  (`make demo`) covering ALLOW / DENY / CRITICAL-DENY / approval→execute.
- **Mock AWS tool executor** so the full pipeline runs offline, with `dry_run`
  support (no side effects).
- **Observability**: structured logging (structlog) and opt-in OpenTelemetry
  (FastAPI instrumentation + OTLP exporter).
- **Ops**: Dockerfile + docker compose (gateway + OPA + Postgres), Terraform
  (`infra/`) for ECS/DynamoDB/IAM/networking, DB migrations, and helper scripts.
- **Docs**: architecture (with Mermaid diagrams), policy model, audit design,
  demo walkthrough, security/threat model, and contributing guide.

### Security

- Passed security review with a score of **96/100**. Findings fixed prior to
  release: authentication enabled and body-role no longer trusted; separation of
  duties on approvals; audit tail-truncation anchor; Cedar fallback fails closed.
  See [`docs/SECURITY.md`](docs/SECURITY.md).

[0.2.0]: https://github.com/cyberaidev/Cerberus/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/cyberaidev/Cerberus/releases/tag/v0.1.0
