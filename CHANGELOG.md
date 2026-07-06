# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[0.1.0]: https://github.com/cyberaidev/Cerberus/releases/tag/v0.1.0
