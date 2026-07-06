# Security

Cerberus is itself a security control, so its own posture matters. This document
covers the threat model, the trust boundaries, and the specific findings from the
security review (score **96/100**) that were fixed before the initial release.

## What Cerberus defends against

The core threat is an **autonomous AI agent acting with production credentials**.
The agent may be prompt-injected, misaligned, or simply buggy, and could attempt
to:

- run destructive operations (e.g. terminate instances),
- read secrets or credentials,
- exfiltrate data (e.g. bulk PII export),
- or escalate its own privileges.

Cerberus is the single, auditable chokepoint that enforces least privilege,
risk-aware approvals, and non-repudiable logging **independent of the model's own
alignment** — the model cannot talk its way past the gate.

## Trust boundaries

| Boundary | Trusted? | Enforcement |
|----------|----------|-------------|
| Request body `actor.role` | **No** | Ignored for authorization; identity/role come from the API key. |
| `X-API-Key` header | Yes (when it maps to a configured key) | Resolves a server-side `AuthenticatedPrincipal`. |
| OPA / Cedar policy engine | Yes, but not solely relied on | Local permission stage (S2) runs *before* the external engine (S3). |
| Audit record store | Assume it can be compromised | Hash chain + external head anchor make tampering detectable. |
| Tool executor / AWS | Downstream of the gate | Only reached on `ALLOW`. |

## Threat model (STRIDE-flavored)

| Threat | Vector | Mitigation |
|--------|--------|------------|
| **Spoofing / privilege escalation** | Caller claims `role: admin` in the body | Role resolved server-side from the API key; body role ignored. Missing/invalid key → `401`. |
| **Tampering (config)** | Compromised/misconfigured OPA widens access | Defense in depth: local S2 permission check runs before S3; a wider OPA answer cannot re-grant a locally forbidden action. |
| **Tampering (audit)** | Attacker rewrites/reorders audit rows | SHA-256 hash chain; `verify` recomputes each record and checks links + contiguous `seq`. |
| **Tampering (tail truncation)** | Attacker drops the newest audit rows | External head anchor `(head_seq, head_hash)` stored separately and updated atomically; `verify` fails if the last `seq`/hash doesn't match the anchor. |
| **Repudiation** | "The agent never did that" | Every decision (allow/deny/approval/dry-run) is appended and verifiable. |
| **Elevation via approvals** | Requester approves their own risky call | Separation of duties: approver role required (`403` otherwise) and self-approval rejected (`403`); recorded approver is the authenticated principal. |
| **Denial via dependency outage** | OPA/DB down → open the gate? | Fail-closed / degrade-safe: OPA falls back to the local role engine; DB falls back to the in-memory store; Cedar's static fallback denies anything outside a role. |
| **Information disclosure** | Secrets returned to the agent | Secrets tools are in the forbidden set (deny for everyone, even admin); the mock secret is redacted. |

## Review findings fixed (96/100)

The security review flagged the issues below; each was fixed and is covered by a
regression test.

1. **Authentication was off / body-trusted (CRITICAL).**
   Fix: auth is **on by default**; identity and role are resolved server-side from
   `X-API-Key`. The body's `actor.role` is no longer trusted for authorization.
   Dev/demo can opt out with `CERBERUS_AUTH_DISABLED=true`.
   Tests: `tests/integration/test_auth.py`.

2. **Separation of duties on approvals (MAJOR).**
   Fix: approve/deny require an approver role (default `admin`), self-approval is
   rejected (`403`), and the recorded approver is the authenticated principal —
   any body-supplied `approver_id` is ignored.
   Tests: `tests/integration/test_approval_authz.py`.

3. **Audit tail-truncation gap (MAJOR).**
   Fix: an external head anchor `(head_seq, head_hash)` is persisted separately
   from the records and updated atomically with each append; `verify` fails with a
   clear "tail truncation detected" message when the newest records are dropped.
   Tests: `tests/unit/test_audit_chain.py`.

4. **Cedar fallback failed open (MAJOR).**
   Fix: when the Cedar engine itself errors, the static fallback fails **closed** —
   it mirrors the local role-permission check and denies anything outside a role
   (including unknown roles), rather than defaulting to allow.
   Tests: `tests/unit/test_cedar_failsafe.py`.

## Hardening notes for production

- Back the `ApprovalStore` with a durable store (Postgres/DynamoDB) so pending
  approvals survive restarts and work behind a load balancer.
- Keep the audit **head anchor** in a separately-secured location (different
  account/table, WORM bucket, or a transparency log) so it can't be rewritten in
  the same breach as the record store.
- Enforce append-only at the storage layer too (DB `REVOKE` on update/delete, IAM
  `Deny` on DynamoDB `DeleteItem`/`UpdateItem`); enable PITR + SSE (see `infra/`).
- Rotate API keys; scope them to the minimum role required.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than a
public issue, and allow reasonable time for a fix before disclosure.
