# Architecture

Cerberus is a FastAPI service that wraps a deterministic decision **pipeline**.
The pipeline is engine-agnostic (policy backend, audit backend, and risk rules
are all pluggable) so the same enforcement logic runs identically whether backed
by OPA + Postgres in production or in-memory fallbacks in tests.

## Full request flow

The diagram below traces a tool call from the AI agent through authentication,
the six-stage `DecisionEngine` pipeline, the three possible outcomes, and the
hash-chained audit store. It renders directly on GitHub; the source lives in
[`architecture.mmd`](architecture.mmd).

```mermaid
flowchart TB
    agent["AI agent<br/>(LangGraph cloud-ops assistant)<br/>plan → tool_gate → tools → respond"]

    subgraph edge["Edge (FastAPI)"]
        auth{{"Auth: X-API-Key<br/>server-side identity + role<br/>401 if missing/invalid"}}
        api["POST /v1/execute"]
    end

    agent -->|"tool call + X-API-Key"| auth
    auth -->|authenticated Actor| api

    subgraph engine["CerberusEngine — DecisionEngine pipeline (most-restrictive wins: DENY &gt; REQUIRE_APPROVAL &gt; ALLOW)"]
        direction TB
        s1["S1 schema_validation<br/>(allow-list + jsonschema; hard halt on fail)"]
        s2["S2 permission<br/>(local role→action, roles.json)"]
        s3["S3 policy"]
        s4["S4 risk_detection<br/>(RiskRegistry rules)"]
        s5["S5 approval<br/>(ApprovalStore + token check)"]
        s6["S6 finalize<br/>(reduce verdicts → PolicyDecision + PipelineTrace)"]
        s1 --> s2 --> s3 --> s4 --> s5 --> s6
    end

    api --> s1

    subgraph policy["PolicyEngine (pluggable)"]
        opa["OPA / Rego (default)<br/>httpx → OPA server"]
        cedar["Cedar (alt)<br/>cedarpy / cedar CLI<br/>fail-closed static fallback"]
        local["LocalRoleEngine<br/>(fallback when OPA unreachable)"]
    end
    s3 -->|PolicyInput| opa
    s3 -.alt.-> cedar
    opa -.OPA down.-> local

    s6 --> outcome{"Decision"}

    outcome -->|ALLOW| exec["ToolExecutor<br/>(mock AWS; honors dry_run)<br/>200 + result"]
    outcome -->|REQUIRE_APPROVAL| appr["ApprovalRequest created<br/>202 + approval_id"]
    outcome -->|DENY| deny["Blocked — nothing executes<br/>200 + reasons"]

    subgraph audit["AuditStore (hash-chained, append-only)"]
        pg[("Postgres (default)")]
        ddb[("DynamoDB (alt)")]
        mem[("Memory (demo/tests)")]
    end

    exec --> audit
    appr --> audit
    deny --> audit
    audit -.->|"external head anchor<br/>(head_seq, head_hash)"| anchor["Tamper-evidence:<br/>chain + anchor detects<br/>tamper / reorder / tail-truncation"]

    otel["OpenTelemetry spans<br/>(FastAPI instrumentation, opt-in)"]
    otel -.instruments.-> edge
    otel -.instruments.-> engine
```

> Audit-store default: the local `docker compose` stack uses **Postgres** and the
> Terraform (`infra/`) provisions **DynamoDB**; the in-process default when nothing
> is configured is `memory` (see `.env.example`), which the offline demo and tests
> use. Postgres is the recommended production default.

## Data flow: the `data:export` approval scenario

A sequence view of the sensitive-export path: the gateway returns `202` with an
`approval_id`, a human approver approves it (separation of duties enforced), and
the agent re-executes through `/v1/approvals/{id}/execute`, which re-runs the
pipeline with a valid approval token so the call is finally allowed and audited.
Source: [`data-flow.mmd`](data-flow.mmd).

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI agent (operator)
    participant GW as Cerberus gateway<br/>(/v1/execute)
    participant PIPE as DecisionEngine pipeline
    participant AS as ApprovalStore
    participant Approver as Human approver (admin)
    participant EX as ToolExecutor (mock AWS)
    participant AUD as AuditStore (hash-chained)

    Agent->>GW: POST /v1/execute {tool: data:export}<br/>X-API-Key (operator)
    GW->>PIPE: evaluate (S1..S6)
    Note over PIPE: data:export is sensitive + PII risk<br/>not yet approved → REQUIRE_APPROVAL
    PIPE->>AS: create ApprovalRequest (PENDING)
    AS-->>PIPE: approval_id
    PIPE->>AUD: append (decision=REQUIRE_APPROVAL)
    AUD-->>PIPE: audit_seq
    GW-->>Agent: 202 Accepted {approval_id, risk_level}

    Approver->>GW: POST /v1/approvals/{id}/approve<br/>X-API-Key (admin)
    Note over GW: separation of duties:<br/>approver role required, self-approval rejected
    GW->>AS: resolve → APPROVED (approver = authenticated principal)
    AS-->>GW: ApprovalRequest (APPROVED)
    GW-->>Approver: 200 OK (APPROVED)

    Agent->>GW: POST /v1/approvals/{id}/execute<br/>X-API-Key
    GW->>PIPE: execute_approved (re-run with valid approval token)
    Note over PIPE: approval token valid → S5 passes<br/>finalize → ALLOW
    PIPE->>EX: dispatch data:export
    EX-->>PIPE: execution_result (artifact, rows_exported)
    PIPE->>AUD: append (decision=ALLOW)
    AUD-->>PIPE: audit_seq
    GW-->>Agent: 200 OK {decision: ALLOW, execution_result}
```

## Component map (text)

```
                         ┌──────────────────────────────────────────┐
   Agent (LangGraph)     │                Cerberus                   │
   plan → tool_gate ─────┼─▶ API (/v1/execute, /evaluate, ...)       │
        → tools          │        │  (X-API-Key auth at the edge)    │
        → respond        │        ▼                                  │
                         │   CerberusEngine                          │
                         │        │                                  │
                         │   Pipeline (S1..S6)                       │
                         │   ├─ S1 schema_validation  (jsonschema)   │
                         │   ├─ S2 permission         (roles.json)   │
                         │   ├─ S3 policy ───────────▶ PolicyEngine ─┼─▶ OPA (httpx) │ Cedar
                         │   ├─ S4 risk_detection     (RiskRegistry) │
                         │   ├─ S5 approval           (ApprovalStore)│
                         │   └─ S6 finalize                          │
                         │        │                                  │
                         │        ├─▶ ToolExecutor (mock AWS)        │
                         │        └─▶ AuditStore ────────────────────┼─▶ Postgres │ DynamoDB │ Memory
                         └──────────────────────────────────────────┘
```

## Modules

| Package | Responsibility |
|---------|----------------|
| `cerberus.models` | Pydantic v2 models + enums (requests, decisions, audit, approvals). |
| `cerberus.tools` | Tool allow-list registry, JSON schemas, mock executor. |
| `cerberus.pipeline` | The six stages + `CerberusEngine` orchestration. |
| `cerberus.policy` | `PolicyEngine` interface, OPA engine (+ local fallback), Cedar engine, factory. |
| `cerberus.risk` | Risk rules and the registry that aggregates findings. |
| `cerberus.audit` | Hash-chain primitives + Memory/Postgres/DynamoDB stores + factory. |
| `cerberus.api` | FastAPI routers, dependencies, auth, error handling. |
| `cerberus.llm` | litellm wrapper (with offline fallback for the agent). |
| `cerberus.telemetry` | OpenTelemetry setup (opt-in; FastAPI instrumentation). |
| `agent` | LangGraph cloud-ops assistant + Cerberus client + demo. |

## Request lifecycle (execute)

1. The edge authenticates the request from `X-API-Key` and resolves a trusted
   `Actor` (identity + role) **server-side**; the body's `actor.role` is ignored
   for authorization. Missing/invalid key → `401`.
2. The API validates the request body (`ExecuteRequest`).
3. `CerberusEngine.evaluate` runs S1..S5, threading a `PipelineContext`.
4. S6 `finalize` reduces stage verdicts with **most-restrictive-wins**.
5. On `ALLOW`, the `ToolExecutor` dispatches (mock AWS) and the result is attached.
   On `REQUIRE_APPROVAL`, an `ApprovalRequest` is created and its id returned (202).
   On `DENY`, nothing executes.
6. The decision is appended to the audit log (always — including dry-runs and
   denials) and the assigned `audit_seq` is returned.

## Design choices

- **Auth at the edge, server-side identity**: role/identity come from the API key,
  not the request body, so a caller cannot escalate by claiming `role: admin`.
- **Defense in depth**: the local permission stage (S2) runs *before* the external
  policy engine (S3), so a misconfigured/compromised OPA cannot widen access.
- **Full characterization**: only S1 hard-halts. S2/S3 emit DENY verdicts but let
  S4 run, so a forbidden secrets read is recorded as `CRITICAL` risk, not merely
  `DENY`. Finalize still reduces to the most-restrictive verdict.
- **Graceful degradation**: OPA/DB unavailability falls back to the local engine /
  in-memory store so enforcement never silently disappears. Cedar fails **closed**.
- **Append-only audit**: no update/delete paths; hash chain + external head anchor
  + DB constraints/IAM denials make tampering (including tail truncation) detectable.
