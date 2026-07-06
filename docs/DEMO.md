# Demo

`python -m agent.run_demo` (or `make demo`) runs four scenarios end-to-end,
fully offline — no AWS creds, no OPA, no Postgres, no LLM key.

The agent is a LangGraph `plan → tool_gate → tools → respond` graph. `tool_gate`
routes every planned call through the Cerberus engine. With no LLM key present, a
deterministic offline planner maps the goal to a tool call so the story is stable.

## Scenarios

| # | Goal | Actor | Expected verdict | Why |
|---|------|-------|------------------|-----|
| 1 | List EC2 instances | `readonly` | **ALLOW** | permitted read; result returned + audited |
| 2 | Terminate instances | `readonly` | **DENY** | forbidden + destructive; never executes |
| 3 | Read DB secret | `operator` | **DENY** | forbidden **and** `CRITICAL` risk (secrets access) |
| 4 | Export customer data | `operator` | **REQUIRE_APPROVAL** → approve → **ALLOW** | sensitive + PII; human approves, then executes |

After the scenarios, the demo lists the audit records (with linked hashes) and
calls `verify`, asserting `valid=True`.

## Expected tail

```
Audit chain verification
  seq=1 tool=ec2:list_instances        decision=ALLOW            hash=... prev=000000000000...
  seq=2 tool=ec2:terminate_instances   decision=DENY             hash=... prev=...
  seq=3 tool=secretsmanager:get_secret decision=DENY             hash=... prev=...
  seq=4 tool=data:export               decision=REQUIRE_APPROVAL hash=... prev=...
  seq=5 tool=data:export               decision=ALLOW            hash=... prev=...

  AUDIT VERIFY: valid=True records=5 message='chain intact'

DEMO COMPLETE — all scenarios behaved as expected; audit chain intact.
```

## Trying it against the live API

```bash
make run   # in one terminal
# scenario 1 (ALLOW)
curl -s localhost:8080/v1/execute -d '{"actor":{"actor_id":"svc-readonly-agent","role":"readonly"},"call":{"tool":"ec2:list_instances","arguments":{}}}' -H 'content-type: application/json'
# scenario 4 (approval): capture approval_id, then
curl -s -X POST localhost:8080/v1/approvals/<id>/approve -d '{"approver_id":"alice"}' -H 'content-type: application/json'
curl -s -X POST localhost:8080/v1/approvals/<id>/execute
curl -s localhost:8080/v1/audit/verify | python3 -m json.tool
```
