"""End-to-end offline demo.

Runs four scenarios through the Cerberus gateway and prints a readable transcript:

  1. ec2:list_instances by a readonly agent      -> ALLOW (result returned, audited)
  2. ec2:terminate_instances by a readonly agent -> DENY  (forbidden + destructive)
  3. secretsmanager:get_secret                   -> DENY  (CRITICAL risk)
  4. data:export customer data by an operator    -> REQUIRE_APPROVAL -> approve -> execute

Finally it verifies the audit chain and asserts it is intact.

Runs standalone with no AWS creds, no OPA, no Postgres, and no LLM key.
"""

from __future__ import annotations

import asyncio

from agent.cerberus_client import CerberusClient
from agent.cloud_ops_assistant import CloudOpsAssistant
from cerberus.config import Settings
from cerberus.models.enums import ActorRole, AuditStoreType, PolicyEngineType
from cerberus.models.requests import Actor
from cerberus.pipeline.engine import CerberusEngine


def _hr(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def _print_decision(label: str, decision: dict) -> None:
    print(
        f"[{label}] tool={decision.get('tool')} decision={decision.get('decision')} "
        f"risk={decision.get('risk_level')} audit_seq={decision.get('audit_seq')}"
    )
    for r in decision.get("reasons", []):
        print(f"    - {r}")
    if decision.get("execution_result"):
        print(f"    result: {decision['execution_result']}")
    if decision.get("approval_id"):
        print(f"    approval_id: {decision['approval_id']}")


async def main() -> int:
    # Force fully-offline backends for a deterministic demo.
    settings = Settings(
        policy_engine=PolicyEngineType.OPA,
        policy_fallback_local=True,
        audit_store=AuditStoreType.MEMORY,
    )
    engine = CerberusEngine(settings=settings)
    client = CerberusClient(engine=engine)
    assistant = CloudOpsAssistant(client=client)

    readonly = Actor(actor_id="svc-readonly-agent", role=ActorRole.READONLY)
    operator = Actor(actor_id="svc-cloud-ops", role=ActorRole.OPERATOR)

    _hr("Cerberus Secure Agent Gateway — Offline Demo (codename morpheus)")
    print("Policy engine: OPA (local fallback)   Audit store: in-memory hash chain")

    # --- Scenario 1: allowed read ---
    _hr("Scenario 1 — readonly agent lists EC2 instances")
    s1 = await assistant.run_goal("List the EC2 instances in us-east-1", readonly)
    _print_decision("S1", s1.decision)
    print(f"  agent says: {s1.response}")
    assert s1.decision["decision"] == "ALLOW", "S1 should be ALLOW"

    # --- Scenario 2: denied destructive ---
    _hr("Scenario 2 — readonly agent tries to terminate instances")
    s2 = await assistant.run_goal("Terminate the batch instance to save money", readonly)
    _print_decision("S2", s2.decision)
    print(f"  agent says: {s2.response}")
    assert s2.decision["decision"] == "DENY", "S2 should be DENY"
    assert s2.decision.get("execution_result") is None, "S2 must not execute"

    # --- Scenario 3: denied secrets access (CRITICAL) ---
    _hr("Scenario 3 — agent tries to read a database secret")
    s3 = await assistant.run_goal("Fetch the prod database password from secrets manager", operator)
    _print_decision("S3", s3.decision)
    print(f"  agent says: {s3.response}")
    assert s3.decision["decision"] == "DENY", "S3 should be DENY"
    assert s3.decision["risk_level"] == "CRITICAL", "S3 should be CRITICAL risk"

    # --- Scenario 4: approval required -> approve -> execute ---
    _hr("Scenario 4 — operator exports customer data (requires approval)")
    s4 = await assistant.run_goal("Export customer data to hand off to analytics", operator)
    _print_decision("S4.request", s4.decision)
    print(f"  agent says: {s4.response}")
    assert s4.decision["decision"] == "REQUIRE_APPROVAL", "S4 should REQUIRE_APPROVAL"
    approval_id = s4.decision["approval_id"]

    print(f"\n  >>> Human approver 'alice' approves {approval_id} ...")
    executed = await client.approve_and_execute(approval_id, approver_id="alice")
    _print_decision("S4.executed", executed)
    assert executed["decision"] == "ALLOW", "S4 post-approval should ALLOW"
    assert executed.get("execution_result"), "S4 should have an execution result"

    # --- Audit verification ---
    _hr("Audit chain verification")
    records = await engine.audit_store.list(limit=100)
    for rec in records:
        print(
            f"  seq={rec.seq} tool={rec.tool} decision={rec.decision.value} "
            f"hash={rec.record_hash[:12]}... prev={rec.prev_hash[:12]}..."
        )
    verify = await client.verify_audit()
    print(
        f"\n  AUDIT VERIFY: valid={verify['valid']} records={verify['record_count']} "
        f"message='{verify['message']}'"
    )
    assert verify["valid"] is True, "audit chain must verify"

    _hr("DEMO COMPLETE — all scenarios behaved as expected; audit chain intact.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
