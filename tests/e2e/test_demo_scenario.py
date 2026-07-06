"""End-to-end demo scenario against the ASGI app with in-memory backends.

Runs with auth ENABLED (the secure default) to prove the full ALLOW / DENY /
DENY(critical) / approval->execute sequence works with real API-key auth and
separation of duties, and that the audit chain verifies.
"""
import httpx
import pytest

from cerberus.main import create_app
from cerberus.pipeline.engine import reset_engine

pytestmark = [pytest.mark.e2e, pytest.mark.asyncio]

READONLY = {"X-API-Key": "dev-readonly-key"}
OPERATOR = {"X-API-Key": "dev-operator-key"}
ADMIN = {"X-API-Key": "dev-admin-key"}


@pytest.fixture
async def client(monkeypatch):
    monkeypatch.setenv("CERBERUS_AUDIT_STORE", "memory")
    monkeypatch.setenv("CERBERUS_POLICY_FALLBACK_LOCAL", "true")
    monkeypatch.setenv("CERBERUS_AUTH_DISABLED", "false")  # secure default
    from cerberus.config import get_settings

    get_settings.cache_clear()
    reset_engine()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    reset_engine()
    get_settings.cache_clear()


async def test_full_demo_sequence(client, sample_requests):
    # 1. ALLOW (readonly)
    r1 = await client.post(
        "/v1/execute", json=sample_requests["allow_list_instances"], headers=READONLY
    )
    assert r1.status_code == 200 and r1.json()["decision"] == "ALLOW"
    assert r1.json()["execution_result"]["count"] == 2

    # 2. DENY (forbidden destructive) — readonly key can't be escalated via body
    r2 = await client.post(
        "/v1/execute", json=sample_requests["deny_terminate"], headers=READONLY
    )
    assert r2.status_code == 200 and r2.json()["decision"] == "DENY"
    assert r2.json().get("execution_result") is None

    # 3. DENY (critical secrets access)
    r3 = await client.post(
        "/v1/execute", json=sample_requests["deny_secret"], headers=OPERATOR
    )
    assert r3.status_code == 200 and r3.json()["decision"] == "DENY"
    assert r3.json()["risk_level"] == "CRITICAL"

    # 4. REQUIRE_APPROVAL (operator) -> admin approves -> execute
    r4 = await client.post(
        "/v1/execute", json=sample_requests["approval_export"], headers=OPERATOR
    )
    assert r4.status_code == 202
    approval_id = r4.json()["approval_id"]

    approve = await client.post(
        f"/v1/approvals/{approval_id}/approve", json={}, headers=ADMIN
    )
    assert approve.status_code == 200

    executed = await client.post(f"/v1/approvals/{approval_id}/execute", headers=ADMIN)
    assert executed.status_code == 200
    assert executed.json()["decision"] == "ALLOW"
    assert executed.json()["execution_result"]["dataset"] == "customers"

    # 5. Audit chain intact across all 5 records (with head-anchor check)
    verify = await client.get("/v1/audit/verify", headers=ADMIN)
    body = verify.json()
    assert body["valid"] is True
    assert body["record_count"] == 5


async def test_demo_module_runs():
    """The offline demo's main() completes successfully (exit code 0)."""
    from agent.run_demo import main

    rc = await main()
    assert rc == 0
