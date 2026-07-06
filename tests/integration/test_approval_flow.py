"""Integration tests for the approval workflow (ASGI) with auth ENABLED.

These exercise the real separation-of-duties path: the requester authenticates
with an operator key, and an admin approves. See test_auth.py /
test_approval_authz.py for the adversarial cases (self-approval, non-approver).
"""
import httpx
import pytest

from cerberus.main import create_app
from cerberus.pipeline.engine import reset_engine

pytestmark = pytest.mark.asyncio

OPERATOR = {"X-API-Key": "dev-operator-key"}
ADMIN = {"X-API-Key": "dev-admin-key"}


@pytest.fixture
async def client(monkeypatch):
    monkeypatch.setenv("CERBERUS_AUDIT_STORE", "memory")
    monkeypatch.setenv("CERBERUS_POLICY_FALLBACK_LOCAL", "true")
    monkeypatch.setenv("CERBERUS_AUTH_DISABLED", "false")  # auth ON
    from cerberus.config import get_settings

    get_settings.cache_clear()
    reset_engine()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    reset_engine()
    get_settings.cache_clear()


async def test_full_approval_then_execute(client, sample_requests):
    # 1. Operator execute -> REQUIRE_APPROVAL (202)
    resp = await client.post(
        "/v1/execute", json=sample_requests["approval_export"], headers=OPERATOR
    )
    assert resp.status_code == 202
    approval_id = resp.json()["approval_id"]
    # The recorded requester is the authenticated operator, not the body actor.
    assert resp.json()["actor_id"] == "svc-cloud-ops"

    # 2. It shows up in the list as PENDING (admin views it)
    listing = await client.get("/v1/approvals", headers=ADMIN)
    assert any(a["id"] == approval_id and a["status"] == "PENDING" for a in listing.json())

    # 3. Admin approves it (different principal from requester -> SoD OK)
    approve = await client.post(
        f"/v1/approvals/{approval_id}/approve", json={"approver_id": "ignored"}, headers=ADMIN
    )
    assert approve.status_code == 200
    body = approve.json()
    assert body["status"] == "APPROVED"
    # The recorded approver is the authenticated admin, not the body-supplied id.
    assert body["resolved_by"] == "svc-admin"

    # 4. Resume execution -> ALLOW, with a result
    executed = await client.post(f"/v1/approvals/{approval_id}/execute", headers=ADMIN)
    assert executed.status_code == 200
    assert executed.json()["decision"] == "ALLOW"
    assert executed.json()["execution_result"]["dataset"] == "customers"

    # 5. Audit chain still verifies
    verify = await client.get("/v1/audit/verify", headers=ADMIN)
    assert verify.json()["valid"] is True


async def test_deny_approval_blocks_execute(client, sample_requests):
    resp = await client.post(
        "/v1/execute", json=sample_requests["approval_export"], headers=OPERATOR
    )
    approval_id = resp.json()["approval_id"]

    denied = await client.post(
        f"/v1/approvals/{approval_id}/deny", json={"approver_id": "ignored"}, headers=ADMIN
    )
    assert denied.json()["status"] == "DENIED"
    assert denied.json()["resolved_by"] == "svc-admin"

    # Cannot execute a denied approval
    executed = await client.post(f"/v1/approvals/{approval_id}/execute", headers=ADMIN)
    assert executed.status_code == 409


async def test_get_missing_approval_404(client):
    resp = await client.get("/v1/approvals/does-not-exist", headers=ADMIN)
    assert resp.status_code == 404
