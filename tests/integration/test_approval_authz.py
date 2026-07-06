"""Adversarial tests for approval authorization & separation of duties (BLOCKER 2).

* self-approval -> 403
* non-approver role -> 403
* admin/approver approves -> 200, then execute succeeds
* body-supplied approver_id is ignored (real authenticated id recorded)
"""
import httpx
import pytest

from cerberus.main import create_app
from cerberus.pipeline.engine import reset_engine

pytestmark = pytest.mark.asyncio

OPERATOR = {"X-API-Key": "dev-operator-key"}
ADMIN = {"X-API-Key": "dev-admin-key"}
READONLY = {"X-API-Key": "dev-readonly-key"}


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


async def _request_approval(client, sample_requests, headers) -> str:
    resp = await client.post(
        "/v1/execute", json=sample_requests["approval_export"], headers=headers
    )
    assert resp.status_code == 202
    return resp.json()["approval_id"]


@pytest.fixture
async def client_operator_is_approver(monkeypatch):
    # Operator is granted approver capability, isolating the self-approval rule
    # from the role check (so a 403 here is specifically about self-approval).
    monkeypatch.setenv("CERBERUS_AUDIT_STORE", "memory")
    monkeypatch.setenv("CERBERUS_POLICY_FALLBACK_LOCAL", "true")
    monkeypatch.setenv("CERBERUS_AUTH_DISABLED", "false")
    monkeypatch.setenv("CERBERUS_APPROVER_ROLES", "admin,operator")
    from cerberus.config import get_settings

    get_settings.cache_clear()
    reset_engine()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    reset_engine()
    get_settings.cache_clear()


async def test_self_approval_forbidden(client_operator_is_approver, sample_requests):
    client = client_operator_is_approver
    # Operator requests the export, then tries to approve their OWN request.
    # Even though operator IS an approver here, self-approval must be rejected.
    approval_id = await _request_approval(client, sample_requests, OPERATOR)
    resp = await client.post(
        f"/v1/approvals/{approval_id}/approve", json={}, headers=OPERATOR
    )
    assert resp.status_code == 403
    assert "self-approval" in resp.json()["error"].lower()


async def test_non_approver_role_forbidden(client, sample_requests):
    approval_id = await _request_approval(client, sample_requests, OPERATOR)
    # readonly is not an approver role -> 403
    resp = await client.post(
        f"/v1/approvals/{approval_id}/approve", json={}, headers=READONLY
    )
    assert resp.status_code == 403


async def test_admin_approves_then_execute_succeeds(client, sample_requests):
    approval_id = await _request_approval(client, sample_requests, OPERATOR)
    approve = await client.post(
        f"/v1/approvals/{approval_id}/approve",
        json={"approver_id": "spoofed-id"},
        headers=ADMIN,
    )
    assert approve.status_code == 200
    # body approver_id ignored; real authenticated admin recorded
    assert approve.json()["resolved_by"] == "svc-admin"

    executed = await client.post(f"/v1/approvals/{approval_id}/execute", headers=ADMIN)
    assert executed.status_code == 200
    assert executed.json()["decision"] == "ALLOW"


async def test_deny_requires_approver_role(client, sample_requests):
    approval_id = await _request_approval(client, sample_requests, OPERATOR)
    resp = await client.post(
        f"/v1/approvals/{approval_id}/deny", json={}, headers=READONLY
    )
    assert resp.status_code == 403


async def test_approval_endpoints_require_auth(client, sample_requests):
    approval_id = await _request_approval(client, sample_requests, OPERATOR)
    # No key at all -> 401
    assert (await client.get("/v1/approvals")).status_code == 401
    assert (
        await client.post(f"/v1/approvals/{approval_id}/approve", json={})
    ).status_code == 401
