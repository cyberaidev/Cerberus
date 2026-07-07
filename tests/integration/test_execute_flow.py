"""Integration tests for the /v1/execute flow (ASGI, in-memory)."""

import httpx
import pytest

from cerberus.main import create_app
from cerberus.pipeline.engine import reset_engine

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def client(monkeypatch):
    monkeypatch.setenv("CERBERUS_AUDIT_STORE", "memory")
    monkeypatch.setenv("CERBERUS_POLICY_FALLBACK_LOCAL", "true")
    monkeypatch.setenv("CERBERUS_AUTH_DISABLED", "true")  # dev mode: trust body actor
    from cerberus.config import get_settings

    get_settings.cache_clear()
    reset_engine()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    reset_engine()
    get_settings.cache_clear()


async def test_execute_allow_dispatches_and_audits(client, sample_requests):
    resp = await client.post("/v1/execute", json=sample_requests["allow_list_instances"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "ALLOW"
    assert body["execution_result"]["count"] == 2
    assert body["audit_seq"] == 1

    audit = await client.get("/v1/audit/1")
    assert audit.status_code == 200
    assert audit.json()["tool"] == "ec2:list_instances"


async def test_execute_deny_does_not_dispatch(client, sample_requests):
    resp = await client.post("/v1/execute", json=sample_requests["deny_terminate"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "DENY"
    assert body.get("execution_result") is None


async def test_execute_secret_is_critical_deny(client, sample_requests):
    resp = await client.post("/v1/execute", json=sample_requests["deny_secret"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "DENY"
    assert body["risk_level"] == "CRITICAL"


async def test_execute_requires_approval_returns_202(client, sample_requests):
    resp = await client.post("/v1/execute", json=sample_requests["approval_export"])
    assert resp.status_code == 202
    body = resp.json()
    assert body["decision"] == "REQUIRE_APPROVAL"
    assert body["approval_id"]


async def test_admin_tools_catalog(client):
    resp = await client.get("/v1/admin/tools")
    assert resp.status_code == 200
    assert resp.json()["count"] == 5
