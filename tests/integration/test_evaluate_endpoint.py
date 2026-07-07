"""Integration tests for the /v1/evaluate + /v1/dry-run endpoints (ASGI, in-memory)."""

import httpx
import pytest

from cerberus.main import create_app
from cerberus.pipeline.engine import reset_engine

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def client(monkeypatch):
    # Force in-memory / local backends.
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


async def test_evaluate_allow(client, sample_requests):
    resp = await client.post("/v1/evaluate", json=sample_requests["allow_list_instances"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "ALLOW"
    # evaluate does not execute
    assert body.get("execution_result") is None
    assert len(body["trace"]["stages"]) >= 6


async def test_evaluate_deny_unknown_tool(client, sample_requests):
    resp = await client.post("/v1/evaluate", json=sample_requests["unknown_tool"])
    assert resp.status_code == 200
    assert resp.json()["decision"] == "DENY"


async def test_dry_run_simulates(client, sample_requests):
    resp = await client.post(
        "/v1/dry-run",
        json={
            "actor": sample_requests["allow_list_instances"]["actor"],
            "call": sample_requests["allow_list_instances"]["call"],
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["dry_run"] is True
    assert body["decision"] == "ALLOW"
    assert body["execution_result"]["simulated"] is True


async def test_healthz(client):
    resp = await client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
