"""Integration tests confirming dry-run produces no side effects."""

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


async def test_dry_run_marks_simulated(client, sample_requests):
    resp = await client.post(
        "/v1/dry-run",
        json={
            "actor": sample_requests["allow_list_instances"]["actor"],
            "call": sample_requests["allow_list_instances"]["call"],
        },
    )
    body = resp.json()
    assert body["dry_run"] is True
    assert body["execution_result"]["simulated"] is True
    assert "would_return" in body["execution_result"]


async def test_dry_run_still_audited(client, sample_requests):
    await client.post(
        "/v1/dry-run",
        json={
            "actor": sample_requests["allow_list_instances"]["actor"],
            "call": sample_requests["allow_list_instances"]["call"],
        },
    )
    audit = await client.get("/v1/audit")
    records = audit.json()
    assert len(records) == 1
    assert records[0]["dry_run"] is True


async def test_dry_run_export_no_execution_before_approval(client, sample_requests):
    # A dry-run of a sensitive export should surface REQUIRE_APPROVAL, not run.
    resp = await client.post("/v1/dry-run", json=sample_requests["approval_export"])
    body = resp.json()
    assert body["decision"] == "REQUIRE_APPROVAL"
    assert body.get("execution_result") is None
