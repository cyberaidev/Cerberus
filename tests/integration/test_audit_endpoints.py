"""Integration tests for the /v1/audit endpoints (ASGI, in-memory) (A24)."""

import httpx
import pytest

from cerberus.main import create_app
from cerberus.pipeline.engine import get_engine, reset_engine

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def client(monkeypatch):
    monkeypatch.setenv("CERBERUS_AUDIT_STORE", "memory")
    monkeypatch.setenv("CERBERUS_POLICY_FALLBACK_LOCAL", "true")
    monkeypatch.setenv("CERBERUS_AUTH_DISABLED", "true")  # dev mode: body actor
    from cerberus.config import get_settings

    get_settings.cache_clear()
    reset_engine()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    reset_engine()
    get_settings.cache_clear()


async def _seed(client, sample_requests, n=3):
    for _ in range(n):
        await client.post("/v1/execute", json=sample_requests["allow_list_instances"])


async def test_pagination(client, sample_requests):
    await _seed(client, sample_requests, 3)
    page = await client.get("/v1/audit?limit=1&offset=1")
    assert page.status_code == 200
    records = page.json()
    assert len(records) == 1
    assert records[0]["seq"] == 2


async def test_limit_zero_is_422(client):
    resp = await client.get("/v1/audit?limit=0")
    assert resp.status_code == 422


async def test_limit_over_max_is_422(client):
    resp = await client.get("/v1/audit?limit=1001")
    assert resp.status_code == 422


async def test_missing_seq_404(client, sample_requests):
    await _seed(client, sample_requests, 1)
    resp = await client.get("/v1/audit/999")
    assert resp.status_code == 404


async def test_verify_ok_then_tamper_detected(client, sample_requests):
    await _seed(client, sample_requests, 3)
    ok = await client.get("/v1/audit/verify")
    assert ok.json()["valid"] is True

    # Tamper directly in the in-memory store, then re-verify via the API.
    store = get_engine().audit_store
    store._records[1] = store._records[1].model_copy(update={"arguments": {"region": "tampered"}})
    bad = await client.get("/v1/audit/verify")
    body = bad.json()
    assert body["valid"] is False
    assert body["broken_at_seq"] == 2


async def test_interior_deletion_detected_by_api(client, sample_requests):
    await _seed(client, sample_requests, 3)
    store = get_engine().audit_store
    # Delete the interior record (seq=2). Via the API, verify() always passes the
    # persisted head anchor (head_seq=3), so the count/anchor check fails first.
    del store._records[1]
    body = (await client.get("/v1/audit/verify")).json()
    assert body["valid"] is False
    assert body["record_count"] == 2
