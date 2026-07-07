"""Adversarial tests for API authentication (BLOCKER 1).

Auth is ON. Identity/role come from the API key server-side; the request body's
actor.role must NOT be trusted for authorization.
"""

import httpx
import pytest

from cerberus.main import create_app
from cerberus.pipeline.engine import reset_engine

pytestmark = pytest.mark.asyncio

READONLY = {"X-API-Key": "dev-readonly-key"}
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


async def test_valid_key_allows(client, sample_requests):
    resp = await client.post(
        "/v1/execute", json=sample_requests["allow_list_instances"], headers=READONLY
    )
    assert resp.status_code == 200
    assert resp.json()["decision"] == "ALLOW"
    # actor_id is resolved from the key, not the body.
    assert resp.json()["actor_id"] == "svc-readonly-agent"


async def test_missing_key_401(client, sample_requests):
    resp = await client.post("/v1/execute", json=sample_requests["allow_list_instances"])
    assert resp.status_code == 401


async def test_invalid_key_401(client, sample_requests):
    resp = await client.post(
        "/v1/execute",
        json=sample_requests["allow_list_instances"],
        headers={"X-API-Key": "totally-bogus"},
    )
    assert resp.status_code == 401


async def test_readonly_cannot_escalate_to_admin_via_body(client):
    # A readonly key sends a body claiming role=admin and a forbidden-for-readonly
    # action. The server must use the KEY's role (readonly) and DENY.
    payload = {
        "actor": {"actor_id": "attacker", "role": "admin"},
        "call": {"tool": "data:export", "arguments": {"dataset": "customers", "limit": 10}},
    }
    resp = await client.post("/v1/execute", json=payload, headers=READONLY)
    assert resp.status_code == 200
    body = resp.json()
    # readonly is not permitted data:export -> DENY (not approval, not allow)
    assert body["decision"] == "DENY"
    # identity is the key's principal, never the body's "attacker"/"admin"
    assert body["actor_id"] == "svc-readonly-agent"


async def test_evaluate_requires_auth(client, sample_requests):
    resp = await client.post("/v1/evaluate", json=sample_requests["allow_list_instances"])
    assert resp.status_code == 401


async def test_audit_requires_auth(client):
    resp = await client.get("/v1/audit/verify")
    assert resp.status_code == 401


async def test_policy_reload_requires_admin(client):
    # readonly key -> 403 on admin-only reload
    resp = await client.post("/v1/admin/policies/reload", headers=READONLY)
    assert resp.status_code == 403
    # admin key -> 200
    ok = await client.post("/v1/admin/policies/reload", headers=ADMIN)
    assert ok.status_code == 200


async def test_healthz_open_without_auth(client):
    # Liveness/readiness must not require auth.
    assert (await client.get("/healthz")).status_code == 200
    assert (await client.get("/readyz")).status_code == 200


async def test_body_actor_without_key_still_401(client, sample_requests):
    # Auth ON: a request carrying a full body actor but NO key must still 401 —
    # the body actor is never trusted for authentication in secure mode.
    resp = await client.post("/v1/execute", json=sample_requests["approval_export"])
    assert resp.status_code == 401


async def test_misconfigured_key_entry_401(monkeypatch, sample_requests):
    # A configured key whose role is invalid -> 401 "misconfigured", not a crash.
    monkeypatch.setenv("CERBERUS_AUDIT_STORE", "memory")
    monkeypatch.setenv("CERBERUS_POLICY_FALLBACK_LOCAL", "true")
    monkeypatch.setenv("CERBERUS_AUTH_DISABLED", "false")
    monkeypatch.setenv(
        "CERBERUS_API_KEYS",
        '{"bad-key":{"principal_id":"svc-x","role":"not-a-real-role"}}',
    )
    from cerberus.config import get_settings

    get_settings.cache_clear()
    reset_engine()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        resp = await c.post(
            "/v1/execute",
            json=sample_requests["allow_list_instances"],
            headers={"X-API-Key": "bad-key"},
        )
        assert resp.status_code == 401
        assert "misconfigured" in resp.json()["detail"].lower()
    reset_engine()
    get_settings.cache_clear()


async def test_custom_api_keys_replace_dev_defaults(monkeypatch, sample_requests):
    # With CERBERUS_API_KEYS set, the dev defaults no longer authenticate.
    monkeypatch.setenv("CERBERUS_AUDIT_STORE", "memory")
    monkeypatch.setenv("CERBERUS_POLICY_FALLBACK_LOCAL", "true")
    monkeypatch.setenv("CERBERUS_AUTH_DISABLED", "false")
    monkeypatch.setenv(
        "CERBERUS_API_KEYS",
        '{"prod-key":{"principal_id":"svc-prod","role":"readonly"}}',
    )
    from cerberus.config import get_settings

    get_settings.cache_clear()
    reset_engine()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        # Dev default key is now rejected.
        bad = await c.post(
            "/v1/execute",
            json=sample_requests["allow_list_instances"],
            headers={"X-API-Key": "dev-readonly-key"},
        )
        assert bad.status_code == 401
        # The configured key works and resolves to its principal.
        ok = await c.post(
            "/v1/execute",
            json=sample_requests["allow_list_instances"],
            headers={"X-API-Key": "prod-key"},
        )
        assert ok.status_code == 200
        assert ok.json()["actor_id"] == "svc-prod"
    reset_engine()
    get_settings.cache_clear()
