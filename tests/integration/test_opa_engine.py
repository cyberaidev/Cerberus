"""Tests for the OPA engine using respx to mock the OPA HTTP API (no OPA needed)."""
import httpx
import pytest
import respx

from cerberus.config import Settings
from cerberus.models.enums import Decision, PolicyEngineType
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.policy.base import PolicyInput
from cerberus.policy.opa_engine import OPAEngine

pytestmark = pytest.mark.asyncio


def _input(tool="data:export", approved=False):
    actor = Actor(actor_id="svc-cloud-ops", role="operator")
    call = ToolCallRequest(tool=tool, arguments={"dataset": "x"})
    return PolicyInput.build(actor, call, approved=approved)


def _settings():
    return Settings(
        policy_engine=PolicyEngineType.OPA,
        opa_url="http://opa.test:8181",
        policy_fallback_local=False,
    )


@respx.mock
async def test_opa_allow():
    settings = _settings()
    respx.post(settings.opa_data_url).mock(
        return_value=httpx.Response(200, json={"result": {"allow": True}})
    )
    engine = OPAEngine(settings)
    result = await engine.evaluate(_input(tool="ec2:list_instances"))
    assert result.to_decision() == Decision.ALLOW


@respx.mock
async def test_opa_deny_with_reasons():
    settings = _settings()
    respx.post(settings.opa_data_url).mock(
        return_value=httpx.Response(
            200,
            json={"result": {"allow": False, "deny": ["forbidden action"]}},
        )
    )
    engine = OPAEngine(settings)
    result = await engine.evaluate(_input(tool="ec2:terminate_instances"))
    assert result.to_decision() == Decision.DENY
    assert "forbidden action" in result.reasons


@respx.mock
async def test_opa_require_approval():
    settings = _settings()
    respx.post(settings.opa_data_url).mock(
        return_value=httpx.Response(
            200,
            json={"result": {"allow": False, "require_approval": True, "obligations": {"require_reason": True}}},
        )
    )
    engine = OPAEngine(settings)
    result = await engine.evaluate(_input())
    assert result.to_decision() == Decision.REQUIRE_APPROVAL
    assert result.obligations.get("require_reason") is True


@respx.mock
async def test_opa_undefined_result_defaults_deny():
    settings = _settings()
    respx.post(settings.opa_data_url).mock(return_value=httpx.Response(200, json={}))
    engine = OPAEngine(settings)
    result = await engine.evaluate(_input())
    assert result.to_decision() == Decision.DENY


async def test_opa_unreachable_falls_back_to_local():
    # No respx mock -> the request fails -> local fallback engages.
    settings = Settings(
        policy_engine=PolicyEngineType.OPA,
        opa_url="http://127.0.0.1:9",  # nothing listening
        opa_timeout_seconds=0.2,
        policy_fallback_local=True,
    )
    engine = OPAEngine(settings)
    # Local engine denies forbidden actions.
    result = await engine.evaluate(_input(tool="secretsmanager:get_secret"))
    assert result.to_decision() == Decision.DENY
