"""Unit tests for the mock ToolExecutor and engine dispatch gating (A24)."""

from unittest.mock import Mock

import pytest

from cerberus.audit.base import MemoryAuditStore
from cerberus.config import Settings
from cerberus.models.enums import ActorRole, AuditStoreType, PolicyEngineType
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.engine import CerberusEngine
from cerberus.policy.opa_engine import LocalRoleEngine
from cerberus.tools.executor import ToolExecutionError, ToolExecutor
from cerberus.tools.registry import ToolRegistry, get_tool_registry


def test_unknown_tool_raises():
    ex = ToolExecutor(get_tool_registry())
    with pytest.raises(ToolExecutionError, match="Unknown tool"):
        ex.dispatch(ToolCallRequest(tool="iam:delete_everything", arguments={}))


def test_registered_but_no_handler_raises():
    # A tool present in the registry but absent from _HANDLERS -> handler-less error.
    from cerberus.tools.registry import ToolSpec

    spec = ToolSpec(
        name="ec2:describe_vpcs",
        description="",
        schema_path="ec2_list_instances.json",
        sensitivity="safe",
        required_role=ActorRole.READONLY,
    )
    reg = ToolRegistry([spec])
    ex = ToolExecutor(reg)
    with pytest.raises(ToolExecutionError, match="No handler registered"):
        ex.dispatch(ToolCallRequest(tool="ec2:describe_vpcs", arguments={}))


def test_dry_run_simulates_without_side_effects():
    ex = ToolExecutor(get_tool_registry())
    result = ex.dispatch(
        ToolCallRequest(tool="ec2:terminate_instances", arguments={"instance_ids": ["i-1"]}),
        dry_run=True,
    )
    assert result["simulated"] is True
    assert "would_return" in result
    # The simulated payload is the real handler output, wrapped.
    assert "terminating" in result["would_return"]


def test_real_run_marks_not_simulated():
    ex = ToolExecutor(get_tool_registry())
    result = ex.dispatch(ToolCallRequest(tool="ec2:list_instances", arguments={}), dry_run=False)
    assert result["simulated"] is False
    assert result["count"] == 2


def _engine_with_spy():
    settings = Settings(
        policy_engine=PolicyEngineType.OPA,
        policy_fallback_local=True,
        audit_store=AuditStoreType.MEMORY,
    )
    spy = Mock(spec=ToolExecutor)
    spy.dispatch.return_value = {"ok": True, "simulated": False}
    engine = CerberusEngine(
        settings=settings,
        policy_engine=LocalRoleEngine(),
        audit_store=MemoryAuditStore(),
        executor=spy,
    )
    return engine, spy


@pytest.mark.asyncio
async def test_engine_does_not_dispatch_on_deny():
    engine, spy = _engine_with_spy()
    actor = Actor(actor_id="svc", role=ActorRole.READONLY)
    # readonly cannot terminate -> DENY, executor never called.
    await engine.execute(
        actor, ToolCallRequest(tool="ec2:terminate_instances", arguments={"instance_ids": ["i-1"]})
    )
    spy.dispatch.assert_not_called()


@pytest.mark.asyncio
async def test_engine_does_not_dispatch_on_require_approval():
    engine, spy = _engine_with_spy()
    actor = Actor(actor_id="svc-cloud-ops", role=ActorRole.OPERATOR)
    await engine.execute(
        actor, ToolCallRequest(tool="data:export", arguments={"dataset": "customers", "limit": 10})
    )
    spy.dispatch.assert_not_called()


@pytest.mark.asyncio
async def test_engine_dispatches_once_on_allow():
    engine, spy = _engine_with_spy()
    actor = Actor(actor_id="svc", role=ActorRole.READONLY)
    await engine.execute(
        actor, ToolCallRequest(tool="ec2:list_instances", arguments={"region": "us-east-1"})
    )
    assert spy.dispatch.call_count == 1
