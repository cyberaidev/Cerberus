"""Unit tests for S5 approval stage gating (A17)."""

import pytest

from cerberus.models.enums import ActorRole, Decision, RiskLevel
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.s05_approval import ApprovalStage
from cerberus.pipeline.stage import PipelineContext
from cerberus.tools.registry import get_tool_registry

pytestmark = pytest.mark.asyncio


def _ctx(
    tool: str,
    risk_level: RiskLevel = RiskLevel.NONE,
    approval_valid: bool = False,
) -> PipelineContext:
    ctx = PipelineContext(
        actor=Actor(actor_id="svc", role=ActorRole.OPERATOR),
        call=ToolCallRequest(tool=tool, arguments={}),
        approval_valid=approval_valid,
    )
    ctx.tool_spec = get_tool_registry().get(tool)
    ctx.risk_level = risk_level
    return ctx


async def test_safe_tool_no_risk_allows():
    verdict = await ApprovalStage().run(_ctx("ec2:list_instances", RiskLevel.NONE))
    assert verdict.decision == Decision.ALLOW


async def test_sensitive_tool_requires_approval():
    # data:export is a sensitive tool -> approval required even with NONE risk.
    verdict = await ApprovalStage().run(_ctx("data:export", RiskLevel.NONE))
    assert verdict.decision == Decision.REQUIRE_APPROVAL
    assert any("sensitive" in r for r in verdict.reasons)


async def test_risk_at_threshold_requires_approval():
    # A non-sensitive tool with risk >= threshold (MEDIUM default) still gates.
    verdict = await ApprovalStage().run(_ctx("ec2:list_instances", RiskLevel.MEDIUM))
    assert verdict.decision == Decision.REQUIRE_APPROVAL
    assert any("threshold" in r for r in verdict.reasons)


async def test_valid_token_unlocks_sensitive_tool():
    verdict = await ApprovalStage().run(_ctx("data:export", RiskLevel.MEDIUM, approval_valid=True))
    assert verdict.decision == Decision.ALLOW
    assert any("valid approval token" in r for r in verdict.reasons)


async def test_approval_stage_does_not_halt():
    verdict = await ApprovalStage().run(_ctx("data:export", RiskLevel.NONE))
    assert verdict.halted is False
