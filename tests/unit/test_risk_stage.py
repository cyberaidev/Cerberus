"""Unit tests for S4 risk-detection stage escalation contract (A17)."""

import pytest

from cerberus.models.enums import ActorRole, Decision, RiskLevel
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.s04_risk import RiskDetectionStage
from cerberus.pipeline.stage import PipelineContext
from cerberus.tools.registry import get_tool_registry

pytestmark = pytest.mark.asyncio


def _ctx(tool: str, args: dict, approval_valid: bool = False) -> PipelineContext:
    ctx = PipelineContext(
        actor=Actor(actor_id="svc", role=ActorRole.OPERATOR),
        call=ToolCallRequest(tool=tool, arguments=args),
        approval_valid=approval_valid,
    )
    ctx.tool_spec = get_tool_registry().get(tool)
    return ctx


async def test_no_risk_allows():
    verdict = await RiskDetectionStage().run(_ctx("ec2:list_instances", {"region": "us-east-1"}))
    assert verdict.decision == Decision.ALLOW


async def test_medium_risk_requires_approval():
    # bulk export over threshold -> MEDIUM+ -> REQUIRE_APPROVAL
    verdict = await RiskDetectionStage().run(
        _ctx("data:export", {"dataset": "sales", "limit": 5000})
    )
    assert verdict.decision == Decision.REQUIRE_APPROVAL


async def test_critical_risk_denies_and_halts():
    # secrets access -> CRITICAL -> DENY + halt, regardless of approval.
    verdict = await RiskDetectionStage().run(
        _ctx("secretsmanager:get_secret", {"SecretId": "prod/db"}, approval_valid=True)
    )
    assert verdict.decision == Decision.DENY
    assert verdict.halted is True


async def test_valid_approval_clears_medium_high_risk():
    ctx = _ctx("data:export", {"dataset": "customers", "limit": 5000}, approval_valid=True)
    verdict = await RiskDetectionStage().run(ctx)
    assert verdict.decision == Decision.ALLOW
    assert any("cleared by valid approval" in r for r in verdict.reasons)
    assert ctx.risk_level != RiskLevel.NONE  # risk was still detected/recorded


async def test_findings_recorded_on_context():
    ctx = _ctx("data:export", {"dataset": "customers", "fields": ["ssn"], "limit": 5000})
    await RiskDetectionStage().run(ctx)
    assert ctx.findings, "findings should be recorded on the context"
    assert ctx.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)
