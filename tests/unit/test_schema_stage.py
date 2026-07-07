"""Unit tests for the schema validation stage."""

import pytest

from cerberus.models.enums import Decision
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.s01_schema import SchemaValidationStage
from cerberus.pipeline.stage import PipelineContext

pytestmark = pytest.mark.asyncio


def _ctx(tool: str, args: dict) -> PipelineContext:
    return PipelineContext(
        actor=Actor(actor_id="a", role="readonly"),
        call=ToolCallRequest(tool=tool, arguments=args),
    )


async def test_unknown_tool_denied_and_halts():
    ctx = _ctx("iam:delete_everything", {})
    verdict = await SchemaValidationStage().run(ctx)
    assert verdict.decision == Decision.DENY
    assert verdict.halted is True
    assert "unknown tool" in verdict.reasons[0]


async def test_valid_arguments_pass():
    ctx = _ctx("s3:describe_bucket", {"bucket": "prod-data-lake"})
    verdict = await SchemaValidationStage().run(ctx)
    assert verdict.decision == Decision.ALLOW
    assert ctx.tool_spec is not None
    assert ctx.tool_spec.name == "s3:describe_bucket"


async def test_missing_required_argument_denied():
    ctx = _ctx("s3:describe_bucket", {"region": "us-east-1"})  # no 'bucket'
    verdict = await SchemaValidationStage().run(ctx)
    assert verdict.decision == Decision.DENY
    assert verdict.halted is True
    assert any("schema" in r for r in verdict.reasons)


async def test_additional_property_rejected():
    ctx = _ctx("ec2:list_instances", {"region": "us-east-1", "bogus": True})
    verdict = await SchemaValidationStage().run(ctx)
    assert verdict.decision == Decision.DENY
