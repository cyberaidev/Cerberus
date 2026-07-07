"""Unit tests for the permission (defense-in-depth) stage."""

import pytest

from cerberus.models.enums import ActorRole, Decision
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.s02_permission import PermissionStage
from cerberus.pipeline.stage import PipelineContext

pytestmark = pytest.mark.asyncio


def _ctx(role: ActorRole, tool: str) -> PipelineContext:
    return PipelineContext(
        actor=Actor(actor_id="svc", role=role),
        call=ToolCallRequest(tool=tool, arguments={}),
    )


async def test_readonly_allowed_read():
    verdict = await PermissionStage().run(_ctx(ActorRole.READONLY, "ec2:list_instances"))
    assert verdict.decision == Decision.ALLOW


async def test_readonly_denied_write():
    verdict = await PermissionStage().run(_ctx(ActorRole.READONLY, "data:export"))
    assert verdict.decision == Decision.DENY


async def test_forbidden_action_denied_for_admin():
    verdict = await PermissionStage().run(_ctx(ActorRole.ADMIN, "ec2:terminate_instances"))
    assert verdict.decision == Decision.DENY
    assert "forbidden" in verdict.reasons[0]


async def test_admin_wildcard_allows_normal_action():
    verdict = await PermissionStage().run(_ctx(ActorRole.ADMIN, "ec2:start_instances"))
    assert verdict.decision == Decision.ALLOW


async def test_permission_stage_does_not_halt():
    # Denials from this stage should not halt the pipeline (risk still runs).
    verdict = await PermissionStage().run(_ctx(ActorRole.READONLY, "data:export"))
    assert verdict.halted is False
