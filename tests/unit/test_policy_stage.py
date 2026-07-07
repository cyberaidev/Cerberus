"""Unit tests for S3 policy stage (A24)."""

import pytest

from cerberus.models.decisions import StageVerdict
from cerberus.models.enums import ActorRole, Decision
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.s03_policy import PolicyStage
from cerberus.pipeline.stage import STAGE_PERMISSION, PipelineContext
from cerberus.policy.base import PolicyEngine, PolicyInput, PolicyResult

pytestmark = pytest.mark.asyncio


class RecordingEngine(PolicyEngine):
    name = "recording"

    def __init__(self, forced: PolicyResult):
        self.forced = forced
        self.calls: list[PolicyInput] = []

    async def evaluate(self, policy_input: PolicyInput) -> PolicyResult:
        self.calls.append(policy_input)
        return self.forced


def _ctx(engine: PolicyEngine, tool: str = "data:export") -> PipelineContext:
    return PipelineContext(
        actor=Actor(actor_id="svc", role=ActorRole.OPERATOR),
        call=ToolCallRequest(tool=tool, arguments={}),
        policy_engine=engine,
    )


async def test_prior_deny_short_circuits_engine():
    engine = RecordingEngine(PolicyResult(allow=True))
    ctx = _ctx(engine)
    # Simulate a prior stage having denied.
    ctx.verdicts.append(StageVerdict(stage=STAGE_PERMISSION, decision=Decision.DENY))
    verdict = await PolicyStage().run(ctx)
    assert verdict.decision == Decision.DENY
    assert engine.calls == []  # engine never consulted after a prior DENY


async def test_obligations_merged_into_context():
    engine = RecordingEngine(PolicyResult(allow=True, obligations={"require_reason": True}))
    ctx = _ctx(engine)
    await PolicyStage().run(ctx)
    assert ctx.obligations.get("require_reason") is True


async def test_default_allow_reason_added():
    engine = RecordingEngine(PolicyResult(allow=True))
    ctx = _ctx(engine)
    verdict = await PolicyStage().run(ctx)
    assert verdict.decision == Decision.ALLOW
    assert any("permitted the action" in r for r in verdict.reasons)


async def test_require_approval_from_engine():
    engine = RecordingEngine(PolicyResult(require_approval=True, reasons=["needs approval"]))
    ctx = _ctx(engine)
    verdict = await PolicyStage().run(ctx)
    assert verdict.decision == Decision.REQUIRE_APPROVAL
    assert engine.calls, "engine should be consulted when no prior deny"
