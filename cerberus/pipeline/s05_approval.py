"""S5 — Approval stage.

Requires a human approval when the tool is sensitive OR the assessed risk meets
the approval threshold, unless a valid approval token has already unlocked the
call. When an approval is required, the stage emits REQUIRE_APPROVAL (it does not
halt — finalize will reduce verdicts).
"""

from __future__ import annotations

from cerberus.config import get_settings
from cerberus.models.decisions import StageVerdict
from cerberus.models.enums import Decision, risk_rank
from cerberus.pipeline.stage import STAGE_APPROVAL, PipelineContext, Stage


class ApprovalStage(Stage):
    name = STAGE_APPROVAL

    async def _run(self, ctx: PipelineContext) -> StageVerdict:
        settings = get_settings()
        tool = ctx.tool_spec
        sensitive = bool(tool and tool.sensitivity == "sensitive")
        risk_needs_approval = risk_rank(ctx.risk_level) >= risk_rank(
            settings.approval_risk_threshold
        )

        needs_approval = sensitive or risk_needs_approval

        if not needs_approval:
            return self._verdict(self.name, Decision.ALLOW, reasons=["no approval required"])

        if ctx.approval_valid:
            return self._verdict(
                self.name, Decision.ALLOW, reasons=["valid approval token accepted"]
            )

        reasons = []
        if sensitive:
            reasons.append(f"tool '{ctx.call.tool}' is sensitive and requires approval")
        if risk_needs_approval:
            reasons.append(
                f"risk level {ctx.risk_level.value} meets approval threshold "
                f"{settings.approval_risk_threshold.value}"
            )
        return self._verdict(self.name, Decision.REQUIRE_APPROVAL, reasons=reasons)
