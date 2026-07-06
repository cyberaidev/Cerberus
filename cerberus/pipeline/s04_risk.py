"""S4 — Risk detection stage.

Runs every risk rule, records the findings, and escalates:
  * MEDIUM or HIGH  -> REQUIRE_APPROVAL
  * CRITICAL        -> DENY (halts)
"""
from __future__ import annotations

from cerberus.config import get_settings
from cerberus.models.decisions import StageVerdict
from cerberus.models.enums import Decision, RiskLevel, risk_rank
from cerberus.pipeline.stage import STAGE_RISK, PipelineContext, Stage
from cerberus.risk.registry import get_risk_registry
from cerberus.risk.rules import RiskContext


class RiskDetectionStage(Stage):
    name = STAGE_RISK

    async def _run(self, ctx: PipelineContext) -> StageVerdict:
        settings = get_settings()
        registry = ctx.risk_registry or get_risk_registry()

        risk_ctx = RiskContext(
            call=ctx.call,
            tool=ctx.tool_spec,
            max_export_rows=settings.max_export_rows,
            destination_allowlist=tuple(settings.destination_allowlist),
        )
        findings = registry.evaluate_all(risk_ctx)
        ctx.findings.extend(findings)
        level = registry.max_level(findings)
        ctx.risk_level = level

        reasons = [f"{f.rule}: {f.message}" for f in findings]

        # CRITICAL always denies, regardless of any approval.
        if level == RiskLevel.CRITICAL:
            return self._verdict(
                self.name,
                Decision.DENY,
                reasons=reasons or ["critical risk detected"],
                halted=True,
            )

        if risk_rank(level) >= risk_rank(RiskLevel.MEDIUM):
            # A valid, human-granted approval token satisfies the risk-based
            # approval requirement (MEDIUM/HIGH). This is what lets an approved
            # call resume successfully on /v1/approvals/{id}/execute.
            if ctx.approval_valid:
                return self._verdict(
                    self.name,
                    Decision.ALLOW,
                    reasons=(reasons + ["risk cleared by valid approval token"])
                    if reasons
                    else ["risk cleared by valid approval token"],
                )
            return self._verdict(
                self.name,
                Decision.REQUIRE_APPROVAL,
                reasons=reasons or [f"{level.value} risk requires approval"],
            )

        return self._verdict(
            self.name,
            Decision.ALLOW,
            reasons=reasons or ["no significant risk detected"],
        )
