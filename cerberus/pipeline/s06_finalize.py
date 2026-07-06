"""S6 — Finalize stage.

Reduces all stage verdicts into a single PolicyDecision using "most restrictive
wins" (DENY > REQUIRE_APPROVAL > ALLOW) and assembles the PipelineTrace.
"""
from __future__ import annotations

from cerberus.models.decisions import PipelineTrace, PolicyDecision, StageVerdict
from cerberus.models.enums import Decision, most_restrictive
from cerberus.pipeline.stage import STAGE_FINALIZE, PipelineContext, Stage


class FinalizeStage(Stage):
    name = STAGE_FINALIZE

    async def _run(self, ctx: PipelineContext) -> StageVerdict:
        # Reduce over the verdicts collected *before* this stage.
        prior = [v for v in ctx.verdicts if v.stage != self.name]
        final_decision = most_restrictive([v.decision for v in prior])
        return self._verdict(self.name, final_decision, reasons=[])

    def build_decision(self, ctx: PipelineContext) -> PolicyDecision:
        prior = [v for v in ctx.verdicts if v.stage != self.name]
        final_decision = most_restrictive([v.decision for v in prior]) if prior else Decision.ALLOW

        total_ms = round(sum(v.duration_ms for v in ctx.verdicts), 3)
        trace = PipelineTrace(stages=list(ctx.verdicts), total_ms=total_ms)

        return PolicyDecision(
            decision=final_decision,
            tool=ctx.call.tool,
            actor_id=ctx.actor.actor_id,
            risk_level=ctx.risk_level,
            reasons=list(ctx.reasons),
            findings=list(ctx.findings),
            obligations=dict(ctx.obligations),
            trace=trace,
            dry_run=ctx.dry_run,
        )


def append_finalize_verdict(ctx: PipelineContext, decision: Decision) -> StageVerdict:
    verdict = StageVerdict(stage=STAGE_FINALIZE, decision=decision, reasons=[], halted=False)
    ctx.verdicts.append(verdict)
    return verdict
