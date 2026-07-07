"""S3 — Policy stage.

Builds the policy input document and delegates to the configured policy engine
(OPA by default, Cedar alternative). The engine result contributes allow/deny/
require_approval and obligations to the decision.
"""

from __future__ import annotations

from cerberus.models.decisions import StageVerdict
from cerberus.models.enums import Decision
from cerberus.pipeline.stage import STAGE_POLICY, PipelineContext, Stage
from cerberus.policy.base import PolicyInput
from cerberus.policy.factory import get_policy_engine


class PolicyStage(Stage):
    name = STAGE_POLICY

    async def _run(self, ctx: PipelineContext) -> StageVerdict:
        # If a prior stage already denied the call, skip the (potentially remote)
        # policy engine call — the decision cannot get any more permissive, and
        # we avoid a needless OPA round-trip. Later stages (risk) still run.
        prior_denied = any(v.decision == Decision.DENY for v in ctx.verdicts)
        if prior_denied:
            return self._verdict(
                self.name,
                Decision.DENY,
                reasons=["policy evaluation skipped (already denied by a prior stage)"],
            )

        engine = ctx.policy_engine or get_policy_engine()
        approved = ctx.approval_valid
        policy_input = PolicyInput.build(ctx.actor, ctx.call, approved=approved)

        result = await engine.evaluate(policy_input)
        if result.obligations:
            ctx.obligations.update(result.obligations)

        decision = result.to_decision()
        reasons = result.reasons or []
        if decision == Decision.ALLOW and not reasons:
            reasons = [f"policy engine ({engine.name}) permitted the action"]

        # Do not halt: let risk detection characterize the call. Finalize reduces
        # to the most-restrictive verdict across all stages.
        return self._verdict(self.name, decision, reasons=reasons)
