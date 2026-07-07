"""S6 — Finalize stage.

Reduces all stage verdicts into a single PolicyDecision using "most restrictive
wins" (DENY > REQUIRE_APPROVAL > ALLOW) and assembles the PipelineTrace.

It also applies a local sensitivity backstop that is INDEPENDENT of the policy
engine: any call to a tool in ``roles.json``'s ``sensitive_actions`` that lacks a
valid approval token contributes a REQUIRE_APPROVAL floor. Because the reduction
is most-restrictive-wins, this can only ever tighten a decision, never loosen it
— so a compromised or buggy policy engine cannot silently ALLOW a sensitive
action without human approval.
"""

from __future__ import annotations

from cerberus.models.decisions import PipelineTrace, PolicyDecision, StageVerdict
from cerberus.models.enums import Decision, most_restrictive
from cerberus.pipeline.stage import STAGE_FINALIZE, PipelineContext


def _sensitivity_backstop(ctx: PipelineContext) -> Decision | None:
    """Return REQUIRE_APPROVAL when the tool is sensitive and unapproved, else None.

    Most-restrictive-wins guarantees this only tightens the outcome.
    """
    from cerberus.policy.opa_engine import load_roles_data

    if ctx.approval_valid:
        return None
    sensitive = set(load_roles_data().get("sensitive_actions", []))
    if ctx.call.tool in sensitive:
        return Decision.REQUIRE_APPROVAL
    return None


class FinalizeStage:
    """Verdict reducer (not a gated Stage).

    Unlike S1–S5, finalize does not implement ``Stage.run()`` — it is driven by
    ``build_decision`` (invoked directly by the engine) plus the module-level
    ``append_finalize_verdict`` helper, which records the reduced decision as a
    trace entry.
    """

    name = STAGE_FINALIZE

    def build_decision(self, ctx: PipelineContext) -> PolicyDecision:
        prior = [v for v in ctx.verdicts if v.stage != self.name]
        decisions = [v.decision for v in prior]
        backstop = _sensitivity_backstop(ctx)
        if backstop is not None:
            decisions.append(backstop)
        final_decision = most_restrictive(decisions) if decisions else Decision.ALLOW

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
