"""S2 — Permission stage (defense in depth).

A local role->action pre-check that runs *before* the external policy engine so
that even a misconfigured or compromised OPA cannot grant an action the role has
no business performing. On failure it halts with DENY.
"""

from __future__ import annotations

from cerberus.models.decisions import StageVerdict
from cerberus.models.enums import Decision
from cerberus.pipeline.stage import STAGE_PERMISSION, PipelineContext, Stage
from cerberus.policy.opa_engine import load_roles_data


class PermissionStage(Stage):
    name = STAGE_PERMISSION

    async def _run(self, ctx: PipelineContext) -> StageVerdict:
        roles = load_roles_data()
        role = ctx.actor.role.value
        action = ctx.call.tool

        # Note: this stage does NOT halt the pipeline. Emitting a DENY verdict is
        # enough (finalize reduces most-restrictive), and letting the remaining
        # stages run means risk detection still characterizes the call (e.g. a
        # forbidden secrets read is recorded as CRITICAL risk, not just DENY).
        forbidden = set(roles.get("forbidden_actions", []))
        if action in forbidden:
            return self._verdict(
                self.name,
                Decision.DENY,
                reasons=[f"action '{action}' is on the forbidden list"],
            )

        perms = roles.get("role_permissions", {}).get(role, [])
        if "*" in perms or action in perms:
            return self._verdict(
                self.name, Decision.ALLOW, reasons=[f"role '{role}' may perform '{action}'"]
            )

        return self._verdict(
            self.name,
            Decision.DENY,
            reasons=[f"role '{role}' lacks permission for '{action}'"],
        )
