"""Pipeline stage base class and shared context."""
from __future__ import annotations

import abc
import time
from dataclasses import dataclass, field
from typing import Any

from cerberus.models.decisions import StageVerdict
from cerberus.models.enums import Decision, RiskLevel
from cerberus.models.requests import Actor, RiskFinding, ToolCallRequest
from cerberus.policy.base import PolicyEngine
from cerberus.risk.registry import RiskRegistry
from cerberus.tools.registry import ToolRegistry, ToolSpec

# Canonical stage names.
STAGE_SCHEMA = "schema_validation"
STAGE_PERMISSION = "permission"
STAGE_POLICY = "policy"
STAGE_RISK = "risk_detection"
STAGE_APPROVAL = "approval"
STAGE_FINALIZE = "finalize"


@dataclass
class PipelineContext:
    """Mutable state threaded through the pipeline."""

    actor: Actor
    call: ToolCallRequest
    dry_run: bool = False
    approval_token: str | None = None

    # dependencies
    tool_registry: ToolRegistry | None = None
    policy_engine: PolicyEngine | None = None
    risk_registry: RiskRegistry | None = None
    approval_valid: bool = False  # set by the route/engine when a token is verified

    # accumulated state
    tool_spec: ToolSpec | None = None
    findings: list[RiskFinding] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.NONE
    obligations: dict[str, Any] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    verdicts: list[StageVerdict] = field(default_factory=list)
    halted: bool = False

    def add_reasons(self, reasons: list[str]) -> None:
        for r in reasons:
            if r and r not in self.reasons:
                self.reasons.append(r)


class Stage(abc.ABC):
    name: str = "stage"

    @abc.abstractmethod
    async def _run(self, ctx: PipelineContext) -> StageVerdict:
        ...

    async def run(self, ctx: PipelineContext) -> StageVerdict:
        start = time.perf_counter()
        verdict = await self._run(ctx)
        verdict.duration_ms = round((time.perf_counter() - start) * 1000, 3)
        ctx.verdicts.append(verdict)
        ctx.add_reasons(verdict.reasons)
        if verdict.halted:
            ctx.halted = True
        return verdict

    @staticmethod
    def _verdict(
        name: str,
        decision: Decision,
        reasons: list[str] | None = None,
        halted: bool = False,
    ) -> StageVerdict:
        return StageVerdict(
            stage=name,
            decision=decision,
            reasons=reasons or [],
            halted=halted,
        )
