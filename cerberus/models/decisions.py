"""Decision / trace models produced by the pipeline."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from cerberus.models.enums import Decision, RiskLevel
from cerberus.models.requests import RiskFinding


class StageVerdict(BaseModel):
    stage: str
    decision: Decision
    reasons: list[str] = Field(default_factory=list)
    halted: bool = False
    duration_ms: float = 0.0


class PipelineTrace(BaseModel):
    stages: list[StageVerdict] = Field(default_factory=list)
    total_ms: float = 0.0


class PolicyDecision(BaseModel):
    decision: Decision
    tool: str
    actor_id: str
    risk_level: RiskLevel = RiskLevel.NONE
    reasons: list[str] = Field(default_factory=list)
    findings: list[RiskFinding] = Field(default_factory=list)
    obligations: dict[str, Any] = Field(default_factory=dict)
    trace: PipelineTrace = Field(default_factory=PipelineTrace)
    approval_id: str | None = None
    dry_run: bool = False
    audit_seq: int | None = None
    execution_result: dict[str, Any] | None = None
