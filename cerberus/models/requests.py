"""Request / input models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from cerberus.models.enums import ActorRole, RiskLevel


class Actor(BaseModel):
    actor_id: str = Field(..., description="Stable identity of the calling agent/user.")
    role: ActorRole = Field(..., description="RBAC role.")
    attributes: dict[str, Any] = Field(default_factory=dict)


class ToolCallRequest(BaseModel):
    tool: str = Field(..., description="Fully-qualified tool/action name, e.g. ec2:list_instances.")
    arguments: dict[str, Any] = Field(default_factory=dict)
    resource: str | None = Field(None, description="Optional resource ARN/identifier.")
    reason: str | None = Field(None, description="Human-readable justification.")


class EvaluateRequest(BaseModel):
    actor: Actor
    call: ToolCallRequest
    dry_run: bool = False
    approval_token: str | None = Field(
        None, description="Approval id that unlocks REQUIRE_APPROVAL gated calls."
    )


class ExecuteRequest(BaseModel):
    actor: Actor
    call: ToolCallRequest
    dry_run: bool = False
    approval_token: str | None = None


class DryRunRequest(BaseModel):
    actor: Actor
    call: ToolCallRequest


class RiskFinding(BaseModel):
    rule: str
    level: RiskLevel
    message: str
    evidence: dict[str, Any] = Field(default_factory=dict)
