"""Approval workflow models."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from cerberus.models.enums import ApprovalStatus, RiskLevel


class ApprovalRequest(BaseModel):
    id: str
    created_at: datetime
    expires_at: datetime
    actor_id: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.NONE
    reasons: list[str] = Field(default_factory=list)
    status: ApprovalStatus = ApprovalStatus.PENDING
    resolved_by: str | None = None
    resolved_at: datetime | None = None


class ApprovalDecision(BaseModel):
    # NOTE: approver_id in the body is IGNORED by the server. The real approver is
    # taken from the authenticated principal (separation of duties). It remains an
    # optional field for backward compatibility / documentation only.
    approver_id: str | None = None
    note: str | None = None
