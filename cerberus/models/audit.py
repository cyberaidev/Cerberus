"""Audit record models (tamper-evident hash chain)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from cerberus.models.enums import ActorRole, Decision, RiskLevel
from cerberus.models.requests import RiskFinding


class AuditRecord(BaseModel):
    seq: int
    id: str
    ts: datetime
    actor_id: str
    actor_role: ActorRole
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    decision: Decision
    risk_level: RiskLevel = RiskLevel.NONE
    reasons: list[str] = Field(default_factory=list)
    findings: list[RiskFinding] = Field(default_factory=list)
    dry_run: bool = False
    prev_hash: str
    record_hash: str
    execution_result: dict[str, Any] | None = None


class AuditVerifyResult(BaseModel):
    valid: bool
    record_count: int
    broken_at_seq: int | None = None
    message: str = ""
