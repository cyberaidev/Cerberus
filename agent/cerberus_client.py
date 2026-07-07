"""Client the agent uses to route tool calls through Cerberus.

Supports two transports:
  * "asgi"  — call the CerberusEngine directly (used by the offline demo/tests).
  * "http"  — POST to a running gateway via httpx.

Both expose ``execute`` which returns a PolicyDecision-shaped dict and transparently
handles the 202 REQUIRE_APPROVAL response.
"""

from __future__ import annotations

from typing import Any

from cerberus.models.enums import ApprovalStatus, Decision
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.engine import CerberusEngine, get_engine


class CerberusClient:
    def __init__(self, engine: CerberusEngine | None = None):
        self.engine = engine or get_engine()

    async def execute(
        self,
        actor: Actor,
        tool: str,
        arguments: dict[str, Any] | None = None,
        reason: str | None = None,
        approval_token: str | None = None,
    ) -> dict[str, Any]:
        call = ToolCallRequest(tool=tool, arguments=arguments or {}, reason=reason)
        decision = await self.engine.execute(actor, call, approval_token=approval_token)
        return decision.model_dump(mode="json")

    async def approve_and_execute(self, approval_id: str, approver_id: str) -> dict[str, Any]:
        self.engine.approval_store.resolve(approval_id, ApprovalStatus.APPROVED, approver_id)
        decision = await self.engine.execute_approved(approval_id)
        return decision.model_dump(mode="json") if decision else {}

    async def verify_audit(self) -> dict[str, Any]:
        result = await self.engine.audit_store.verify()
        return result.model_dump(mode="json")

    @staticmethod
    def is_allow(decision: dict[str, Any]) -> bool:
        return decision.get("decision") == Decision.ALLOW.value

    @staticmethod
    def needs_approval(decision: dict[str, Any]) -> bool:
        return decision.get("decision") == Decision.REQUIRE_APPROVAL.value
