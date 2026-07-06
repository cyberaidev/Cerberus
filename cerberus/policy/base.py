"""Policy engine interface and shared data structures."""
from __future__ import annotations

import abc
from typing import Any

from pydantic import BaseModel, Field

from cerberus.models.enums import Decision
from cerberus.models.requests import Actor, ToolCallRequest


class PolicyInput(BaseModel):
    """The document handed to the policy engine (OPA `input` / Cedar request)."""

    actor: dict[str, Any]
    action: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    resource: str | None = None
    context: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def build(
        cls,
        actor: Actor,
        call: ToolCallRequest,
        approved: bool = False,
        extra_context: dict[str, Any] | None = None,
    ) -> PolicyInput:
        context = {"approved": approved}
        if extra_context:
            context.update(extra_context)
        return cls(
            actor={
                "actor_id": actor.actor_id,
                "role": actor.role.value,
                "attributes": actor.attributes,
            },
            action=call.tool,
            tool=call.tool,
            arguments=call.arguments,
            resource=call.resource,
            context=context,
        )


class PolicyResult(BaseModel):
    allow: bool = False
    deny: bool = False
    require_approval: bool = False
    reasons: list[str] = Field(default_factory=list)
    obligations: dict[str, Any] = Field(default_factory=dict)

    def to_decision(self) -> Decision:
        # Most restrictive wins: DENY > REQUIRE_APPROVAL > ALLOW.
        if self.deny:
            return Decision.DENY
        if self.require_approval:
            return Decision.REQUIRE_APPROVAL
        if self.allow:
            return Decision.ALLOW
        # Default-deny when the engine returns neither allow nor a softer verdict.
        return Decision.DENY


class PolicyEngine(abc.ABC):
    name: str = "base"

    @abc.abstractmethod
    async def evaluate(self, policy_input: PolicyInput) -> PolicyResult:
        ...

    async def health(self) -> bool:
        return True

    async def reload(self) -> None:
        """Reload policies from disk/backend. No-op by default."""
        return None
