"""Admin routes — tool catalog and policy reload."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from cerberus.api.auth import AuthenticatedPrincipal, authenticate
from cerberus.api.deps import engine_dep
from cerberus.api.errors import CerberusError
from cerberus.models.enums import ActorRole
from cerberus.pipeline.engine import CerberusEngine

router = APIRouter(prefix="/v1/admin", tags=["admin"])


def _require_admin(principal: AuthenticatedPrincipal) -> None:
    if principal.role != ActorRole.ADMIN:
        raise CerberusError(
            f"admin role required (got '{principal.role.value}')", status_code=403
        )


@router.get("/tools")
async def list_tools(
    engine: CerberusEngine = Depends(engine_dep),
    _principal: AuthenticatedPrincipal = Depends(authenticate),
) -> dict[str, Any]:
    tools = []
    for spec in engine.tool_registry.all():
        tools.append(
            {
                "name": spec.name,
                "description": spec.description,
                "sensitivity": spec.sensitivity,
                "required_role": spec.required_role.value,
                "is_destructive": spec.is_destructive,
                "touches_secrets": spec.touches_secrets,
                "is_export": spec.is_export,
            }
        )
    return {"count": len(tools), "tools": tools}


@router.post("/policies/reload")
async def reload_policies(
    engine: CerberusEngine = Depends(engine_dep),
    principal: AuthenticatedPrincipal = Depends(authenticate),
) -> dict[str, Any]:
    _require_admin(principal)
    await engine.policy_engine.reload()
    return {"status": "reloaded", "engine": engine.policy_engine.name}
