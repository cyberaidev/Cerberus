"""Execute route.

ALLOW            -> 200 + dispatch result
REQUIRE_APPROVAL -> 202 + approval_id
DENY             -> 200 (with decision body; no execution)
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status

from cerberus.api.auth import current_actor
from cerberus.api.deps import engine_dep
from cerberus.models.decisions import PolicyDecision
from cerberus.models.enums import Decision
from cerberus.models.requests import Actor, ExecuteRequest
from cerberus.pipeline.engine import CerberusEngine

router = APIRouter(prefix="/v1", tags=["execute"])


@router.post("/execute", response_model=PolicyDecision)
async def execute(
    req: ExecuteRequest,
    response: Response,
    engine: CerberusEngine = Depends(engine_dep),
    actor: Actor = Depends(current_actor),
) -> PolicyDecision:
    # Authorization uses the authenticated actor, not req.actor from the body.
    decision = await engine.execute(
        actor, req.call, dry_run=req.dry_run, approval_token=req.approval_token
    )
    if decision.decision == Decision.REQUIRE_APPROVAL:
        response.status_code = status.HTTP_202_ACCEPTED
    else:
        response.status_code = status.HTTP_200_OK
    return decision
