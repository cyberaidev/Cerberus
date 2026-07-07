"""Evaluate + dry-run routes (no side effects)."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cerberus.api.auth import current_actor
from cerberus.api.deps import engine_dep
from cerberus.models.decisions import PolicyDecision
from cerberus.models.requests import Actor, DryRunRequest, EvaluateRequest
from cerberus.pipeline.engine import CerberusEngine

router = APIRouter(prefix="/v1", tags=["evaluate"])


@router.post("/evaluate", response_model=PolicyDecision)
async def evaluate(
    req: EvaluateRequest,
    engine: CerberusEngine = Depends(engine_dep),
    actor: Actor = Depends(current_actor),
) -> PolicyDecision:
    # Use the server-resolved, authenticated actor for authorization — the body's
    # req.actor is NOT trusted for role/identity.
    decision, _ = await engine.evaluate(
        actor, req.call, dry_run=req.dry_run, approval_token=req.approval_token
    )
    return decision


@router.post("/dry-run", response_model=PolicyDecision)
async def dry_run(
    req: DryRunRequest,
    engine: CerberusEngine = Depends(engine_dep),
    actor: Actor = Depends(current_actor),
) -> PolicyDecision:
    # dry-run evaluates the policy AND simulates execution when it would be
    # allowed, so an operator can preview the effect without side effects.
    decision = await engine.execute(actor, req.call, dry_run=True)
    return decision
