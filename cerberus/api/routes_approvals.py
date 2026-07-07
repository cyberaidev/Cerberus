"""Approval workflow routes.

Separation of duties is enforced here:

* approve/deny require an **authenticated** principal (from the auth dependency);
* the principal must hold an approver role (default: ADMIN) -> else 403;
* **self-approval is rejected**: the approver principal must differ from the
  approval request's originating ``actor_id`` -> else 403;
* the recorded approver is the authenticated principal id — any ``approver_id``
  in the request body is ignored.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status

from cerberus.api.auth import AuthenticatedPrincipal, authenticate, require_approver
from cerberus.api.deps import approval_dep, engine_dep
from cerberus.api.errors import CerberusError
from cerberus.config import Settings, get_settings
from cerberus.models.approvals import ApprovalDecision, ApprovalRequest
from cerberus.models.decisions import PolicyDecision
from cerberus.models.enums import ApprovalStatus
from cerberus.pipeline.engine import ApprovalStore, CerberusEngine

router = APIRouter(prefix="/v1/approvals", tags=["approvals"])


@router.get("", response_model=list[ApprovalRequest])
async def list_approvals(
    store: ApprovalStore = Depends(approval_dep),
    _principal: AuthenticatedPrincipal = Depends(authenticate),
) -> list[ApprovalRequest]:
    return store.list()


@router.get("/{approval_id}", response_model=ApprovalRequest)
async def get_approval(
    approval_id: str,
    store: ApprovalStore = Depends(approval_dep),
    _principal: AuthenticatedPrincipal = Depends(authenticate),
) -> ApprovalRequest:
    req = store.get(approval_id)
    if req is None:
        raise CerberusError(f"approval '{approval_id}' not found", status_code=404)
    return req


def _guard_resolver(
    settings: Settings, principal: AuthenticatedPrincipal, req: ApprovalRequest
) -> None:
    # (b) must hold an approver role (separation of duties).
    require_approver(settings, principal)
    # (c) reject self-approval.
    if principal.principal_id == req.actor_id:
        raise CerberusError(
            "self-approval is not permitted (separation of duties)", status_code=403
        )


@router.post("/{approval_id}/approve", response_model=ApprovalRequest)
async def approve(
    approval_id: str,
    decision: ApprovalDecision,
    store: ApprovalStore = Depends(approval_dep),
    principal: AuthenticatedPrincipal = Depends(authenticate),
    settings: Settings = Depends(get_settings),
) -> ApprovalRequest:
    req = store.get(approval_id)
    if req is None:
        raise CerberusError(f"approval '{approval_id}' not found", status_code=404)
    _guard_resolver(settings, principal, req)
    if req.status == ApprovalStatus.EXPIRED:
        raise CerberusError("approval has expired", status_code=409)
    if req.status != ApprovalStatus.PENDING:
        raise CerberusError(f"approval already {req.status.value}", status_code=409)
    # Record the real authenticated approver; ignore any body-supplied id.
    return store.resolve(approval_id, ApprovalStatus.APPROVED, principal.principal_id)


@router.post("/{approval_id}/deny", response_model=ApprovalRequest)
async def deny(
    approval_id: str,
    decision: ApprovalDecision,
    store: ApprovalStore = Depends(approval_dep),
    principal: AuthenticatedPrincipal = Depends(authenticate),
    settings: Settings = Depends(get_settings),
) -> ApprovalRequest:
    req = store.get(approval_id)
    if req is None:
        raise CerberusError(f"approval '{approval_id}' not found", status_code=404)
    _guard_resolver(settings, principal, req)
    if req.status != ApprovalStatus.PENDING:
        raise CerberusError(f"approval already {req.status.value}", status_code=409)
    return store.resolve(approval_id, ApprovalStatus.DENIED, principal.principal_id)


@router.post("/{approval_id}/execute", response_model=PolicyDecision)
async def execute_approved(
    approval_id: str,
    response: Response,
    engine: CerberusEngine = Depends(engine_dep),
    _principal: AuthenticatedPrincipal = Depends(authenticate),
) -> PolicyDecision:
    req = engine.approval_store.get(approval_id)
    if req is None:
        raise CerberusError(f"approval '{approval_id}' not found", status_code=404)
    if req.status == ApprovalStatus.EXPIRED:
        raise CerberusError("approval has expired", status_code=409)
    if req.status != ApprovalStatus.APPROVED:
        raise CerberusError(
            f"approval must be APPROVED to execute (currently {req.status.value})",
            status_code=409,
        )
    decision = await engine.execute_approved(approval_id)
    if decision is None:  # pragma: no cover - guarded above
        raise CerberusError("approval could not be executed", status_code=409)
    response.status_code = status.HTTP_200_OK
    return decision
