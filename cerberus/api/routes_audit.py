"""Audit query + verification routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from cerberus.api.auth import AuthenticatedPrincipal, authenticate
from cerberus.api.deps import audit_dep
from cerberus.api.errors import CerberusError
from cerberus.audit.base import AuditStore
from cerberus.models.audit import AuditRecord, AuditVerifyResult

router = APIRouter(prefix="/v1/audit", tags=["audit"])


@router.get("", response_model=list[AuditRecord])
async def list_audit(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    store: AuditStore = Depends(audit_dep),
    _principal: AuthenticatedPrincipal = Depends(authenticate),
) -> list[AuditRecord]:
    return await store.list(limit=limit, offset=offset)


@router.get("/verify", response_model=AuditVerifyResult)
async def verify_audit(
    store: AuditStore = Depends(audit_dep),
    _principal: AuthenticatedPrincipal = Depends(authenticate),
) -> AuditVerifyResult:
    return await store.verify()


@router.get("/{seq}", response_model=AuditRecord)
async def get_audit(
    seq: int,
    store: AuditStore = Depends(audit_dep),
    _principal: AuthenticatedPrincipal = Depends(authenticate),
) -> AuditRecord:
    record = await store.get(seq)
    if record is None:
        raise CerberusError(f"audit record seq={seq} not found", status_code=404)
    return record
