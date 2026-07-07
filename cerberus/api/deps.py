"""FastAPI dependencies."""

from __future__ import annotations

from cerberus.audit.base import AuditStore
from cerberus.pipeline.engine import ApprovalStore, CerberusEngine, get_engine


def engine_dep() -> CerberusEngine:
    return get_engine()


def audit_dep() -> AuditStore:
    return get_engine().audit_store


def approval_dep() -> ApprovalStore:
    return get_engine().approval_store
