"""Audit store factory.

Selects the configured backend. Falls back to the in-memory store so the app
and tests never hard-fail when Postgres/DynamoDB are unavailable.
"""

from __future__ import annotations

from cerberus.audit.base import AuditStore, MemoryAuditStore
from cerberus.config import Settings, get_settings
from cerberus.logging_conf import get_logger
from cerberus.models.enums import AuditStoreType

logger = get_logger("cerberus.audit.factory")

_SINGLETON: AuditStore | None = None


def build_audit_store(settings: Settings | None = None) -> AuditStore:
    settings = settings or get_settings()
    store_type = settings.audit_store

    if store_type == AuditStoreType.POSTGRES:
        try:
            from cerberus.audit.postgres_store import PostgresAuditStore

            return PostgresAuditStore(settings.postgres_dsn)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("audit.postgres_unavailable", error=str(exc))
            return MemoryAuditStore()

    if store_type == AuditStoreType.DYNAMODB:
        try:
            from cerberus.audit.dynamodb_store import DynamoDBAuditStore

            return DynamoDBAuditStore(settings.dynamodb_table, settings.aws_region)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("audit.dynamodb_unavailable", error=str(exc))
            return MemoryAuditStore()

    return MemoryAuditStore()


def get_audit_store(settings: Settings | None = None) -> AuditStore:
    global _SINGLETON
    if _SINGLETON is None:
        _SINGLETON = build_audit_store(settings)
    return _SINGLETON


def reset_audit_store() -> None:
    global _SINGLETON
    _SINGLETON = None
