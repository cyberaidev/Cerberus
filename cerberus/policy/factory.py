"""Policy engine factory."""

from __future__ import annotations

from cerberus.config import Settings, get_settings
from cerberus.logging_conf import get_logger
from cerberus.models.enums import PolicyEngineType
from cerberus.policy.base import PolicyEngine

logger = get_logger("cerberus.policy.factory")

_SINGLETON: PolicyEngine | None = None


def build_policy_engine(settings: Settings | None = None) -> PolicyEngine:
    settings = settings or get_settings()

    if settings.policy_engine == PolicyEngineType.CEDAR:
        try:
            from cerberus.policy.cedar_engine import CedarEngine, CedarUnavailable

            try:
                return CedarEngine()
            except CedarUnavailable as exc:
                logger.warning("policy.cedar_unavailable_fallback_opa", error=str(exc))
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("policy.cedar_import_failed_fallback_opa", error=str(exc))

    from cerberus.policy.opa_engine import OPAEngine

    return OPAEngine(settings)


def get_policy_engine(settings: Settings | None = None) -> PolicyEngine:
    global _SINGLETON
    if _SINGLETON is None:
        _SINGLETON = build_policy_engine(settings)
    return _SINGLETON


def reset_policy_engine() -> None:
    global _SINGLETON
    _SINGLETON = None
