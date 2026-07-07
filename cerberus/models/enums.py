"""Enumerations used throughout Cerberus."""

from __future__ import annotations

from enum import Enum


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


# Ordering for "most restrictive wins" reduction. Higher = more restrictive.
_DECISION_SEVERITY = {
    Decision.ALLOW: 0,
    Decision.REQUIRE_APPROVAL: 1,
    Decision.DENY: 2,
}


def decision_severity(decision: Decision) -> int:
    return _DECISION_SEVERITY[decision]


def most_restrictive(decisions: list[Decision]) -> Decision:
    """Reduce a list of decisions; DENY > REQUIRE_APPROVAL > ALLOW."""
    if not decisions:
        return Decision.ALLOW
    return max(decisions, key=decision_severity)


class RiskLevel(str, Enum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


_RISK_ORDER = {
    RiskLevel.NONE: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


def risk_rank(level: RiskLevel) -> int:
    return _RISK_ORDER[level]


def max_risk(levels: list[RiskLevel]) -> RiskLevel:
    if not levels:
        return RiskLevel.NONE
    return max(levels, key=risk_rank)


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    # Terminal state after a valid approval token has been used exactly once.
    CONSUMED = "CONSUMED"


class ActorRole(str, Enum):
    READONLY = "readonly"
    OPERATOR = "operator"
    ADMIN = "admin"


class PolicyEngineType(str, Enum):
    OPA = "opa"
    CEDAR = "cedar"


class AuditStoreType(str, Enum):
    POSTGRES = "postgres"
    DYNAMODB = "dynamodb"
    MEMORY = "memory"
