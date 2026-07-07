"""Policy engine abstraction (OPA default, Cedar alternative)."""

from cerberus.policy.base import PolicyEngine, PolicyInput, PolicyResult
from cerberus.policy.factory import build_policy_engine, get_policy_engine

__all__ = [
    "PolicyEngine",
    "PolicyInput",
    "PolicyResult",
    "build_policy_engine",
    "get_policy_engine",
]
