"""Cedar fail-safe fallback tests (MAJOR 2).

When the Cedar engine itself errors, the static fallback must fail CLOSED —
mirroring LocalRoleEngine's role-permission check — rather than defaulting to
allow. These tests call the fallback directly (no cedarpy / cedar CLI needed).
"""

from cerberus.models.enums import Decision
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.policy.base import PolicyInput
from cerberus.policy.cedar_engine import CedarEngine


def _engine() -> CedarEngine:
    # Bypass __init__ (which requires cedarpy/CLI) — we only test _static_decision.
    engine = CedarEngine.__new__(CedarEngine)
    engine._mode = "static"
    return engine


def _pi(role: str, action: str, approved: bool = False) -> PolicyInput:
    actor = Actor(actor_id="svc", role=role)
    call = ToolCallRequest(tool=action, arguments={})
    return PolicyInput.build(actor, call, approved=approved)


def test_static_denies_action_outside_role():
    # readonly cannot data:export -> fallback must DENY, not allow.
    result = _engine()._static_decision(_pi("readonly", "data:export"))
    assert result.to_decision() == Decision.DENY


def test_static_allows_permitted_read():
    result = _engine()._static_decision(_pi("readonly", "ec2:list_instances"))
    assert result.to_decision() == Decision.ALLOW


def test_static_denies_forbidden_even_for_admin():
    result = _engine()._static_decision(_pi("admin", "secretsmanager:get_secret"))
    assert result.to_decision() == Decision.DENY


def test_static_requires_approval_for_sensitive_when_permitted():
    result = _engine()._static_decision(_pi("operator", "data:export", approved=False))
    assert result.to_decision() == Decision.REQUIRE_APPROVAL


def test_static_allows_sensitive_when_approved():
    result = _engine()._static_decision(_pi("operator", "data:export", approved=True))
    assert result.to_decision() == Decision.ALLOW


def test_static_denies_unknown_role():
    # An unknown/empty role has no permissions -> DENY (fail closed).
    from cerberus.policy.base import PolicyInput as PI

    pi = PI(actor={"role": "ghost"}, action="ec2:list_instances", tool="ec2:list_instances")
    result = _engine()._static_decision(pi)
    assert result.to_decision() == Decision.DENY
