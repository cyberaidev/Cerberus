"""Unit tests for the Cedar engine dispatch + roles.json-derived sets (A12/A23).

The static/derived paths need neither cedarpy nor the cedar CLI. The dispatch
tests monkeypatch the availability checks / subprocess so no real binding runs.
"""

import re
from pathlib import Path

import pytest

from cerberus.models.enums import Decision, PolicyEngineType
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.policy.base import PolicyInput
from cerberus.policy.cedar_engine import CedarEngine, CedarUnavailable
from cerberus.policy.opa_engine import load_roles_data

_CEDAR_POLICIES = Path(__file__).resolve().parents[2] / "policies" / "cedar" / "policies.cedar"


def _bare_engine() -> CedarEngine:
    engine = CedarEngine.__new__(CedarEngine)
    engine._mode = "static"
    return engine


def _pi(role: str, action: str, approved: bool = False) -> PolicyInput:
    return PolicyInput.build(
        Actor(actor_id="svc", role=role), ToolCallRequest(tool=action), approved=approved
    )


def test_decision_to_result_forbid_wins_over_allowed():
    # Even if `allowed=True` is passed, a forbidden action denies (order #1).
    result = _bare_engine()._decision_to_result(
        _pi("admin", "secretsmanager:get_secret"), allowed=True
    )
    assert result.to_decision() == Decision.DENY


def test_decision_to_result_not_allowed_denies():
    result = _bare_engine()._decision_to_result(_pi("readonly", "data:export"), allowed=False)
    assert result.to_decision() == Decision.DENY


def test_decision_to_result_sensitive_requires_approval():
    result = _bare_engine()._decision_to_result(
        _pi("operator", "data:export", approved=False), allowed=True
    )
    assert result.to_decision() == Decision.REQUIRE_APPROVAL


def test_decision_to_result_sensitive_approved_allows():
    result = _bare_engine()._decision_to_result(
        _pi("operator", "data:export", approved=True), allowed=True
    )
    assert result.to_decision() == Decision.ALLOW


def test_forbidden_sensitive_sets_derived_from_roles_json():
    # The derived sets must match roles.json exactly (no drift from module literals).
    roles = load_roles_data()
    forbidden = set(roles.get("forbidden_actions", []))
    # ssm:get_parameter is forbidden in roles.json -> Cedar must deny it too,
    # proving the set is derived rather than the old hardcoded literal.
    assert "ssm:get_parameter" in forbidden
    result = _bare_engine()._decision_to_result(_pi("admin", "ssm:get_parameter"), allowed=True)
    assert result.to_decision() == Decision.DENY


def test_cedar_policy_file_forbid_matches_roles_json():
    """Drift guard: the .cedar `forbid` action set == roles.json forbidden_actions."""
    roles = load_roles_data()
    forbidden = set(roles.get("forbidden_actions", []))
    text = _CEDAR_POLICIES.read_text(encoding="utf-8")
    # Extract actions that appear inside forbid(...) blocks.
    forbid_blocks = re.findall(r"forbid\s*\((.*?)\);", text, flags=re.DOTALL)
    cedar_forbidden = set()
    for block in forbid_blocks:
        cedar_forbidden.update(re.findall(r'Action::"([^"]+)"', block))
    assert cedar_forbidden == forbidden, (
        f"policies.cedar forbid set {cedar_forbidden} drifted from "
        f"roles.json forbidden_actions {forbidden}"
    )


@pytest.mark.asyncio
async def test_reload_clears_roles_cache(monkeypatch):
    engine = _bare_engine()
    cleared = {"n": 0}
    monkeypatch.setattr(load_roles_data, "cache_clear", lambda: cleared.__setitem__("n", 1))
    await engine.reload()
    assert cleared["n"] == 1


@pytest.mark.asyncio
async def test_evaluate_cli_dispatch(monkeypatch):
    # Force CLI mode and stub subprocess to return an ALLOW for a permitted read.
    import cerberus.policy.cedar_engine as ce

    engine = CedarEngine.__new__(CedarEngine)
    engine._mode = "cli"

    class FakeProc:
        stdout = "ALLOW"

    monkeypatch.setattr(ce.subprocess, "run", lambda *a, **k: FakeProc())
    result = await engine.evaluate(_pi("readonly", "ec2:list_instances"))
    assert result.to_decision() == Decision.ALLOW


@pytest.mark.asyncio
async def test_evaluate_cli_error_falls_back_static(monkeypatch):
    import cerberus.policy.cedar_engine as ce

    engine = CedarEngine.__new__(CedarEngine)
    engine._mode = "cli"

    def boom(*a, **k):
        raise OSError("cedar missing")

    monkeypatch.setattr(ce.subprocess, "run", boom)
    # readonly data:export -> static fallback denies (fail closed).
    result = await engine.evaluate(_pi("readonly", "data:export"))
    assert result.to_decision() == Decision.DENY


def test_construction_raises_when_no_backend(monkeypatch):
    import cerberus.policy.cedar_engine as ce

    monkeypatch.setattr(ce, "_cedarpy_available", lambda: False)
    monkeypatch.setattr(ce, "_cedar_cli_available", lambda: False)
    with pytest.raises(CedarUnavailable):
        CedarEngine()


def test_factory_falls_back_to_opa_when_cedar_unavailable(monkeypatch):
    import cerberus.policy.cedar_engine as ce
    from cerberus.config import Settings
    from cerberus.policy.factory import build_policy_engine
    from cerberus.policy.opa_engine import OPAEngine

    monkeypatch.setattr(ce, "_cedarpy_available", lambda: False)
    monkeypatch.setattr(ce, "_cedar_cli_available", lambda: False)
    engine = build_policy_engine(Settings(policy_engine=PolicyEngineType.CEDAR))
    assert isinstance(engine, OPAEngine)
