"""Unit tests for models, enums, and reductions."""

from cerberus.models.enums import (
    Decision,
    RiskLevel,
    max_risk,
    most_restrictive,
    risk_rank,
)
from cerberus.models.requests import Actor, EvaluateRequest, ToolCallRequest
from cerberus.policy.base import PolicyResult


def test_most_restrictive_ordering():
    assert most_restrictive([Decision.ALLOW, Decision.ALLOW]) == Decision.ALLOW
    assert (
        most_restrictive([Decision.ALLOW, Decision.REQUIRE_APPROVAL]) == Decision.REQUIRE_APPROVAL
    )
    assert most_restrictive([Decision.REQUIRE_APPROVAL, Decision.DENY]) == Decision.DENY
    assert most_restrictive([]) == Decision.ALLOW


def test_risk_rank_and_max():
    assert risk_rank(RiskLevel.CRITICAL) > risk_rank(RiskLevel.HIGH)
    assert max_risk([RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.NONE]) == RiskLevel.MEDIUM
    assert max_risk([]) == RiskLevel.NONE


def test_policy_result_to_decision():
    assert PolicyResult(allow=True).to_decision() == Decision.ALLOW
    assert PolicyResult(deny=True).to_decision() == Decision.DENY
    assert PolicyResult(require_approval=True).to_decision() == Decision.REQUIRE_APPROVAL
    # deny wins over everything
    assert PolicyResult(allow=True, deny=True).to_decision() == Decision.DENY
    # neither allow nor softer -> default deny
    assert PolicyResult().to_decision() == Decision.DENY


def test_evaluate_request_roundtrip():
    req = EvaluateRequest(
        actor=Actor(actor_id="svc", role="operator"),
        call=ToolCallRequest(tool="data:export", arguments={"dataset": "x"}),
        dry_run=True,
    )
    dumped = req.model_dump()
    assert dumped["actor"]["role"] == "operator"
    assert dumped["dry_run"] is True
    reloaded = EvaluateRequest(**dumped)
    assert reloaded.call.tool == "data:export"


def test_actor_defaults():
    a = Actor(actor_id="x", role="admin")
    assert a.attributes == {}
