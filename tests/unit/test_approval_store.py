"""Unit tests for the in-memory ApprovalStore token binding (A1/A2).

These exercise the store directly (no HTTP): argument fingerprint binding, actor
binding, expiry, single-use consume, tool scoping, and the None/missing-token
early returns.
"""

from datetime import UTC, datetime, timedelta

from cerberus.models.decisions import PolicyDecision
from cerberus.models.enums import ActorRole, ApprovalStatus, Decision, RiskLevel
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.engine import ApprovalStore


def _decision() -> PolicyDecision:
    return PolicyDecision(
        decision=Decision.REQUIRE_APPROVAL,
        tool="data:export",
        actor_id="svc-cloud-ops",
        risk_level=RiskLevel.MEDIUM,
    )


def _actor(actor_id: str = "svc-cloud-ops") -> Actor:
    return Actor(actor_id=actor_id, role=ActorRole.OPERATOR)


def _call(**args) -> ToolCallRequest:
    return ToolCallRequest(
        tool="data:export", arguments=args or {"dataset": "customers", "limit": 10}
    )


def _approved_store():
    store = ApprovalStore(ttl_seconds=900)
    actor = _actor()
    call = _call()
    req = store.create(_decision(), actor, call)
    store.resolve(req.id, ApprovalStatus.APPROVED, "svc-admin")
    return store, req, actor, call


def test_none_and_missing_token_invalid():
    store, _req, _actor_, call = _approved_store()
    assert store.is_token_valid(None, call) is False
    assert store.is_token_valid("", call) is False
    assert store.is_token_valid("does-not-exist", call) is False


def test_valid_token_matches_exact_args_and_actor():
    store, req, actor, call = _approved_store()
    assert store.is_token_valid(req.id, call, actor) is True


def test_token_rejected_on_arg_mismatch():
    store, req, actor, _call = _approved_store()
    tampered = ToolCallRequest(
        tool="data:export", arguments={"dataset": "customers", "all": True, "format": "dump"}
    )
    assert store.is_token_valid(req.id, tampered, actor) is False


def test_arg_fingerprint_is_order_independent():
    store, req, actor, _call = _approved_store()
    # Same key/value set, different insertion order -> still valid.
    reordered = ToolCallRequest(tool="data:export", arguments={"limit": 10, "dataset": "customers"})
    assert store.is_token_valid(req.id, reordered, actor) is True


def test_token_rejected_on_actor_mismatch():
    store, req, _actor_, call = _approved_store()
    other = Actor(actor_id="svc-someone-else", role=ActorRole.OPERATOR)
    assert store.is_token_valid(req.id, call, other) is False
    # Without an actor supplied, actor binding is skipped.
    assert store.is_token_valid(req.id, call) is True


def test_token_rejected_on_tool_mismatch():
    store, req, actor, _call = _approved_store()
    wrong_tool = ToolCallRequest(
        tool="ec2:list_instances", arguments={"dataset": "customers", "limit": 10}
    )
    assert store.is_token_valid(req.id, wrong_tool, actor) is False


def test_pending_token_invalid_until_approved():
    store = ApprovalStore(ttl_seconds=900)
    req = store.create(_decision(), _actor(), _call())
    # PENDING is not valid.
    assert store.is_token_valid(req.id, _call()) is False
    store.resolve(req.id, ApprovalStatus.APPROVED, "svc-admin")
    assert store.is_token_valid(req.id, _call()) is True


def test_expired_approved_token_invalid():
    store, req, actor, call = _approved_store()
    store._store[req.id] = store._store[req.id].model_copy(
        update={"expires_at": datetime.now(UTC) - timedelta(seconds=1)}
    )
    assert store.is_token_valid(req.id, call, actor) is False
    # get() should have flipped it to EXPIRED.
    assert store.get(req.id).status == ApprovalStatus.EXPIRED


def test_consume_is_single_use():
    store, req, _actor_, call = _approved_store()
    assert store.consume(req.id) is True
    assert store.get(req.id).status == ApprovalStatus.CONSUMED
    # Second consume fails; the token is no longer valid.
    assert store.consume(req.id) is False
    assert store.is_token_valid(req.id, call) is False


def test_consume_pending_fails():
    store = ApprovalStore(ttl_seconds=900)
    req = store.create(_decision(), _actor(), _call())
    assert store.consume(req.id) is False


def test_create_persists_role():
    store = ApprovalStore(ttl_seconds=900)
    req = store.create(_decision(), _actor(), _call())
    assert req.role == ActorRole.OPERATOR
