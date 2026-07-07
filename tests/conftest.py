"""Shared pytest fixtures.

Everything here runs WITHOUT Docker/OPA/Postgres: OPA is mocked with respx, the
audit store is in-memory, and a FakePolicyEngine is available for pure pipeline
tests.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cerberus.audit.base import MemoryAuditStore
from cerberus.config import Settings
from cerberus.models.enums import ActorRole, AuditStoreType, PolicyEngineType
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.engine import CerberusEngine
from cerberus.policy.base import PolicyEngine, PolicyInput, PolicyResult

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def sample_requests() -> dict:
    return json.loads((FIXTURES / "sample_requests.json").read_text())


@pytest.fixture
def offline_settings() -> Settings:
    return Settings(
        policy_engine=PolicyEngineType.OPA,
        policy_fallback_local=True,
        audit_store=AuditStoreType.MEMORY,
    )


class FakePolicyEngine(PolicyEngine):
    """Deterministic engine used to isolate pipeline behavior from OPA."""

    name = "fake"

    def __init__(self, forced: PolicyResult | None = None):
        self.forced = forced
        self.calls: list[PolicyInput] = []

    async def evaluate(self, policy_input: PolicyInput) -> PolicyResult:
        self.calls.append(policy_input)
        if self.forced is not None:
            return self.forced
        # Default: mirror the local role rules loosely — allow reads, approve
        # data:export, deny the forbidden set.
        action = policy_input.action
        if action in {"ec2:terminate_instances", "secretsmanager:get_secret"}:
            return PolicyResult(deny=True, reasons=[f"{action} forbidden"])
        if action == "data:export" and not policy_input.context.get("approved"):
            return PolicyResult(require_approval=True, reasons=["export needs approval"])
        return PolicyResult(allow=True)


@pytest.fixture
def fake_policy_engine() -> FakePolicyEngine:
    return FakePolicyEngine()


@pytest.fixture
def memory_audit_store() -> MemoryAuditStore:
    return MemoryAuditStore()


@pytest.fixture
def engine(offline_settings, memory_audit_store) -> CerberusEngine:
    """A fully offline engine using the local policy fallback + memory audit."""
    from cerberus.policy.opa_engine import LocalRoleEngine

    return CerberusEngine(
        settings=offline_settings,
        policy_engine=LocalRoleEngine(),
        audit_store=memory_audit_store,
    )


@pytest.fixture
def readonly_actor() -> Actor:
    return Actor(actor_id="svc-readonly-agent", role=ActorRole.READONLY)


@pytest.fixture
def operator_actor() -> Actor:
    return Actor(actor_id="svc-cloud-ops", role=ActorRole.OPERATOR)


@pytest.fixture
def list_call() -> ToolCallRequest:
    return ToolCallRequest(tool="ec2:list_instances", arguments={"region": "us-east-1"})
