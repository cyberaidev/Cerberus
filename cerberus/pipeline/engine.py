"""Cerberus decision engine.

Orchestrates the six pipeline stages, produces a PolicyDecision, and (for
``execute``) dispatches the tool when ALLOW and appends an audit record.

Approval resumption: ``/v1/approvals/{id}/execute`` re-runs the pipeline with a
verified approval token so the approval stage passes.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from cerberus.audit.base import AuditStore
from cerberus.audit.chain import _jsonable
from cerberus.audit.factory import get_audit_store
from cerberus.config import Settings, get_settings
from cerberus.logging_conf import get_logger
from cerberus.models.approvals import ApprovalRequest
from cerberus.models.decisions import PolicyDecision
from cerberus.models.enums import ApprovalStatus, Decision, most_restrictive
from cerberus.models.requests import Actor, ToolCallRequest
from cerberus.pipeline.s01_schema import SchemaValidationStage
from cerberus.pipeline.s02_permission import PermissionStage
from cerberus.pipeline.s03_policy import PolicyStage
from cerberus.pipeline.s04_risk import RiskDetectionStage
from cerberus.pipeline.s05_approval import ApprovalStage
from cerberus.pipeline.s06_finalize import FinalizeStage
from cerberus.pipeline.stage import PipelineContext
from cerberus.policy.base import PolicyEngine
from cerberus.policy.factory import get_policy_engine
from cerberus.risk.registry import RiskRegistry, get_risk_registry
from cerberus.tools.executor import ToolExecutor
from cerberus.tools.registry import ToolRegistry, get_tool_registry

logger = get_logger("cerberus.engine")


class ApprovalStore:
    """In-memory approval store (sufficient for the MVP / demo).

    A token unlocks a REQUIRE_APPROVAL call only when the referenced approval is
    bound to it on every axis:

      * exists and is APPROVED (not pending/denied/expired/consumed);
      * unexpired (``expires_at`` in the future);
      * matches the exact tool;
      * matches the exact approved arguments (canonical comparison), so an
        approved benign export cannot be replayed with malicious arguments;
      * matches the authenticated actor (when an actor is supplied); and
      * is single-use — ``consume`` flips APPROVED -> CONSUMED so a token cannot
        be replayed a second time.

    PRODUCTION NOTE: this store is process-local and non-durable — pending
    approvals are lost on restart and are not shared across replicas. For
    production, back it with a durable store (e.g. a Postgres/DynamoDB table
    mirroring the AuditStore pattern) so approvals survive restarts and work
    behind a load balancer. The interface (create/get/list/resolve/consume/
    is_token_valid) is intentionally small to make that swap straightforward.
    """

    def __init__(self, ttl_seconds: int = 900):
        self.ttl_seconds = ttl_seconds
        self._store: dict[str, ApprovalRequest] = {}

    @staticmethod
    def _args_fingerprint(args: dict[str, Any] | None) -> str:
        """Canonical, order-independent fingerprint of tool arguments.

        Reuses the audit canonicalizer (``_jsonable``) so pydantic/enum/datetime
        values normalize identically to how they are hashed in the audit chain.
        """
        return json.dumps(_jsonable(args or {}), sort_keys=True, separators=(",", ":"))

    def create(
        self, decision: PolicyDecision, actor: Actor, call: ToolCallRequest
    ) -> ApprovalRequest:
        now = datetime.now(UTC)
        req = ApprovalRequest(
            id=str(uuid.uuid4()),
            created_at=now,
            expires_at=now + timedelta(seconds=self.ttl_seconds),
            actor_id=actor.actor_id,
            role=actor.role,
            tool=call.tool,
            arguments=call.arguments,
            risk_level=decision.risk_level,
            reasons=decision.reasons,
            status=ApprovalStatus.PENDING,
        )
        self._store[req.id] = req
        return req

    def _expire_if_needed(self, req: ApprovalRequest) -> ApprovalRequest:
        # Expire both PENDING and (approved-but-never-used) APPROVED requests once
        # past their TTL, so a stale approved token cannot be replayed forever.
        if (
            req.status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED)
            and datetime.now(UTC) > req.expires_at
        ):
            req = req.model_copy(update={"status": ApprovalStatus.EXPIRED})
            self._store[req.id] = req
        return req

    def get(self, approval_id: str) -> ApprovalRequest | None:
        req = self._store.get(approval_id)
        return self._expire_if_needed(req) if req else None

    def list(self) -> list[ApprovalRequest]:
        return [self._expire_if_needed(r) for r in self._store.values()]

    def resolve(
        self, approval_id: str, status: ApprovalStatus, approver_id: str
    ) -> ApprovalRequest | None:
        req = self.get(approval_id)
        if req is None:
            return None
        if req.status != ApprovalStatus.PENDING:
            return req
        updated = req.model_copy(
            update={
                "status": status,
                "resolved_by": approver_id,
                "resolved_at": datetime.now(UTC),
            }
        )
        self._store[approval_id] = updated
        return updated

    def consume(self, approval_id: str) -> bool:
        """Atomically mark an APPROVED request CONSUMED. Returns True only on that
        transition — a second call (already consumed / any other state) is False.
        """
        req = self.get(approval_id)
        if req is None or req.status != ApprovalStatus.APPROVED:
            return False
        self._store[approval_id] = req.model_copy(update={"status": ApprovalStatus.CONSUMED})
        return True

    def is_token_valid(
        self, token: str | None, call: ToolCallRequest, actor: Actor | None = None
    ) -> bool:
        if not token:
            return False
        req = self.get(token)  # get() expires stale APPROVED tokens too
        if req is None or req.status != ApprovalStatus.APPROVED:
            return False
        if req.tool != call.tool:
            return False
        # Belt-and-suspenders expiry check (get() already flips it, but never
        # trust an APPROVED token past its TTL).
        if datetime.now(UTC) > req.expires_at:
            return False
        # Bind to the exact approved arguments — the core fix that stops an
        # approved benign token from being replayed with malicious arguments.
        if self._args_fingerprint(req.arguments) != self._args_fingerprint(call.arguments):
            return False
        # Bind to the authenticated actor when one is supplied.
        if actor is not None and req.actor_id != actor.actor_id:
            return False
        return True


class CerberusEngine:
    def __init__(
        self,
        settings: Settings | None = None,
        tool_registry: ToolRegistry | None = None,
        policy_engine: PolicyEngine | None = None,
        risk_registry: RiskRegistry | None = None,
        audit_store: AuditStore | None = None,
        approval_store: ApprovalStore | None = None,
        executor: ToolExecutor | None = None,
    ):
        self.settings = settings or get_settings()
        self.tool_registry = tool_registry or get_tool_registry()
        self.policy_engine = policy_engine or get_policy_engine(self.settings)
        self.risk_registry = risk_registry or get_risk_registry()
        self.audit_store = audit_store or get_audit_store(self.settings)
        self.approval_store = approval_store or ApprovalStore(self.settings.approval_ttl_seconds)
        self.executor = executor or ToolExecutor(self.tool_registry)

        self._stages = [
            SchemaValidationStage(),
            PermissionStage(),
            PolicyStage(),
            RiskDetectionStage(),
            ApprovalStage(),
        ]
        self._finalize = FinalizeStage()

    def _make_context(
        self,
        actor: Actor,
        call: ToolCallRequest,
        dry_run: bool,
        approval_token: str | None,
    ) -> PipelineContext:
        approval_valid = self.approval_store.is_token_valid(approval_token, call, actor)
        if approval_token and not approval_valid:
            # A token was supplied but did not bind (wrong args/actor/tool, or
            # expired/consumed). Surface it for observability without raising —
            # the pipeline simply proceeds as if no token were present.
            logger.warning(
                "approval.token_mismatch",
                token=approval_token,
                tool=call.tool,
                actor=actor.actor_id,
            )
        return PipelineContext(
            actor=actor,
            call=call,
            dry_run=dry_run,
            approval_token=approval_token,
            tool_registry=self.tool_registry,
            policy_engine=self.policy_engine,
            risk_registry=self.risk_registry,
            approval_valid=approval_valid,
        )

    async def evaluate(
        self,
        actor: Actor,
        call: ToolCallRequest,
        dry_run: bool = False,
        approval_token: str | None = None,
    ) -> tuple[PolicyDecision, PipelineContext]:
        from cerberus.pipeline.s06_finalize import append_finalize_verdict

        ctx = self._make_context(actor, call, dry_run, approval_token)
        for stage in self._stages:
            await stage.run(ctx)
            if ctx.halted:
                break
        # Reduce the prior verdicts, record the reduction as the finalize verdict
        # so it appears in the trace, then build the final decision (trace now
        # includes the finalize stage).
        final = most_restrictive([v.decision for v in ctx.verdicts])
        append_finalize_verdict(ctx, final)
        decision = self._finalize.build_decision(ctx)
        logger.info(
            "pipeline.evaluated",
            tool=call.tool,
            actor=actor.actor_id,
            decision=decision.decision.value,
            risk=decision.risk_level.value,
        )
        return decision, ctx

    async def execute(
        self,
        actor: Actor,
        call: ToolCallRequest,
        dry_run: bool = False,
        approval_token: str | None = None,
    ) -> PolicyDecision:
        decision, ctx = await self.evaluate(actor, call, dry_run, approval_token)

        execution_result: dict[str, Any] | None = None
        approval_id: str | None = None

        if decision.decision == Decision.ALLOW:
            # If this ALLOW was unlocked by a valid approval token, spend the
            # token exactly once. A real dry-run must NOT consume the token.
            if (
                ctx.approval_valid
                and approval_token
                and not dry_run
                and not self.approval_store.consume(approval_token)
            ):
                # Lost the race / already consumed -> refuse to dispatch.
                decision = decision.model_copy(
                    update={
                        "decision": Decision.DENY,
                        "reasons": [*decision.reasons, "approval token already consumed"],
                    }
                )
            else:
                execution_result = self.executor.dispatch(call, dry_run=dry_run)
                decision = decision.model_copy(update={"execution_result": execution_result})
        elif decision.decision == Decision.REQUIRE_APPROVAL:
            if dry_run:
                # Preview only: mint a non-persisted id so the response shape is
                # unchanged, but do NOT create a real, approvable request.
                approval_id = str(uuid.uuid4())
            else:
                approval = self.approval_store.create(decision, actor, call)
                approval_id = approval.id
            decision = decision.model_copy(update={"approval_id": approval_id})

        # Always audit the decision (allow/deny/approval), including dry-runs.
        record = await self.audit_store.append(actor, call, decision, execution_result)
        decision = decision.model_copy(update={"audit_seq": record.seq})

        logger.info(
            "pipeline.executed",
            tool=call.tool,
            decision=decision.decision.value,
            audit_seq=record.seq,
            approval_id=approval_id,
        )
        return decision

    async def execute_approved(self, approval_id: str) -> PolicyDecision | None:
        """Resume execution for an approved request by re-running the pipeline.

        The actor is rebuilt from the role captured on the approval at creation
        time (the authenticated identity), NOT re-derived from roles.json — so an
        approval never silently escalates or de-escalates. Because the call is
        rebuilt from ``req.arguments``, the token's argument fingerprint matches
        by construction and the single-use consume runs exactly once.
        """
        req = self.approval_store.get(approval_id)
        if req is None or req.status != ApprovalStatus.APPROVED:
            return None
        if req.role is None:
            # Cannot safely resume without the authenticated role.
            return None
        actor = Actor(actor_id=req.actor_id, role=req.role)
        call = ToolCallRequest(tool=req.tool, arguments=req.arguments)
        return await self.execute(actor, call, dry_run=False, approval_token=approval_id)


_ENGINE_SINGLETON: CerberusEngine | None = None


def get_engine() -> CerberusEngine:
    global _ENGINE_SINGLETON
    if _ENGINE_SINGLETON is None:
        _ENGINE_SINGLETON = CerberusEngine()
    return _ENGINE_SINGLETON


def reset_engine() -> None:
    """Reset the engine and its backing singletons (audit store + policy engine).

    Primarily used by tests so each case starts from a clean, empty audit chain.
    """
    global _ENGINE_SINGLETON
    _ENGINE_SINGLETON = None
    from cerberus.audit.factory import reset_audit_store
    from cerberus.policy.factory import reset_policy_engine

    reset_audit_store()
    reset_policy_engine()
