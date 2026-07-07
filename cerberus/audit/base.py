"""Audit store interface and shared append logic."""

from __future__ import annotations

import abc
import uuid
from datetime import UTC, datetime
from typing import Any

from cerberus.audit.chain import GENESIS_PREV_HASH, build_content, compute_record_hash
from cerberus.models.audit import AuditRecord, AuditVerifyResult
from cerberus.models.decisions import PolicyDecision
from cerberus.models.requests import Actor, ToolCallRequest


def build_record(
    seq: int,
    prev_hash: str,
    actor: Actor,
    call: ToolCallRequest,
    decision: PolicyDecision,
    execution_result: dict[str, Any] | None = None,
    ts: datetime | None = None,
) -> AuditRecord:
    ts = ts or datetime.now(UTC)
    rec_id = str(uuid.uuid4())
    # Hash over the shared canonical content dict (single source of truth across
    # all backends), then attach the storage-level prev_hash/record_hash.
    content = build_content(
        seq=seq,
        id=rec_id,
        ts=ts,
        actor_id=actor.actor_id,
        actor_role=actor.role,
        tool=call.tool,
        arguments=call.arguments,
        decision=decision.decision,
        risk_level=decision.risk_level,
        reasons=decision.reasons,
        findings=decision.findings,
        dry_run=decision.dry_run,
        execution_result=execution_result,
    )
    record_hash = compute_record_hash(prev_hash, content)
    return AuditRecord(
        seq=seq,
        id=rec_id,
        ts=ts,
        actor_id=actor.actor_id,
        actor_role=actor.role,
        tool=call.tool,
        arguments=call.arguments,
        decision=decision.decision,
        risk_level=decision.risk_level,
        reasons=decision.reasons,
        findings=decision.findings,
        dry_run=decision.dry_run,
        prev_hash=prev_hash,
        record_hash=record_hash,
        execution_result=execution_result,
    )


class AuditStore(abc.ABC):
    """Append-only, tamper-evident audit store."""

    @abc.abstractmethod
    async def append(
        self,
        actor: Actor,
        call: ToolCallRequest,
        decision: PolicyDecision,
        execution_result: dict[str, Any] | None = None,
    ) -> AuditRecord: ...

    @abc.abstractmethod
    async def get(self, seq: int) -> AuditRecord | None: ...

    @abc.abstractmethod
    async def list(self, limit: int = 100, offset: int = 0) -> list[AuditRecord]: ...

    @abc.abstractmethod
    async def count(self) -> int: ...

    @abc.abstractmethod
    async def all_records(self) -> list[AuditRecord]: ...

    @abc.abstractmethod
    async def latest_hash(self) -> str: ...

    async def head_anchor(self) -> tuple[int, str]:
        """Return the independently-persisted (expected_count, head_hash).

        This anchor is updated atomically on each append and stored separately
        from the record rows, so it survives (and thus detects) truncation of the
        record log. Default falls back to the last record — subclasses that can
        persist a real anchor should override.
        """
        records = await self.all_records()
        if not records:
            return 0, GENESIS_PREV_HASH
        last = max(records, key=lambda r: r.seq)
        return last.seq, last.record_hash

    async def verify(self) -> AuditVerifyResult:
        from cerberus.audit.chain import verify_chain

        records = await self.all_records()
        expected_count, expected_head = await self.head_anchor()
        return verify_chain(
            records,
            expected_count=expected_count,
            expected_head_hash=expected_head,
        )

    # helper used by memory store & tests
    @staticmethod
    def genesis_prev() -> str:
        return GENESIS_PREV_HASH


class MemoryAuditStore(AuditStore):
    """In-memory implementation for tests / offline demo.

    Uses an asyncio-free lock semantics because appends are awaited serially in
    the engine; a simple list keeps insertion order and seq assignment atomic
    within the event loop.
    """

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []
        # Head anchor persisted independently of _records so that truncating the
        # record list is detectable (the anchor still knows the true head).
        self._head_seq: int = 0
        self._head_hash: str = GENESIS_PREV_HASH

    async def append(
        self,
        actor: Actor,
        call: ToolCallRequest,
        decision: PolicyDecision,
        execution_result: dict[str, Any] | None = None,
    ) -> AuditRecord:
        seq = self._head_seq + 1
        prev_hash = self._head_hash
        record = build_record(seq, prev_hash, actor, call, decision, execution_result)
        self._records.append(record)
        # Advance the anchor atomically with the append.
        self._head_seq = seq
        self._head_hash = record.record_hash
        return record

    async def head_anchor(self) -> tuple[int, str]:
        return self._head_seq, self._head_hash

    async def get(self, seq: int) -> AuditRecord | None:
        for r in self._records:
            if r.seq == seq:
                return r
        return None

    async def list(self, limit: int = 100, offset: int = 0) -> list[AuditRecord]:
        return self._records[offset : offset + limit]

    async def count(self) -> int:
        return len(self._records)

    async def all_records(self) -> list[AuditRecord]:
        return list(self._records)

    async def latest_hash(self) -> str:
        return self._records[-1].record_hash if self._records else GENESIS_PREV_HASH

    def reset(self) -> None:
        self._records.clear()
        self._head_seq = 0
        self._head_hash = GENESIS_PREV_HASH

    def _simulate_truncation(self, drop_last: int = 1) -> None:
        """Test-only: drop the last N records WITHOUT touching the head anchor.

        Mimics an attacker deleting recent audit rows while the external anchor
        (head pointer) remains — which is exactly what tail-truncation detection
        must catch.
        """
        for _ in range(drop_last):
            if self._records:
                self._records.pop()
