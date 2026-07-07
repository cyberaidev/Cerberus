"""PostgreSQL audit store (append-only, hash-chained).

Appends serialize on the always-present ``audit_head`` singleton row: each
transaction takes ``SELECT ... FOR UPDATE`` on ``audit_head`` FIRST, so even the
very first concurrent inserts (when ``audit_log`` is empty and a tail
``FOR UPDATE`` would lock zero rows) are ordered. Each append then reads the true
tail, computes prev_hash from it, inserts the row, and advances the head anchor —
all in one transaction. ``record_hash`` carries a UNIQUE constraint. There are no
UPDATE or DELETE code paths against ``audit_log`` — the store is append-only by
construction.

The whole module imports lazily so that unit tests never need asyncpg/SQLAlchemy
at import time.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from cerberus.audit.base import AuditStore
from cerberus.audit.chain import GENESIS_PREV_HASH, build_content, compute_record_hash
from cerberus.models.audit import AuditRecord
from cerberus.models.decisions import PolicyDecision
from cerberus.models.enums import ActorRole, Decision, RiskLevel
from cerberus.models.requests import Actor, RiskFinding, ToolCallRequest


def _record_from_row(row: Any) -> AuditRecord:
    m = row._mapping if hasattr(row, "_mapping") else row
    return AuditRecord(
        seq=m["seq"],
        id=str(m["id"]),
        ts=m["ts"],
        actor_id=m["actor_id"],
        actor_role=ActorRole(m["actor_role"]),
        tool=m["tool"],
        arguments=_load(m["arguments"]),
        decision=Decision(m["decision"]),
        risk_level=RiskLevel(m["risk_level"]),
        reasons=_load(m["reasons"]) or [],
        findings=[RiskFinding(**f) for f in (_load(m["findings"]) or [])],
        dry_run=m["dry_run"],
        prev_hash=m["prev_hash"],
        record_hash=m["record_hash"],
        execution_result=_load(m["execution_result"]),
    )


def _load(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return value
    return json.loads(value)


class PostgresAuditStore(AuditStore):
    def __init__(self, dsn: str):
        self.dsn = dsn
        self._engine = None

    def _get_engine(self):
        if self._engine is None:
            from sqlalchemy.ext.asyncio import create_async_engine

            self._engine = create_async_engine(self.dsn, pool_pre_ping=True)
        return self._engine

    async def init_schema(self) -> None:
        from sqlalchemy import text

        engine = self._get_engine()
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    CREATE TABLE IF NOT EXISTS audit_log (
                        seq BIGSERIAL PRIMARY KEY,
                        id UUID NOT NULL,
                        ts TIMESTAMPTZ NOT NULL,
                        actor_id TEXT NOT NULL,
                        actor_role TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
                        decision TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
                        findings JSONB NOT NULL DEFAULT '[]'::jsonb,
                        dry_run BOOLEAN NOT NULL DEFAULT FALSE,
                        prev_hash TEXT NOT NULL,
                        record_hash TEXT NOT NULL UNIQUE,
                        execution_result JSONB
                    );
                    """
                )
            )
            # External head anchor (single row) used to detect tail truncation.
            await conn.execute(
                text(
                    """
                    CREATE TABLE IF NOT EXISTS audit_head (
                        id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
                        head_seq BIGINT NOT NULL DEFAULT 0,
                        head_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
                    );
                    """
                )
            )
            await conn.execute(
                text("INSERT INTO audit_head (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
            )

    async def append(
        self,
        actor: Actor,
        call: ToolCallRequest,
        decision: PolicyDecision,
        execution_result: dict[str, Any] | None = None,
    ) -> AuditRecord:
        from sqlalchemy import text

        engine = self._get_engine()
        ts = datetime.now(UTC)
        rec_id = str(uuid.uuid4())
        async with engine.begin() as conn:
            # Serialize appends on the always-present audit_head singleton FIRST.
            # On an empty audit_log the tail SELECT ... FOR UPDATE below locks
            # zero rows, so without this two first-appends would both compute
            # seq=1/GENESIS and one would violate the seq/record_hash uniqueness.
            await conn.execute(text("SELECT 1 FROM audit_head WHERE id = 1 FOR UPDATE"))

            # Read the true tail (now under the audit_head lock).
            tail = (
                await conn.execute(
                    text("SELECT seq, record_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                )
            ).first()
            prev_hash = tail._mapping["record_hash"] if tail else GENESIS_PREV_HASH
            next_seq = (tail._mapping["seq"] + 1) if tail else 1

            content = build_content(
                seq=next_seq,
                id=rec_id,
                ts=ts,
                actor_id=actor.actor_id,
                actor_role=actor.role.value,
                tool=call.tool,
                arguments=call.arguments,
                decision=decision.decision.value,
                risk_level=decision.risk_level.value,
                reasons=decision.reasons,
                findings=[f.model_dump(mode="json") for f in decision.findings],
                dry_run=decision.dry_run,
                execution_result=execution_result,
            )
            record_hash = compute_record_hash(prev_hash, content)

            await conn.execute(
                text(
                    """
                    INSERT INTO audit_log
                        (seq, id, ts, actor_id, actor_role, tool, arguments, decision,
                         risk_level, reasons, findings, dry_run, prev_hash, record_hash,
                         execution_result)
                    VALUES
                        (:seq, :id, :ts, :actor_id, :actor_role, :tool,
                         CAST(:arguments AS JSONB), :decision, :risk_level,
                         CAST(:reasons AS JSONB), CAST(:findings AS JSONB), :dry_run,
                         :prev_hash, :record_hash, CAST(:execution_result AS JSONB))
                    """
                ),
                {
                    "seq": next_seq,
                    "id": rec_id,
                    "ts": ts,
                    "actor_id": actor.actor_id,
                    "actor_role": actor.role.value,
                    "tool": call.tool,
                    "arguments": json.dumps(call.arguments),
                    "decision": decision.decision.value,
                    "risk_level": decision.risk_level.value,
                    "reasons": json.dumps(decision.reasons),
                    "findings": json.dumps([f.model_dump(mode="json") for f in decision.findings]),
                    "dry_run": decision.dry_run,
                    "prev_hash": prev_hash,
                    "record_hash": record_hash,
                    "execution_result": json.dumps(execution_result)
                    if execution_result is not None
                    else None,
                },
            )

            # Advance the external head anchor within the same transaction.
            await conn.execute(
                text("UPDATE audit_head SET head_seq = :seq, head_hash = :hash WHERE id = 1"),
                {"seq": next_seq, "hash": record_hash},
            )

        return AuditRecord(
            seq=next_seq,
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

    async def get(self, seq: int) -> AuditRecord | None:
        from sqlalchemy import text

        engine = self._get_engine()
        async with engine.connect() as conn:
            row = (
                await conn.execute(text("SELECT * FROM audit_log WHERE seq = :seq"), {"seq": seq})
            ).first()
        return _record_from_row(row) if row else None

    async def list(self, limit: int = 100, offset: int = 0) -> list[AuditRecord]:
        from sqlalchemy import text

        engine = self._get_engine()
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    text("SELECT * FROM audit_log ORDER BY seq ASC LIMIT :limit OFFSET :offset"),
                    {"limit": limit, "offset": offset},
                )
            ).fetchall()
        return [_record_from_row(r) for r in rows]

    async def count(self) -> int:
        from sqlalchemy import text

        engine = self._get_engine()
        async with engine.connect() as conn:
            val = (await conn.execute(text("SELECT COUNT(*) FROM audit_log"))).scalar()
        return int(val or 0)

    async def all_records(self) -> list[AuditRecord]:
        from sqlalchemy import text

        engine = self._get_engine()
        async with engine.connect() as conn:
            rows = (await conn.execute(text("SELECT * FROM audit_log ORDER BY seq ASC"))).fetchall()
        return [_record_from_row(r) for r in rows]

    async def head_anchor(self) -> tuple[int, str]:
        from sqlalchemy import text

        engine = self._get_engine()
        async with engine.connect() as conn:
            row = (
                await conn.execute(text("SELECT head_seq, head_hash FROM audit_head WHERE id = 1"))
            ).first()
        if row is None:
            return 0, GENESIS_PREV_HASH
        return int(row._mapping["head_seq"]), row._mapping["head_hash"]

    async def latest_hash(self) -> str:
        from sqlalchemy import text

        engine = self._get_engine()
        async with engine.connect() as conn:
            row = (
                await conn.execute(
                    text("SELECT record_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                )
            ).first()
        return row._mapping["record_hash"] if row else GENESIS_PREV_HASH

    async def dispose(self) -> None:
        if self._engine is not None:
            await self._engine.dispose()
