"""Postgres audit store integration test.

Marked @pytest.mark.integration and skipped automatically when a Postgres DSN is
not reachable (no Docker required for the default suite).
"""

import os

import pytest

from cerberus.audit.postgres_store import PostgresAuditStore
from cerberus.models.decisions import PolicyDecision
from cerberus.models.enums import ActorRole, Decision
from cerberus.models.requests import Actor, ToolCallRequest

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

DSN = os.environ.get(
    "CERBERUS_TEST_POSTGRES_DSN",
    "postgresql+asyncpg://cerberus:cerberus@localhost:5432/cerberus",
)


async def _reachable(store: PostgresAuditStore) -> bool:
    try:
        await store.init_schema()
        return True
    except Exception:
        return False


@pytest.fixture
async def pg_store():
    store = PostgresAuditStore(DSN)
    if not await _reachable(store):
        pytest.skip("Postgres not reachable; skipping integration test")
    yield store
    await store.dispose()


async def test_postgres_append_and_verify(pg_store):
    actor = Actor(actor_id="svc", role=ActorRole.READONLY)
    call = ToolCallRequest(tool="ec2:list_instances", arguments={"region": "us-east-1"})
    decision = PolicyDecision(decision=Decision.ALLOW, tool=call.tool, actor_id=actor.actor_id)

    rec1 = await pg_store.append(actor, call, decision, {"ok": True})
    rec2 = await pg_store.append(actor, call, decision, {"ok": True})
    assert rec2.seq == rec1.seq + 1
    assert rec2.prev_hash == rec1.record_hash

    result = await pg_store.verify()
    assert result.valid is True

    # Head anchor tracks the true tail (used for tail-truncation detection).
    head_seq, head_hash = await pg_store.head_anchor()
    assert head_seq == rec2.seq
    assert head_hash == rec2.record_hash


async def test_postgres_concurrent_appends_serialize(pg_store):
    # Regression guard for A5: concurrent appends (including the first, when the
    # table may be empty) must serialize on the audit_head row lock and produce a
    # contiguous, verifiable chain with no seq/hash collisions.
    import asyncio

    actor = Actor(actor_id="svc", role=ActorRole.READONLY)
    call = ToolCallRequest(tool="ec2:list_instances", arguments={"region": "us-east-1"})
    decision = PolicyDecision(decision=Decision.ALLOW, tool=call.tool, actor_id=actor.actor_id)

    n = 12
    recs = await asyncio.gather(
        *(pg_store.append(actor, call, decision, {"i": i}) for i in range(n))
    )
    seqs = sorted(r.seq for r in recs)
    # Contiguous seqs (starting from the pre-existing tail), no duplicates.
    assert len(set(seqs)) == n
    assert seqs == list(range(seqs[0], seqs[0] + n))

    result = await pg_store.verify()
    assert result.valid is True
