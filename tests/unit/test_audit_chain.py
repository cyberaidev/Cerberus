"""Unit tests for the audit hash chain."""

import pytest

from cerberus.audit.base import MemoryAuditStore
from cerberus.audit.chain import (
    GENESIS_PREV_HASH,
    canonical_payload,
    compute_record_hash,
    verify_chain,
)
from cerberus.models.decisions import PolicyDecision
from cerberus.models.enums import ActorRole, Decision, RiskLevel
from cerberus.models.requests import Actor, ToolCallRequest

# asyncio_mode=auto handles the async tests; no module-level mark needed (it
# would otherwise be wrongly applied to the sync tests below).


def _decision(decision=Decision.ALLOW) -> PolicyDecision:
    return PolicyDecision(decision=decision, tool="ec2:list_instances", actor_id="svc")


async def _seed(store: MemoryAuditStore, n: int = 3):
    actor = Actor(actor_id="svc", role=ActorRole.READONLY)
    call = ToolCallRequest(tool="ec2:list_instances", arguments={"region": "us-east-1"})
    for _ in range(n):
        await store.append(actor, call, _decision(), {"ok": True})


def test_genesis_and_hash_determinism():
    assert GENESIS_PREV_HASH == "0" * 64
    rec = {
        "seq": 1,
        "id": "abc",
        "ts": "2026-01-01T00:00:00+00:00",
        "actor_id": "svc",
        "actor_role": "readonly",
        "tool": "ec2:list_instances",
        "arguments": {"region": "us-east-1"},
        "decision": "ALLOW",
        "risk_level": "NONE",
        "reasons": [],
        "findings": [],
        "dry_run": False,
        "execution_result": None,
    }
    h1 = compute_record_hash(GENESIS_PREV_HASH, rec)
    h2 = compute_record_hash(GENESIS_PREV_HASH, rec)
    assert h1 == h2
    assert len(h1) == 64


def test_canonical_payload_sorted_and_compact():
    payload = canonical_payload(
        {
            "seq": 1,
            "id": "abc",
            "ts": "2026-01-01T00:00:00+00:00",
            "actor_id": "svc",
            "actor_role": "readonly",
            "tool": "t",
            "arguments": {"b": 1, "a": 2},
            "decision": "ALLOW",
            "risk_level": "NONE",
            "reasons": [],
            "findings": [],
            "dry_run": False,
            "execution_result": None,
        }
    )
    # keys sorted, no spaces
    assert '"a":2' in payload and '"b":1' in payload
    assert ", " not in payload
    assert payload.index('"actor_id"') < payload.index('"tool"')


async def test_chain_links_and_verifies():
    store = MemoryAuditStore()
    await _seed(store, 3)
    records = await store.all_records()
    assert records[0].prev_hash == GENESIS_PREV_HASH
    assert records[1].prev_hash == records[0].record_hash
    assert records[2].prev_hash == records[1].record_hash
    result = verify_chain(records)
    assert result.valid is True
    assert result.record_count == 3


async def test_tamper_detected():
    store = MemoryAuditStore()
    await _seed(store, 3)
    records = await store.all_records()
    # Tamper: mutate arguments of record 2 without recomputing the hash.
    records[1] = records[1].model_copy(update={"arguments": {"region": "eu-west-1"}})
    result = verify_chain(records)
    assert result.valid is False
    assert result.broken_at_seq == 2


async def test_deletion_detected():
    store = MemoryAuditStore()
    await _seed(store, 3)
    records = await store.all_records()
    del records[1]  # drop seq=2
    # verify_chain (no anchor) detects the interior deletion as a seq gap.
    result = verify_chain(records)
    assert result.valid is False
    assert result.broken_at_seq == 3
    assert "seq gap" in result.message


async def test_empty_chain_valid():
    result = verify_chain([])
    assert result.valid is True
    assert result.record_count == 0


async def test_store_verify_helper():
    store = MemoryAuditStore()
    await _seed(store, 2)
    result = await store.verify()
    assert result.valid is True


async def test_tail_truncation_detected_by_store():
    # Append N records, then drop the last one WITHOUT touching the head anchor.
    # The store's verify() must fail with a truncation message (MAJOR 1).
    store = MemoryAuditStore()
    await _seed(store, 5)
    assert (await store.verify()).valid is True

    store._simulate_truncation(drop_last=1)  # attacker deletes the newest record
    result = await store.verify()
    assert result.valid is False
    assert "truncat" in result.message.lower()
    assert result.record_count == 4


async def test_tail_truncation_multiple_records():
    store = MemoryAuditStore()
    await _seed(store, 6)
    store._simulate_truncation(drop_last=3)
    result = await store.verify()
    assert result.valid is False
    assert "truncat" in result.message.lower()


def test_verify_chain_head_hash_mismatch():
    # A shorter but internally-consistent chain fails against a head anchor whose
    # hash points at a record that is no longer present.
    result = verify_chain([], expected_count=2, expected_head_hash="a" * 64)
    assert result.valid is False


async def test_verify_chain_no_anchor_misses_truncation():
    # Documents the limitation the anchor closes: without an anchor, a truncated
    # chain still looks internally valid. This is why the store persists a head
    # anchor and verify() always passes it.
    store = MemoryAuditStore()
    await _seed(store, 3)
    records = store._records[:-1]  # drop the tail
    assert verify_chain(records).valid is True  # anchor-less: truncation missed
    # With the anchor, it IS caught:
    anchored = verify_chain(
        records, expected_count=store._head_seq, expected_head_hash=store._head_hash
    )
    assert anchored.valid is False


async def test_shared_content_dict_hashes_identically_across_backends():
    # A11: the same logical record hashed via the shared build_content path (as a
    # store would) must equal the MemoryAuditStore's build_record hash — proving
    # all backends produce identical record hashes and cannot silently desync.
    from cerberus.audit.chain import build_content

    store = MemoryAuditStore()
    actor = Actor(actor_id="svc", role=ActorRole.READONLY)
    call = ToolCallRequest(tool="ec2:list_instances", arguments={"region": "us-east-1"})
    decision = PolicyDecision(decision=Decision.ALLOW, tool=call.tool, actor_id=actor.actor_id)
    rec = await store.append(actor, call, decision, {"ok": True})

    # Rebuild the content dict the way a DB store does (enum .value coercion is
    # normalized by canonical_payload either way) and recompute the hash.
    content = build_content(
        seq=rec.seq,
        id=rec.id,
        ts=rec.ts,
        actor_id=rec.actor_id,
        actor_role=rec.actor_role.value,
        tool=rec.tool,
        arguments=rec.arguments,
        decision=rec.decision.value,
        risk_level=rec.risk_level.value,
        reasons=rec.reasons,
        findings=[f.model_dump(mode="json") for f in rec.findings],
        dry_run=rec.dry_run,
        execution_result=rec.execution_result,
    )
    assert compute_record_hash(rec.prev_hash, content) == rec.record_hash
