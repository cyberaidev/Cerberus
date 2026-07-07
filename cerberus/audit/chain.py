"""Hash-chaining primitives for the audit log.

canonical_payload = deterministic JSON of the content fields (sorted keys, no
whitespace, UTC ISO timestamp).

record_hash = sha256(prev_hash + sha256(canonical_payload).hexdigest()).hexdigest()

genesis prev_hash = "0" * 64
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from cerberus.models.audit import AuditRecord, AuditVerifyResult

GENESIS_PREV_HASH = "0" * 64

# Fields that participate in the hash. Order does not matter (keys are sorted),
# but the *set* must be stable across versions to keep the chain verifiable.
_CONTENT_FIELDS = (
    "seq",
    "id",
    "ts",
    "actor_id",
    "actor_role",
    "tool",
    "arguments",
    "decision",
    "risk_level",
    "reasons",
    "findings",
    "dry_run",
    "execution_result",
)


def build_content(
    *,
    seq: int,
    id: str,
    ts: Any,
    actor_id: str,
    actor_role: Any,
    tool: str,
    arguments: Any,
    decision: Any,
    risk_level: Any,
    reasons: Any,
    findings: Any,
    dry_run: bool,
    execution_result: Any,
) -> dict[str, Any]:
    """Build the canonical content dict that participates in the hash.

    Single source of truth for the audit content shape across all backends
    (Memory/Postgres/DynamoDB). Callers pass raw model objects / enum values;
    ``canonical_payload`` normalizes them via ``_jsonable`` when hashing, so the
    same logical record hashes identically regardless of backend. DB-insert
    serialization (json.dumps, enum.value) stays separate in each store.
    """
    return {
        "seq": seq,
        "id": id,
        "ts": ts,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "tool": tool,
        "arguments": arguments,
        "decision": decision,
        "risk_level": risk_level,
        "reasons": reasons,
        "findings": findings,
        "dry_run": dry_run,
        "execution_result": execution_result,
    }


def _to_iso_utc(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC).isoformat()


def _jsonable(value: Any) -> Any:
    """Coerce pydantic / enum / datetime objects into JSON-native structures."""
    if isinstance(value, datetime):
        return _to_iso_utc(value)
    if hasattr(value, "model_dump"):
        return _jsonable(value.model_dump(mode="python"))
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if hasattr(value, "value") and not isinstance(value, (str, int, float, bool)):
        # Enum
        return value.value
    return value


def canonical_payload(record: AuditRecord | dict[str, Any]) -> str:
    if isinstance(record, AuditRecord):
        data = record.model_dump(mode="python")
    else:
        data = dict(record)
    content = {field: _jsonable(data.get(field)) for field in _CONTENT_FIELDS}
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_record_hash(prev_hash: str, record: AuditRecord | dict[str, Any]) -> str:
    payload = canonical_payload(record)
    inner = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return hashlib.sha256((prev_hash + inner).encode("utf-8")).hexdigest()


def verify_chain(
    records: list[AuditRecord],
    expected_count: int | None = None,
    expected_head_hash: str | None = None,
) -> AuditVerifyResult:
    """Verify the hash chain, optionally against an external head anchor.

    Without an anchor, the internal checks (contiguous seq, prev_hash linkage,
    recomputed record_hash) detect tampering, reordering, and *interior*
    deletions — but NOT tail truncation (dropping the last N records leaves a
    perfectly valid shorter chain).

    Passing ``expected_count`` / ``expected_head_hash`` (persisted independently
    on each append) closes that gap: verification fails if the actual last seq is
    below the expected count, or the head record's hash does not match the
    recorded head hash.
    """
    ordered = sorted(records, key=lambda r: r.seq)

    # --- Tail-truncation / anchor checks (done first so truncation is reported
    #     even when the surviving prefix is internally consistent). ---
    if expected_count is not None:
        actual_last = ordered[-1].seq if ordered else 0
        if actual_last < expected_count or len(ordered) < expected_count:
            return AuditVerifyResult(
                valid=False,
                record_count=len(ordered),
                broken_at_seq=actual_last + 1 if actual_last < expected_count else None,
                message=(
                    f"tail truncation detected: expected {expected_count} records "
                    f"(head seq {expected_count}), found {len(ordered)} "
                    f"(last seq {actual_last})"
                ),
            )

    if expected_head_hash is not None and expected_head_hash != GENESIS_PREV_HASH:
        actual_head_hash = ordered[-1].record_hash if ordered else GENESIS_PREV_HASH
        if actual_head_hash != expected_head_hash:
            return AuditVerifyResult(
                valid=False,
                record_count=len(ordered),
                broken_at_seq=ordered[-1].seq if ordered else None,
                message="head hash mismatch: audit tail was altered or truncated",
            )

    if not records:
        return AuditVerifyResult(valid=True, record_count=0, message="empty chain")

    prev = GENESIS_PREV_HASH
    for idx, rec in enumerate(ordered):
        expected_seq = idx + 1
        if rec.seq != expected_seq:
            return AuditVerifyResult(
                valid=False,
                record_count=len(ordered),
                broken_at_seq=rec.seq,
                message=f"seq gap: expected {expected_seq}, got {rec.seq}",
            )
        if rec.prev_hash != prev:
            return AuditVerifyResult(
                valid=False,
                record_count=len(ordered),
                broken_at_seq=rec.seq,
                message=f"prev_hash mismatch at seq {rec.seq}",
            )
        recomputed = compute_record_hash(rec.prev_hash, rec)
        if recomputed != rec.record_hash:
            return AuditVerifyResult(
                valid=False,
                record_count=len(ordered),
                broken_at_seq=rec.seq,
                message=f"record_hash mismatch at seq {rec.seq} (tampered content)",
            )
        prev = rec.record_hash

    return AuditVerifyResult(
        valid=True,
        record_count=len(ordered),
        message="chain intact",
    )
