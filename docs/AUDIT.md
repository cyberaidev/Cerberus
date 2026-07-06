# Audit log (tamper-evident hash chain)

Every decision — ALLOW, DENY, REQUIRE_APPROVAL, and dry-runs — is appended to an
append-only audit log. Records are linked into a hash chain so any modification,
reordering, or deletion is detectable.

## Hashing scheme

```
canonical_payload = deterministic JSON of the content fields
                    (sorted keys, no whitespace, UTC ISO timestamp)

inner   = sha256(canonical_payload).hexdigest()
record_hash = sha256(prev_hash + inner).hexdigest()

genesis prev_hash = "0" * 64
```

Content fields covered by the hash: `seq, id, ts, actor_id, actor_role, tool,
arguments, decision, risk_level, reasons, findings, dry_run, execution_result`.

Each record stores `prev_hash` (the previous record's `record_hash`) and its own
`record_hash`. The first record chains from the genesis hash.

## Verification

`verify_chain` (exposed at `GET /v1/audit/verify`) walks records in `seq` order and
checks, for each record:

1. `seq` is contiguous (1, 2, 3, …) — detects **interior** deletions/insertions.
2. `prev_hash` equals the previous record's `record_hash` — detects reordering.
3. Recomputing `record_hash` from the stored content matches — detects field
   tampering.

It returns `{valid, record_count, broken_at_seq, message}` and reports the first
broken `seq`.

### Tail truncation and the external head anchor

The three checks above do **not**, on their own, catch **tail truncation**:
dropping the last *N* records leaves a shorter chain that is still internally
consistent (contiguous seqs, valid links, valid hashes). This was a real gap.

To close it, every store persists an **external head anchor** — `(head_seq,
head_hash)` — updated atomically with each append, stored **separately** from the
record rows:

- **Memory**: `_head_seq` / `_head_hash` attributes, independent of the record list.
- **Postgres**: a single-row `audit_head` table, updated in the same transaction
  as the insert.
- **DynamoDB**: `head_seq` / `head_hash` attributes on the atomic counter item,
  updated with a monotonic `ConditionExpression`.

`verify_chain(records, expected_count, expected_head_hash)` — which
`store.verify()` always calls with the anchor — fails when the actual last `seq`
is below `expected_count`, or the head record's hash doesn't match
`expected_head_hash`. So deleting the newest audit rows is now detected with a
clear "tail truncation detected" message. (Interior deletion is caught by the
contiguity check; tail truncation is caught by the anchor.)

## Storage backends

| Backend | Integrity mechanism |
|---------|---------------------|
| **Memory** | Serial append within the event loop; head anchor held in separate attributes; used for tests/demo. |
| **Postgres** | Append inside a locked txn (`SELECT ... ORDER BY seq DESC LIMIT 1 FOR UPDATE`) so concurrent appends serialize; `record_hash` is `UNIQUE`; head anchor row updated in the same txn; no UPDATE/DELETE paths on `audit_log`. |
| **DynamoDB** | Atomic counter item allocates `seq`; conditional `PutItem` (`attribute_not_exists(pk)`) guarantees no overwrite; head anchor stored on the counter item with a monotonic guard; PITR + SSE enabled in Terraform. |

## Why it matters

The hash chain plus the external head anchor make the audit log
**non-repudiable**: an attacker who compromises the record store cannot silently
rewrite history (chain breaks), nor drop the most recent entries (anchor
mismatch), without `verify` surfacing exactly where. Combine with DB `REVOKE`/IAM
`Deny` on delete/update for append-only enforcement at the storage layer too.

> Production note: for the strongest tail-truncation guarantee the head anchor
> should live in a separately-secured location (e.g. a different account/table, a
> WORM bucket, or a transparency log) so it cannot be rewritten in the same breach
> as the record store.
