"""DynamoDB audit store (append-only, hash-chained).

A single counter item holds both the monotonic ``seq_val`` AND the running
``head_hash`` of the chain. Each append claims its slot via an optimistic
compare-and-set: it reads (seq_val, head_hash), computes its record_hash from
that head, then advances BOTH ``seq_val`` and ``head_hash`` in ONE conditional
``update_item`` guarded on the counter being unchanged (retrying on contention).
Because the head hash is advanced to this record's hash in the same atomic step
that allocates the seq, the next writer always reads a fully-committed, correct
``prev_hash`` — this closes the race where a separate prior-record read could
return GENESIS for a concurrent append and forge a chain break. The record row
is then written with a conditional ``attribute_not_exists`` put (immutable; no
seq is ever overwritten).

Note: in-process ``@mock_aws`` (moto) is incompatible with the installed
aioboto3/aiobotocore stack ("object bytes can't be used in await expression");
the integration test uses a moto *HTTP server* + ``endpoint_url`` instead.

Imports aioboto3 lazily so unit tests don't require it.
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

_COUNTER_KEY = "__seq_counter__"


class DynamoDBAuditStore(AuditStore):
    def __init__(self, table_name: str, region: str = "us-east-1", endpoint_url: str | None = None):
        self.table_name = table_name
        self.region = region
        self.endpoint_url = endpoint_url

    def _session(self):
        import aioboto3

        return aioboto3.Session()

    def _resource_kwargs(self) -> dict[str, Any]:
        kw: dict[str, Any] = {"region_name": self.region}
        if self.endpoint_url:
            kw["endpoint_url"] = self.endpoint_url
        return kw

    async def create_table(self) -> None:
        session = self._session()
        async with session.resource("dynamodb", **self._resource_kwargs()) as ddb:
            client = ddb.meta.client
            existing = await client.list_tables()
            if self.table_name in existing.get("TableNames", []):
                return
            await client.create_table(
                TableName=self.table_name,
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
            waiter = client.get_waiter("table_exists")
            await waiter.wait(TableName=self.table_name)

    async def _read_counter(self, table) -> tuple[int, str]:
        """Return the committed (seq_val, head_hash) from the counter item.

        A fresh table has no counter item yet -> (0, GENESIS).
        """
        resp = await table.get_item(Key={"pk": _COUNTER_KEY}, ConsistentRead=True)
        item = resp.get("Item")
        if not item:
            return 0, GENESIS_PREV_HASH
        return int(item.get("seq_val", 0)), item.get("head_hash", GENESIS_PREV_HASH)

    async def _claim_slot_and_advance_head(
        self, table, actor, call, decision, execution_result, ts, rec_id
    ) -> tuple[int, str, str]:
        """Atomically claim the next seq and advance the chain head, returning
        ``(seq, prev_hash, record_hash)``.

        This is the concurrency-safe core: an optimistic compare-and-set on the
        counter item advances BOTH ``seq_val`` and ``head_hash`` in a single
        conditional update, guarded on the counter being unchanged since we read
        it. Because ``head_hash`` is advanced to *this* record's hash in the SAME
        atomic step that allocates the seq, the next writer always reads a fully
        committed, correct ``prev_hash`` — eliminating the racy separate-read that
        could forge a false chain break.
        """
        from botocore.exceptions import ClientError

        while True:
            cur_seq, cur_head = await self._read_counter(table)
            seq = cur_seq + 1
            prev_hash = GENESIS_PREV_HASH if seq == 1 else cur_head

            content = build_content(
                seq=seq,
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

            try:
                await table.update_item(
                    Key={"pk": _COUNTER_KEY},
                    UpdateExpression=(
                        "SET seq_val = :new_seq, head_seq = :new_seq, head_hash = :new_head"
                    ),
                    # Only advance if nobody moved the counter since we read it.
                    ConditionExpression=(
                        "attribute_not_exists(seq_val) OR seq_val = :expected_seq"
                    ),
                    ExpressionAttributeValues={
                        ":new_seq": seq,
                        ":new_head": record_hash,
                        ":expected_seq": cur_seq,
                    },
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                    # Lost the race; another writer advanced the counter. Retry.
                    continue
                raise
            return seq, prev_hash, record_hash

    async def append(
        self,
        actor: Actor,
        call: ToolCallRequest,
        decision: PolicyDecision,
        execution_result: dict[str, Any] | None = None,
    ) -> AuditRecord:
        session = self._session()
        ts = datetime.now(UTC)
        rec_id = str(uuid.uuid4())
        async with session.resource("dynamodb", **self._resource_kwargs()) as ddb:
            table = await ddb.Table(self.table_name)
            seq, prev_hash, record_hash = await self._claim_slot_and_advance_head(
                table, actor, call, decision, execution_result, ts, rec_id
            )

            item = {
                "pk": f"REC#{seq:020d}",
                "seq": seq,
                "id": rec_id,
                "ts": ts.isoformat(),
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
            }
            # The slot (seq + head_hash) was already claimed atomically, so this
            # put cannot collide; the condition is belt-and-suspenders immutability.
            await table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(pk)",
            )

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

    def _item_to_record(self, item: dict[str, Any]) -> AuditRecord:
        return AuditRecord(
            seq=int(item["seq"]),
            id=item["id"],
            ts=datetime.fromisoformat(item["ts"]),
            actor_id=item["actor_id"],
            actor_role=ActorRole(item["actor_role"]),
            tool=item["tool"],
            arguments=json.loads(item["arguments"]),
            decision=Decision(item["decision"]),
            risk_level=RiskLevel(item["risk_level"]),
            reasons=json.loads(item["reasons"]),
            findings=[RiskFinding(**f) for f in json.loads(item["findings"])],
            dry_run=bool(item["dry_run"]),
            prev_hash=item["prev_hash"],
            record_hash=item["record_hash"],
            execution_result=json.loads(item["execution_result"])
            if item.get("execution_result")
            else None,
        )

    async def get(self, seq: int) -> AuditRecord | None:
        session = self._session()
        async with session.resource("dynamodb", **self._resource_kwargs()) as ddb:
            table = await ddb.Table(self.table_name)
            resp = await table.get_item(Key={"pk": f"REC#{seq:020d}"})
        item = resp.get("Item")
        return self._item_to_record(item) if item else None

    async def all_records(self) -> list[AuditRecord]:
        session = self._session()
        records: list[AuditRecord] = []
        async with session.resource("dynamodb", **self._resource_kwargs()) as ddb:
            table = await ddb.Table(self.table_name)
            scan_kwargs: dict[str, Any] = {}
            while True:
                resp = await table.scan(**scan_kwargs)
                for item in resp.get("Items", []):
                    if item["pk"] == _COUNTER_KEY:
                        continue
                    records.append(self._item_to_record(item))
                if "LastEvaluatedKey" not in resp:
                    break
                scan_kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
        return sorted(records, key=lambda r: r.seq)

    async def list(self, limit: int = 100, offset: int = 0) -> list[AuditRecord]:
        recs = await self.all_records()
        return recs[offset : offset + limit]

    async def count(self) -> int:
        return len(await self.all_records())

    async def head_anchor(self) -> tuple[int, str]:
        session = self._session()
        async with session.resource("dynamodb", **self._resource_kwargs()) as ddb:
            table = await ddb.Table(self.table_name)
            resp = await table.get_item(Key={"pk": _COUNTER_KEY})
        item = resp.get("Item")
        if not item or "head_seq" not in item:
            return 0, GENESIS_PREV_HASH
        return int(item["head_seq"]), item.get("head_hash", GENESIS_PREV_HASH)

    async def latest_hash(self) -> str:
        recs = await self.all_records()
        return recs[-1].record_hash if recs else GENESIS_PREV_HASH
