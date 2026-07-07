"""DynamoDB audit store integration test via a moto HTTP server (A18).

Why a moto HTTP *server* and not in-process ``@mock_aws``: the installed
aioboto3/aiobotocore stack is incompatible with moto's in-process patching
("object bytes can't be used in await expression"). Running moto as a real HTTP
server and pointing aioboto3 at it via ``endpoint_url`` sidesteps that entirely.

The whole module skips cleanly when moto's server extras (flask / flask-cors) or
aioboto3 are not installed, so the default offline suite never fails here.
"""

import asyncio
import contextlib
import socket
import uuid

import pytest

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

# Skip the whole module unless the moto HTTP server and aioboto3 are importable.
ThreadedMotoServer = pytest.importorskip("moto.server").ThreadedMotoServer
pytest.importorskip("aioboto3")
pytest.importorskip("flask")
pytest.importorskip("flask_cors")

from cerberus.audit.dynamodb_store import DynamoDBAuditStore  # noqa: E402
from cerberus.models.decisions import PolicyDecision  # noqa: E402
from cerberus.models.enums import ActorRole, Decision, RiskLevel  # noqa: E402
from cerberus.models.requests import Actor, RiskFinding, ToolCallRequest  # noqa: E402


def _free_port() -> int:
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
async def ddb_store():
    port = _free_port()
    server = ThreadedMotoServer(port=port)
    try:
        server.start()
    except Exception as exc:  # pragma: no cover - env-specific
        pytest.skip(f"moto server could not start: {exc}")
    endpoint = f"http://127.0.0.1:{port}"
    # Unique table per test: moto's in-memory backend is shared process-wide
    # across ThreadedMotoServer instances, so a fixed name would leak state.
    store = DynamoDBAuditStore(
        table_name=f"cerberus-audit-{uuid.uuid4().hex[:8]}",
        region="us-east-1",
        endpoint_url=endpoint,
    )
    try:
        await store.create_table()
    except Exception as exc:  # pragma: no cover - env-specific
        server.stop()
        pytest.skip(f"could not create moto table: {exc}")
    yield store
    server.stop()


def _actor() -> Actor:
    return Actor(actor_id="svc", role=ActorRole.OPERATOR)


def _call() -> ToolCallRequest:
    return ToolCallRequest(tool="data:export", arguments={"dataset": "customers", "limit": 10})


def _decision() -> PolicyDecision:
    return PolicyDecision(
        decision=Decision.ALLOW,
        tool="data:export",
        actor_id="svc",
        risk_level=RiskLevel.MEDIUM,
        findings=[RiskFinding(rule="bulk_export", level=RiskLevel.MEDIUM, message="m")],
    )


async def test_append_links_and_verifies(ddb_store):
    r1 = await ddb_store.append(_actor(), _call(), _decision(), {"ok": True})
    r2 = await ddb_store.append(_actor(), _call(), _decision(), {"ok": True})
    assert r2.seq == r1.seq + 1
    assert r2.prev_hash == r1.record_hash

    result = await ddb_store.verify()
    assert result.valid is True

    # Head anchor tracks the true tail.
    head_seq, head_hash = await ddb_store.head_anchor()
    assert head_seq == r2.seq
    assert head_hash == r2.record_hash


async def test_item_to_record_round_trip(ddb_store):
    r1 = await ddb_store.append(_actor(), _call(), _decision(), {"ok": True})
    fetched = await ddb_store.get(r1.seq)
    assert fetched is not None
    assert fetched.record_hash == r1.record_hash
    assert fetched.tool == "data:export"
    assert fetched.findings and fetched.findings[0].rule == "bulk_export"
    assert fetched.execution_result == {"ok": True}


async def test_counter_item_excluded_from_all_records(ddb_store):
    await ddb_store.append(_actor(), _call(), _decision(), None)
    recs = await ddb_store.all_records()
    # Only the REC# rows, never the __seq_counter__ item.
    assert all(r.seq >= 1 for r in recs)
    assert len(recs) == 1


async def test_conditional_put_rejects_duplicate_seq(ddb_store):
    # Writing the same pk twice must be rejected by attribute_not_exists(pk).
    from botocore.exceptions import ClientError

    await ddb_store.append(_actor(), _call(), _decision(), None)
    session = ddb_store._session()
    async with session.resource("dynamodb", **ddb_store._resource_kwargs()) as ddb:
        table = await ddb.Table(ddb_store.table_name)
        with pytest.raises(ClientError):
            await table.put_item(
                Item={"pk": "REC#00000000000000000001", "seq": 1},
                ConditionExpression="attribute_not_exists(pk)",
            )


async def test_concurrent_appends_produce_contiguous_verifiable_chain(ddb_store):
    # Regression guard for A4: concurrent appends must allocate distinct,
    # contiguous seqs and chain via the counter-derived prev_hash without a
    # false "tamper" from a racy prev read.
    n = 10
    recs = await asyncio.gather(
        *(ddb_store.append(_actor(), _call(), _decision(), {"i": i}) for i in range(n))
    )
    seqs = sorted(r.seq for r in recs)
    assert seqs == list(range(1, n + 1))
    assert len({r.record_hash for r in recs}) == n  # all hashes distinct

    result = await ddb_store.verify()
    assert result.valid is True
