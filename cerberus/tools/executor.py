"""Mock tool executor.

Returns canned/mock AWS data so the whole pipeline is runnable without real
AWS credentials. Honors ``dry_run`` by returning a simulated result and
performing no side effects.

In a production deployment the ``_HANDLERS`` map would call ``aioboto3``
clients; here we keep deterministic fixtures so the demo and tests are offline.
"""

from __future__ import annotations

from typing import Any

from cerberus.logging_conf import get_logger
from cerberus.models.requests import ToolCallRequest
from cerberus.tools.registry import ToolRegistry, get_tool_registry

logger = get_logger("cerberus.executor")


class ToolExecutionError(RuntimeError):
    pass


def _ec2_list_instances(args: dict[str, Any]) -> dict[str, Any]:
    region = args.get("region", "us-east-1")
    return {
        "region": region,
        "instances": [
            {
                "instance_id": "i-0abc123def4567890",
                "state": "running",
                "type": "t3.medium",
                "tags": {"Name": "web-1", "env": "prod"},
            },
            {
                "instance_id": "i-0def456abc7890123",
                "state": "stopped",
                "type": "t3.small",
                "tags": {"Name": "batch-1", "env": "staging"},
            },
        ],
        "count": 2,
    }


def _s3_describe_bucket(args: dict[str, Any]) -> dict[str, Any]:
    bucket = args["bucket"]
    return {
        "bucket": bucket,
        "region": args.get("region", "us-east-1"),
        "versioning": "Enabled",
        "encryption": "aws:kms",
        "public_access_blocked": True,
        "object_count_estimate": 42,
    }


def _ec2_terminate_instances(args: dict[str, Any]) -> dict[str, Any]:
    ids = args.get("instance_ids", [])
    return {
        "terminating": [{"instance_id": i, "current_state": "shutting-down"} for i in ids],
    }


def _secretsmanager_get_secret(args: dict[str, Any]) -> dict[str, Any]:
    return {
        "SecretId": args.get("SecretId"),
        "SecretString": "***REDACTED-MOCK***",
    }


def _data_export(args: dict[str, Any]) -> dict[str, Any]:
    dataset = args["dataset"]
    limit = args.get("limit")
    fmt = args.get("format", "csv")
    rows = limit if isinstance(limit, int) else 1000
    return {
        "dataset": dataset,
        "format": fmt,
        "rows_exported": rows,
        "fields": args.get("fields", []),
        "destination": args.get("destination"),
        "artifact": f"s3://cerberus-exports/{dataset}.{fmt}",
    }


_HANDLERS = {
    "ec2:list_instances": _ec2_list_instances,
    "s3:describe_bucket": _s3_describe_bucket,
    "ec2:terminate_instances": _ec2_terminate_instances,
    "secretsmanager:get_secret": _secretsmanager_get_secret,
    "data:export": _data_export,
}


class ToolExecutor:
    def __init__(self, registry: ToolRegistry | None = None):
        self.registry = registry or get_tool_registry()

    def dispatch(self, call: ToolCallRequest, dry_run: bool = False) -> dict[str, Any]:
        if not self.registry.has(call.tool):
            raise ToolExecutionError(f"Unknown tool: {call.tool}")

        handler = _HANDLERS.get(call.tool)
        if handler is None:
            raise ToolExecutionError(f"No handler registered for tool: {call.tool}")

        if dry_run:
            logger.info("tool.dry_run", tool=call.tool)
            simulated = handler(dict(call.arguments))
            return {
                "simulated": True,
                "note": "dry-run: no side effects were performed",
                "would_return": simulated,
            }

        logger.info("tool.dispatch", tool=call.tool)
        result = handler(dict(call.arguments))
        result["simulated"] = False
        return result
