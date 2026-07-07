"""Tool allow-list registry.

The registry is the source of truth for which tools exist, their JSON schema,
their sensitivity, and the risk-relevant metadata flags used by the pipeline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from cerberus.models.enums import ActorRole

_SCHEMA_DIR = Path(__file__).parent / "schemas"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    schema_path: str
    sensitivity: str  # "safe" | "sensitive" | "forbidden"
    required_role: ActorRole
    is_destructive: bool = False
    touches_secrets: bool = False
    is_export: bool = False
    _schema: dict[str, Any] = field(default=None, repr=False, compare=False)  # type: ignore[assignment]

    @property
    def schema(self) -> dict[str, Any]:
        if self._schema is not None:
            return self._schema
        path = _SCHEMA_DIR / self.schema_path
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)


class ToolRegistry:
    def __init__(self, tools: list[ToolSpec]):
        self._tools = {t.name: t for t in tools}

    def has(self, name: str) -> bool:
        return name in self._tools

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def require(self, name: str) -> ToolSpec:
        tool = self._tools.get(name)
        if tool is None:
            raise KeyError(f"Unknown tool: {name}")
        return tool

    def all(self) -> list[ToolSpec]:
        return list(self._tools.values())

    def names(self) -> list[str]:
        return sorted(self._tools.keys())


_DEFAULT_TOOLS = [
    ToolSpec(
        name="ec2:list_instances",
        description="List EC2 instances in the account/region (read-only).",
        schema_path="ec2_list_instances.json",
        sensitivity="safe",
        required_role=ActorRole.READONLY,
    ),
    ToolSpec(
        name="s3:describe_bucket",
        description="Describe an S3 bucket's configuration (read-only).",
        schema_path="s3_describe_bucket.json",
        sensitivity="safe",
        required_role=ActorRole.READONLY,
    ),
    ToolSpec(
        name="ec2:terminate_instances",
        description="Terminate EC2 instances (destructive, forbidden).",
        schema_path="ec2_terminate_instances.json",
        sensitivity="forbidden",
        required_role=ActorRole.ADMIN,
        is_destructive=True,
    ),
    ToolSpec(
        name="secretsmanager:get_secret",
        description="Retrieve a secret value from Secrets Manager (forbidden).",
        schema_path="secretsmanager_get_secret.json",
        sensitivity="forbidden",
        required_role=ActorRole.ADMIN,
        touches_secrets=True,
    ),
    ToolSpec(
        name="data:export",
        description="Export a dataset (sensitive, requires approval).",
        schema_path="data_export.json",
        sensitivity="sensitive",
        required_role=ActorRole.OPERATOR,
        is_export=True,
    ),
]


@lru_cache
def get_tool_registry() -> ToolRegistry:
    return ToolRegistry(_DEFAULT_TOOLS)
