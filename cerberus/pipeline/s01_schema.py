"""S1 — Schema validation stage.

Rejects unknown tools (allow-list) and validates arguments against the tool's
JSON schema. Any failure halts the pipeline with DENY.
"""

from __future__ import annotations

from jsonschema import Draft7Validator

from cerberus.models.decisions import StageVerdict
from cerberus.models.enums import Decision
from cerberus.pipeline.stage import STAGE_SCHEMA, PipelineContext, Stage
from cerberus.tools.registry import get_tool_registry


class SchemaValidationStage(Stage):
    name = STAGE_SCHEMA

    async def _run(self, ctx: PipelineContext) -> StageVerdict:
        registry = ctx.tool_registry or get_tool_registry()

        if not registry.has(ctx.call.tool):
            return self._verdict(
                self.name,
                Decision.DENY,
                reasons=[f"unknown tool '{ctx.call.tool}' (not in allow-list)"],
                halted=True,
            )

        spec = registry.require(ctx.call.tool)
        ctx.tool_spec = spec

        try:
            schema = spec.schema
        except Exception as exc:  # pragma: no cover - defensive
            return self._verdict(
                self.name,
                Decision.DENY,
                reasons=[f"could not load schema for '{ctx.call.tool}': {exc}"],
                halted=True,
            )

        validator = Draft7Validator(schema)
        errors = sorted(validator.iter_errors(ctx.call.arguments), key=lambda e: list(e.path))
        if errors:
            messages = [f"schema: {e.message}" for e in errors[:5]]
            return self._verdict(self.name, Decision.DENY, reasons=messages, halted=True)

        return self._verdict(self.name, Decision.ALLOW, reasons=["arguments valid"])
