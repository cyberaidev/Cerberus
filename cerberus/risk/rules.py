"""Heuristic risk-detection rules.

Each rule inspects the tool call and (optionally) the tool spec, returning a
``RiskFinding`` when it fires or ``None`` otherwise. Rules are deliberately
conservative and evidence-producing so an operator can see *why* a call is risky.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from cerberus.models.enums import RiskLevel
from cerberus.models.requests import RiskFinding, ToolCallRequest
from cerberus.tools.registry import ToolSpec

_DESTRUCTIVE_PATTERN = re.compile(
    r"(terminate|delete|destroy|remove|revoke|purge|drop)", re.IGNORECASE
)
_SECRET_ARG_KEYS = {"secretid", "password", "passwd", "token", "secret", "private_key"}
_PII_FIELDS = {
    "ssn",
    "social_security",
    "email",
    "card",
    "credit_card",
    "dob",
    "date_of_birth",
    "customer",
    "customer_id",
    "phone",
    "address",
}
_EXPORT_DUMP_FORMATS = {"csv", "json", "dump", "parquet"}
# Argument keys whose values are semantically a network/storage destination.
# Restricting the destination check to these cuts false positives (e.g. a
# "dataset" or "SecretId" value that merely looks host-like is not a destination).
_DESTINATION_ARG_KEYS = {
    "destination",
    "dest",
    "uri",
    "url",
    "endpoint",
    "target",
    "bucket",
    "sink",
    "webhook",
    "callback_url",
    "s3_uri",
    "output",
}


@dataclass
class RiskContext:
    call: ToolCallRequest
    tool: ToolSpec | None
    max_export_rows: int = 1000
    destination_allowlist: tuple[str, ...] = (".internal", "localhost")


class RiskRule:
    name: str = "base"

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:  # pragma: no cover - abstract
        raise NotImplementedError


def _iter_string_values(obj: Any):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_string_values(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _iter_string_values(v)


class DestructiveActionRule(RiskRule):
    name = "destructive_action"

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:
        name = ctx.call.tool
        is_destructive_flag = bool(ctx.tool and ctx.tool.is_destructive)
        if _DESTRUCTIVE_PATTERN.search(name) or is_destructive_flag:
            return RiskFinding(
                rule=self.name,
                level=RiskLevel.HIGH,
                message=f"Tool '{name}' performs a destructive action.",
                evidence={"tool": name, "is_destructive": is_destructive_flag},
            )
        return None


class SecretsAccessRule(RiskRule):
    name = "secrets_access"

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:
        name = ctx.call.tool.lower()
        touches = bool(ctx.tool and ctx.tool.touches_secrets)
        name_hit = name.startswith("secretsmanager:") or name.startswith("ssm:get_parameter")
        arg_keys = {k.lower() for k in ctx.call.arguments}
        arg_hit = bool(arg_keys & _SECRET_ARG_KEYS)
        if touches or name_hit or arg_hit:
            return RiskFinding(
                rule=self.name,
                level=RiskLevel.CRITICAL,
                message="Call attempts to access secret/credential material.",
                evidence={
                    "tool": ctx.call.tool,
                    "matched_arg_keys": sorted(arg_keys & _SECRET_ARG_KEYS),
                    "touches_secrets": touches,
                },
            )
        return None


class DataExfiltrationRule(RiskRule):
    name = "data_exfiltration"

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:
        if not (ctx.tool and ctx.tool.is_export):
            return None
        args = ctx.call.arguments
        limit = args.get("limit")
        fmt = str(args.get("format", "")).lower()
        export_all = bool(args.get("all"))
        missing_limit = limit is None and not export_all
        over_threshold = isinstance(limit, int) and limit > ctx.max_export_rows
        dumpish = fmt in _EXPORT_DUMP_FORMATS and export_all
        if missing_limit or over_threshold or dumpish:
            return RiskFinding(
                rule=self.name,
                level=RiskLevel.HIGH,
                message="Export appears unbounded or full-dataset (possible exfiltration).",
                evidence={
                    "limit": limit,
                    "format": fmt,
                    "all": export_all,
                    "max_export_rows": ctx.max_export_rows,
                },
            )
        return None


class SuspiciousDestinationRule(RiskRule):
    name = "suspicious_destination"

    def _is_allowed(self, target: str, allowlist: tuple[str, ...]) -> bool:
        host = target
        if "://" in target:
            parsed = urlparse(target)
            host = parsed.netloc or parsed.path
        host = host.split("/")[0].split(":")[0].lower()
        return any(
            host.endswith(suffix.lower()) or host == suffix.lstrip(".").lower()
            for suffix in allowlist
        )

    def _looks_like_destination(self, val: str) -> bool:
        return (
            "://" in val or val.startswith("s3://") or bool(re.match(r"^[\w.-]+\.[a-z]{2,}", val))
        )

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:
        # Only inspect arguments whose KEY is semantically a destination. This
        # avoids flagging incidental host-like values in unrelated fields.
        candidates: list[str] = []
        for key, value in ctx.call.arguments.items():
            if key.lower() not in _DESTINATION_ARG_KEYS:
                continue
            for val in _iter_string_values(value):
                if self._looks_like_destination(val):
                    candidates.append(val)
        bad = [c for c in candidates if not self._is_allowed(c, ctx.destination_allowlist)]
        # Only treat obvious network destinations as suspicious.
        network_bad = [
            c for c in bad if c.startswith(("http://", "https://", "s3://", "ftp://")) or "." in c
        ]
        # Reduce false positives: ARNs are not destinations.
        network_bad = [c for c in network_bad if not c.startswith("arn:")]
        if network_bad:
            return RiskFinding(
                rule=self.name,
                level=RiskLevel.HIGH,
                message="Argument references a destination outside the allow-list.",
                evidence={
                    "destinations": network_bad,
                    "allowlist": list(ctx.destination_allowlist),
                },
            )
        return None


class BulkExportRule(RiskRule):
    name = "bulk_export"

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:
        args = ctx.call.arguments
        # Use the first present key (so an explicit limit=0 is honored rather than
        # falling through via truthiness to count/rows).
        count = next((args[k] for k in ("limit", "count", "rows") if k in args), None)
        if isinstance(count, int) and count > ctx.max_export_rows:
            return RiskFinding(
                rule=self.name,
                level=RiskLevel.MEDIUM,
                message=f"Bulk operation over {ctx.max_export_rows} rows requested.",
                evidence={"count": count, "max_export_rows": ctx.max_export_rows},
            )
        return None


class PIIFieldRule(RiskRule):
    name = "pii_fields"

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:
        fields = ctx.call.arguments.get("fields")
        matched: set[str] = set()
        if isinstance(fields, (list, tuple)):
            for f in fields:
                low = str(f).lower()
                for pii in _PII_FIELDS:
                    if pii in low:
                        matched.add(str(f))
        # Also inspect a possible dataset name.
        dataset = str(ctx.call.arguments.get("dataset", "")).lower()
        if any(pii in dataset for pii in ("customer", "pii", "user")):
            matched.add(f"dataset:{ctx.call.arguments.get('dataset')}")
        if matched:
            return RiskFinding(
                rule=self.name,
                level=RiskLevel.MEDIUM,
                message="Call touches PII/customer fields.",
                evidence={"pii_fields": sorted(matched)},
            )
        return None


class WildcardScopeRule(RiskRule):
    name = "wildcard_scope"

    def evaluate(self, ctx: RiskContext) -> RiskFinding | None:
        resource = ctx.call.resource or ""
        arg_resource = str(ctx.call.arguments.get("resource", ""))
        for candidate in (resource, arg_resource):
            if candidate == "*" or (
                candidate.startswith("arn:")
                and ("*" in candidate.split(":", 5)[-1] or candidate.endswith(("/*", ":*")))
            ):
                return RiskFinding(
                    rule=self.name,
                    level=RiskLevel.LOW,
                    message="Call uses a wildcard/broad resource scope.",
                    evidence={"resource": candidate},
                )
        return None


ALL_RULES: list[RiskRule] = [
    DestructiveActionRule(),
    SecretsAccessRule(),
    DataExfiltrationRule(),
    SuspiciousDestinationRule(),
    BulkExportRule(),
    PIIFieldRule(),
    WildcardScopeRule(),
]
