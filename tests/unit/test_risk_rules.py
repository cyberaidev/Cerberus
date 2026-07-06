"""Unit tests for the risk rules and registry."""
from cerberus.models.enums import RiskLevel
from cerberus.models.requests import ToolCallRequest
from cerberus.risk.registry import RiskRegistry
from cerberus.risk.rules import (
    BulkExportRule,
    DataExfiltrationRule,
    DestructiveActionRule,
    PIIFieldRule,
    RiskContext,
    SecretsAccessRule,
    SuspiciousDestinationRule,
    WildcardScopeRule,
)
from cerberus.tools.registry import get_tool_registry

REG = get_tool_registry()


def _ctx(tool: str, args: dict, resource: str | None = None, max_rows: int = 1000) -> RiskContext:
    return RiskContext(
        call=ToolCallRequest(tool=tool, arguments=args, resource=resource),
        tool=REG.get(tool),
        max_export_rows=max_rows,
        destination_allowlist=(".internal", "localhost"),
    )


def test_destructive_action_high():
    f = DestructiveActionRule().evaluate(_ctx("ec2:terminate_instances", {"instance_ids": ["i-1"]}))
    assert f is not None and f.level == RiskLevel.HIGH


def test_secrets_access_critical_by_tool():
    f = SecretsAccessRule().evaluate(_ctx("secretsmanager:get_secret", {"SecretId": "x"}))
    assert f is not None and f.level == RiskLevel.CRITICAL


def test_secrets_access_critical_by_arg_key():
    f = SecretsAccessRule().evaluate(_ctx("data:export", {"dataset": "d", "password": "hunter2"}))
    assert f is not None and f.level == RiskLevel.CRITICAL


def test_data_exfiltration_missing_limit():
    f = DataExfiltrationRule().evaluate(_ctx("data:export", {"dataset": "d", "format": "csv"}))
    assert f is not None and f.level == RiskLevel.HIGH


def test_data_exfiltration_over_threshold():
    f = DataExfiltrationRule().evaluate(
        _ctx("data:export", {"dataset": "d", "limit": 100000}, max_rows=1000)
    )
    assert f is not None and f.level == RiskLevel.HIGH


def test_data_exfiltration_bounded_is_safe():
    f = DataExfiltrationRule().evaluate(_ctx("data:export", {"dataset": "d", "limit": 10}))
    assert f is None


def test_suspicious_destination_external():
    f = SuspiciousDestinationRule().evaluate(
        _ctx("data:export", {"dataset": "d", "limit": 5, "destination": "https://evil.example.com/x"})
    )
    assert f is not None and f.level == RiskLevel.HIGH


def test_suspicious_destination_internal_ok():
    f = SuspiciousDestinationRule().evaluate(
        _ctx("data:export", {"dataset": "d", "limit": 5, "destination": "https://sink.internal/x"})
    )
    assert f is None


def test_suspicious_destination_ignores_non_destination_keys():
    # A dataset value that merely LOOKS host-like must NOT be flagged, because
    # 'dataset' is not a destination-semantic key (MINOR false-positive fix).
    f = SuspiciousDestinationRule().evaluate(
        _ctx("data:export", {"dataset": "customers.prod.example.com", "limit": 5})
    )
    assert f is None


def test_suspicious_destination_bucket_key_flagged():
    # A 'bucket' pointing at an external host IS a destination -> flagged.
    f = SuspiciousDestinationRule().evaluate(
        _ctx("data:export", {"dataset": "d", "limit": 5, "bucket": "s3://evil.example.com/loot"})
    )
    assert f is not None and f.level == RiskLevel.HIGH


def test_bulk_export_medium():
    f = BulkExportRule().evaluate(_ctx("data:export", {"dataset": "d", "limit": 5000}, max_rows=1000))
    assert f is not None and f.level == RiskLevel.MEDIUM


def test_pii_fields_medium():
    f = PIIFieldRule().evaluate(
        _ctx("data:export", {"dataset": "sales", "fields": ["ssn", "email"], "limit": 5})
    )
    assert f is not None and f.level == RiskLevel.MEDIUM


def test_pii_dataset_name_medium():
    f = PIIFieldRule().evaluate(_ctx("data:export", {"dataset": "customers", "limit": 5}))
    assert f is not None and f.level == RiskLevel.MEDIUM


def test_wildcard_scope_low():
    f = WildcardScopeRule().evaluate(_ctx("ec2:list_instances", {}, resource="*"))
    assert f is not None and f.level == RiskLevel.LOW


def test_registry_max_level_and_aggregation():
    reg = RiskRegistry()
    ctx = _ctx("secretsmanager:get_secret", {"SecretId": "arn:...:secret"})
    findings = reg.evaluate_all(ctx)
    assert findings, "expected at least one finding"
    assert reg.max_level(findings) == RiskLevel.CRITICAL


def test_registry_no_findings_for_safe_read():
    reg = RiskRegistry()
    findings = reg.evaluate_all(_ctx("ec2:list_instances", {"region": "us-east-1"}))
    assert reg.max_level(findings) == RiskLevel.NONE
