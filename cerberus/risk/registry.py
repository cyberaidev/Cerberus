"""Risk rule registry — evaluates all rules and aggregates findings."""

from __future__ import annotations

from functools import lru_cache

from cerberus.models.enums import RiskLevel, max_risk
from cerberus.models.requests import RiskFinding
from cerberus.risk.rules import ALL_RULES, RiskContext, RiskRule


class RiskRegistry:
    def __init__(self, rules: list[RiskRule] | None = None):
        self.rules = rules if rules is not None else list(ALL_RULES)

    def evaluate_all(self, ctx: RiskContext) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for rule in self.rules:
            finding = rule.evaluate(ctx)
            if finding is not None:
                findings.append(finding)
        return findings

    @staticmethod
    def max_level(findings: list[RiskFinding]) -> RiskLevel:
        return max_risk([f.level for f in findings])


@lru_cache
def get_risk_registry() -> RiskRegistry:
    return RiskRegistry()
