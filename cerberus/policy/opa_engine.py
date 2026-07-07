"""OPA (Open Policy Agent) policy engine.

Calls OPA's data API: POST {OPA_URL}/v1/data/{decision_path} with body
``{"input": <policy_input>}`` and reads ``result.allow / deny / require_approval
/ obligations / reasons``.

When OPA is unreachable and ``policy_fallback_local`` is enabled, a built-in
``LocalRoleEngine`` mirrors the Rego rules using the same ``roles.json`` data so
the gateway keeps enforcing policy (and unit tests run without OPA).
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx

from cerberus.config import Settings, get_settings
from cerberus.logging_conf import get_logger
from cerberus.policy.base import PolicyEngine, PolicyInput, PolicyResult

logger = get_logger("cerberus.policy.opa")

_ROLES_PATH = Path(__file__).resolve().parents[2] / "policies" / "rego" / "data" / "roles.json"


@lru_cache
def load_roles_data() -> dict[str, Any]:
    with _ROLES_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


class LocalRoleEngine(PolicyEngine):
    """Pure-Python mirror of cerberus.authz Rego, driven by roles.json."""

    name = "local"

    def __init__(self, roles: dict[str, Any] | None = None):
        self.roles = roles or load_roles_data()

    def _permitted(self, role: str, action: str) -> bool:
        perms = self.roles.get("role_permissions", {}).get(role, [])
        if "*" in perms:
            return True
        return action in perms

    async def evaluate(self, policy_input: PolicyInput) -> PolicyResult:
        role = policy_input.actor.get("role", "")
        action = policy_input.action
        forbidden = set(self.roles.get("forbidden_actions", []))
        sensitive = set(self.roles.get("sensitive_actions", []))
        approved = bool(policy_input.context.get("approved"))

        reasons: list[str] = []
        deny = False
        require_approval = False
        allow = False

        if action in forbidden:
            deny = True
            reasons.append(f"action '{action}' is explicitly forbidden")
        elif not self._permitted(role, action):
            deny = True
            reasons.append(f"role '{role}' is not permitted to perform '{action}'")
        else:
            allow = True
            if action in sensitive and not approved:
                require_approval = True
                allow = False
                reasons.append(f"action '{action}' is sensitive and requires approval")

        obligations: dict[str, Any] = {}
        if action in sensitive:
            obligations["require_reason"] = True

        return PolicyResult(
            allow=allow and not deny and not require_approval,
            deny=deny,
            require_approval=require_approval and not deny,
            reasons=reasons,
            obligations=obligations,
        )

    async def health(self) -> bool:
        return True


class OPAEngine(PolicyEngine):
    name = "opa"

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self._fallback = LocalRoleEngine() if self.settings.policy_fallback_local else None

    async def evaluate(self, policy_input: PolicyInput) -> PolicyResult:
        url = self.settings.opa_data_url
        payload = {"input": policy_input.model_dump()}
        try:
            async with httpx.AsyncClient(timeout=self.settings.opa_timeout_seconds) as client:
                resp = await client.post(url, json=payload)
                resp.raise_for_status()
                body = resp.json()
        except Exception as exc:
            if self._fallback is not None:
                logger.warning("opa.unreachable_fallback_local", error=str(exc))
                return await self._fallback.evaluate(policy_input)
            logger.error("opa.unreachable_no_fallback", error=str(exc))
            return PolicyResult(
                allow=False,
                deny=True,
                reasons=[f"policy engine unavailable: {exc}"],
            )

        result = body.get("result")
        if result is None:
            # OPA returns no `result` key when the decision is undefined.
            return PolicyResult(allow=False, deny=True, reasons=["policy result undefined"])
        return self._parse_result(result)

    @staticmethod
    def _parse_result(result: Any) -> PolicyResult:
        if isinstance(result, bool):
            return PolicyResult(allow=result, deny=not result)
        if not isinstance(result, dict):
            return PolicyResult(allow=False, deny=True, reasons=["malformed policy result"])

        deny_reasons = result.get("deny") or []
        if isinstance(deny_reasons, str):
            deny_reasons = [deny_reasons]
        allow = bool(result.get("allow", False))
        require_approval = bool(result.get("require_approval", False))
        deny = bool(deny_reasons) or bool(result.get("denied", False))

        reasons: list[str] = list(deny_reasons)
        extra_reasons = result.get("reasons") or []
        if isinstance(extra_reasons, str):
            extra_reasons = [extra_reasons]
        reasons.extend(extra_reasons)

        return PolicyResult(
            allow=allow and not deny and not require_approval,
            deny=deny,
            require_approval=require_approval and not deny,
            reasons=reasons,
            obligations=result.get("obligations") or {},
        )

    async def health(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=self.settings.opa_timeout_seconds) as client:
                resp = await client.get(f"{self.settings.opa_url.rstrip('/')}/health")
                return resp.status_code == 200
        except Exception:
            return self._fallback is not None

    async def reload(self) -> None:
        load_roles_data.cache_clear()
        if self._fallback is not None:
            self._fallback = LocalRoleEngine()
