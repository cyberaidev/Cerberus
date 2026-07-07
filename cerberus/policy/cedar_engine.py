"""Cedar policy engine (alternative to OPA).

Prefers the ``cedarpy`` binding; falls back to the ``cedar`` CLI via subprocess.
Both paths are guarded so that the *absence* of Cedar never breaks the default
OPA setup — construction raises ``CedarUnavailable`` which the factory handles.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from cerberus.logging_conf import get_logger
from cerberus.policy.base import PolicyEngine, PolicyInput, PolicyResult

logger = get_logger("cerberus.policy.cedar")

_CEDAR_DIR = Path(__file__).resolve().parents[2] / "policies" / "cedar"
_POLICIES = _CEDAR_DIR / "policies.cedar"
_ENTITIES = _CEDAR_DIR / "entities.json"
_SCHEMA = _CEDAR_DIR / "schema.cedarschema.json"


class CedarUnavailable(RuntimeError):
    pass


def _cedarpy_available() -> bool:
    try:
        import cedarpy  # noqa: F401

        return True
    except Exception:
        return False


def _cedar_cli_available() -> bool:
    return shutil.which("cedar") is not None


class CedarEngine(PolicyEngine):
    name = "cedar"

    def __init__(self) -> None:
        self._mode: str
        if _cedarpy_available():
            self._mode = "cedarpy"
        elif _cedar_cli_available():
            self._mode = "cli"
        else:
            raise CedarUnavailable(
                "Neither cedarpy nor the cedar CLI is available; install one or use the OPA engine."
            )
        logger.info("cedar.engine_ready", mode=self._mode)

    def _build_request(self, policy_input: PolicyInput) -> dict[str, Any]:
        return {
            "principal": f'Role::"{policy_input.actor.get("role")}"',
            "action": f'Action::"{policy_input.action}"',
            "resource": f'Tool::"{policy_input.tool}"',
            "context": {
                "approved": bool(policy_input.context.get("approved")),
            },
        }

    async def evaluate(self, policy_input: PolicyInput) -> PolicyResult:
        if self._mode == "cedarpy":
            return self._evaluate_cedarpy(policy_input)
        return self._evaluate_cli(policy_input)

    def _evaluate_cedarpy(self, policy_input: PolicyInput) -> PolicyResult:
        import cedarpy

        request = self._build_request(policy_input)
        try:
            result = cedarpy.is_authorized(
                request,
                _POLICIES.read_text(encoding="utf-8"),
                json.loads(_ENTITIES.read_text(encoding="utf-8")),
            )
            decision = getattr(result, "decision", None) or result.get("decision")
            allowed = str(decision).lower().endswith("allow")
        except Exception as exc:  # pragma: no cover - binding-specific
            logger.warning("cedar.cedarpy_error_fallback_static", error=str(exc))
            return self._static_decision(policy_input)
        return self._decision_to_result(policy_input, allowed)

    def _evaluate_cli(self, policy_input: PolicyInput) -> PolicyResult:
        request = self._build_request(policy_input)
        try:
            proc = subprocess.run(  # noqa: S603
                [
                    "cedar",
                    "authorize",
                    "--policies",
                    str(_POLICIES),
                    "--entities",
                    str(_ENTITIES),
                    "--schema",
                    str(_SCHEMA),
                    "--principal",
                    request["principal"],
                    "--action",
                    request["action"],
                    "--resource",
                    request["resource"],
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            allowed = "ALLOW" in proc.stdout.upper()
        except Exception as exc:  # pragma: no cover - env-specific
            logger.warning("cedar.cli_error_fallback_static", error=str(exc))
            return self._static_decision(policy_input)
        return self._decision_to_result(policy_input, allowed)

    def _decision_to_result(self, policy_input: PolicyInput, allowed: bool) -> PolicyResult:
        from cerberus.policy.opa_engine import load_roles_data

        # Derive forbidden/sensitive sets from roles.json (single source of
        # truth, mirroring LocalRoleEngine / _static_decision) so they cannot
        # drift from the Rego/local engines. NOTE: the .cedar file's `forbid`
        # blocks are a MANUAL mirror of roles.json.forbidden_actions — the
        # test_cedar_engine drift-guard test asserts they stay in sync.
        roles = load_roles_data()
        forbidden = set(roles.get("forbidden_actions", []))
        sensitive = set(roles.get("sensitive_actions", []))

        action = policy_input.action
        approved = bool(policy_input.context.get("approved"))
        # 1. Explicit forbid always wins.
        if action in forbidden:
            return PolicyResult(deny=True, reasons=[f"'{action}' forbidden by Cedar policy"])
        # 2. Not permitted for this principal -> DENY (checked BEFORE the
        #    sensitivity gate so an unpermitted sensitive action denies rather
        #    than escalating to approval).
        if not allowed:
            return PolicyResult(deny=True, reasons=[f"'{action}' not permitted by Cedar policy"])
        # 3. Permitted-but-sensitive requires approval unless already approved.
        if action in sensitive and not approved:
            return PolicyResult(
                require_approval=True,
                reasons=[f"'{action}' requires approval per Cedar policy"],
            )
        return PolicyResult(allow=True)

    async def reload(self) -> None:
        """Clear the cached roles.json so derived forbidden/sensitive sets refresh
        (mirrors OPAEngine.reload)."""
        from cerberus.policy.opa_engine import load_roles_data

        load_roles_data.cache_clear()

    def _static_decision(self, policy_input: PolicyInput) -> PolicyResult:
        """Fail-safe fallback used when the Cedar engine itself errors.

        This must NOT default to allow. It mirrors ``LocalRoleEngine`` — checking
        the role's permission set from ``roles.json`` — so a Cedar failure fails
        closed exactly like the OPA path, rather than relying solely on the S2
        permission stage.
        """
        from cerberus.policy.opa_engine import load_roles_data

        roles = load_roles_data()
        role = policy_input.actor.get("role", "")
        action = policy_input.action
        perms = roles.get("role_permissions", {}).get(role, [])
        allowed = "*" in perms or action in perms
        return self._decision_to_result(policy_input, allowed=allowed)
