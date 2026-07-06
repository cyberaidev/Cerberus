"""Application configuration via pydantic-settings.

All settings can be overridden with environment variables prefixed ``CERBERUS_``.
"""
from __future__ import annotations

import json
from functools import lru_cache
from typing import Annotated, Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from cerberus.models.enums import ActorRole, AuditStoreType, PolicyEngineType, RiskLevel

# Documented dev-only default credentials. These are ONLY used when no
# CERBERUS_API_KEYS is configured. They are intentionally obvious ("dev-...")
# so they are never mistaken for production secrets.
DEV_API_KEYS: dict[str, dict[str, str]] = {
    "dev-readonly-key": {"principal_id": "svc-readonly-agent", "role": "readonly"},
    "dev-operator-key": {"principal_id": "svc-cloud-ops", "role": "operator"},
    "dev-admin-key": {"principal_id": "svc-admin", "role": "admin"},
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CERBERUS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # General
    env: str = "local"
    log_level: str = "INFO"
    log_json: bool = False

    # --- Authentication ---
    # Secure by default: auth is ON. Set CERBERUS_AUTH_DISABLED=true ONLY for the
    # offline demo / tests, where identity is taken from the request body.
    auth_disabled: bool = False
    # Map of api_key -> {"principal_id": str, "role": str}. Supplied as a JSON
    # object via CERBERUS_API_KEYS. When unset, falls back to DEV_API_KEYS.
    # NoDecode: our validator parses the raw string (pydantic-settings would
    # otherwise attempt its own JSON decode and fight the validator).
    api_keys: Annotated[dict[str, dict[str, str]], NoDecode] = Field(default_factory=dict)
    # HTTP header carrying the API key.
    api_key_header: str = "X-API-Key"
    # Roles permitted to approve/deny approval requests (separation of duties).
    approver_roles: Annotated[list[ActorRole], NoDecode] = Field(
        default_factory=lambda: [ActorRole.ADMIN]
    )

    @field_validator("api_keys", mode="before")
    @classmethod
    def _parse_api_keys(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            if not value:
                return {}
            return json.loads(value)
        return value

    @field_validator("approver_roles", mode="before")
    @classmethod
    def _parse_approver_roles(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            if not value:
                return [ActorRole.ADMIN]
            # Accept JSON array or comma-separated list.
            if value.startswith("["):
                return json.loads(value)
            return [v.strip() for v in value.split(",") if v.strip()]
        return value

    def effective_api_keys(self) -> dict[str, dict[str, str]]:
        """Return configured API keys, or the documented dev defaults if none set."""
        return self.api_keys if self.api_keys else dict(DEV_API_KEYS)

    # Policy engine
    policy_engine: PolicyEngineType = PolicyEngineType.OPA
    opa_url: str = "http://localhost:8181"
    opa_decision_path: str = "cerberus/authz"
    opa_timeout_seconds: float = 5.0
    policy_fallback_local: bool = True

    # Audit store
    audit_store: AuditStoreType = AuditStoreType.MEMORY
    postgres_dsn: str = "postgresql+asyncpg://cerberus:cerberus@localhost:5432/cerberus"
    dynamodb_table: str = "cerberus-audit"
    aws_region: str = "us-east-1"

    # Risk thresholds
    max_export_rows: int = 1000
    approval_risk_threshold: RiskLevel = RiskLevel.MEDIUM
    approval_ttl_seconds: int = 900

    # Destination allow-list (suffix match) for exfiltration checks
    destination_allowlist: list[str] = Field(
        default_factory=lambda: [".internal", ".svc.cluster.local", "localhost"]
    )

    # LLM
    llm_model: str = "gpt-4o-mini"

    # Telemetry
    otel_enabled: bool = False
    otel_endpoint: str = "http://localhost:4317"

    @property
    def opa_data_url(self) -> str:
        return f"{self.opa_url.rstrip('/')}/v1/data/{self.opa_decision_path}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
