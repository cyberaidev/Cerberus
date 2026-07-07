"""Thin wrapper over litellm.

Used by the agent to turn a natural-language goal into a tool plan. When no API
key is configured (``has_key`` False), callers should use their own deterministic
offline plan so the demo runs standalone.
"""

from __future__ import annotations

import os
from functools import lru_cache

from cerberus.config import get_settings
from cerberus.logging_conf import get_logger

logger = get_logger("cerberus.llm")


class LLMRouter:
    def __init__(self, model: str | None = None):
        self.model = model or get_settings().llm_model

    @property
    def has_key(self) -> bool:
        return bool(
            os.environ.get("OPENAI_API_KEY")
            or os.environ.get("ANTHROPIC_API_KEY")
            or os.environ.get("AZURE_API_KEY")
        )

    async def complete(self, system: str, user: str) -> str | None:
        if not self.has_key:
            logger.info("llm.no_key_offline")
            return None
        try:
            import litellm

            resp = await litellm.acompletion(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            return resp["choices"][0]["message"]["content"]
        except Exception as exc:  # pragma: no cover - network path
            logger.warning("llm.completion_failed", error=str(exc))
            return None


@lru_cache
def get_llm_router() -> LLMRouter:
    return LLMRouter()
