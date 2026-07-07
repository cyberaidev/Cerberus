"""LLM routing via litellm (optional; offline fallback provided)."""

from cerberus.llm.router import LLMRouter, get_llm_router

__all__ = ["LLMRouter", "get_llm_router"]
