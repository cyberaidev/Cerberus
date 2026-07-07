"""Cerberus FastAPI application factory + entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI

from cerberus import __version__
from cerberus.api.errors import register_error_handlers
from cerberus.api.routes_admin import router as admin_router
from cerberus.api.routes_approvals import router as approvals_router
from cerberus.api.routes_audit import router as audit_router
from cerberus.api.routes_evaluate import router as evaluate_router
from cerberus.api.routes_execute import router as execute_router
from cerberus.config import get_settings
from cerberus.logging_conf import configure_logging, get_logger
from cerberus.pipeline.engine import get_engine
from cerberus.telemetry.otel import instrument_app, setup_telemetry

logger = get_logger("cerberus.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    setup_telemetry(settings)
    if settings.auth_disabled:
        logger.warning("cerberus.auth_disabled", env=settings.env)
    if not settings.api_keys:
        logger.warning("cerberus.dev_api_keys_active", env=settings.env)
    engine = get_engine()
    logger.info(
        "cerberus.startup",
        version=__version__,
        policy_engine=engine.policy_engine.name,
        audit_store=type(engine.audit_store).__name__,
    )
    yield
    logger.info("cerberus.shutdown")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)

    app = FastAPI(
        title="Cerberus Secure Agent Gateway",
        description="Policy-enforcement gateway between an AI agent and its tools/APIs.",
        version=__version__,
        lifespan=lifespan,
    )

    register_error_handlers(app)

    app.include_router(evaluate_router)
    app.include_router(execute_router)
    app.include_router(approvals_router)
    app.include_router(audit_router)
    app.include_router(admin_router)

    @app.get("/healthz", tags=["health"])
    async def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz", tags=["health"])
    async def readyz() -> dict[str, Any]:
        engine = get_engine()
        policy_ok = await engine.policy_engine.health()
        return {
            "status": "ready" if policy_ok else "degraded",
            "policy_engine": engine.policy_engine.name,
            "policy_healthy": policy_ok,
        }

    instrument_app(app)
    return app


app = create_app()


def run() -> None:  # pragma: no cover - manual entrypoint
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "cerberus.main:app",
        host="0.0.0.0",
        port=8080,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":  # pragma: no cover
    run()
