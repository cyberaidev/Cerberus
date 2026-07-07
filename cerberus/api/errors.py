"""API error handlers."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from cerberus.logging_conf import get_logger

logger = get_logger("cerberus.api")


class CerberusError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(CerberusError)
    async def _handle_cerberus_error(_: Request, exc: CerberusError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.message, "type": "CerberusError"},
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected(_: Request, exc: Exception) -> JSONResponse:  # pragma: no cover
        logger.error("api.unhandled_exception", error=str(exc))
        return JSONResponse(
            status_code=500,
            content={"error": "internal server error", "type": exc.__class__.__name__},
        )
