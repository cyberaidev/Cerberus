"""OpenTelemetry setup.

Wrapped in guards so a missing/optional OTLP endpoint never breaks startup or
tests. Telemetry is disabled by default (see settings.otel_enabled).
"""

from __future__ import annotations

from cerberus.config import Settings, get_settings
from cerberus.logging_conf import get_logger

logger = get_logger("cerberus.telemetry")

_TRACER_PROVIDER = None


def setup_telemetry(settings: Settings | None = None) -> None:
    global _TRACER_PROVIDER
    settings = settings or get_settings()
    if not settings.otel_enabled or _TRACER_PROVIDER is not None:
        return
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        resource = Resource.create({"service.name": "cerberus-gateway"})
        provider = TracerProvider(resource=resource)
        exporter = OTLPSpanExporter(endpoint=settings.otel_endpoint, insecure=True)
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        _TRACER_PROVIDER = provider
        logger.info("otel.enabled", endpoint=settings.otel_endpoint)
    except Exception as exc:  # pragma: no cover - optional dependency path
        logger.warning("otel.setup_failed", error=str(exc))


def instrument_app(app) -> None:
    settings = get_settings()
    if not settings.otel_enabled:
        return
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

        FastAPIInstrumentor.instrument_app(app)
    except Exception as exc:  # pragma: no cover
        logger.warning("otel.instrument_failed", error=str(exc))
