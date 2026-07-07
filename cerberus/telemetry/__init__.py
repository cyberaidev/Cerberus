"""OpenTelemetry integration."""

from cerberus.telemetry.otel import instrument_app, setup_telemetry

__all__ = ["setup_telemetry", "instrument_app"]
