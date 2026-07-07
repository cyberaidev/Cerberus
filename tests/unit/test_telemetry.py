"""Unit tests for OpenTelemetry setup (A24).

The enabled path sets a global TracerProvider. An autouse fixture snapshots and
restores ``_TRACER_PROVIDER`` so these tests don't leak provider state into the
rest of the suite.
"""

import pytest

import cerberus.telemetry.otel as otel
from cerberus.config import Settings
from cerberus.telemetry.otel import setup_telemetry


@pytest.fixture(autouse=True)
def _restore_provider():
    saved = otel._TRACER_PROVIDER
    yield
    otel._TRACER_PROVIDER = saved


def test_setup_telemetry_enabled_sets_provider(monkeypatch):
    otel._TRACER_PROVIDER = None
    settings = Settings(otel_enabled=True, otel_endpoint="http://localhost:4317")
    setup_telemetry(settings)
    assert otel._TRACER_PROVIDER is not None


def test_setup_telemetry_idempotent(monkeypatch):
    otel._TRACER_PROVIDER = None
    settings = Settings(otel_enabled=True)
    setup_telemetry(settings)
    first = otel._TRACER_PROVIDER
    setup_telemetry(settings)  # second call is a no-op (already initialized)
    assert otel._TRACER_PROVIDER is first
