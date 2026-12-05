"""Tracing is either on and verifiable, or reported off — never a silent no-op.

The failure mode this pins is a startup log that claims "tracing enabled" while no
provider was ever registered. An operator who reads that stops looking, so the lie is
worse than the absence.
"""

import sys
import types

import pytest

from app import observability


@pytest.fixture(autouse=True)
def _reset_state(monkeypatch):
    monkeypatch.setattr(observability, "_TRACING_STATE", None)


def test_tracing_reports_off_when_the_sdk_is_absent():
    # The OTel packages are an optional extra; in this environment they are absent.
    assert observability.init_tracing() is False
    # And it is idempotent: a second call must not re-probe or flip the answer.
    assert observability.init_tracing() is False


def test_tracing_registers_a_provider_with_a_fake_sdk(monkeypatch):
    box: dict = {}

    class FakeProvider:
        def __init__(self, resource=None):
            box["resource"] = resource

        def add_span_processor(self, processor):
            box["processor"] = processor

    class FakeExporter:
        def __init__(self, endpoint=None):
            box["endpoint"] = endpoint

    def module(name, **attrs):
        mod = types.ModuleType(name)
        for key, value in attrs.items():
            setattr(mod, key, value)
        monkeypatch.setitem(sys.modules, name, mod)
        return mod

    module("opentelemetry")
    module("opentelemetry.trace",
           set_tracer_provider=lambda provider: box.__setitem__("provider", provider))
    module("opentelemetry.sdk")
    module("opentelemetry.sdk.resources",
           Resource=types.SimpleNamespace(create=lambda attrs: attrs))
    module("opentelemetry.sdk.trace", TracerProvider=FakeProvider)
    module("opentelemetry.sdk.trace.export",
           BatchSpanProcessor=lambda exporter: ("batch", exporter))
    module("opentelemetry.exporter")
    module("opentelemetry.exporter.otlp")
    module("opentelemetry.exporter.otlp.proto")
    module("opentelemetry.exporter.otlp.proto.http")
    module("opentelemetry.exporter.otlp.proto.http.trace_exporter",
           OTLPSpanExporter=FakeExporter)
    # `from opentelemetry import trace` resolves the submodule through the package attr.
    sys.modules["opentelemetry"].trace = sys.modules["opentelemetry.trace"]

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318/v1/traces")

    assert observability.init_tracing("sqg-test") is True
    assert box["provider"] is not None
    assert box["resource"] == {"service.name": "sqg-test"}
    assert box["endpoint"] == "http://collector:4318/v1/traces"
    assert box["processor"] == ("batch", box["processor"][1])


def test_tracing_without_an_endpoint_registers_no_exporter(monkeypatch):
    box: dict = {}

    class FakeProvider:
        def __init__(self, resource=None):
            pass

        def add_span_processor(self, processor):
            box["processor"] = processor

    def module(name, **attrs):
        mod = types.ModuleType(name)
        for key, value in attrs.items():
            setattr(mod, key, value)
        monkeypatch.setitem(sys.modules, name, mod)
        return mod

    module("opentelemetry")
    module("opentelemetry.trace", set_tracer_provider=lambda provider: None)
    module("opentelemetry.sdk")
    module("opentelemetry.sdk.resources",
           Resource=types.SimpleNamespace(create=lambda attrs: attrs))
    module("opentelemetry.sdk.trace", TracerProvider=FakeProvider)
    module("opentelemetry.sdk.trace.export", BatchSpanProcessor=lambda exporter: exporter)
    module("opentelemetry.exporter")
    module("opentelemetry.exporter.otlp")
    module("opentelemetry.exporter.otlp.proto")
    module("opentelemetry.exporter.otlp.proto.http")
    module("opentelemetry.exporter.otlp.proto.http.trace_exporter",
           OTLPSpanExporter=lambda endpoint=None: endpoint)
    sys.modules["opentelemetry"].trace = sys.modules["opentelemetry.trace"]
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)

    assert observability.init_tracing() is True
    assert "processor" not in box
