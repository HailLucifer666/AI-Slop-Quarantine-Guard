"""Structured logging with structlog and correlation-id tracking.

Minimal real implementation for JSON logging + correlation ID.
"""

import structlog
import uuid
from contextvars import ContextVar
from typing import Optional


# Correlation ID context variable
correlation_id_var: ContextVar[str] = ContextVar("correlation_id", default="")


def setup_logging():
    """Configure structlog for JSON output with correlation ID."""
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.CallsiteParameterAdder(),
            structlog.processors.JSONRenderer(),
        ],
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str) -> structlog.BoundLogger:
    """Get a structlog logger with correlation ID."""
    correlation_id = correlation_id_var.get()
    return structlog.get_logger(name).bind(
        correlation_id=correlation_id or str(uuid.uuid4())
    )


def set_correlation_id(correlation_id: Optional[str] = None):
    """Set or generate a correlation ID for the current context."""
    if correlation_id is None:
        correlation_id = str(uuid.uuid4())
    correlation_id_var.set(correlation_id)


def init_tracing(service_name: str = "ai-slop-quarantine-guard") -> bool:
    """Wire OpenTelemetry if (and only if) its SDK is installed.

    Returns True when tracing is live, False when it is not — and the caller logs which.
    A no-op that pretends to trace is worse than no tracing: an operator reads "tracing
    enabled" in the startup log and stops looking.

    The OTel packages are an optional extra rather than a hard dependency because the
    CLI and the test suite must not need a global tracer provider, and an exporter that
    cannot reach its collector must not affect a scan. This function is idempotent:
    a second call returns the same answer without re-registering a provider.
    """
    global _TRACING_STATE
    if _TRACING_STATE is not None:
        return _TRACING_STATE
    try:
        from opentelemetry import trace
        from opentelemetry.sdk.resources import Resource  # type: ignore[import-not-found]
        from opentelemetry.sdk.trace import TracerProvider  # type: ignore[import-not-found]
        from opentelemetry.sdk.trace.export import BatchSpanProcessor  # type: ignore[import-not-found]
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (  # type: ignore[import-not-found]
            OTLPSpanExporter,
        )
    except ImportError:
        _TRACING_STATE = False
        return False

    import os

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    if endpoint:
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
    trace.set_tracer_provider(provider)
    _TRACING_STATE = True
    return True


_TRACING_STATE: Optional[bool] = None
