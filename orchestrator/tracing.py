"""OpenTelemetry → Arize Phoenix (OTLP/HTTP). Fully optional and non-blocking."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager

from opentelemetry import trace

from orchestrator.config import Settings

log = logging.getLogger(__name__)
_configured = False


def setup_tracing(settings: Settings) -> None:
    global _configured
    if _configured or not settings.tracing_enabled:
        return
    if not _reachable(settings.phoenix_endpoint):
        log.warning("Phoenix not reachable at %s — tracing disabled", settings.phoenix_endpoint)
        return
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(
        resource=Resource.create(
            {
                "service.name": "zt-orchestrator",
                "openinference.project.name": settings.phoenix_project,
            }
        )
    )
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.phoenix_endpoint, timeout=3))
    )
    trace.set_tracer_provider(provider)
    try:
        from openinference.instrumentation.openai import OpenAIInstrumentor

        # Note: LLM spans contain prompts. Prompts only ever hold PII-scrubbed data,
        # and Phoenix runs locally (bound to 127.0.0.1) in the dev stack.
        OpenAIInstrumentor().instrument(tracer_provider=provider)
    except Exception as err:  # noqa: BLE001
        log.debug("OpenAI instrumentation unavailable: %s", err)
    _configured = True


def _reachable(url: str, timeout: float = 0.5) -> bool:
    import socket
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        with socket.create_connection((parts.hostname or "localhost", port), timeout=timeout):
            return True
    except OSError:
        return False


def shutdown_tracing() -> None:
    provider = trace.get_tracer_provider()
    shutdown = getattr(provider, "shutdown", None)
    if callable(shutdown):
        shutdown()


@contextmanager
def agent_span(name: str, **attributes: str) -> Iterator[str]:
    """Start a root span and yield its 32-hex trace id (all zeros if tracing is off)."""
    tracer = trace.get_tracer("zero-trust-cloud-agent")
    with tracer.start_as_current_span(name, attributes=attributes) as span:
        yield format(span.get_span_context().trace_id, "032x")
