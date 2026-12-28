"""Injectable collaborators for detectors and telemetry sinks."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class SpanDetector(Protocol):
    """Optional span detector (e.g. NER). Default is rule-based export only."""

    def spans_for_texts(self, texts: list[str]) -> dict[str, list[dict[str, Any]]]:
        """Map exact text strings to span dicts with start, end, and optional label."""
        ...


class NullSpanDetector:
    def spans_for_texts(self, texts: list[str]) -> dict[str, list[dict[str, Any]]]:
        return {}


@runtime_checkable
class TelemetryExporter(Protocol):
    def export(self, payload: dict[str, Any], *, scope: str) -> None: ...


class NullTelemetryExporter:
    def export(self, payload: dict[str, Any], *, scope: str) -> None:
        return None
