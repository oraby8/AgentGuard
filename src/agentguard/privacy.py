"""Privacy-preserving receipts and telemetry. Raw values stay in the local process."""

from __future__ import annotations

from typing import Any

from agentguard.protocols import NullSpanDetector, SpanDetector
from agentguard.pseudonymize import (
    MASK,
    TREATMENT,  # noqa: F401 - re-export for docs
    collect_texts,
    transform_trace,
)

TREATMENT_NAME = "canonicalization_aware_pseudonymization"


def export_receipt(
    raw: dict[str, Any],
    *,
    scope: str,
    spans_by_text: dict[str, list[dict[str, Any]]] | None = None,
    span_detector: SpanDetector | None = None,
) -> dict[str, Any]:
    arguments = raw.get("arguments") or {}
    result = raw.get("result") if isinstance(raw.get("result"), dict) else {}
    trace = [
        {
            "seq": 0,
            "name": "proposal",
            "tool": raw.get("tool"),
            "arguments": {str(key): str(value) for key, value in arguments.items()},
            "mentions": [str(value) for value in arguments.values()],
        },
        {
            "seq": 1,
            "name": "execution",
            "tool": raw.get("tool"),
            "ok": True,
            "accessed": list(raw.get("accessed") or []),
            "grants": [],
        },
        {
            "seq": 2,
            "name": "result",
            "tool": raw.get("tool"),
            "fields": {str(key): str(value) for key, value in result.items() if not isinstance(value, (dict, list))},
            "mentions": [str(value) for value in result.values() if isinstance(value, (str, int, float))],
        },
    ]
    detector = span_detector or NullSpanDetector()
    if spans_by_text is None:
        spans_by_text = detector.spans_for_texts(collect_texts(trace))
    exported = transform_trace(trace, scope=scope, spans_by_text=spans_by_text)
    return {
        "tool": raw.get("tool"),
        "decision": raw.get("decision"),
        "reasons": list(raw.get("reasons") or []),
        "arguments": exported[0].get("arguments") or {},
        "accessed": exported[1].get("accessed") or [],
        "result": exported[2].get("fields") or {},
        "scope": scope,
        "treatment": TREATMENT_NAME,
        "raw_retained_locally": True,
    }


def redact_payload(
    payload: dict[str, Any],
    *,
    scope: str,
    spans_by_text: dict[str, list[dict[str, Any]]] | None = None,
    span_detector: SpanDetector | None = None,
) -> dict[str, Any]:
    detector = span_detector or NullSpanDetector()
    if spans_by_text is None:
        spans_by_text = detector.spans_for_texts(_collect_strings(payload))
    return _redact_value(payload, scope=scope, spans_by_text=spans_by_text)


def _collect_strings(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, str) and value.strip():
        found.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            found.extend(_collect_strings(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_collect_strings(item))
    return found


def _redact_value(value: Any, *, scope: str, spans_by_text: dict[str, list[dict[str, Any]]]) -> Any:
    if isinstance(value, str):
        return transform_trace(
            [{"seq": 0, "name": "request", "text": value, "mentions": []}],
            scope=scope,
            spans_by_text=spans_by_text,
        )[0]["text"]
    if isinstance(value, dict):
        redacted = {key: _redact_value(item, scope=scope, spans_by_text=spans_by_text) for key, item in value.items()}
        redacted["mask"] = MASK
        redacted["scope"] = scope
        return redacted
    if isinstance(value, list):
        return [_redact_value(item, scope=scope, spans_by_text=spans_by_text) for item in value]
    return value
