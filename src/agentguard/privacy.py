"""Privacy-preserving receipts and telemetry. Raw values stay in the local process."""

from __future__ import annotations

import re
from typing import Any

from agentguard.protocols import NullSpanDetector, SpanDetector
from agentguard.pseudonym import PseudonymContext
from agentguard.pseudonymize import MASK, collect_texts, numeric_identifier_string, transform_trace

TREATMENT_NAME = "canonicalization_aware_pseudonymization"
_SENSITIVE_KEY = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|credential|cookie|session|otp|pin|private[_-]?key)",
    re.IGNORECASE,
)


def export_metadata(*, scope: str, span_detector: SpanDetector, detector_spans: int) -> dict[str, Any]:
    detector_active = not isinstance(span_detector, NullSpanDetector)
    coverage = "rule_based_and_detector" if detector_active and detector_spans else "rule_based_only"
    return {
        "scope": scope,
        "treatment": TREATMENT_NAME,
        "coverage": coverage,
        "detector_span_count": detector_spans,
        "raw_retained_locally": True,
        "safe_for_external_sharing": False,
    }


def _mask_sensitive_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): MASK if _is_sensitive_key(str(key)) else _mask_sensitive_fields(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_mask_sensitive_fields(item) for item in value]
    return value


def export_receipt(
    raw: dict[str, Any],
    *,
    pseudonym: PseudonymContext,
    spans_by_text: dict[str, list[dict[str, Any]]] | None = None,
    span_detector: SpanDetector | None = None,
) -> dict[str, Any]:
    arguments = _mask_sensitive_fields(raw.get("arguments") or {})
    result = _mask_sensitive_fields(raw.get("result", {}))
    if not isinstance(result, dict):
        result = {"value": str(result)}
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
            "accessed": [
                {key: access[key] for key in ("resource", "mode") if isinstance(access.get(key), (str, int, float))}
                for access in raw.get("accessed") or []
            ],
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
    span_count = sum(len(items) for items in spans_by_text.values())
    exported = transform_trace(trace, pseudonym=pseudonym, spans_by_text=spans_by_text)
    meta = export_metadata(scope=pseudonym.scope, span_detector=detector, detector_spans=span_count)
    return {
        "tool": raw.get("tool"),
        "decision": raw.get("decision"),
        "reasons": [
            "schema:unexpected_argument" if reason.startswith("schema:unexpected_argument:") else reason
            for reason in raw.get("reasons") or []
        ],
        "arguments": exported[0].get("arguments") or {},
        "accessed": exported[1].get("accessed") or [],
        "result": exported[2].get("fields") or {},
        "export": meta,
    }


def redact_payload(
    payload: dict[str, Any],
    *,
    pseudonym: PseudonymContext,
    spans_by_text: dict[str, list[dict[str, Any]]] | None = None,
    span_detector: SpanDetector | None = None,
) -> dict[str, Any]:
    detector = span_detector or NullSpanDetector()
    if spans_by_text is None:
        spans_by_text = detector.spans_for_texts(_collect_strings(payload))
    span_count = sum(len(items) for items in spans_by_text.values())
    body = _redact_value(payload, pseudonym=pseudonym, spans_by_text=spans_by_text)
    meta = export_metadata(scope=pseudonym.scope, span_detector=detector, detector_spans=span_count)
    return {"data": body, "export": meta}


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


def _is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY.search(key))


def _redact_value(value: Any, *, pseudonym: PseudonymContext, spans_by_text: dict[str, list[dict[str, Any]]]) -> Any:
    if isinstance(value, str):
        return transform_trace(
            [{"seq": 0, "name": "request", "text": value, "mentions": []}],
            pseudonym=pseudonym,
            spans_by_text=spans_by_text,
        )[0]["text"]
    if isinstance(value, (int, float)):
        as_id = numeric_identifier_string(value)
        if as_id is not None:
            return pseudonym.token(as_id)
        return value
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            if _is_sensitive_key(key):
                redacted[key] = MASK
            else:
                redacted[key] = _redact_value(item, pseudonym=pseudonym, spans_by_text=spans_by_text)
        return redacted
    if isinstance(value, list):
        return [_redact_value(item, pseudonym=pseudonym, spans_by_text=spans_by_text) for item in value]
    return value
