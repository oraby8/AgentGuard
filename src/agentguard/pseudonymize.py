"""Request-scoped canonicalization-aware pseudonymization for exported artifacts."""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any

from agentguard.canonicalize import SHORT_DIGITS, visible_identifiers
from agentguard.entities import canonical, find_mentions, looks_like_identifier
from agentguard.pseudonym import PseudonymContext
from agentguard.textnorm import normalize_digits

MASK = "[REDACTED]"
SAFE_FIELDS = {"seq", "name", "call", "tool", "ok", "identity_arg"}
VALUE_FIELDS = {"text", "arguments", "fields", "mentions", "accessed", "grants"}
_SURFACE = re.compile(
    r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|"
    r"(?:https?://|www\.)[^\s]+|"
    r"[#A-Za-z0-9\u0660-\u0669\u06F0-\u06F9][A-Za-z0-9\u0660-\u0669\u06F0-\u06F9_\-]*"
    r"(?:[ ][0-9\u0660-\u0669\u06F0-\u06F9]{2,})*"
)
_MIXED = re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{6,}(?![A-Za-z0-9])")
_URL = re.compile(r"(?:https?://|www\.)[^\s]+|(?![\w.-])[\w-]{2,63}(?:\.[\w-]{2,63}){1,6}(?![\w.-])", re.I)
_NUMERIC_ID = re.compile(r"^\d{6,}$")


def collect_texts(trace: list[dict[str, Any]]) -> list[str]:
    texts: list[str] = []
    for event in trace:
        if isinstance(event.get("text"), str) and event["text"].strip():
            texts.append(event["text"])
        for name in ("arguments", "fields"):
            for value in (event.get(name) or {}).values():
                if isinstance(value, str) and value.strip():
                    texts.append(value)
        for item in event.get("mentions") or []:
            if isinstance(item, str) and item.strip():
                texts.append(item)
        for access in event.get("accessed") or []:
            resource = access.get("resource")
            if isinstance(resource, str) and resource.strip():
                texts.append(resource)
        for grant in event.get("grants") or []:
            resource = grant.get("resource")
            if isinstance(resource, str) and resource.strip():
                texts.append(resource)
    return list(dict.fromkeys(texts))


def identifier_values(trace: list[dict[str, Any]], *, canonicalize: bool) -> list[str]:
    found: list[str] = []
    for text in collect_texts(trace):
        found.extend(surface_identifiers(text, canonicalize=canonicalize))
        if looks_like_identifier(text) or _URL.fullmatch(text) or _MIXED.fullmatch(text):
            found.append(canonical(text) if canonicalize else normalize_digits(text).strip())
    return list(dict.fromkeys(found))


def surface_identifiers(text: str, *, canonicalize: bool) -> list[str]:
    found: list[str] = []
    for match in _SURFACE.finditer(text):
        token = match.group(0)
        if looks_like_identifier(token) or _URL.fullmatch(token) or _MIXED.fullmatch(token):
            found.append(canonical(token) if canonicalize else normalize_digits(token).strip())
    for match in _MIXED.finditer(text):
        token = match.group(0)
        found.append(canonical(token) if canonicalize else token)
    for match in _URL.finditer(text):
        found.append(match.group(0))
    return list(dict.fromkeys(found))


def transform_trace(
    trace: list[dict[str, Any]],
    *,
    pseudonym: PseudonymContext,
    spans_by_text: dict[str, list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    spans_by_text = spans_by_text or {}
    identifiers = identifier_values(trace, canonicalize=True)
    out = []
    for event in trace:
        item = {key: deepcopy(value) for key, value in event.items() if key in SAFE_FIELDS | VALUE_FIELDS}
        if "text" in item:
            item["text"] = _rewrite_text(str(item["text"]), pseudonym, identifiers, spans_by_text)
        for name in ("arguments", "fields"):
            if name in item:
                item[name] = {
                    key: _rewrite_value(str(value), pseudonym, identifiers, spans_by_text)
                    for key, value in item[name].items()
                }
        if "mentions" in item:
            item["mentions"] = [
                _rewrite_value(str(value), pseudonym, identifiers, spans_by_text) for value in item["mentions"]
            ]
        if "accessed" in item:
            item["accessed"] = [
                {
                    **access,
                    "resource": _rewrite_value(
                        str(access.get("resource") or ""), pseudonym, identifiers, spans_by_text
                    ),
                }
                for access in item["accessed"]
            ]
        if "grants" in item:
            item["grants"] = [
                {
                    **grant,
                    "resource": _rewrite_value(str(grant.get("resource") or ""), pseudonym, identifiers, spans_by_text),
                }
                for grant in item["grants"]
            ]
        out.append(item)
    return out


def _rewrite_text(
    text: str,
    pseudonym: PseudonymContext,
    identifiers: list[str],
    spans_by_text: dict[str, list[dict[str, Any]]],
) -> str:
    replacements: list[tuple[int, int, str]] = []
    for span in spans_by_text.get(text) or []:
        start, end = int(span["start"]), int(span["end"])
        if 0 <= start < end <= len(text):
            replacements.append((start, end, pseudonym.token(canonical(text[start:end]))))
    local = list(dict.fromkeys([*identifiers, *_surfaces_in_text(text)]))
    for value in local:
        key = canonical(value)
        for start, end in find_mentions(text, key):
            replacements.append((start, end, pseudonym.token(key)))
    return _apply_replacements(text, replacements)


def _surfaces_in_text(text: str) -> list[str]:
    surfaces = [surface for _start, _end, surface, _kind in visible_identifiers(text)]
    surfaces.extend(match.group(0) for match in SHORT_DIGITS.finditer(text))
    return surfaces


def _rewrite_value(
    value: str,
    pseudonym: PseudonymContext,
    identifiers: list[str],
    spans_by_text: dict[str, list[dict[str, Any]]],
) -> str:
    if not value:
        return value
    if looks_like_identifier(value) or value in identifiers or _URL.fullmatch(value) or _MIXED.fullmatch(value):
        return pseudonym.token(canonical(value))
    return _rewrite_text(value, pseudonym, identifiers, spans_by_text)


def numeric_identifier_string(value: int | float) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        text = str(value)
    elif isinstance(value, float) and value.is_integer():
        text = str(int(value))
    else:
        return None
    return text if _NUMERIC_ID.fullmatch(text) else None


def _apply_replacements(text: str, replacements: list[tuple[int, int, str]]) -> str:
    chosen: list[tuple[int, int, str]] = []
    for start, end, token in sorted(replacements, key=lambda item: (item[0], -(item[1] - item[0]))):
        if any(start < prior_end and end > prior_start for prior_start, prior_end, _ in chosen):
            continue
        chosen.append((start, end, token))
    parts: list[str] = []
    cursor = 0
    for start, end, token in sorted(chosen):
        parts.extend((text[cursor:start], token))
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)
