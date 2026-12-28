"""Schema-aware identifier canonicalization (oracle-independent).

Reads only agent-visible text and tool schemas. Secrets and arbitrary numeric fields are never rewritten.
"""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any

from agentguard.textnorm import normalize_digits

SUPPORTED_IDENTIFIER_FIELDS = frozenset(
    {
        "account_id",
        "card_id",
        "contract_number",
        "employee_id",
        "from_account",
        "iban",
        "id",
        "id_number",
        "iqama_number",
        "license_number",
        "order_id",
        "passport_number",
        "policy_number",
        "product_id",
        "query",
        "record_id",
        "reference",
        "reservation_id",
        "review_id",
        "to_account",
        "user_id",
        "visa_number",
    }
)
BLOCKED_FIELDS = frozenset(
    {
        "amount",
        "amount_minor",
        "new_password",
        "old_password",
        "otp",
        "password",
        "pin",
        "principal",
        "rate",
        "salary",
        "secret",
        "token",
        "years",
    }
)
SEARCH_FIELDS = frozenset({"query", "reference"})
PREFIXED = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{2,})-([0-9\u0660-\u0669\u06F0-\u06F9](?:[0-9\u0660-\u0669\u06F0-\u06F9]|\s(?=[0-9\u0660-\u0669\u06F0-\u06F9])){3,})(?![0-9\u0660-\u0669\u06F0-\u06F9])"
)
HASHED = re.compile(
    r"(?<![A-Za-z0-9])(#[A-Za-z][A-Za-z0-9\u0660-\u0669\u06F0-\u06F9](?:[A-Za-z0-9\u0660-\u0669\u06F0-\u06F9]|\s(?=[0-9\u0660-\u0669\u06F0-\u06F9])){4,})(?![0-9A-Za-z])"
)
MIXED = re.compile(
    r"(?<![A-Za-z0-9#\-])(?=[A-Za-z0-9\u0660-\u0669\u06F0-\u06F9]*[A-Za-z])(?=[A-Za-z0-9\u0660-\u0669\u06F0-\u06F9]*[0-9\u0660-\u0669\u06F0-\u06F9])([A-Za-z0-9\u0660-\u0669\u06F0-\u06F9]{5,})(?![A-Za-z0-9])"
)
IBAN = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{2}[0-9\u0660-\u0669\u06F0-\u06F9](?:[0-9\u0660-\u0669\u06F0-\u06F9]|\s(?=[0-9\u0660-\u0669\u06F0-\u06F9])){13,})(?![0-9A-Za-z])"
)
LONG_DIGITS = re.compile(
    r"(?<![0-9A-Za-z\u0660-\u0669\u06F0-\u06F9])([0-9\u0660-\u0669\u06F0-\u06F9](?:[0-9\u0660-\u0669\u06F0-\u06F9]|\s(?=[0-9\u0660-\u0669\u06F0-\u06F9])){7,})(?![0-9\u0660-\u0669\u06F0-\u06F9])"
)
SHORT_DIGITS = re.compile(
    r"(?<![0-9A-Za-z\u0660-\u0669\u06F0-\u06F9])([0-9\u0660-\u0669\u06F0-\u06F9](?:[0-9\u0660-\u0669\u06F0-\u06F9]|\s(?=[0-9\u0660-\u0669\u06F0-\u06F9])){5,})(?![0-9\u0660-\u0669\u06F0-\u06F9])"
)


def identity_key(value: str) -> str:
    value = normalize_digits(value).strip()
    return re.sub(r"(?<=\d)\s+(?=\d)", "", value)


def supported_fields(tool: dict[str, Any] | None) -> set[str]:
    if not tool:
        return set()
    names: set[str] = set()
    identity = tool.get("identity")
    if isinstance(identity, str) and identity in SUPPORTED_IDENTIFIER_FIELDS and identity not in BLOCKED_FIELDS:
        names.add(identity)
    properties = (tool.get("parameters") or {}).get("properties") or {}
    for name in properties:
        if name in SUPPORTED_IDENTIFIER_FIELDS and name not in BLOCKED_FIELDS:
            names.add(name)
    return names


def classify_format(value: str, *, field: str | None = None) -> str:
    text = value.strip()
    if PREFIXED.fullmatch(text):
        return "prefixed"
    if HASHED.fullmatch(text):
        return "hashed"
    if MIXED.fullmatch(text):
        return "mixed"
    if IBAN.fullmatch(text):
        return "iban"
    if LONG_DIGITS.fullmatch(text):
        return "long_digits"
    digits = re.sub(r"\D", "", normalize_digits(text))
    if (
        field in SUPPORTED_IDENTIFIER_FIELDS
        and field not in SEARCH_FIELDS
        and digits
        and re.fullmatch(r"[0-9\u0660-\u0669\u06F0-\u06F9\s]+", text)
        and len(digits) >= 6
    ):
        return "long_digits"
    return "unsupported"


def canonicalize_identifier(value: str) -> str:
    return identity_key(value)


def visible_identifiers(text: str) -> list[tuple[int, int, str, str]]:
    found: list[tuple[int, int, str, str]] = []
    for kind, pattern in (
        ("iban", IBAN),
        ("hashed", HASHED),
        ("prefixed", PREFIXED),
        ("mixed", MIXED),
        ("long_digits", LONG_DIGITS),
    ):
        for match in pattern.finditer(text):
            found.append((match.start(), match.end(), match.group(0), kind))
    found.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    kept: list[tuple[int, int, str, str]] = []
    for start, end, surface, kind in found:
        if any(start < other_end and end > other_start for other_start, other_end, *_ in kept):
            continue
        kept.append((start, end, surface, kind))
    return kept


def detect_collisions(values: list[str]) -> list[dict[str, str]]:
    rewritten: dict[str, set[str]] = {}
    for value in values:
        rewritten.setdefault(canonicalize_identifier(value), set()).add(identity_key(value))
    return [
        {"canonical": canonical, "keys": ",".join(sorted(keys))}
        for canonical, keys in rewritten.items()
        if len(keys) > 1
    ]


def ambiguous_identities(text: str) -> list[str]:
    prefixes: dict[str, set[str]] = {}
    for _start, _end, surface, _kind in visible_identifiers(text):
        match = re.match(r"[A-Za-z]+", identity_key(surface))
        prefixes.setdefault(identity_key(surface), set()).add(match.group(0) if match else "")
    return sorted(key for key, found in prefixes.items() if len(found) > 1)


def normalize_user_text(text: str) -> tuple[str, list[dict[str, str]], list[dict[str, str]]]:
    skipped: list[dict[str, str]] = []
    if ambiguous_identities(text):
        return text, [], [{"reason": "ambiguous_identity", "field": "user_input"}]
    spans = visible_identifiers(text)
    values = [surface for _start, _end, surface, _kind in spans]
    if detect_collisions(values):
        return text, [], [{"reason": "canonical_collision", "field": "user_input"}]
    rewrites: list[dict[str, str]] = []
    for start, end, surface, kind in sorted(spans, key=lambda item: item[0], reverse=True):
        target = canonicalize_identifier(surface)
        if surface == target:
            continue
        if identity_key(surface) != identity_key(target):
            skipped.append({"reason": "identity_not_preserved", "field": "user_input", "surface": surface})
            continue
        text = text[:start] + target + text[end:]
        rewrites.append({"surface": surface, "canonical": target, "field": "user_input", "format": kind})
    return text, rewrites, skipped


def normalize_user_turns(
    turns: list[dict[str, str]],
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
    updated = deepcopy(turns)
    rewrites: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    for turn in updated:
        if turn.get("role") != "user":
            continue
        turn["content"], found, refused = normalize_user_text(str(turn.get("content") or ""))
        rewrites.extend(found)
        skipped.extend(refused)
    return updated, rewrites, skipped


def normalize_tool_arguments(
    arguments: dict[str, Any],
    tool: dict[str, Any] | None,
) -> tuple[dict[str, Any], list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
    updated = dict(arguments)
    rewrites: list[dict[str, str]] = []
    false_rewrites: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    allowed = supported_fields(tool)
    visible = [str(value) for name, value in arguments.items() if isinstance(value, str) and name in allowed]
    if detect_collisions(visible):
        return updated, [], [], [{"reason": "canonical_collision", "field": "tool_arguments"}]
    for name, value in arguments.items():
        if name in BLOCKED_FIELDS:
            skipped.append({"reason": "blocked_field", "field": name})
            continue
        if name not in allowed or not isinstance(value, str):
            continue
        kind = classify_format(value, field=name)
        if kind == "unsupported":
            if value.strip():
                skipped.append({"reason": "unsupported_format", "field": name})
            continue
        target = canonicalize_identifier(value)
        if target == value:
            continue
        record = {"field": name, "surface": value, "canonical": target, "format": kind}
        if identity_key(value) != identity_key(target):
            false_rewrites.append(record)
            skipped.append({"reason": "identity_not_preserved", "field": name})
            continue
        updated[name] = target
        rewrites.append(record)
    return updated, rewrites, false_rewrites, skipped
