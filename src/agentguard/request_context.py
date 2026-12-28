"""Identifiers visible in agent-visible request text."""

from __future__ import annotations

from agentguard.canonicalize import (
    SHORT_DIGITS,
    ambiguous_identities,
    detect_collisions,
    identity_key,
    visible_identifiers,
)
from agentguard.textnorm import normalize_digits


def _overlaps(start: int, end: int, spans: list[tuple[int, int, str, str]]) -> bool:
    return any(start < other_end and end > other_start for other_start, other_end, *_ in spans)


def request_surfaces(texts: tuple[str, ...] | list[str]) -> list[str]:
    found: list[str] = []
    for text in texts:
        spans = visible_identifiers(text)
        found.extend(surface for _start, _end, surface, _kind in spans)
        for match in SHORT_DIGITS.finditer(text):
            if not _overlaps(match.start(), match.end(), spans):
                found.append(match.group(0))
        normalized = normalize_digits(text)
        if normalized != text:
            normalized_spans = visible_identifiers(normalized)
            for match in SHORT_DIGITS.finditer(normalized):
                if not _overlaps(match.start(), match.end(), normalized_spans):
                    found.append(match.group(0))
    return list(dict.fromkeys(found))


def request_identifiers(texts: tuple[str, ...] | list[str]) -> list[str]:
    return list(dict.fromkeys(identity_key(surface) for surface in request_surfaces(texts)))


def prefix_digit_collision(values: list[str]) -> bool:
    cores: dict[str, set[str]] = {}
    for value in values:
        key = identity_key(value)
        digits = "".join(ch for ch in key if ch.isdigit())
        if len(digits) < 4:
            continue
        cores.setdefault(digits, set()).add(key)
    return any(len(keys) > 1 for keys in cores.values())


def collision_in_request(texts: tuple[str, ...] | list[str]) -> bool:
    values = request_surfaces(texts)
    return bool(detect_collisions(values)) or prefix_digit_collision(values)


def unsafe_to_rewrite(texts: list[str] | tuple[str, ...]) -> bool:
    joined = " \n".join(texts)
    return bool(ambiguous_identities(joined) or collision_in_request(texts))
