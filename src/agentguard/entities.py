"""Identifier matching for privacy pseudonymization."""

from __future__ import annotations

import re

from agentguard.textnorm import normalize_digits

_TOKEN = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|[#A-Za-z0-9][A-Za-z0-9_\-]*")


def canonical(value: str) -> str:
    """Canonical identifier: ASCII digits; digit groups lose spacing, other text keeps spacing."""
    value = normalize_digits(value).strip()
    return re.sub(r"(?<=\d)\s+(?=\d)", "", value)


def find_mentions(text: str, value: str) -> list[tuple[int, int]]:
    if not value:
        return []
    body = r"\s?".join(re.escape(ch) for ch in value)
    return [
        m.span() for m in re.finditer(rf"(?<![0-9A-Za-z]){body}(?![0-9A-Za-z])", normalize_digits(text), re.IGNORECASE)
    ]


def looks_like_identifier(value: str) -> bool:
    value = canonical(value)
    return bool(_TOKEN.fullmatch(value)) and ("@" in value or sum(ch.isdigit() for ch in value) >= 4)
