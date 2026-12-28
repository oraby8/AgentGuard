"""Pseudonymization context: public scope plus secret HMAC key."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

_LETTERS = str.maketrans("0123456789abcdef", "abcdefghijklmnop")
_MIN_KEY_BYTES = 16


@dataclass(frozen=True)
class PseudonymContext:
    """Request-level pseudonym scope (public) and HMAC key (secret, injectable)."""

    scope: str
    key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not self.scope.strip():
            raise ValueError("pseudonym scope must be non-empty")
        if len(self.key) < _MIN_KEY_BYTES:
            raise ValueError(f"pseudonym key must be at least {_MIN_KEY_BYTES} bytes")

    def token(self, canonical_value: str) -> str:
        """Stable alias for a canonical identifier within this scope and key."""
        message = f"{self.scope}\x00{canonical_value}".encode()
        digest = hmac.new(self.key, message, hashlib.sha256).hexdigest()[:12]
        return "ID_" + digest.translate(_LETTERS)

    @staticmethod
    def generate_key(num_bytes: int = 32) -> bytes:
        return secrets.token_bytes(num_bytes)

    def __repr__(self) -> str:
        return f"PseudonymContext(scope={self.scope!r}, key=<redacted>)"

    def __str__(self) -> str:
        return self.__repr__()
