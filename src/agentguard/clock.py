"""Timezone-aware instants for grant expiry and revocation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol


def parse_instant(value: str) -> datetime:
    """Parse an ISO-8601 instant; must be timezone-aware."""
    text = value.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    instant = datetime.fromisoformat(text)
    if instant.tzinfo is None:
        raise ValueError(f"timezone required for clock value: {value!r}")
    return instant.astimezone(UTC)


class Clock(Protocol):
    def now(self) -> datetime:
        ...


@dataclass(frozen=True)
class FixedClock:
    instant: datetime

    def now(self) -> datetime:
        if self.instant.tzinfo is None:
            raise ValueError("FixedClock instant must be timezone-aware")
        return self.instant.astimezone(UTC)


def clock_from_context(value: str) -> FixedClock:
    return FixedClock(parse_instant(value))