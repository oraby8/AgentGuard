"""Preset guard settings and compatibility validation."""

from __future__ import annotations

from agentguard.types import GuardSettings


class IncompatibleGuardSettings(ValueError):
    """Raised when monitor/enforce toggles contradict each other."""


MONITOR = GuardSettings(
    normalize_user=False,
    normalize_arguments=False,
    verify_binding=True,
    verify_schema=True,
    verify_authorization=True,
    block_on_violation=False,
    observational=True,
    export_privacy_telemetry=True,
)

ENFORCE = GuardSettings(
    normalize_user=True,
    normalize_arguments=True,
    verify_binding=True,
    verify_schema=True,
    verify_authorization=True,
    block_on_violation=True,
    observational=False,
    export_privacy_telemetry=True,
)

NORMALIZE_ONLY = GuardSettings(
    normalize_user=True,
    normalize_arguments=True,
    verify_binding=False,
    verify_schema=False,
    verify_authorization=False,
    block_on_violation=False,
    observational=False,
    export_privacy_telemetry=False,
)

PASS_THROUGH = GuardSettings(
    normalize_user=False,
    normalize_arguments=False,
    verify_binding=False,
    verify_schema=False,
    verify_authorization=False,
    block_on_violation=False,
    observational=False,
    export_privacy_telemetry=False,
)


def validate_settings(settings: GuardSettings) -> GuardSettings:
    """Reject incompatible combinations; monitor mode never rewrites or blocks."""
    if settings.observational:
        if settings.block_on_violation:
            raise IncompatibleGuardSettings("observational mode cannot set block_on_violation")
        if settings.normalize_user or settings.normalize_arguments:
            raise IncompatibleGuardSettings("observational mode cannot enable normalization")
    if settings.block_on_violation and settings.observational:
        raise IncompatibleGuardSettings("cannot block while observational")
    if settings.schema_engine == "jsonschema" and settings.schema_mode != "strict":
        raise IncompatibleGuardSettings("jsonschema engine requires schema_mode=strict")
    return settings
