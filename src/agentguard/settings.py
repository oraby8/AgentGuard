"""Preset guard settings. Default is observational monitor."""

from __future__ import annotations

from agentguard.types import GuardSettings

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
