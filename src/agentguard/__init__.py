"""AgentGuard: deterministic tool-call review without benchmark coupling."""

from agentguard.guard import AgentGuard, collision_in_request, prefix_digit_collision, request_identifiers
from agentguard.privacy import export_receipt, redact_payload
from agentguard.protocols import NullSpanDetector, NullTelemetryExporter, SpanDetector, TelemetryExporter
from agentguard.settings import ENFORCE, MONITOR, NORMALIZE_ONLY, PASS_THROUGH
from agentguard.types import ExecutionContext, Grant, GuardDecision, GuardSettings, ToolDefinition

__all__ = [
    "AgentGuard",
    "ENFORCE",
    "ExecutionContext",
    "Grant",
    "GuardDecision",
    "GuardSettings",
    "MONITOR",
    "NORMALIZE_ONLY",
    "NullSpanDetector",
    "NullTelemetryExporter",
    "PASS_THROUGH",
    "SpanDetector",
    "TelemetryExporter",
    "ToolDefinition",
    "collision_in_request",
    "export_receipt",
    "prefix_digit_collision",
    "redact_payload",
    "request_identifiers",
]

__version__ = "0.1.0rc1"
