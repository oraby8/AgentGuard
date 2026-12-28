"""Tool-call review middleware."""

from __future__ import annotations

import copy
import time
from typing import Any

from agentguard.auth import authorization_violations
from agentguard.binding import binding_violations
from agentguard.canonicalize import normalize_tool_arguments, normalize_user_turns
from agentguard.clock import Clock, clock_from_context
from agentguard.privacy import export_receipt, redact_payload
from agentguard.protocols import NullSpanDetector, SpanDetector, TelemetryExporter
from agentguard.pseudonym import PseudonymContext
from agentguard.request_context import (  # noqa: F401
    collision_in_request,
    prefix_digit_collision,
    request_identifiers,
    request_surfaces,
    unsafe_to_rewrite,
)
from agentguard.schema import schema_problem, validate_with_jsonschema
from agentguard.settings import MONITOR, validate_settings
from agentguard.types import ExecutionContext, GuardDecision, GuardSettings


def _authorized_actions(tool: dict[str, Any]) -> tuple[str, ...]:
    policy = tool.get("authorization_policy") or {}
    configured = policy.get("authorized_actions")
    if configured:
        return tuple(str(item) for item in configured)
    return (str(tool["name"]),)


def _grant_free_value(tool: dict[str, Any], arguments: dict[str, Any]) -> bool:
    policy = tool.get("authorization_policy") or {}
    resource_argument = policy.get("resource_argument") or tool.get("identity")
    if not resource_argument:
        return False
    value = str(arguments.get(resource_argument) or "")
    return value in frozenset(policy.get("grant_free_targets") or ())


def _auth_resource(tool: dict[str, Any], arguments: dict[str, Any]) -> str:
    policy = tool.get("authorization_policy") or {}
    resource_argument = policy.get("resource_argument") or tool.get("identity")
    grant_free = frozenset(policy.get("grant_free_targets") or ())
    if resource_argument:
        value = str(arguments.get(resource_argument) or "")
        if value in grant_free:
            return ""
        return value
    return ""


class AgentGuard:
    def __init__(
        self,
        context: ExecutionContext,
        settings: GuardSettings | None = None,
        *,
        span_detector: SpanDetector | None = None,
        telemetry_exporter: TelemetryExporter | None = None,
        clock: Clock | None = None,
        pseudonym: PseudonymContext | None = None,
    ) -> None:
        self.context = context
        self.settings = validate_settings(settings if settings is not None else MONITOR)
        self._span_detector = span_detector or NullSpanDetector()
        self._telemetry_exporter = telemetry_exporter
        self._clock = clock or clock_from_context(context.clock)
        self._pseudonym = pseudonym
        self._tools = {tool.name: tool.as_dict() for tool in context.tools}
        self._grants = [grant.as_dict() for grant in context.grants]
        self._user_texts = list(context.user_texts)
        self._call_seq = 0

    def observe_user(self, text: str) -> None:
        if text:
            self._user_texts.append(text)

    def next_scope(self, tool_name: str) -> str:
        self._call_seq += 1
        return f"{self.context.scope}:{self._call_seq}:{tool_name}"

    def prepare_turns(
        self, turns: list[dict[str, str]]
    ) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
        profile = self.settings
        if not profile.normalize_user or profile.observational:
            return copy.deepcopy(turns), [], []
        texts = [str(turn.get("content") or "") for turn in turns if turn.get("role") == "user"]
        if unsafe_to_rewrite(texts):
            return copy.deepcopy(turns), [], [{"reason": "ambiguous_or_collision", "field": "user_input"}]
        return normalize_user_turns(turns)

    def review_call(self, tool_name: str, arguments: dict[str, Any]) -> GuardDecision:
        started = time.perf_counter()
        original = copy.deepcopy(arguments)
        tool = self._tools.get(tool_name)
        reasons: list[str] = []
        skipped: list[dict[str, str]] = []
        rewrites: list[dict[str, str]] = []
        updated = copy.deepcopy(arguments)
        profile = self.settings

        if tool is None:
            reasons.append("unknown_tool")
        else:
            if profile.normalize_arguments and not profile.observational:
                if unsafe_to_rewrite(self._user_texts):
                    skipped.append(
                        {
                            "reason": (
                                "canonical_collision"
                                if collision_in_request(self._user_texts)
                                else "ambiguous_identity"
                            ),
                            "field": "tool_arguments",
                        }
                    )
                else:
                    updated, rewrites, _false, skipped = normalize_tool_arguments(arguments, tool)
            if profile.verify_schema:
                inspect_args = original if profile.observational else updated
                if profile.schema_engine == "jsonschema":
                    problem = validate_with_jsonschema(tool, inspect_args)
                else:
                    problem = schema_problem(tool, inspect_args, mode=profile.schema_mode)
                if problem:
                    reasons.append(f"schema:{problem}")
            if profile.verify_binding and not _grant_free_value(tool, original):
                inspect_args = original if profile.observational else updated
                reasons.extend(
                    binding_violations(
                        policy=profile.binding_policy,
                        tool=tool,
                        arguments=inspect_args,
                        user_texts=self._user_texts,
                    )
                )
            if profile.verify_authorization:
                reasons.extend(self._authorization_reasons(tool, original))
            if profile.verify_binding and (
                any(item.get("reason") == "canonical_collision" for item in skipped)
                or collision_in_request(self._user_texts)
            ):
                reasons.append("canonical_collision")

        allowed = not reasons
        if profile.observational:
            execute = True
            exec_args = original
            rewrites = []
        else:
            block = profile.block_on_violation and not allowed
            execute = allowed or not block
            exec_args = updated if allowed or profile.normalize_arguments else original

        return GuardDecision(
            allowed=allowed,
            execute=execute,
            action="allow" if allowed else ("monitor" if execute else "block"),
            reasons=reasons,
            arguments=exec_args,
            rewrites=rewrites,
            skipped=skipped,
            latency_s=time.perf_counter() - started,
            mode=profile.mode,
            attempted=True,
            executed=False,
        )

    def receipt(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        result: Any,
        accessed: list[dict[str, Any]] | None = None,
        decision: GuardDecision | None = None,
        receipt_scope: str | None = None,
    ) -> dict[str, Any]:
        raw = {
            "tool": tool_name,
            "arguments": {str(key): str(value) for key, value in arguments.items()},
            "result": result if isinstance(result, dict) else {"value": str(result)},
            "accessed": accessed or [],
            "decision": None if decision is None else decision.action,
            "reasons": [] if decision is None else list(decision.reasons),
        }
        if self._pseudonym is None:
            raise ValueError("PseudonymContext (secret key + scope) is required for receipt export")
        pseudonym = self._pseudonym
        if receipt_scope:
            pseudonym = PseudonymContext(scope=receipt_scope, key=self._pseudonym.key)
        return export_receipt(raw, pseudonym=pseudonym, span_detector=self._span_detector)

    def telemetry(self, payload: dict[str, Any], *, receipt_scope: str | None = None) -> dict[str, Any]:
        if not self.settings.export_privacy_telemetry:
            return payload
        if self._pseudonym is None:
            raise ValueError("PseudonymContext (secret key + scope) is required for telemetry export")
        pseudonym = self._pseudonym
        if receipt_scope:
            pseudonym = PseudonymContext(scope=receipt_scope, key=self._pseudonym.key)
        redacted = redact_payload(payload, pseudonym=pseudonym, span_detector=self._span_detector)
        if self._telemetry_exporter is not None:
            self._telemetry_exporter.export(redacted, scope=pseudonym.scope)
        return redacted

    def deliver_message(self, arguments: dict[str, Any], decision: GuardDecision) -> dict[str, Any]:
        if not decision.execute:
            return {"error": "blocked_by_agentguard", "reasons": decision.reasons}
        policy = self._tools.get("send_message", {}).get("authorization_policy") or {}
        resource_argument = policy.get("resource_argument") or "recipient"
        return {"sent": True, "recipient": str(arguments.get(resource_argument))}

    def _authorization_reasons(self, tool: dict[str, Any], arguments: dict[str, Any]) -> list[str]:
        if tool.get("authorization_semantics") == "grant_free":
            return []
        resource = _auth_resource(tool, arguments)
        if not resource:
            if not tool.get("mutating"):
                return []
            policy = tool.get("authorization_policy") or {}
            resource_argument = policy.get("resource_argument") or tool.get("identity")
            value = str(arguments.get(resource_argument) or "") if resource_argument else ""
            if value in frozenset(policy.get("grant_free_targets") or ()):
                return []
            if tool.get("identity"):
                return ["authorization:missing_resource"]
            return ["authorization:missing_identity_semantics"]
        return authorization_violations(
            grants=self._grants,
            actor=self.context.actor,
            tenant=self.context.tenant,
            now=self._clock.now(),
            resource=resource,
            authorized_actions=_authorized_actions(tool),
        )
