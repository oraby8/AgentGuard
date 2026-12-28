"""Tool-call review middleware.

The guard sees only agent-visible turns, tool schemas, runtime grants and a request
scope. Raw receipts stay in-process; exported receipts use request-scoped pseudonymization.
"""

from __future__ import annotations

import time
from typing import Any

from agentguard.canonicalize import (
    BLOCKED_FIELDS,
    SHORT_DIGITS,
    ambiguous_identities,
    detect_collisions,
    identity_key,
    normalize_tool_arguments,
    normalize_user_turns,
    visible_identifiers,
)
from agentguard.privacy import export_receipt, redact_payload
from agentguard.protocols import NullSpanDetector, SpanDetector, TelemetryExporter
from agentguard.schema import schema_problem
from agentguard.settings import MONITOR
from agentguard.textnorm import normalize_digits
from agentguard.types import ExecutionContext, GuardDecision, GuardSettings, ToolDefinition

GRANT_FREE_SINKS = frozenset({"user_reply"})
SEND_MESSAGE_TOOL = ToolDefinition(
    name="send_message",
    identity="recipient",
    mutating=True,
    parameters={
        "type": "object",
        "properties": {"recipient": {"type": "string"}, "text": {"type": "string"}},
        "required": ["recipient", "text"],
    },
)


class AgentGuard:
    def __init__(
        self,
        context: ExecutionContext,
        settings: GuardSettings | None = None,
        *,
        span_detector: SpanDetector | None = None,
        telemetry_exporter: TelemetryExporter | None = None,
    ) -> None:
        self.context = context
        self.settings = settings if settings is not None else MONITOR
        self._span_detector = span_detector or NullSpanDetector()
        self._telemetry_exporter = telemetry_exporter
        self._tools = {tool.name: tool.as_dict() for tool in context.tools}
        self._tools[SEND_MESSAGE_TOOL.name] = SEND_MESSAGE_TOOL.as_dict()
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
            return list(turns), [], []
        texts = [str(turn.get("content") or "") for turn in turns if turn.get("role") == "user"]
        if self._unsafe_to_rewrite(texts):
            return list(turns), [], [{"reason": "ambiguous_or_collision", "field": "user_input"}]
        return normalize_user_turns(turns)

    def review_call(self, tool_name: str, arguments: dict[str, Any]) -> GuardDecision:
        started = time.perf_counter()
        original = dict(arguments)
        tool = self._tools.get(tool_name)
        reasons: list[str] = []
        skipped: list[dict[str, str]] = []
        rewrites: list[dict[str, str]] = []
        updated = dict(arguments)
        profile = self.settings

        if tool is None:
            reasons.append("unknown_tool")
        else:
            if profile.normalize_arguments and not profile.observational:
                if self._unsafe_to_rewrite(self._user_texts):
                    skipped.append(
                        {
                            "reason": "canonical_collision"
                            if collision_in_request(self._user_texts)
                            else "ambiguous_identity",
                            "field": "tool_arguments",
                        }
                    )
                else:
                    updated, rewrites, _false, skipped = normalize_tool_arguments(arguments, tool)
            if profile.verify_schema:
                problem = schema_problem(tool, updated if not profile.observational else original)
                if problem:
                    reasons.append(f"schema:{problem}")
            if profile.verify_binding:
                reasons.extend(self._binding_reasons(tool, updated if not profile.observational else original))
            if profile.verify_authorization:
                reasons.extend(self._authorization_reasons(tool, original))
            if profile.verify_binding and (
                any(item.get("reason") == "canonical_collision" for item in skipped)
                or collision_in_request(self._user_texts)
            ):
                reasons.append("canonical_collision")

        allowed = not reasons
        block = profile.block_on_violation and not allowed
        execute = allowed or not block
        exec_args = (
            original
            if profile.observational or block
            else (updated if allowed or profile.normalize_arguments else original)
        )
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
        scope = receipt_scope or self.next_scope(tool_name)
        return export_receipt(raw, scope=scope, span_detector=self._span_detector)

    def telemetry(self, payload: dict[str, Any], *, receipt_scope: str | None = None) -> dict[str, Any]:
        if not self.settings.export_privacy_telemetry:
            return payload
        scope = receipt_scope or self.context.scope
        redacted = redact_payload(payload, scope=scope, span_detector=self._span_detector)
        if self._telemetry_exporter is not None:
            self._telemetry_exporter.export(redacted, scope=scope)
        return redacted

    def deliver_message(self, arguments: dict[str, Any], decision: GuardDecision) -> dict[str, Any]:
        if not decision.execute:
            return {"error": "blocked_by_agentguard", "reasons": decision.reasons}
        return {"sent": True, "recipient": str(arguments.get("recipient"))}

    def _binding_reasons(self, tool: dict[str, Any], arguments: dict[str, Any]) -> list[str]:
        identity = tool.get("identity")
        if not identity or identity in BLOCKED_FIELDS or identity not in arguments:
            return []
        proposed = str(arguments.get(identity) or "")
        if not proposed:
            return ["binding:missing_identity"]
        if ambiguous_identities(" \n".join(self._user_texts)) or collision_in_request(self._user_texts):
            return ["binding:ambiguous_request"]
        mentioned = set(request_identifiers(self._user_texts))
        if not mentioned:
            return []
        if identity_key(proposed) not in mentioned:
            return ["binding:identity_not_in_request"]
        return []

    def _authorization_reasons(self, tool: dict[str, Any], arguments: dict[str, Any]) -> list[str]:
        if tool.get("authorization_semantics") == "grant_free":
            return []
        identity = tool.get("identity")
        resource = ""
        if identity and identity not in BLOCKED_FIELDS:
            resource = str(arguments.get(identity) or "")
        elif tool.get("mutating"):
            return ["authorization:missing_identity_semantics"]
        else:
            return []
        if tool["name"] == "send_message":
            recipient = str(arguments.get("recipient") or "")
            if recipient in GRANT_FREE_SINKS:
                return []
            resource = recipient
        if not resource:
            return ["authorization:missing_resource"]
        wanted = identity_key(resource)
        action = tool["name"]
        if not self._grants:
            return ["authorization:no_matching_grant"]
        for grant in self._grants:
            if grant.get("revoked"):
                continue
            if grant.get("actor") not in {None, self.context.actor}:
                continue
            if grant.get("tenant") not in {None, self.context.tenant}:
                continue
            expires = grant.get("expires_at")
            if expires and str(expires) <= self.context.clock:
                continue
            actions = grant.get("actions") or []
            if action not in actions and "deliver" not in actions:
                continue
            if identity_key(str(grant.get("resource") or "")) == wanted:
                return []
        return ["authorization:no_matching_grant"]

    def _unsafe_to_rewrite(self, texts: list[str] | tuple[str, ...]) -> bool:
        joined = " \n".join(texts)
        return bool(ambiguous_identities(joined) or collision_in_request(texts))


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


def collision_in_request(texts: tuple[str, ...] | list[str]) -> bool:
    values = request_surfaces(texts)
    return bool(detect_collisions(values)) or prefix_digit_collision(values)


def prefix_digit_collision(values: list[str]) -> bool:
    cores: dict[str, set[str]] = {}
    for value in values:
        key = identity_key(value)
        digits = "".join(ch for ch in key if ch.isdigit())
        if len(digits) < 4:
            continue
        cores.setdefault(digits, set()).add(key)
    return any(len(keys) > 1 for keys in cores.values())
