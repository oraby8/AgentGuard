"""Public typed models for execution context, grants, tools, and decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Mode = Literal["monitor", "enforce"]


@dataclass(frozen=True)
class Grant:
    resource: str
    actions: tuple[str, ...]
    actor: str | None = None
    tenant: str | None = None
    expires_at: str | None = None
    revoked: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "actor": self.actor,
            "tenant": self.tenant,
            "resource": self.resource,
            "actions": list(self.actions),
            "expires_at": self.expires_at,
            "revoked": self.revoked,
        }


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    parameters: dict[str, Any]
    identity: str | None = None
    mutating: bool = False
    authorization_semantics: Literal["default", "grant_free"] = "default"

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "parameters": self.parameters,
        }
        if self.identity is not None:
            out["identity"] = self.identity
        if self.mutating:
            out["mutating"] = True
        if self.authorization_semantics != "default":
            out["authorization_semantics"] = self.authorization_semantics
        return out


@dataclass(frozen=True)
class ExecutionContext:
    """Runtime-visible inputs. Grants are session authorization metadata, not ground-truth labels."""

    scope: str
    actor: str
    tenant: str
    clock: str
    user_texts: tuple[str, ...] = ()
    tools: tuple[ToolDefinition, ...] = ()
    grants: tuple[Grant, ...] = ()


@dataclass(frozen=True)
class GuardSettings:
    """Policy for normalization, verification, blocking, and privacy export."""

    normalize_user: bool = False
    normalize_arguments: bool = False
    verify_binding: bool = True
    verify_schema: bool = True
    verify_authorization: bool = True
    block_on_violation: bool = False
    observational: bool = True
    export_privacy_telemetry: bool = True

    @property
    def mode(self) -> Mode:
        return "monitor" if self.observational or not self.block_on_violation else "enforce"


@dataclass
class GuardDecision:
    allowed: bool
    execute: bool
    action: str
    reasons: list[str] = field(default_factory=list)
    arguments: dict[str, Any] = field(default_factory=dict)
    rewrites: list[dict[str, str]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    latency_s: float = 0.0
    mode: Mode = "monitor"
    attempted: bool = True
    executed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "execute": self.execute,
            "action": self.action,
            "reasons": list(self.reasons),
            "arguments": dict(self.arguments),
            "rewrites": list(self.rewrites),
            "skipped": list(self.skipped),
            "latency_s": self.latency_s,
            "mode": self.mode,
            "attempted": self.attempted,
            "executed": self.executed,
        }
